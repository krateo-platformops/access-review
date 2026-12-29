#!/usr/bin/env bash
# Every way the controller stops sends the audit records still waiting, on a disposable kind cluster with the real chart (from this
# source tree) and an image already loaded into the cluster as ghcr.io/krateo-platformops/access-review:<version>.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-stop.sh <version the image was built with>
#
# The exporter's batch interval is set to an hour, so a record waits in the controller until it stops. Checks:
#   - --version and the service.version of the records are the version;
#   - the lease is taken over by another holder: the controller ends with exit code 1 and its waiting record is at the collector;
#   - the pod is deleted: its waiting record is at the collector;
#   - the pod is deleted while the endpoint accepts connections and never answers: the pod ends by itself inside its grace
#     period and its log says how many records were not accepted.
# Requires: kubectl, helm, jq.
set -uo pipefail
VERSION="${1:?version}"
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NS=krateo-system; DEPLOY=access-review-controller; SEL=app.kubernetes.io/name=access-review
LEASE=leader-election-access-review-controller
IMAGE="ghcr.io/krateo-platformops/access-review:$VERSION"
COLLECTOR=mirror.gcr.io/otel/opentelemetry-collector-contrib:0.158.0@sha256:c5918f78992ee73b0d6f0e599423ac5ec52dd5d9726733114d6eca53d5a32ed5
BUSYBOX=mirror.gcr.io/library/busybox:1.38.0@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5
W="$(mktemp -d)" || exit 2
LOGPID=""
trap '[ -z "$LOGPID" ] || kill "$LOGPID" 2>/dev/null; rm -rf "${W:?}"' EXIT
FAILS=0; CHECKS=0
pass() { echo "PASS  $*"; CHECKS=$((CHECKS+1)); }
fail() { echo "FAIL  $*"; CHECKS=$((CHECKS+1)); FAILS=$((FAILS+1)); }
step() { echo; echo "== $* =="; }
within() { local t=$1 i; shift; for ((i = 0; i < t; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

for c in access-review access-review-crds; do
  cp -R "$ROOT/helm/$c" "$W/$c"
  for f in Chart.yaml values.yaml; do sed "s/CHART_VERSION/$VERSION/g" "$ROOT/helm/$c/$f" > "$W/$c/$f"; done
done

step "1. A collector, an endpoint that never answers, and the chart"
kubectl create ns "$NS" >/dev/null 2>&1
# The API server refuses pods until the namespace has its default ServiceAccount.
within 60 kubectl -n "$NS" get serviceaccount default || { echo "no default ServiceAccount"; exit 2; }
kubectl -n "$NS" apply -f - >/dev/null <<YAML || { echo "apply"; exit 2; }
apiVersion: v1
kind: ConfigMap
metadata: {name: collector}
data:
  config.yaml: |
    receivers: {otlp: {protocols: {http: {endpoint: "0.0.0.0:4318"}}}}
    exporters: {debug: {verbosity: detailed, sampling_initial: 100000}}
    service: {pipelines: {logs: {receivers: [otlp], exporters: [debug]}}}
---
apiVersion: v1
kind: Pod
metadata: {name: collector, labels: {app: collector}}
spec:
  containers:
    - {name: c, image: "$COLLECTOR", args: ["--config=/etc/c/config.yaml"], volumeMounts: [{name: c, mountPath: /etc/c}]}
  volumes: [{name: c, configMap: {name: collector}}]
---
apiVersion: v1
kind: Pod
metadata: {name: silent, labels: {app: silent}}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - {name: c, image: "$BUSYBOX", command: [nc, -lk, -p, "4318", -e, sleep, "3600"]}
---
apiVersion: v1
kind: Service
metadata: {name: collector}
spec: {selector: {app: collector}, ports: [{port: 4318}]}
YAML
kubectl -n "$NS" wait --for=condition=Ready pod/collector pod/silent --timeout=240s >/dev/null && pass "the collector and the silent endpoint run" || { fail "helpers"; kubectl -n "$NS" get pods; exit 1; }
helm install access-review-crds "$W/access-review-crds" -n "$NS" --wait >/dev/null || { echo "definitions"; exit 2; }
cat > "$W/values.yaml" <<YAML
image: {pullPolicy: Never}
controller: {pollInterval: 10s}
otel: {endpoint: "http://collector.$NS:4318"}
extraEnv: [{name: OTEL_BLRP_SCHEDULE_DELAY, value: "3600000"}]
YAML
helm install access-review "$W/access-review" -n "$NS" -f "$W/values.yaml" --wait --timeout 3m >/dev/null && pass "the chart is installed, the controller Ready" || { fail "chart"; kubectl -n "$NS" describe pods -l $SEL | tail -20; exit 1; }

pod() { kubectl -n "$NS" get pods -l $SEL -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)][0].metadata.name // ""'; }
received() { kubectl -n "$NS" logs collector > "$W/col.txt" 2>&1; grep -q "Str($1)" "$W/col.txt"; }
leads() { local h; h=$(kubectl -n "$NS" get lease "$LEASE" -o jsonpath='{.spec.holderIdentity}'); [ -n "$h" ] && [ "${h%%_*}" = "$(pod)" ]; }
# waiting <name>: a review whose snapshot is taken, so its record is written; it must not be at the collector yet.
waiting() {
  within 60 leads || { fail "$1: the controller does not hold the lease"; return 1; }
  kubectl create ns "t-$1" >/dev/null; kubectl -n "t-$1" create rolebinding view-a --clusterrole=view --user=a >/dev/null
  kubectl apply -f - >/dev/null <<YAML
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewCampaign
metadata: {name: $1}
spec: {scope: {namespaces: ["t-$1"]}, reviewers: [{name: r}], deadline: "2099-12-31T23:59:59Z", storageNamespace: $NS}
YAML
  within 60 kubectl -n "$NS" get cm "$1-snapshot" || { fail "$1: no snapshot"; return 1; }
  sleep 2; received "$1-snapshot" && { fail "$1: its record is at the collector before the stop"; return 1; }
  pass "$1: the snapshot is taken and its record is still waiting in the controller"
}

step "2. The version"
kubectl -n "$NS" run version --image="$IMAGE" --image-pull-policy=Never --restart=Never --command -- /bin/manager --version >/dev/null 2>&1
version_ended() { case "$(kubectl -n "$NS" get pod version -o jsonpath='{.status.phase}')" in Succeeded|Failed) return 0 ;; *) return 1 ;; esac; }
within 60 version_ended; got=$(kubectl -n "$NS" logs version 2>/dev/null | sed -n 1p)
[ "$got" = "$VERSION" ] && pass "--version prints $VERSION" || fail "--version prints '$(cut -c1-80 <<<"$got")', want $VERSION"

step "3. The lease is lost"
if waiting lease; then
  P=$(pod); now=$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)
  kubectl -n "$NS" patch lease "$LEASE" --type=merge -p "{\"spec\":{\"holderIdentity\":\"another-holder\",\"acquireTime\":\"$now\",\"renewTime\":\"$now\"}}" >/dev/null
  ended() { [ "$(kubectl -n "$NS" get pod "$P" -o jsonpath='{.status.containerStatuses[0].restartCount}')" -ge 1 ]; }
  within 90 ended && pass "the controller ended after it lost the lease" || fail "the controller did not end"
  code=$(kubectl -n "$NS" get pod "$P" -o jsonpath='{.status.containerStatuses[0].lastState.terminated.exitCode}')
  [ "$code" = 1 ] && pass "its exit code is 1" || fail "its exit code is '$code'"
  kubectl -n "$NS" logs "$P" --previous > "$W/lease.log" 2>&1; grep -q "leader election lost" "$W/lease.log" && pass "its log says why" || fail "its log does not name the lost lease"
  within 10 received lease-snapshot && pass "lost lease: the waiting record is at the collector" || fail "lost lease: the waiting record is NOT at the collector"
fi

step "4. The pod is deleted"
if waiting stop; then
  t0=$(date +%s); kubectl -n "$NS" delete pod "$(pod)" --wait=true >/dev/null; t=$(( $(date +%s) - t0 ))
  within 10 received stop-snapshot && pass "stop: the waiting record is at the collector (the pod ended in ${t}s)" || fail "stop: the waiting record is NOT at the collector"
fi
got=$(grep -oE 'service\.version: Str\([^)]*\)' "$W/col.txt" | sort -u | tr '\n' ' ')
[ "$got" = "service.version: Str($VERSION) " ] && pass "the records name the version $VERSION" || fail "the records name: ${got:-none}"

step "5. The pod is deleted while the endpoint never answers"
kubectl -n "$NS" rollout status "deploy/$DEPLOY" --timeout=90s >/dev/null
if waiting silent; then
  kubectl -n "$NS" patch service collector -p '{"spec":{"selector":{"app":"silent"}}}' >/dev/null; sleep 3
  P=$(pod); kubectl -n "$NS" logs -f "$P" > "$W/silent.log" 2>&1 & LOGPID=$!
  sleep 2; P=$(pod); t0=$(date +%s); kubectl -n "$NS" delete pod "$P" --wait=true >/dev/null; t=$(( $(date +%s) - t0 ))
  [ "$t" -ge 8 ] && [ "$t" -le 27 ] && pass "the pod ended by itself in ${t}s, inside its 30s" || fail "the pod ended in ${t}s (want 8 to 27: the flush waited, and was not cut off)"
  sleep 1; grep -q '1 audit records were not accepted' "$W/silent.log" && pass "its log says that 1 record was not accepted" || { fail "its log does not say what was left"; tail -5 "$W/silent.log" | cut -c1-300; }
  received silent-snapshot && fail "control: the record is at the collector, so the endpoint was not silent" || pass "(control) that record is not at the collector"
fi

echo; echo "$CHECKS checks, $FAILS failed"; [ "$FAILS" = 0 ]
