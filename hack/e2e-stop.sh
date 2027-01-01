#!/usr/bin/env bash
# No audit record depends on the process that made it, on a disposable kind cluster with the real chart (from this source
# tree) and an image already loaded into the cluster as ghcr.io/krateo-platformops/access-review:<version>.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-stop.sh <version the image was built with>
#
# The endpoint is away while a review runs, then the controller stops, then the endpoint is back. Checks:
#   - --version and the service.version of the records are the version;
#   - the lease is taken over by another holder: the controller ends with exit code 1, the record arrives, once;
#   - the pod is deleted: the record arrives, once;
#   - the pod is deleted while the endpoint accepts connections and never answers: the pod ends by itself inside its grace
#     period, the record arrives, once;
#   - a campaign is deleted while the endpoint is away: it says how many records wait, and goes when they are sent;
#   - audit records are switched off: the campaign goes at once and the log has the number;
#   - the chart is uninstalled before the campaigns and the definitions: both ways out that the README describes;
#   - the same by hand while the chart stays installed: refused with the admission rule, done with admission.enabled false.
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
trap 'rm -rf "${W:?}"' EXIT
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
collector() {
  kubectl -n "$NS" apply -f - >/dev/null <<YAML && kubectl -n "$NS" wait --for=condition=Ready pod/collector --timeout=120s >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: collector, labels: {app: collector}}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - {name: c, image: "$COLLECTOR", args: ["--config=/etc/c/config.yaml"], volumeMounts: [{name: c, mountPath: /etc/c}]}
  volumes: [{name: c, configMap: {name: collector}}]
YAML
}
collector
kubectl -n "$NS" wait --for=condition=Ready pod/collector pod/silent --timeout=240s >/dev/null && pass "the collector and the silent endpoint run" || { fail "helpers"; kubectl -n "$NS" get pods; exit 1; }
helm install access-review-crds "$W/access-review-crds" -n "$NS" --wait >/dev/null || { echo "definitions"; exit 2; }
cat > "$W/values.yaml" <<YAML
image: {pullPolicy: Never}
controller: {pollInterval: 10s}
revocations: {confirmAfter: 10s}
otel: {endpoint: "http://collector.$NS:4318"}
YAML
helm install access-review "$W/access-review" -n "$NS" -f "$W/values.yaml" --wait --timeout 3m >/dev/null && pass "the chart is installed, the controller Ready" || { fail "chart"; kubectl -n "$NS" describe pods -l $SEL | tail -20; exit 1; }

pod() { kubectl -n "$NS" get pods -l $SEL -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)][0].metadata.name // ""'; }
: > "$W/earlier.txt"
arrived() { { cat "$W/earlier.txt"; kubectl -n "$NS" logs collector 2>/dev/null; } > "$W/col.txt"; grep -c "object_ref.name: Str($1)" "$W/col.txt"; }
received() { [ "$(arrived "$1")" -ge 1 ]; }
leads() { local h; h=$(kubectl -n "$NS" get lease "$LEASE" -o jsonpath='{.spec.holderIdentity}'); [ -n "$h" ] && [ "${h%%_*}" = "$(pod)" ]; }
# endpoint <app>: who answers behind the Service; "nobody" is an endpoint that is away. The collector itself goes too, or a
# connection that is open would still reach it; what it received is kept.
endpoint() {
  if [ "$1" = collector ]; then collector
  else kubectl -n "$NS" logs collector >> "$W/earlier.txt" 2>/dev/null; kubectl -n "$NS" delete pod collector --ignore-not-found --wait=true >/dev/null; fi
  kubectl -n "$NS" patch service collector -p "{\"spec\":{\"selector\":{\"app\":\"$1\"}}}" >/dev/null; sleep 3
}
there() { kubectl get "$1" "$2" >/dev/null 2>&1; }
gone() { local out; out=$(kubectl get "$1" "$2" 2>&1) && return 1; [[ "$out" == *NotFound* || "$out" == *"doesn't have a resource type"* ]]; }
steps() { kubectl get accessreviewaudits "$1" -o json 2>/dev/null | jq '[.spec.configMaps[]?.steps[], .spec.grants[]?.steps[] | select(.outcome != null and .delivery == null)] | length'; }
stored() { [ "$(steps "$1")" -ge 1 ]; }
synced() { kubectl get accessreviewcampaigns "$1" -o json | jq -r '.status.conditions[]? | select(.type == "Synced") | .message // ""'; }
says() { synced "$1" | grep "$2" >/dev/null; }
# waiting <name> <app>: a review whose snapshot is taken while that endpoint is there; its record is stored and not at the collector.
waiting() {
  endpoint "$2"
  within 60 leads || { fail "$1: the controller does not hold the lease"; return 1; }
  kubectl create ns "t-$1" >/dev/null; kubectl -n "t-$1" create rolebinding view-a --clusterrole=view --user=a >/dev/null
  kubectl apply -f - >/dev/null <<YAML
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewCampaign
metadata: {name: "$1"}
spec: {scope: {namespaces: ["t-$1"]}, reviewers: [{name: r}], deadline: "2099-12-31T23:59:59Z", storageNamespace: $NS}
YAML
  within 60 stored "$1" || { fail "$1: no stored step"; return 1; }
  sleep 3; received "$1-snapshot" && { fail "$1: its record is at the collector already"; return 1; }
  pass "$1: the snapshot is taken, its record is stored and not sent"
}
# stop_pod: deletes the controller's pod; T is how long it took. A name that is empty or a pod that is still there is a failure.
stop_pod() {
  local p t0; p=$(pod); T=999
  [ -n "$p" ] || { fail "there is no controller pod to delete"; return 1; }
  t0=$(date +%s%N); kubectl -n "$NS" delete pod "$p" --wait=true >/dev/null || { fail "the pod $p was not deleted"; return 1; }
  T=$(( ($(date +%s%N) - t0) / 1000000000 ))
  [ "$(pod)" != "$p" ] || { fail "the pod $p is still there"; return 1; }
}
# once <name>: the endpoint is back; the record arrives, and no second one
once() {
  endpoint collector
  within 120 received "$1-snapshot" && pass "$1: the record is at the collector" || { fail "$1: the record is NOT at the collector"; return; }
  sleep 5; [ "$(arrived "$1-snapshot")" = 1 ] && pass "$1: it is there once" || fail "$1: it is there $(arrived "$1-snapshot") times"
}

step "2. The version"
kubectl -n "$NS" run version --image="$IMAGE" --image-pull-policy=Never --restart=Never --command -- /bin/manager --version >/dev/null 2>&1
version_ended() { case "$(kubectl -n "$NS" get pod version -o jsonpath='{.status.phase}')" in Succeeded|Failed) return 0 ;; *) return 1 ;; esac; }
within 60 version_ended; got=$(kubectl -n "$NS" logs version 2>/dev/null | sed -n 1p)
[ "$got" = "$VERSION" ] && pass "--version prints $VERSION" || fail "--version prints '$(cut -c1-80 <<<"$got")', want $VERSION"

step "3. The lease is lost"
if waiting lease nobody; then
  P=$(pod); now=$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)
  kubectl -n "$NS" patch lease "$LEASE" --type=merge -p "{\"spec\":{\"holderIdentity\":\"another-holder\",\"acquireTime\":\"$now\",\"renewTime\":\"$now\"}}" >/dev/null
  ended() { [ "$(kubectl -n "$NS" get pod "$P" -o jsonpath='{.status.containerStatuses[0].restartCount}')" -ge 1 ]; }
  within 90 ended && pass "the controller ended after it lost the lease" || fail "the controller did not end"
  code=$(kubectl -n "$NS" get pod "$P" -o jsonpath='{.status.containerStatuses[0].lastState.terminated.exitCode}')
  [ "$code" = 1 ] && pass "its exit code is 1" || fail "its exit code is '$code'"
  kubectl -n "$NS" logs "$P" --previous > "$W/lease.log" 2>&1; grep -q "leader election lost" "$W/lease.log" && pass "its log says why" || fail "its log does not name the lost lease"
  once lease
fi
got=$(grep -oE 'service\.version: Str\([^)]*\)' "$W/col.txt" | sort -u | tr '\n' ' ')
[ "$got" = "service.version: Str($VERSION) " ] && pass "the records name the version $VERSION" || fail "the records name: ${got:-none}"

step "4. The pod is deleted"
if waiting stop nobody; then
  stop_pod && pass "the pod is deleted"; once stop
fi

step "5. The pod is deleted while the endpoint never answers"
kubectl -n "$NS" rollout status "deploy/$DEPLOY" --timeout=90s >/dev/null
if waiting silent silent; then
  stop_pod; [ "$T" -le 27 ] && pass "the pod ended by itself in ${T}s, inside its 30s" || fail "the pod ended in ${T}s, want at most 27"
  once silent
fi

step "6. A campaign is deleted while the endpoint is away, in each of the three ways"
kubectl -n "$NS" rollout status "deploy/$DEPLOY" --timeout=90s >/dev/null
for how in background foreground orphan; do
  waiting "$how" nobody || continue
  kubectl delete accessreviewcampaigns "$how" --cascade="$how" --wait=false >/dev/null
  within 60 says "$how" "2 audit records of this campaign are waiting" && pass "$how: it says that 2 records wait" || fail "$how: it says: $(synced "$how")"
  sleep 10; there accessreviewcampaigns "$how" && [ "$(steps "$how")" = 2 ] && pass "$how: it stays while they wait, and they are still stored" || fail "$how: it went, or its stored steps did"
  endpoint collector
  within 150 gone accessreviewcampaigns "$how" && pass "$how: it goes when they are sent" || fail "$how: it is still there: $(synced "$how")"
  within 30 gone accessreviewaudits "$how" && pass "$how: its stored steps go with it" || fail "$how: its stored steps are still there"
  n=$(arrived "$how-snapshot"); [ "$n" = 2 ] && pass "$how: both records are at the collector, once each" || fail "$how: $n records are at the collector, want 2"
done

upgrade() { helm upgrade --install access-review "$W/access-review" -n "$NS" -f "$W/values.yaml" "$@" --wait --timeout 3m >/dev/null; }
step "7. Audit records are switched off"
if waiting switched nobody; then
  kubectl delete accessreviewcampaigns switched --wait=false >/dev/null; sleep 5
  there accessreviewcampaigns switched && pass "(control) it waits while they are on" || fail "control: it did not wait"
  upgrade --set otel.auditLogs=false || fail "the upgrade"
  within 90 gone accessreviewcampaigns switched && pass "it goes" || fail "it is still there: $(synced switched)"
  within 30 gone accessreviewaudits switched && pass "its stored steps go with it" || fail "its stored steps are still there"
  kubectl -n "$NS" logs "$(pod)" > "$W/off.log" 2>&1
  [ "$(grep -c 'Audit records that were waiting are dropped' "$W/off.log")" = 1 ] && pass "the log says once that records are dropped" || { fail "the log does not say it once"; tail -5 "$W/off.log" | cut -c1-300; }
  upgrade || fail "the upgrade back"
fi

DEFS="crd/accessreviewcampaigns.accessreview.krateo.io crd/accessreviewdecisions.accessreview.krateo.io crd/accessreviewaudits.accessreview.krateo.io"
no_defs() { local d; for d in $DEFS; do gone crd "${d#crd/}" || return 1; done; }
left() { kubectl get $DEFS --ignore-not-found -o name | wc -l | tr -d ' '; }
step "8. The controller is uninstalled first, then the definitions, with records waiting: install it again"
if waiting first nobody; then
  helm uninstall access-review -n "$NS" --wait >/dev/null
  kubectl delete $DEFS --wait=false >/dev/null; sleep 15
  [ "$(left)" -ge 2 ] && pass "(control) the definitions wait for their objects" || fail "control: $(left) definitions are left"
  endpoint collector
  upgrade || fail "install again"
  within 420 no_defs && pass "with the controller back, all definitions go" || { fail "$(left) definitions are left"; kubectl get accessreviewcampaigns,accessreviewaudits -o yaml | grep -A3 -E "finalizers|message" | head -30; }
  received first-snapshot && pass "the record that waited is at the collector" || fail "the record that waited is NOT at the collector"
fi

# exactly the commands of the README
by_hand() {
  sed -n '/<!-- by-hand -->/,/<!-- end -->/p' "$ROOT/README.md" | sed -n '/^```sh$/,/^```$/p' | sed '1d;$d' > "$W/by-hand.sh"
  [ -s "$W/by-hand.sh" ] && bash "$W/by-hand.sh" > "$W/by-hand.log" 2>&1
}
step "9. The controller is gone for good: by hand"
helm uninstall access-review -n "$NS" --wait >/dev/null 2>&1
helm uninstall access-review-crds -n "$NS" >/dev/null 2>&1
helm install access-review-crds "$W/access-review-crds" -n "$NS" --wait >/dev/null && upgrade || fail "a new installation"
if waiting last nobody; then
  helm uninstall access-review -n "$NS" --wait >/dev/null
  kubectl delete $DEFS --wait=false >/dev/null; sleep 5
  [ "$(left)" -ge 2 ] && pass "(control) the definitions wait for their objects" || fail "control: $(left) definitions are left"
  by_hand; cut -c1-200 "$W/by-hand.log" | head -10
  within 60 no_defs && pass "with the commands of the README, all definitions go" || fail "$(left) definitions are left"
fi

step "10. The controller is gone for good and the chart stays installed: by hand, with admission.enabled false"
helm uninstall access-review-crds -n "$NS" >/dev/null 2>&1
helm install access-review-crds "$W/access-review-crds" -n "$NS" --wait >/dev/null && upgrade || fail "a new installation"
no_pod() { [ -z "$(kubectl -n "$NS" get pods -l "$SEL" -o name)" ]; }
stopped() { kubectl -n "$NS" scale "deploy/$DEPLOY" --replicas=0 >/dev/null && within 60 no_pod; }
if waiting stays nobody; then
  stopped || fail "the controller still runs"
  kubectl delete accessreviewcampaigns stays --wait=false >/dev/null
  by_hand; sleep 5
  there accessreviewaudits stays && grep -q "is written by the access-review controller only" "$W/by-hand.log" && pass "(control) with the rule the stored steps are not released" || { fail "control: released, or refused by something else"; cut -c1-300 "$W/by-hand.log" | head -5; }
  # The upgrade starts the controller again; the endpoint is still away, so it sends and releases nothing.
  upgrade --set admission.enabled=false || fail "the upgrade"
  stopped || fail "the controller still runs"
  there accessreviewaudits stays && pass "(control) they are still there with the rule off" || fail "control: they went without the commands"
  by_hand; cut -c1-200 "$W/by-hand.log" | head -10
  within 60 gone accessreviewaudits stays && gone accessreviewcampaigns stays && pass "with the commands of the README, the campaign and its stored steps go" || fail "something is still there"
fi

echo; echo "$CHECKS checks, $FAILS failed"; [ "$FAILS" = 0 ]
