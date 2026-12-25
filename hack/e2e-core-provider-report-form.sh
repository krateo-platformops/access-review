#!/usr/bin/env bash
# The access-review portal page rendered by core-provider (not by `helm template`), on kind with Kubernetes 1.36:
# which form of the report text lands with the old Markdown CRD, after the portal's CRDs move to the new version
# while the composition stays, and for a fresh composition on the new CRD. Also prints the RBAC core-provider
# derives for the CRD lookup. Manual: it needs a disposable cluster, docker-reachable ghcr.io, and a few minutes.
#
#   usage: KUBECONFIG=<disposable kind cluster, Kubernetes 1.36> [CPV=<core-provider version>] [SOAK_MIN=3] hack/e2e-core-provider-report-form.sh
# Requires: kubectl, helm, jq, python3. The chart is packaged from this checkout and served over http from this machine
# on the kind network's gateway address (port 8000), so nothing is published.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
CPV=${CPV:-2.13.183}; SOAK_MIN=${SOAK_MIN:-3}

# the chart under test, stamped as a release would, served over http from this machine
SRC="$(cd "$(dirname "$0")/.." && pwd)"; W="$(mktemp -d)"; trap 'kill $HTTP_PID 2>/dev/null; rm -rf "$W"' EXIT; mkdir -p $W/serve; cp -R $SRC/helm/access-review $W/chart
sed -i 's/CHART_VERSION/0.0.1/g' $W/chart/Chart.yaml $W/chart/values.yaml
helm package $W/chart -d $W/serve >/dev/null && ls $W/serve
GW=$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\n' | grep -E '^[0-9]+\.' | head -1)
(cd $W/serve && exec python3 -m http.server 8000 --bind 0.0.0.0 >/dev/null 2>&1) & HTTP_PID=$!
sleep 1; curl -fsI http://$GW:8000/access-review-0.0.1.tgz | head -1

# widget CRDs of one portal version; RESTAction stub (this test is about the widget form)
crds() {
  rm -rf $W/fc; mkdir -p $W/fc; helm pull oci://ghcr.io/krateo-platformops/charts/frontend-crds --version "$1" --untar -d $W/fc >/dev/null
  helm template f $W/fc/frontend-crds > $W/fc-$1.yaml
  kubectl apply --server-side --force-conflicts -f $W/fc-$1.yaml >/dev/null && kubectl wait --for=condition=Established --timeout=60s crd/markdowns.widgets.templates.krateo.io >/dev/null
  echo "frontend-crds $1 applied; Markdown CRD declares plain: $(kubectl get crd markdowns.widgets.templates.krateo.io -o json | jq '[.spec.versions[]|select(.served)|.schema.openAPIV3Schema.properties.spec.properties.widgetData.properties|has("plain")]|all')"
}
cat <<'YAML' | kubectl apply -f - >/dev/null
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: restactions.templates.krateo.io}
spec:
  group: templates.krateo.io
  scope: Namespaced
  names: {kind: RESTAction, plural: restactions}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
YAML
crds 1.8.199

kubectl create ns krateo-system >/dev/null 2>&1
echo "== core-provider $CPV"
helm install core-provider-crds oci://ghcr.io/krateo-platformops/charts/core-provider-crds --version $CPV -n krateo-system 2>&1 | tail -3
helm install core-provider oci://ghcr.io/krateo-platformops/charts/core-provider --version $CPV -n krateo-system --wait --timeout 3m 2>&1 | tail -5
kubectl -n krateo-system get pods
[ "$(kubectl -n krateo-system get deploy core-provider -o jsonpath='{.status.readyReplicas}')" = 1 ] || exit 1

dump() { echo "---- dump"; kubectl -n krateo-system get compositiondefinitions -o wide; kubectl get pods -A | grep -v "kube-system\|local-path" | head -30; kubectl -n krateo-system logs deploy/core-provider --tail=8 2>&1 | cut -c1-300; }
cat <<YAML | kubectl apply -f -
apiVersion: core.krateo.io/v1alpha1
kind: CompositionDefinition
metadata: {name: access-review, namespace: krateo-system}
spec:
  chart: {url: "http://$GW:8000/access-review-0.0.1.tgz", version: "0.0.1"}
YAML
for i in $(seq 1 60); do
  r=$(kubectl -n krateo-system get compositiondefinition access-review -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  [ "$r" = True ] && break; sleep 10
done
echo "CompositionDefinition Ready=$r"; kubectl -n krateo-system get compositiondefinition access-review -o json | jq -c '.status.conditions'
[ "$r" = True ] || { dump; exit 1; }
KIND=$(kubectl get crd -o json | jq -r '.items[]|select(.spec.group=="composition.krateo.io")|.spec.names.kind' | head -1)
RES=$(kubectl get crd -o json | jq -r '.items[]|select(.spec.group=="composition.krateo.io")|.spec.names.plural' | head -1)
VER=$(kubectl get crd -o json | jq -r '.items[]|select(.spec.group=="composition.krateo.io")|.spec.versions[0].name' | head -1)
echo "composition kind=$KIND resource=$RES version=$VER"

form() {  # form <label>
  local p; p=$(kubectl -n krateo-access-reviews get markdowns.widgets.templates.krateo.io access-review-report-json -o json 2>/dev/null | jq -c '.spec.widgetData|{plain:(.plain//null),allowDownload:(.allowDownload//null)}' 2>/dev/null)
  echo "[$(date +%T)] $1: report widget = ${p:-absent}"
}
mk() {  # mk <name>
  cat <<YAML | kubectl apply -f -
apiVersion: composition.krateo.io/$VER
kind: $KIND
metadata: {name: $1, namespace: default}
spec:
  portal: {enabled: true}
YAML
}
waitform() { for i in $(seq 1 $1); do p=$(kubectl -n krateo-access-reviews get markdowns.widgets.templates.krateo.io access-review-report-json -o name 2>/dev/null); [ -n "$p" ] && return 0; sleep 10; done; return 1; }

echo "== A. composition created while the Markdown CRD has NO plain"
mk ar1
waitform 60 || { echo "the report widget never appeared"; kubectl -n default get $RES ar1 -o json | jq -c '.status.conditions'; dump; kubectl -n krateo-system logs -l app.kubernetes.io/name!=core-provider --tail=30 --all-containers 2>&1 | cut -c1-300 | head -30; exit 1; }
form "A (old CRD)"
echo "ar1 conditions: $(kubectl -n default get $RES ar1 -o json | jq -c '[.status.conditions[]?|{type,status,reason}]')"
echo "derived RBAC naming the Markdown CRD:"; kubectl get clusterrole -o json | jq -r '.items[]|select(any(.rules[]?; (.resources//[])|index("customresourcedefinitions")))|.metadata.name' | head
kubectl get clusterrole -o json | jq -c '[.items[]|.rules[]?|select((.resources//[])|index("customresourcedefinitions"))|select(.resourceNames)]|.[0:3]'

echo "== B. the portal moves to the new CRD while the composition stays"
crds 1.8.232
for m in $(seq 1 $SOAK_MIN); do sleep 60; form "B +${m}min (CRD new, nothing touched)"; done
echo "== B2. a touch that changes nothing in the values (an annotation) and then a values change"
kubectl -n default annotate $RES ar1 touched=$(date +%s) --overwrite >/dev/null; sleep 90; form "B2 after annotation +90s"
kubectl -n default patch $RES ar1 --type merge -p '{"spec":{"controller":{"pollInterval":"3m"}}}' >/dev/null; for i in 1 2 3 4 5 6; do sleep 30; form "B2 after a values change +$((i*30))s"; done

echo "== C. a new composition on the new CRD"
kubectl delete $RES ar1 -n default --wait=true --timeout=120s >/dev/null 2>&1; for i in $(seq 1 30); do kubectl -n krateo-access-reviews get markdowns.widgets.templates.krateo.io access-review-report-json >/dev/null 2>&1 || break; sleep 5; done
mk ar2
waitform 60; sleep 20; form "C (new CRD, fresh)"
echo "ar2 conditions: $(kubectl -n default get $RES ar2 -o json | jq -c '[.status.conditions[]?|{type,status,reason}]')"
kubectl -n krateo-system logs -l app.kubernetes.io/name!=core-provider --tail=400 --all-containers 2>&1 | grep -iE "lookup|forbidden|customresourcedefinitions" | cut -c1-300 | head -10
echo finished
