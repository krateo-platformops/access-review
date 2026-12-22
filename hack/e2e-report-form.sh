#!/usr/bin/env bash
# Which form of the report text the chart renders, against a real apiserver that has the Markdown widget CRD of
# one portal version or another. helm's `lookup` returns nothing in an offline render, so the only way to see the
# chart look the CRD up is to render with `helm template --dry-run=server`, which asks the cluster (`--validate` alone does not enable lookup).
#
#   frontend-crds 1.8.193 (Markdown has no `plain`)  -> the fenced form, no Download
#   frontend-crds 1.8.232 (Markdown has `plain`)     -> the plain form, with Copy and Download
#   no cluster (offline render)                      -> the fenced form (hack/test-portal.py without a cluster)
#
# Each render goes through hack/test-portal.py, which validates every widget against that version's CRDs and checks
# the text, the hash of the string Download hands over, and the info line.
#
#   usage: KUBECONFIG=<disposable cluster> hack/e2e-report-form.sh
# Requires: kubectl, helm, jq, python3 + PyYAML + jsonschema.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/helm/access-review"
: "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
S="$(mktemp -d)"; trap 'rm -rf "$S"' EXIT
CHART="$S/chart"; cp -R "$SRC" "$CHART"; sed -i.bak "s/CHART_VERSION/0.0.0/g" "$CHART/Chart.yaml" "$CHART/values.yaml"; rm -f "$CHART"/*.bak
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }

kubectl create ns krateo-system --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# The kinds of the page that are not widgets (the RESTActions) get permissive stubs: this test is about the
# render, and the widget schemas come from the real chart below.
helm template ar "$CHART" -n krateo-system --set portal.enabled=true > "$S/offline.yaml" || { echo "offline render failed"; exit 2; }
python3 -I - "$S/offline.yaml" "$S/stubs.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
plural = lambda k: k.lower() + ("es" if k.endswith("x") else "" if k.endswith("s") else "s")
out, seen = [], set()
for d in docs:
    g, _, v = d["apiVersion"].rpartition("/")
    if g == "" or g.endswith(".k8s.io") or "." not in g or g == "widgets.templates.krateo.io" or g.startswith("policies.kyverno.io"):
        continue
    if (g, d["kind"]) in seen:
        continue
    seen.add((g, d["kind"]))
    out.append({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": f"{plural(d['kind'])}.{g}"},
        "spec": {"group": g, "scope": "Namespaced", "names": {"kind": d["kind"], "plural": plural(d["kind"])},
                 "versions": [{"name": v, "served": True, "storage": True, "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}})
yaml.safe_dump_all(out, open(sys.argv[2], "w"))
PY
kubectl apply -f "$S/stubs.yaml" >/dev/null && kubectl wait --for=condition=Established --timeout=60s -f "$S/stubs.yaml" >/dev/null \
  && pass "stub CRDs for the non-widget kinds established" || fail "stub CRDs"

# round <frontend-crds version> <expected form>
round() {
  local v="$1" want="$2"
  echo "== frontend-crds $v: expect the $want form =="
  rm -rf "$S/fc-$v"; mkdir -p "$S/fc-$v"
  helm pull oci://ghcr.io/krateo-platformops/charts/frontend-crds --version "$v" --untar -d "$S/fc-$v" >/dev/null 2>&1 || { fail "pull frontend-crds $v"; return; }
  helm template f "$S/fc-$v/frontend-crds" > "$S/fc-$v.yaml"
  # Server-side apply: the widget CRDs are larger than the client-side annotation allows. The schema of a
  # CRD that is already there is replaced, which is what moving a portal to a newer version does.
  kubectl apply --server-side --force-conflicts -f "$S/fc-$v.yaml" >/dev/null 2>"$S/apply.err" || { fail "apply frontend-crds $v"; cat "$S/apply.err"; return; }
  kubectl wait --for=condition=Established --timeout=60s crd/markdowns.widgets.templates.krateo.io >/dev/null
  local has; has=$(kubectl get crd markdowns.widgets.templates.krateo.io -o json | jq -r '[.spec.versions[] | select(.served) | (.schema.openAPIV3Schema.properties.spec.properties.widgetData.properties | has("plain"))] | all')
  [ "$has" = "$([ "$want" = plain ] && echo true || echo false)" ] && pass "the cluster's Markdown CRD has plain=$has" || fail "the cluster's Markdown CRD has plain=$has, wanted $want"
  helm template ar "$CHART" -n krateo-system --set portal.enabled=true --dry-run=server --validate > "$S/render-$v.yaml" 2>"$S/render.err" || { fail "helm template --validate ($v)"; cat "$S/render.err"; return; }
  local got
  got=$(python3 -I -c 'import sys,yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d.get("kind")=="Markdown" and d["metadata"]["name"]=="access-review-report-json":
        print("plain" if d["spec"]["widgetData"].get("plain") else "fenced")' "$S/render-$v.yaml")
  [ "$got" = "$want" ] && pass "the chart rendered the $got form against frontend-crds $v" || fail "the chart rendered the '$got' form against frontend-crds $v, wanted $want"
  RENDERED_PORTAL="$S/render-$v.yaml" FRONTEND_CRDS_VERSION="$v" EXPECT_FORM="$want" python3 "$ROOT/hack/test-portal.py" > "$S/portal-$v.log" 2>&1 \
    && pass "hack/test-portal.py: every check passes on the $want render ($(grep -c '^PASS' "$S/portal-$v.log") checks)" \
    || { fail "hack/test-portal.py on the $want render"; grep -v '^PASS' "$S/portal-$v.log" | head -30; }
}

round 1.8.193 fenced
round 1.8.232 plain
# Going back: a portal rolled back to the older CRDs must give the fenced form again on the next render.
round 1.8.193 fenced

if [ "$FAILS" -gt 0 ]; then echo "$FAILS failed"; exit 1; fi
echo "ok"
