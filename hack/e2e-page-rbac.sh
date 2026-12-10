#!/usr/bin/env bash
# Page placement end to end on a kind cluster: after a real `helm install` of the chart with the
# portal page on, a user whose only group is `tenants` is DENIED get on every page widget and
# RESTAction, and a user in `admins` is ALLOWED. A control adds another group to
# portal.readerGroups and its SubjectAccessReview flips to allowed.
#
# The portal shell's Role (tenants may get/list every widget and get every RESTAction in krateo-system)
# is installed as a fixture, and a control shows tenants ARE allowed there, so a denial in the page
# namespace is not an artefact of an empty cluster. The widget and RESTAction CRDs are stubs
# (preserve-unknown-fields) generated from the rendered chart: the test is about RBAC, not schemas
# (the widget schemas are validated by the render tests against the real frontend CRDs).
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-page-rbac.sh
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../helm/access-review" && pwd)"
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
REL=e2e
SHELLNS=krateo-system
PAGENS=krateo-access-reviews
VALUES=(--set portal.enabled=true)
S="$(mktemp -d)"; trap 'rm -rf "$S"' EXIT
# The chart carries a CHART_VERSION placeholder stamped at release; render a stamped copy. No: the controller
# image is not under test (RBAC is), so the Deployment need not become ready on the scratch cluster.
CHART="$S/chart"; cp -R "$SRC" "$CHART"; sed -i.bak "s/CHART_VERSION/0.0.0/g" "$CHART/Chart.yaml" "$CHART/values.yaml"; rm -f "$CHART"/*.bak
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
# sar <group> <verb> <group-of-resource> <resource> <name> <namespace> : prints allowed true/false.
# The review carries the listed group ONLY (never system:authenticated), so it measures that grant alone.
sar() {
  kubectl create -o jsonpath='{.status.allowed}' -f - <<JSON 2>/dev/null
{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"probe-$1","groups":["$1"],
 "resourceAttributes":{"verb":"$2","group":"$3","resource":"$4","name":"$5","namespace":"$6"}}}
JSON
}

echo "== 0. clean, CRD stubs, the shell Role fixture =="
helm uninstall "$REL" -n "$SHELLNS" >/dev/null 2>&1
kubectl delete ns "$PAGENS" --ignore-not-found=true >/dev/null 2>&1
kubectl create ns "$SHELLNS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
helm template "$REL" "$CHART" -n "$SHELLNS" "${VALUES[@]}" > "$S/render.yaml" || { echo "render failed"; exit 2; }
python3 -I - "$S/render.yaml" "$S/crds.yaml" "$S/objects.tsv" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
plural = lambda k: {"Listy": "listies"}.get(k) or k.lower() + ("es" if k.endswith("x") else "" if k.endswith("s") else "s")
builtin = ("v1", "rbac.authorization.k8s.io/v1")
crds, rows, seen = [], [], set()
for d in docs:
    av = d["apiVersion"]
    g, _, v = av.rpartition("/")
    if g == "" or g.endswith(".k8s.io") or "." not in g or g.startswith("policies.kyverno.io"):
        continue   # core, apps, rbac, admissionregistration...: built in, no stub
    if (g, d["kind"]) not in seen:
        seen.add((g, d["kind"]))
        crds.append({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": f"{plural(d['kind'])}.{g}"},
            "spec": {"group": g, "scope": "Namespaced",
                     "names": {"kind": d["kind"], "plural": plural(d["kind"])},
                     "versions": [{"name": v, "served": True, "storage": True,
                                   "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}})
    if g in ("widgets.templates.krateo.io", "templates.krateo.io"):
        rows.append("\t".join([g, plural(d["kind"]), d["metadata"]["name"], d["metadata"].get("namespace", "")]))
yaml.safe_dump_all(crds, open(sys.argv[2], "w"))
open(sys.argv[3], "w").write("\n".join(rows) + "\n")
PY
kubectl apply -f "$S/crds.yaml" >/dev/null && kubectl wait --for=condition=Established --timeout=60s -f "$S/crds.yaml" >/dev/null \
  && pass "stub CRDs for the rendered kinds established" || fail "stub CRDs"
kubectl apply -f - >/dev/null <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: tenants-read-portal-shell-fixture, namespace: krateo-system}
rules:
- {apiGroups: [widgets.templates.krateo.io], resources: ["*"], verbs: [get, list]}
- {apiGroups: [templates.krateo.io], resources: [restactions], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: tenants-read-portal-shell-fixture, namespace: krateo-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: tenants-read-portal-shell-fixture}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: tenants}]
YAML
expect "$(sar tenants get widgets.templates.krateo.io flexes anything krateo-system)" "true" \
  "control: the shell Role lets tenants read a widget in krateo-system (so a denial elsewhere is a real result)"

echo "== 1. helm install, page on =="
helm install "$REL" "$CHART" -n "$SHELLNS" "${VALUES[@]}" > "$S/install.log" 2>&1 \
  && pass "helm install" || { fail "helm install"; cat "$S/install.log"; exit 1; }
N=$(wc -l < "$S/objects.tsv" | tr -d ' ')
[ "$N" -gt 5 ] && pass "$N page widgets and RESTActions rendered" || fail "too few page objects ($N)"
expect "$(awk -F'\t' '$4 != "'"$PAGENS"'"' "$S/objects.tsv" | wc -l | tr -d ' ')" "0" "every one of them is in $PAGENS"
expect "$(kubectl -n "$SHELLNS" get flexes.widgets.templates.krateo.io,restactions.templates.krateo.io -o name 2>/dev/null | wc -l | tr -d ' ')" "0" \
  "no widget or RESTAction exists in $SHELLNS on the cluster"

echo "== 2. SubjectAccessReviews on every page object =="
deny=0; allow=0; bad=0
while IFS=$'\t' read -r g res name ns; do
  [ -n "$name" ] || continue
  verbs="get"; [ "$g" = widgets.templates.krateo.io ] && verbs="get list"
  for v in $verbs; do
    t=$(sar tenants "$v" "$g" "$res" "$name" "$ns")
    a=$(sar admins "$v" "$g" "$res" "$name" "$ns")
    if [ "$t" = false ]; then deny=$((deny+1)); else bad=$((bad+1)); echo "  tenants $v $res/$name: $t"; fi
    if [ "$a" = true ]; then allow=$((allow+1)); else bad=$((bad+1)); echo "  admins $v $res/$name: $a"; fi
  done
done < "$S/objects.tsv"
expect "$bad" "0" "every page object: tenants-only DENIED, admins ALLOWED ($deny denials, $allow allows)"
expect "$(sar tenants list widgets.templates.krateo.io flexes "" "$PAGENS")" "false" "tenants cannot list page roots in $PAGENS (the sidebar never shows the entry)"
expect "$(sar admins list widgets.templates.krateo.io flexes "" "$PAGENS")" "true" "admins list page roots in $PAGENS"
expect "$(sar tenants get templates.krateo.io restactions x "$PAGENS")" "false" "tenants cannot get a RESTAction in $PAGENS"

echo "== 3. Control: add another group to portal.readerGroups, its review flips =="
expect "$(sar auditors get widgets.templates.krateo.io flexes page "$PAGENS")" "false" "before: group auditors is denied"
helm upgrade "$REL" "$CHART" -n "$SHELLNS" "${VALUES[@]}" --set 'portal.readerGroups={admins,auditors}' > "$S/up.log" 2>&1 \
  && pass "helm upgrade with readerGroups {admins,auditors}" || { fail "upgrade"; cat "$S/up.log"; }
expect "$(sar auditors get widgets.templates.krateo.io flexes page "$PAGENS")" "true" "after: group auditors is allowed"
expect "$(sar auditors get templates.krateo.io restactions x "$PAGENS")" "true" "after: group auditors may get a RESTAction"
expect "$(sar tenants get widgets.templates.krateo.io flexes page "$PAGENS")" "false" "tenants still denied"
# The chart itself refuses the group, so the control cannot be run with tenants.
if helm upgrade "$REL" "$CHART" -n "$SHELLNS" "${VALUES[@]}" --set 'portal.readerGroups={admins,tenants}' >"$S/refuse.log" 2>&1; then
  fail "the chart accepted tenants in portal.readerGroups"
else pass "the chart refuses tenants in portal.readerGroups ($(grep -o 'is not allowed' "$S/refuse.log" | head -1))"; fi

echo "== 4. Uninstall leaves the shell untouched; clean up =="
helm uninstall "$REL" -n "$SHELLNS" >/dev/null 2>&1
kubectl delete ns "$PAGENS" --ignore-not-found=false >/dev/null 2>&1
kubectl -n "$SHELLNS" delete role,rolebinding tenants-read-portal-shell-fixture --ignore-not-found >/dev/null 2>&1
kubectl delete -f "$S/crds.yaml" --ignore-not-found >/dev/null 2>&1
echo
if [ "$FAILS" -gt 0 ]; then echo "$FAILS check(s) failed"; exit 1; fi
echo "all page-placement checks passed"
