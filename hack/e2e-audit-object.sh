#!/usr/bin/env bash
# The AccessReviewAudit definition and its admission rule on a real cluster with its real garbage collector: who may write an
# object, who may read it, and the three ways a campaign is deleted. No controller runs: the script does the controller's part
# under the controller's ServiceAccount, with the rights the chart gives it.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-audit-object.sh
#
# Each protection has a control: the same step with the protection taken out must give the opposite result.
# Requires: kubectl, helm, jq, python3 + PyYAML.
set -uo pipefail
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NS=krateo-system
SA="system:serviceaccount:$NS:access-review-controller"
GC=system:serviceaccount:kube-system:generic-garbage-collector
KEEP=accessreview.krateo.io/audit-records   # the controller's finalizer on the audit object
HOLD=accessreview.krateo.io/test-hold       # stands for the controller's finalizer on the campaign
W="$(mktemp -d)" || exit 2
trap 'rm -rf "${W:?}"' EXIT
FAILS=0; CHECKS=0
pass() { echo "PASS  $*"; CHECKS=$((CHECKS+1)); }
fail() { echo "FAIL  $*"; CHECKS=$((CHECKS+1)); FAILS=$((FAILS+1)); }
step() { echo; echo "== $* =="; }
within() { local t=$1 i; shift; for ((i = 0; i < t; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
as() { local who=$1; shift; kubectl --as="$who" "$@"; }

cp -R "$ROOT/helm/access-review" "$W/chart"
for f in Chart.yaml values.yaml; do sed "s/CHART_VERSION/0.0.0/g" "$ROOT/helm/access-review/$f" > "$W/chart/$f"; done
# chart <file> <kinds, comma separated> [helm arguments]: those objects of the chart
chart() {
  local out=$1 kinds=$2; shift 2
  helm template access-review "$W/chart" -n "$NS" "$@" > "$W/all.yaml" || return 1
  python3 -I - "$W/all.yaml" "$out" "$kinds" <<'PY'
import sys, yaml
src, out, kinds = sys.argv[1:4]
docs = [d for d in yaml.safe_load_all(open(src)) if d and d["kind"] in kinds.split(",")]
if not docs: sys.exit("no such objects")
yaml.safe_dump_all(docs, open(out, "w"))
PY
}
RULE=ValidatingAdmissionPolicy,ValidatingAdmissionPolicyBinding
RIGHTS=ServiceAccount,ClusterRole,ClusterRoleBinding

there() { kubectl get "$1" "$2" >/dev/null 2>&1; }
# gone means that the API server answers "not found", not that the question failed
gone() { local out; out=$(kubectl get "$1" "$2" 2>&1) && return 1; [[ "$out" == *NotFound* ]]; }
field() { kubectl get "$1" "$2" -o json 2>/dev/null | jq -r "$3"; }
ending() { [ "$(field accessreviewaudits "$1" '.metadata.deletionTimestamp // "no"')" != no ] && there accessreviewaudits "$1"; }
unowned() { [ "$(field accessreviewaudits "$1" '(.metadata.ownerReferences // []) | length')" = 0 ]; }
content() { field accessreviewaudits "$1" '.spec | tojson'; }
# edit <who> <audit object> <jq change> [arguments]: reads, changes and writes the whole object, as the controller does (it has no patch)
edit() {
  local who=$1 name=$2 change=$3; shift 3
  kubectl get accessreviewaudits "$name" -o json | jq "$change" > "$W/edit.json" && as "$who" replace -f "$W/edit.json" "$@"
}
# release <audit object>: the controller takes its finalizer away
release() { edit "$SA" "$1" ".metadata.finalizers -= [\"$KEEP\"]" >/dev/null; }
# let_go <campaign>: the controller's last act on a campaign
let_go() { kubectl get accessreviewcampaigns "$1" -o json | jq --arg f "$HOLD" '.metadata.finalizers -= [$f]' | kubectl replace -f - >/dev/null; }
campaign() {
  kubectl create -f - >/dev/null <<YAML
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewCampaign
metadata: {name: $1, finalizers: ["$HOLD"]}
spec: {scope: {namespaces: [none]}, reviewers: [{name: r}], deadline: "2099-12-31T23:59:59Z"}
YAML
}
# audit <campaign> [finalizers as a JSON list]: the object of that campaign, on stdout
audit() {
  local uid fin="${2:-}"; uid=$(field accessreviewcampaigns "$1" .metadata.uid)
  [ -n "$fin" ] || fin="[\"$KEEP\"]"
  cat <<YAML
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewAudit
metadata:
  name: $1
  finalizers: $fin
  ownerReferences: [{apiVersion: accessreview.krateo.io/v1alpha1, kind: AccessReviewCampaign, name: $1, uid: "$uid"}]
spec:
  campaign: {name: $1, uid: "$uid"}
  grants:
    - id: g1
      binding: {kind: RoleBinding, namespace: a, name: b}
      subject: {kind: User, name: u}
      decision: {value: revoke, by: deadline}
      steps: [{step: revoked, time: "2030-01-01T00:00:00.000000Z", verb: delete}]
YAML
}
pair() { campaign "$1" && audit "$@" > "$W/$1.yaml" && as "$SA" create -f "$W/$1.yaml" >/dev/null; }
# rule <args>: applies the rule rendered with them
rule() { chart "$W/rule.yaml" "$RULE" "$@" && kubectl apply -f "$W/rule.yaml" >/dev/null; }
refuses() { local text=$1 out; shift; out=$("$@" 2>&1) && return 1; [[ "$out" == *"$text"* ]]; }
WRITER="is written by the access-review controller only"
CONTENT="may change neither the content nor the controller's finalizer"
SPEC='{"spec":{"grants":[]}}'

step "1. The rule before the definitions, then the rights"
rule && pass "the rule is accepted before its kind exists" || { fail "the rule"; exit 1; }
kubectl apply -f "$ROOT/crds/" >/dev/null && kubectl wait --for=condition=Established --timeout=60s crd/accessreviewaudits.accessreview.krateo.io crd/accessreviewcampaigns.accessreview.krateo.io >/dev/null || { fail "definitions"; exit 1; }
kubectl create ns "$NS" >/dev/null 2>&1
chart "$W/rights.yaml" "$RIGHTS" && kubectl apply -f "$W/rights.yaml" >/dev/null || { fail "rights"; exit 1; }
# These two have every right, so only the rule can refuse them; the collector gets create as well.
kubectl -n "$NS" create serviceaccount neighbour >/dev/null
NEIGHBOUR="system:serviceaccount:$NS:neighbour"
kubectl create clusterrolebinding test-all --clusterrole=cluster-admin --serviceaccount="$NS:neighbour" --serviceaccount=kube-system:generic-garbage-collector >/dev/null
campaign probe && audit probe > "$W/probe.yaml" || { fail "a campaign"; exit 1; }
within 90 refuses "$WRITER" kubectl create --dry-run=server -f "$W/probe.yaml" && pass "the rule is in force" || { fail "the rule is not in force"; exit 1; }

step "2. Who may write"
check "the controller may create" as "$SA" create -f "$W/probe.yaml"
before=$(content probe)
check "an administrator may not create" refuses "$WRITER" kubectl create --dry-run=server -f "$W/probe.yaml"
administrator() { kubectl "$@"; }
neighbour() { as "$NEIGHBOUR" "$@"; }
for who in administrator neighbour; do
  check "the $who may not change the content" refuses "$WRITER" $who patch accessreviewaudits probe --type=merge -p "$SPEC"
  check "the $who may not change the metadata" refuses "$WRITER" $who label accessreviewaudits probe a=b
  check "the $who may not take the finalizer away" refuses "$WRITER" $who patch accessreviewaudits probe --type=merge -p '{"metadata":{"finalizers":null}}'
  check "the $who may not delete" refuses "$WRITER" $who delete accessreviewaudits probe --wait=false
  check "the $who may not delete all at once" refuses "$WRITER" $who delete --raw /apis/accessreview.krateo.io/v1alpha1/accessreviewaudits
done
check "the neighbour may not create" refuses "$WRITER" as "$NEIGHBOUR" create --dry-run=server -f "$W/probe.yaml"
check "the collector may not create" refuses "$WRITER" as "$GC" create --dry-run=server -f "$W/probe.yaml"
check "the collector may not change the content" refuses "$CONTENT" as "$GC" patch accessreviewaudits probe --type=merge -p "$SPEC"
check "the collector may not take the finalizer away" refuses "$CONTENT" as "$GC" patch accessreviewaudits probe --type=merge -p '{"metadata":{"finalizers":null}}'
check "the collector may take the owner away" as "$GC" patch accessreviewaudits probe --dry-run=server --type=merge -p '{"metadata":{"ownerReferences":null}}'
check "the collector may delete" as "$GC" delete accessreviewaudits probe --dry-run=server --wait=false
[ -n "$before" ] && [ "$(content probe)" = "$before" ] && ! ending probe && pass "after all of this the object is as it was" || fail "the object was changed"
check "the controller may change the content" edit "$SA" probe '.spec.grants = []'
check "even the controller may not name another campaign" refuses "is not changed once it is set" edit "$SA" probe '.spec.campaign.uid = "other"'
sed 's/^  name: probe$/  name: elsewhere/' "$W/probe.yaml" > "$W/elsewhere.yaml"
check "an object has the name of its campaign" refuses "metadata.name must be spec.campaign.name" as "$SA" create -f "$W/elsewhere.yaml"

step "3. Who may read"
can() { [ "$(kubectl auth can-i "$1" "$2" --as="$3" --as-group="${4:-system:authenticated}" 2>/dev/null)" = yes ]; }
cannot() { [[ "$(kubectl auth can-i "$1" "$2" --as="$3" --as-group="${4:-system:authenticated}" 2>/dev/null)" == no* ]]; }
KIND=accessreviewaudits.accessreview.krateo.io
check "(control) a campaign administrator may read campaigns" can get accessreviewcampaigns.accessreview.krateo.io someone admins
for v in get list watch; do check "a campaign administrator may not $v audit objects" cannot $v $KIND someone admins; done
for r in view edit admin; do
  kubectl create clusterrolebinding "test-$r" --clusterrole=$r --user="has-$r" >/dev/null
  check "(control) $r reads pods" within 20 can get pods "has-$r"
  check "$r does not read audit objects" cannot get $KIND "has-$r"
done
for v in get list create update delete; do check "the controller may $v" can $v $KIND "$SA" system:serviceaccounts; done
for v in watch patch deletecollection; do check "the controller may not $v" cannot $v $KIND "$SA" system:serviceaccounts; done
CRD=customresourcedefinitions.apiextensions.k8s.io
check "the controller may read the campaigns' definition" can get $CRD/accessreviewcampaigns.accessreview.krateo.io "$SA" system:serviceaccounts
check "and no other one" cannot get $CRD/accessreviewaudits.accessreview.krateo.io "$SA" system:serviceaccounts

step "4. The collector knows the new kind"
# It looks for new kinds every 30 seconds. Until then it does not know that an audit object depends on a campaign.
knows=no
for i in 1 2 3 4 5 6; do
  pair "warm$i" '[]' || { fail "pair warm$i"; break; }
  let_go "warm$i"
  kubectl delete accessreviewcampaigns "warm$i" >/dev/null
  within 20 gone accessreviewaudits "warm$i" && { knows=yes; break; }
done
[ $knows = yes ] && pass "it removes the object of a deleted campaign" || { fail "the collector never removed one"; exit 1; }

step "5. A campaign is deleted (background)"
pair normal; before=$(content normal)
kubectl delete accessreviewcampaigns normal --wait=false >/dev/null; sleep 10
there accessreviewcampaigns normal && there accessreviewaudits normal && ! ending normal && pass "while the campaign waits, its object is untouched" || fail "the object was touched while the campaign waits"
let_go normal
within 60 gone accessreviewcampaigns normal && pass "background: the campaign is gone" || fail "background: the campaign hangs"
within 60 ending normal && [ "$(content normal)" = "$before" ] && pass "the object is being deleted and still complete" || fail "the object is gone or changed"
release normal; within 30 gone accessreviewaudits normal && pass "the controller releases it" || fail "the object stays"

step "6. Foreground"
pair fore; before=$(content fore)
kubectl delete accessreviewcampaigns fore --cascade=foreground --wait=false >/dev/null
within 60 ending fore && there accessreviewcampaigns fore && pass "the collector deletes the object while the campaign still waits" || fail "the object was not deleted early"
[ -n "$before" ] && [ "$(content fore)" = "$before" ] && pass "its content is still there" || fail "its content is gone"
check "the controller can still write to it" edit "$SA" fore '.spec.grants[0].steps[0].delivery = "Sent"'
release fore; let_go fore
within 60 gone accessreviewcampaigns fore && within 30 gone accessreviewaudits fore && pass "foreground: the campaign and the object are gone" || fail "foreground: something stays"
pair bare '[]'
kubectl delete accessreviewcampaigns bare --cascade=foreground --wait=false >/dev/null
within 60 gone accessreviewaudits bare && there accessreviewcampaigns bare && pass "(control) without the finalizer the object is lost while the campaign waits" || fail "(control) the object without the finalizer was kept"
let_go bare

step "7. Orphan"
pair orph; before=$(content orph)
kubectl delete accessreviewcampaigns orph --cascade=orphan --wait=false >/dev/null
within 60 unowned orph && pass "the collector took the owner away" || fail "the object still has its owner"
let_go orph
within 60 gone accessreviewcampaigns orph && pass "orphan: the campaign is gone" || fail "orphan: the campaign hangs"
sleep 10; there accessreviewaudits orph && ! ending orph && [ "$(content orph)" = "$before" ] && pass "the object stays, complete, and nobody else removes it" || fail "the object is gone or changed"
as "$SA" delete accessreviewaudits orph --wait=false >/dev/null; release orph
within 30 gone accessreviewaudits orph && pass "the controller deletes it" || fail "the controller cannot delete it"

step "8. Controls: the rule with one part taken out"
pair stuck
rule --set 'admission.garbageCollectors={system:nobody}'
within 90 refuses "$WRITER" as "$GC" delete accessreviewaudits stuck --dry-run=server --wait=false || fail "(control) the changed rule is not in force"
kubectl delete accessreviewcampaigns stuck --cascade=orphan --wait=false >/dev/null; let_go stuck; sleep 40
there accessreviewcampaigns stuck && pass "(control) without the collector in the rule the campaign hangs" || fail "(control) the campaign went although the collector is not in the rule"
rule --set "admission.garbageCollectors={$GC}"
within 300 gone accessreviewcampaigns stuck && pass "with $GC alone it goes: that is the collector of this cluster" || fail "the collector of this cluster has another name"
as "$SA" delete accessreviewaudits stuck --wait=false >/dev/null; release stuck
within 30 gone accessreviewaudits stuck || fail "the object without an owner stays"
python3 -I - "$W/rule.yaml" "$W/loose.yaml" <<'PY'
import sys, yaml
docs = list(yaml.safe_load_all(open(sys.argv[1])))
n = 0
for d in docs:
    if d["kind"] == "ValidatingAdmissionPolicy" and d["metadata"]["name"] == "access-review-audit-writer":
        d["spec"]["validations"] = d["spec"]["validations"][:1]; n += 1
assert n == 1
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))
PY
kubectl apply -f "$W/loose.yaml" >/dev/null
within 90 as "$GC" patch accessreviewaudits probe --dry-run=server --type=merge -p '{"metadata":{"finalizers":null}}' && pass "(control) without the second condition the collector may take the finalizer away" || fail "(control) the second condition is not what refuses"

step "9. The controller under another name"
kubectl create clusterrolebinding test-old --clusterrole=cluster-admin --serviceaccount="$NS:access-review-controller" >/dev/null
chart "$W/other.yaml" "$RIGHTS" --set serviceAccount.name=other && kubectl apply -f "$W/other.yaml" >/dev/null && rule --set serviceAccount.name=other
OTHER="system:serviceaccount:$NS:other"
check "serviceAccount.name=other: other may write" within 90 edit "$OTHER" probe '.metadata.labels.a = "b"' --dry-run=server
check "and the default name may not" within 90 refuses "$WRITER" edit "$SA" probe '.metadata.labels.a = "b"' --dry-run=server

step "10. The definition is deleted, and nobody is left to release the object"
[ "$(kubectl get accessreviewaudits -o name)" = accessreviewaudit.accessreview.krateo.io/probe ] && pass "one object is left" || fail "the objects left: $(kubectl get accessreviewaudits -o name | tr '\n' ' ')"
kubectl delete crd accessreviewaudits.accessreview.krateo.io --wait=false >/dev/null
within 60 ending probe && there crd accessreviewaudits.accessreview.krateo.io && pass "the definition waits for the object" || fail "the definition did not wait"
check "with the rule an administrator cannot release it" refuses "$WRITER" kubectl patch accessreviewaudits probe --type=merge -p '{"metadata":{"finalizers":null}}'
kubectl delete -f "$W/rule.yaml" >/dev/null
within 90 kubectl patch accessreviewaudits probe --type=merge -p '{"metadata":{"finalizers":null}}' && within 180 gone crd accessreviewaudits.accessreview.krateo.io && pass "(control) without the rule an administrator can, and the definition goes" || fail "(control) the definition stays"

echo; echo "$CHECKS checks, $FAILS failed"; [ "$FAILS" = 0 ]
