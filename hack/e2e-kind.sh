#!/usr/bin/env bash
# access-review end-to-end on a disposable kind cluster: the PUBLISHED chart and image on a real
# kubelet. Proves the release, not the source tree. envtest (make test-integration) has no kubelet,
# so it cannot catch an image that never starts; this script can, and it exercises the chart's
# RBAC against the real authorizer and escalation check.
#
#   usage: KUBECONFIG=<disposable kind cluster> hack/e2e-kind.sh <chart-version>
#
#   CHART_DIR=helm/access-review  install the chart from this source directory instead of the
#                                 published one, stamped with <chart-version> the way
#                                 release-tag.yaml stamps it on a tag, and the CRD chart from its
#                                 sibling ${CHART_DIR}-crds the same way. The image is still the
#                                 PUBLISHED ghcr.io/krateo-platformops/access-review:<chart-version>
#                                 (nothing is built or loaded locally), so this proves the chart's
#                                 templates (RBAC, env) against an already released controller.
#
# The CRD comes from the access-review-crds chart, installed first at the same version (release
# REL-crds). A published release older than the CRD chart (0.1.6 and earlier, whose main chart still
# carried crds/) has no access-review-crds of its version: the script says so and relies on the
# main chart's crds/ instead.
#   MANUAL_ACTION_CHECKS=0        skip step 10 (revocations needing manual action), which needs a
#                                 controller that reports them (later than 0.1.4). Default 1.
#
# Checks:
#   - the chart installs, the CRD is served, and the controller pod becomes Ready running as the
#     numeric non-root UID/GID 65532 (read from the container runtime, not from the pod spec);
#   - the image alone (no runAsUser override, runAsNonRoot only) is accepted by the kubelet: its
#     USER is numeric, the defect that kept 0.1.0-0.1.2 from ever starting;
#   - a campaign scoped by label selector snapshots exactly the labelled grants into an immutable
#     ConfigMap and reaches InReview; unlabelled bindings stay out of scope;
#   - the controller may bind only the listed roles: bind on a CMP role (krateo-role-operator) is
#     allowed, bind on any other role (edit) or on every role is not, and the apiserver accepts
#     a subject-removing update of a binding on the former and refuses one on the latter;
#   - reviewer decisions are applied: revoking the only subject deletes the RoleBinding, revoking
#     one subject of a multi-subject binding (on a listed role) removes just that subject, approved
#     grants and out-of-scope bindings are untouched;
#   - the campaign closes with an immutable evidence ConfigMap whose sha256 recomputed from the
#     stored payload matches the checksum annotation and status.evidenceSHA256;
#   - an independent campaign over single-subject bindings only (revoke = delete, no binding
#     update) closes on its own, so a failure of the update path cannot hide the delete path;
#   - a campaign mixing a revocation on an unlisted role with a plain delete applies the delete,
#     reports the other in status.manualActions and in the evidence (ManualActionRequired), and
#     closes (step 10);
#   - the controller logs no Forbidden.
set -uo pipefail
VERSION="${1:?chart version}"
: "${KUBECONFIG:?point KUBECONFIG at a disposable kind cluster}"
CHART_DIR="${CHART_DIR:-}"
MANUAL_ACTION_CHECKS="${MANUAL_ACTION_CHECKS:-1}"
NS=krateo-system
SA="system:serviceaccount:krateo-system:access-review-controller"
REL=access-review
DEPLOY=access-review-controller
W="$(mktemp -d)"
export HELM_CONFIG_HOME="$W/helm/config" HELM_CACHE_HOME="$W/helm/cache" HELM_DATA_HOME="$W/helm/data"
trap 'rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
expect() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got '$1', want '$2')"; fi; }
step() { echo; echo "== $* =="; }
waitFor() { local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
sha256() { openssl dgst -sha256 -r | awk '{print $1}'; }
phase() { kubectl get accessreviewcampaign e2e -o jsonpath='{.status.phase}' 2>/dev/null; }
subjects() { kubectl -n tenant-a get rolebinding "$1" -o json 2>/dev/null | jq -r '[.subjects[] | .kind + "/" + .name] | sort | join(",")'; }

diagnose() {
  echo "--- diagnostics ($NS)"
  kubectl -n "$NS" get deploy,pods -o wide 2>&1 | head -20
  kubectl -n "$NS" get events --sort-by=.lastTimestamp 2>&1 | tail -15
  for p in $(kubectl -n "$NS" get pods -o name 2>/dev/null); do
    echo "--- $p"; kubectl -n "$NS" describe "$p" 2>&1 | sed -n '/State:/,/Ready:/p;/Events:/,$p' | head -25
    kubectl -n "$NS" logs "$p" --all-containers --tail=30 2>&1 | head -30
    kubectl -n "$NS" logs "$p" --all-containers --previous --tail=30 2>/dev/null | head -30
  done
  echo "--- campaign"; kubectl get accessreviewcampaign e2e -o yaml 2>&1 | sed -n '/^status:/,$p'
  kubectl get events -A --field-selector involvedObject.kind=AccessReviewCampaign 2>&1 | tail -15
}

if [ -n "$CHART_DIR" ]; then
  # Stamp a copy exactly as release-tag.yaml does on a tag.
  CHART_DIR="${CHART_DIR%/}"
  for c in "$CHART_DIR" "${CHART_DIR}-crds"; do
    d="$W/$(basename "$c")"; cp -R "$c" "$d"
    sed -i.bak "s/CHART_VERSION/${VERSION}/g" "$d/Chart.yaml" "$d/values.yaml" && rm -f "$d/"*.bak
  done
  CHART_REF=("$W/$(basename "$CHART_DIR")"); CHART_DESC="source chart $CHART_DIR stamped $VERSION"
  CRDS_REF=("$W/$(basename "$CHART_DIR")-crds")
else
  CHART_REF=(oci://ghcr.io/krateo-platformops/charts/access-review --version "$VERSION"); CHART_DESC="published chart $VERSION"
  CRDS_REF=(oci://ghcr.io/krateo-platformops/charts/access-review-crds --version "$VERSION")
  helm show chart "${CRDS_REF[@]}" >/dev/null 2>&1 || CRDS_REF=()
fi

step "1. The $CHART_DESC"
kubectl create ns "$NS" >/dev/null 2>&1
if [ "${#CRDS_REF[@]}" -gt 0 ]; then
  helm install "$REL-crds" "${CRDS_REF[@]}" -n "$NS" --wait --timeout 2m > "$W/hc.log" 2>&1 \
    && pass "access-review-crds $VERSION installed first" || { fail "CRD chart install"; cat "$W/hc.log"; exit 1; }
else
  echo "NOTE  no access-review-crds $VERSION published (a release before the CRD chart): the CRD comes from the main chart's crds/"
fi
SET=(--set controller.pollInterval=10s)
# A chart of an earlier release does not know this value (and closes without the second look).
helm show values "${CHART_REF[@]}" 2>/dev/null | grep '^revocations:' >/dev/null && SET+=(--set revocations.confirmAfter=10s)
helm install "$REL" "${CHART_REF[@]}" -n "$NS" \
  "${SET[@]}" --wait --timeout 5m > "$W/h.log" 2>&1 \
  && pass "$CHART_DESC installed, controller Ready" || { fail "chart install"; cat "$W/h.log"; diagnose; exit 1; }
expect "$(kubectl get crd accessreviewcampaigns.accessreview.krateo.io -o jsonpath='{.status.conditions[?(@.type=="Established")].status}')" "True" "AccessReviewCampaign CRD established"
waitFor 15 kubectl get accessreviewcampaigns -A && pass "AccessReviewCampaign API served" || fail "AccessReviewCampaign API not served"
expect "$(kubectl -n "$NS" get deploy "$DEPLOY" -o jsonpath='{.spec.template.spec.containers[0].image}')" \
  "ghcr.io/krateo-platformops/access-review:$VERSION" "controller runs the image tag of the chart version"
# appVersion: the installer's pin gate resolves it to a git tag, so it must be the release's own.
expect "$(kubectl -n "$NS" get deploy "$DEPLOY" -o jsonpath='{.metadata.labels.app\.kubernetes\.io/version}')" \
  "$VERSION" "chart appVersion is the chart version (app.kubernetes.io/version)"

step "2. Controller identity, read from the container runtime"
POD=$(kubectl -n "$NS" get pods -l app.kubernetes.io/name=access-review -o jsonpath='{.items[0].metadata.name}')
NODE=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.spec.nodeName}')
CID=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.status.containerStatuses[0].containerID}'); CID=${CID#*://}
UG=$(docker exec "$NODE" crictl inspect "$CID" 2>/dev/null | jq -r '.info.runtimeSpec.process.user | "\(.uid):\(.gid)"')
expect "$UG" "65532:65532" "controller process runs as UID:GID 65532:65532"
expect "$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.status.containerStatuses[0].ready}/{.status.containerStatuses[0].restartCount}')" "true/0" "controller Ready with no restarts"

step "3. The image alone passes runAsNonRoot (no runAsUser override)"
IMG=$(kubectl -n "$NS" get deploy "$DEPLOY" -o jsonpath='{.spec.template.spec.containers[0].image}')
kubectl -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: image-user-probe}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true}
  containers:
    - name: probe
      image: $IMG
      args: ["--help"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
# The container only has to be started by the kubelet: --help exits on its own. A non-numeric USER
# never gets that far (it waits forever in CreateContainerConfigError).
waitFor 60 sh -c '[ -n "$(kubectl -n '"$NS"' get pod image-user-probe -o jsonpath="{.status.containerStatuses[0].state.terminated.reason}")" ]' \
  && pass "kubelet started the image under runAsNonRoot (image USER is numeric)" \
  || fail "image refused under runAsNonRoot: $(kubectl -n "$NS" get pod image-user-probe -o jsonpath='{.status.containerStatuses[0].state.waiting.reason} {.status.containerStatuses[0].state.waiting.message}')"
kubectl -n "$NS" delete pod image-user-probe --wait=false >/dev/null 2>&1

step "4. RBAC: bind scoped to the listed roles"
# A stand-in for the CMP's krateo-role-operator (rendered by krateo-capability-roles in a real
# install), with permissions the controller does not hold, so only bind can authorize an update
# of its bindings.
kubectl apply -f - >/dev/null <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: krateo-role-operator}
rules:
  - apiGroups: ["", "apps"]
    resources: [pods, deployments, secrets]
    verbs: [get, list, create, update, delete]
EOF
expect "$(kubectl auth can-i bind clusterroles/krateo-role-operator --as="$SA" 2>/dev/null)" "yes" "controller may bind krateo-role-operator (listed)"
expect "$(kubectl auth can-i bind clusterroles/edit --as="$SA" 2>/dev/null)" "no" "controller may not bind edit (not listed)"
expect "$(kubectl auth can-i bind clusterroles --as="$SA" 2>/dev/null)" "no" "controller may not bind every ClusterRole"
expect "$(kubectl auth can-i escalate clusterroles --as="$SA" 2>/dev/null)" "no" "controller may not escalate"
kubectl create ns tenant-c >/dev/null 2>&1
kubectl -n tenant-c create rolebinding probe-op --clusterrole=krateo-role-operator --user=x --user=y >/dev/null
kubectl -n tenant-c create rolebinding probe-edit --clusterrole=edit --user=x --user=y >/dev/null
# The controller's own verb (update, i.e. replace), as a server-side dry run: the escalation check
# runs, nothing is persisted.
dropSubject() { kubectl -n tenant-c get rolebinding "$1" -o json | jq 'del(.subjects[1])' \
  | kubectl replace --as="$SA" --dry-run=server -f - ; }
dropSubject probe-op >/dev/null 2>"$W/p1.err" \
  && pass "apiserver accepts the controller's subject removal on a krateo-role-operator binding" \
  || fail "subject removal on krateo-role-operator refused: $(cat "$W/p1.err")"
if dropSubject probe-edit >/dev/null 2>"$W/p2.err"; then
  fail "subject removal on an edit binding was accepted: bind is not scoped"
elif grep -q "not currently held" "$W/p2.err"; then
  pass "apiserver refuses the controller's subject removal on an edit binding (escalation check)"
else
  fail "unexpected refusal: $(cat "$W/p2.err")"
fi

step "5. Grants: two in-scope bindings (labelled) and an out-of-scope control"
kubectl create ns tenant-a >/dev/null 2>&1
kubectl -n tenant-a create rolebinding view-mario --clusterrole=view --user=mario.rossi >/dev/null
kubectl -n tenant-a create rolebinding edit-team --clusterrole=krateo-role-operator --user=alice --user=bob --group=devs >/dev/null
kubectl -n tenant-a create rolebinding view-luigi --clusterrole=view --user=luigi.verdi >/dev/null
kubectl -n tenant-a label rolebinding view-mario edit-team e2e.accessreview.krateo.io/review=q4 >/dev/null

step "6. Campaign: snapshot of the grants-in-scope"
kubectl apply -f - >/dev/null <<EOF
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewCampaign
metadata: {name: e2e}
spec:
  title: e2e access review
  scope:
    namespaces: [tenant-a]
    labelSelector: {matchLabels: {e2e.accessreview.krateo.io/review: q4}}
  reviewers:
    - name: alpha.owner
      namespaces: [tenant-a]
  deadline: "2099-12-31T23:59:59Z"
  onExpiry: Keep
  storageNamespace: $NS
EOF
waitFor 60 sh -c '[ "$(kubectl get accessreviewcampaign e2e -o jsonpath={.status.phase})" = InReview ]' \
  && pass "campaign reached InReview" || { fail "campaign phase: '$(phase)'"; diagnose; }
# Decisions are written as the reviewer, as the portal does: the chart's decision admission (default on) refuses a decision whose
# reviewedBy is not the authenticated caller, so a cluster admin writing someone else's decision is refused. The reviewers
# only need the right to patch campaigns; who may decide for which grant is the controller's and the policy's business.
kubectl create clusterrole e2e-campaign-decider --verb=get,patch --resource=accessreviewcampaigns >/dev/null 2>&1
kubectl create clusterrolebinding e2e-campaign-deciders --clusterrole=e2e-campaign-decider --user=alpha.owner --user=beta.owner --user=delta.owner >/dev/null 2>&1
SNAP=$(kubectl -n "$NS" get cm e2e-snapshot -o json 2>/dev/null)
expect "$(printf %s "$SNAP" | jq -r '.immutable')" "true" "snapshot ConfigMap is immutable"
GRANTS=$(printf %s "$SNAP" | jq -r '.data["grants.json"]')
expect "$(printf %s "$GRANTS" | jq -r '[.[] | .name + ":" + .subjectKind + "/" + .subjectName] | sort | join(",")')" \
  "edit-team:Group/devs,edit-team:User/alice,edit-team:User/bob,view-mario:User/mario.rossi" "snapshot holds exactly the 4 labelled grants (view-luigi out of scope)"
expect "$(printf %s "$GRANTS" | jq -r '[.[].reviewer] | unique | join(",")')" "alpha.owner" "every grant assigned to the namespace reviewer"
expect "$(kubectl get accessreviewcampaign e2e -o jsonpath='{.status.totalGrants}/{.status.pending}')" "4/4" "status: 4 grants, 4 pending"

step "7. Decisions: revoke mario (whole binding) and alice (one subject), approve bob and devs"
gid() { printf %s "$GRANTS" | jq -r --arg n "$1" --arg s "$2" '.[] | select(.name == $n and (.subjectKind + "/" + .subjectName) == $s) | .id'; }
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
DEC=$(jq -n -c --arg now "$NOW" \
  --arg m "$(gid view-mario User/mario.rossi)" --arg a "$(gid edit-team User/alice)" \
  --arg b "$(gid edit-team User/bob)" --arg d "$(gid edit-team Group/devs)" \
  '{spec: {decisions: [
     {grantID: $m, decision: "Revoke",  reviewedBy: "alpha.owner", reviewedAt: $now, comment: "left the team"},
     {grantID: $a, decision: "Revoke",  reviewedBy: "alpha.owner", reviewedAt: $now, comment: "no longer needed"},
     {grantID: $b, decision: "Approve", reviewedBy: "alpha.owner", reviewedAt: $now},
     {grantID: $d, decision: "Approve", reviewedBy: "alpha.owner", reviewedAt: $now}]}}')
kubectl patch accessreviewcampaign e2e --as=alpha.owner --type merge -p "$DEC" >/dev/null && pass "decisions recorded" || fail "decisions patch"
waitFor 90 sh -c '[ "$(kubectl get accessreviewcampaign e2e -o jsonpath={.status.phase})" = Closed ]' \
  && pass "campaign reached Closed" || { fail "campaign phase: '$(phase)'"; diagnose; }
expect "$(kubectl -n tenant-a get rolebinding view-mario -o name 2>/dev/null)" "" "view-mario deleted (its only subject revoked)"
expect "$(subjects edit-team)" "Group/devs,User/bob" "edit-team keeps bob and devs, alice removed"
expect "$(subjects view-luigi)" "User/luigi.verdi" "out-of-scope view-luigi untouched"
expect "$(kubectl get accessreviewcampaign e2e -o jsonpath='{.status.decided}/{.status.approved}/{.status.revoked}/{.status.pending}')" "4/2/2/0" "status: 4 decided, 2 approved, 2 revoked, 0 pending"

step "8. Evidence report"
EV=$(kubectl -n "$NS" get cm e2e-evidence -o json 2>/dev/null)
if [ -z "$EV" ]; then
  fail "evidence ConfigMap $NS/e2e-evidence missing: the campaign never closed"
else
  expect "$(printf %s "$EV" | jq -r '.immutable')" "true" "evidence ConfigMap is immutable"
  SUM=$(printf %s "$EV" | jq -j '.data["evidence.json"]' | sha256)
  ANN=$(printf %s "$EV" | jq -r '.metadata.annotations["accessreview.krateo.io/sha256"]')
  expect "$SUM" "$ANN" "evidence sha256 recomputed from the payload matches the annotation"
  expect "$(kubectl get accessreviewcampaign e2e -o jsonpath='{.status.evidenceSHA256}')" "$ANN" "status.evidenceSHA256 matches the annotation"
  expect "$(printf %s "$EV" | jq -r '.data["evidence.json"] | fromjson | .summary | "\(.totalGrants)/\(.kept)/\(.revoked)"')" "4/2/2" "evidence summary: 4 grants, 2 kept, 2 revoked"
  RV=$(kubectl -n "$NS" get cm e2e-evidence -o jsonpath='{.metadata.resourceVersion}')
  sleep 25 # two poll intervals after close
  expect "$(kubectl -n "$NS" get cm e2e-evidence -o jsonpath='{.metadata.resourceVersion}')" "$RV" "reconcile after close is a no-op (evidence unchanged)"
  expect "$(kubectl get accessreviewcampaign e2e -o jsonpath='{.status.phase}')" "Closed" "campaign stays Closed"
fi

step "9. Independent campaign, single-subject grants only (delete path, no binding update)"
kubectl create ns tenant-b >/dev/null 2>&1
kubectl -n tenant-b create rolebinding view-anna --clusterrole=view --user=anna >/dev/null
kubectl -n tenant-b create rolebinding view-paolo --clusterrole=view --user=paolo >/dev/null
kubectl -n tenant-b label rolebinding view-anna view-paolo e2e.accessreview.krateo.io/review=single >/dev/null
kubectl apply -f - >/dev/null <<EOF
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewCampaign
metadata: {name: e2e-single}
spec:
  scope:
    namespaces: [tenant-b]
    labelSelector: {matchLabels: {e2e.accessreview.krateo.io/review: single}}
  reviewers: [{name: beta.owner}]
  deadline: "2099-12-31T23:59:59Z"
  storageNamespace: $NS
EOF
waitFor 60 sh -c '[ "$(kubectl get accessreviewcampaign e2e-single -o jsonpath={.status.phase})" = InReview ]' \
  && pass "e2e-single reached InReview" || fail "e2e-single phase: '$(kubectl get accessreviewcampaign e2e-single -o jsonpath={.status.phase})'"
G2=$(kubectl -n "$NS" get cm e2e-single-snapshot -o json 2>/dev/null | jq -r '.data["grants.json"]')
gid2() { printf %s "$G2" | jq -r --arg u "$1" '.[] | select(.subjectName == $u) | .id'; }
kubectl patch accessreviewcampaign e2e-single --as=beta.owner --type merge -p "$(jq -n -c --arg a "$(gid2 anna)" --arg p "$(gid2 paolo)" \
  '{spec: {decisions: [{grantID: $a, decision: "Revoke", reviewedBy: "beta.owner"}, {grantID: $p, decision: "Approve", reviewedBy: "beta.owner"}]}}')" >/dev/null
waitFor 90 sh -c '[ "$(kubectl get accessreviewcampaign e2e-single -o jsonpath={.status.phase})" = Closed ]' \
  && pass "e2e-single reached Closed" || fail "e2e-single phase: '$(kubectl get accessreviewcampaign e2e-single -o jsonpath={.status.phase})'"
expect "$(kubectl -n tenant-b get rolebinding -o name | sort | tr '\n' ' ')" "rolebinding.rbac.authorization.k8s.io/view-paolo " "view-anna deleted, view-paolo kept"
EV2=$(kubectl -n "$NS" get cm e2e-single-evidence -o json 2>/dev/null)
if [ -z "$EV2" ]; then fail "evidence ConfigMap $NS/e2e-single-evidence missing"; else
  ANN2=$(printf %s "$EV2" | jq -r '.metadata.annotations["accessreview.krateo.io/sha256"]')
  expect "$(printf %s "$EV2" | jq -r '.immutable')" "true" "e2e-single evidence ConfigMap is immutable"
  expect "$(printf %s "$EV2" | jq -j '.data["evidence.json"]' | sha256)" "$ANN2" "e2e-single evidence sha256 recomputed matches the annotation"
  expect "$(kubectl get accessreviewcampaign e2e-single -o jsonpath='{.status.evidenceSHA256}')" "$ANN2" "e2e-single status.evidenceSHA256 matches"
  expect "$(printf %s "$EV2" | jq -r '.data["evidence.json"] | fromjson | .summary | "\(.totalGrants)/\(.kept)/\(.revoked)"')" "2/1/1" "e2e-single evidence summary: 2 grants, 1 kept, 1 revoked"
fi

step "10. Revocation on an unlisted role: manual action, the campaign still closes"
if [ "$MANUAL_ACTION_CHECKS" = "1" ]; then
  kubectl create ns tenant-d >/dev/null 2>&1
  kubectl -n tenant-d create rolebinding edit-pair --clusterrole=edit --user=carol --user=dave >/dev/null
  kubectl -n tenant-d create rolebinding view-erin --clusterrole=view --user=erin >/dev/null
  kubectl -n tenant-d label rolebinding edit-pair view-erin e2e.accessreview.krateo.io/review=manual >/dev/null
  kubectl apply -f - >/dev/null <<EOF
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewCampaign
metadata: {name: e2e-manual}
spec:
  scope:
    namespaces: [tenant-d]
    labelSelector: {matchLabels: {e2e.accessreview.krateo.io/review: manual}}
  reviewers: [{name: delta.owner}]
  deadline: "2099-12-31T23:59:59Z"
  storageNamespace: $NS
EOF
  waitFor 60 sh -c '[ "$(kubectl get accessreviewcampaign e2e-manual -o jsonpath={.status.phase})" = InReview ]' \
    && pass "e2e-manual reached InReview" || fail "e2e-manual phase: '$(kubectl get accessreviewcampaign e2e-manual -o jsonpath={.status.phase})'"
  G3=$(kubectl -n "$NS" get cm e2e-manual-snapshot -o json 2>/dev/null | jq -r '.data["grants.json"]')
  gid3() { printf %s "$G3" | jq -r --arg u "$1" '.[] | select(.subjectName == $u) | .id'; }
  kubectl patch accessreviewcampaign e2e-manual --as=delta.owner --type merge -p "$(jq -n -c --arg c "$(gid3 carol)" --arg d "$(gid3 dave)" --arg e "$(gid3 erin)" \
    '{spec: {decisions: [{grantID: $c, decision: "Revoke", reviewedBy: "delta.owner"}, {grantID: $d, decision: "Approve", reviewedBy: "delta.owner"}, {grantID: $e, decision: "Revoke", reviewedBy: "delta.owner"}]}}')" >/dev/null
  waitFor 90 sh -c '[ "$(kubectl get accessreviewcampaign e2e-manual -o jsonpath={.status.phase})" = Closed ]' \
    && pass "e2e-manual reached Closed despite the revocation it may not apply" || { fail "e2e-manual phase: '$(kubectl get accessreviewcampaign e2e-manual -o jsonpath={.status.phase})'"; diagnose; }
  expect "$(kubectl -n tenant-d get rolebinding view-erin -o name 2>/dev/null)" "" "view-erin deleted (the other decision is applied)"
  expect "$(kubectl -n tenant-d get rolebinding edit-pair -o json 2>/dev/null | jq -r '[.subjects[].name] | sort | join(",")')" "carol,dave" "edit-pair untouched (edit is not rebindable)"
  expect "$(kubectl get accessreviewcampaign e2e-manual -o json | jq -r '[.status.manualActions[]? | .name + ":" + .subjectName] | join(",")')" \
    "edit-pair:carol" "status.manualActions lists carol on edit-pair"
  expect "$(kubectl get accessreviewcampaign e2e-manual -o json | jq -r '.status.manualActions[0].reason // ""' | grep -c 'by hand')" "1" "the manual action carries a reason saying what to do"
  EV3=$(kubectl -n "$NS" get cm e2e-manual-evidence -o json 2>/dev/null)
  expect "$(printf %s "$EV3" | jq -r '.data["evidence.json"] | fromjson | (.grants[] | select(.subjectName=="carol") | .outcome)')" \
    "ManualActionRequired" "evidence: carol ManualActionRequired"
  expect "$(printf %s "$EV3" | jq -r '.data["evidence.json"] | fromjson | .summary | "\(.revoked)/\(.kept)/\(.manualActionRequired)"')" \
    "1/1/1" "evidence summary: 1 revoked, 1 kept, 1 manual action"
else
  echo "SKIP  step 10 (MANUAL_ACTION_CHECKS=0): the controller under test predates manual-action reporting"
fi

expect "$(kubectl -n "$NS" logs deploy/$DEPLOY 2>/dev/null | grep -ci forbidden)" "0" "no Forbidden in the controller logs"

echo
[ "$FAILS" -gt 0 ] && { diagnose; echo "$FAILS check(s) failed"; exit 1; }
echo "all access-review e2e checks passed"
