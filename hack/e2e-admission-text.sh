#!/usr/bin/env bash
# The refusal texts of the decision admission policy name the field and the reason, never the value: a decision written with a
# planted reviewer name and a planted campaign/grant id is refused, and the refusal holds neither the planted values nor the
# requester's own name. Control: the texts of the previous chart (which printed them) are applied the same way and DO leak.
#
#   usage: KUBECONFIG=<disposable cluster> hack/e2e-admission-text.sh
# Requires: kubectl, helm, python3 + PyYAML.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
S="$(mktemp -d)"; trap 'rm -rf "$S"' EXIT
CHART="$S/chart"; cp -R "$ROOT/helm/access-review" "$CHART"; sed -i.bak "s/CHART_VERSION/0.0.0/g" "$CHART/Chart.yaml" "$CHART/values.yaml"; rm -f "$CHART"/*.bak
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
PLANT_WHO="planted-reviewer-4711"; PLANT_CAMP="planted-campaign-4712"; PLANT_GRANT="planted-grant-4713"

kubectl apply -f "$ROOT/crds/" >/dev/null && kubectl wait --for=condition=Established --timeout=60s crd/accessreviewdecisions.accessreview.krateo.io >/dev/null || { echo "CRDs"; exit 2; }
kubectl create ns krateo-system --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# Only the admission policy objects of a render.
policies() { # policies <values file or chart dir> -> yaml on stdout
  helm template ar "$1" -n krateo-system --set admission.enabled=true | python3 -I -c '
import sys, yaml
docs = [d for d in yaml.safe_load_all(sys.stdin) if d and d["kind"] in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")]
yaml.safe_dump_all(docs, sys.stdout)'
}
attempt() { # attempt [reviewer]: a decision whose name is not <campaign>-<grantID>; the reviewer is someone else unless given
  local who="${1:-$PLANT_WHO}"
  kubectl apply -f - 2>&1 <<YAML
apiVersion: accessreview.krateo.io/v1alpha1
kind: AccessReviewDecision
metadata: {name: some-other-name, namespace: krateo-system}
spec: {campaign: $PLANT_CAMP, grantID: $PLANT_GRANT, decision: Approve, reviewedBy: $who}
YAML
}
refused() { # refused <label> : wait until the policy refuses, print the refusal
  for _ in $(seq 40); do out="$(attempt)"; echo "$out" | grep -q "ValidatingAdmissionPolicy" && { echo "$out"; return 0; }; kubectl delete accessreviewdecision some-other-name -n krateo-system --ignore-not-found >/dev/null; sleep 3; done
  echo "$out"; return 1
}

policies "$CHART" > "$S/new.yaml"
kubectl apply -f "$S/new.yaml" >/dev/null || { echo "apply policies"; exit 2; }
out="$(refused new)" && pass "the policy refuses the decision" || fail "no refusal: $out"
echo "$out" | grep -q "spec.reviewedBy" && pass "a reviewer who is not the requester: the refusal names spec.reviewedBy" || fail "reviewedBy not named: $out"
ME="$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}')"
out2="$(attempt "$ME")"
echo "$out2" | grep -q "metadata.name" && pass "a wrong name: the refusal names metadata.name" || fail "metadata.name not named: $out2"
if echo "$out2" | grep -qE "$PLANT_CAMP|$PLANT_GRANT"; then fail "a value is in the name refusal: $out2"; else pass "no planted campaign or grant id in the name refusal"; fi
if echo "$out" | grep -qE "$PLANT_WHO|$PLANT_CAMP|$PLANT_GRANT|kubernetes-admin"; then fail "a value is in the refusal: $out"; else pass "no planted value, no requester name in the refusal"; fi

# Control: the previous texts.
python3 -I - "$S/new.yaml" "$S/old.yaml" <<'PY'
import sys, yaml
docs = list(yaml.safe_load_all(open(sys.argv[1])))
OLD = {"spec.reviewedBy must be the authenticated requester":
         "'reviewedBy must be the requester, ' + request.userInfo.username + ', not ' + object.spec.reviewedBy",
       "metadata.name must be spec.campaign and spec.grantID joined by a dash, <campaign>-<grantID>":
         "'a decision is named <campaign>-<grantID>: ' + object.spec.campaign + '-' + object.spec.grantID"}
for d in docs:
    for v in d.get("spec", {}).get("validations", []):
        if v.get("message") in OLD:
            v["messageExpression"] = OLD[v.pop("message")]
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))
PY
grep -q messageExpression "$S/old.yaml" || fail "control not built"
kubectl apply -f "$S/old.yaml" >/dev/null
for _ in $(seq 40); do oldout="$(attempt)"; echo "$oldout" | grep -q "$PLANT_WHO" && break; sleep 3; done
oldout2="$(attempt "$ME")"
echo "$oldout" | grep -q "$PLANT_WHO" && echo "$oldout2" | grep -q "$PLANT_GRANT" && pass "control: the previous texts do print the planted reviewer and the planted grant id" || fail "control did not leak: $oldout $oldout2"
echo; [ "$FAILS" = 0 ] && echo "ADMISSION TEXT: ALL EXPECTATIONS HELD" || echo "ADMISSION TEXT: $FAILS FAILED"; exit $FAILS
