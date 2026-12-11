#!/usr/bin/env python3
"""The Access reviews portal page: widgets against the real widget CRDs, and the RESTAction filters.

1. Every rendered widgets.templates.krateo.io object is validated against its CRD's openAPIV3Schema, from the
   published frontend-crds chart (required fields, types, enums; a field the CRD does not declare is PRUNED by
   the apiserver and rejected by snowplow, so it is an error here).
2. Every ref a page or form names resolves to a widget the chart renders, with the kind the ref names.
3. The two RESTActions' jq filters run over recorded-shape inputs and produce what the tables read: campaign
   rows, pending and decided grants, the snapshot-missing and not-found cases, no grants for a missing snapshot.
4. The portal renders nothing when portal.enabled is false.

Requires: helm, jq, python3 + PyYAML + jsonschema.   env FRONTEND_CRDS_VERSION (default: the version the reference demo runs)
"""
import json, os, shutil, subprocess, sys, tempfile
import jsonschema, yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHART = os.path.join(ROOT, "helm", "access-review")
CRDS_VERSION = os.environ.get("FRONTEND_CRDS_VERSION", "1.8.193")
GROUP = "widgets.templates.krateo.io"
fails = []

def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        fails.append(msg)

def run(*a, inp=None):
    r = subprocess.run(list(a), capture_output=True, text=True, input=inp)
    if r.returncode != 0:
        print(r.stderr); sys.exit(1)
    return r.stdout

tmp = tempfile.mkdtemp()
try:
    run("helm", "pull", "oci://ghcr.io/krateo-platformops/charts/frontend-crds", "--version", CRDS_VERSION, "--untar", "-d", os.path.join(tmp, "crds"))
    schemas = {}
    for d in yaml.safe_load_all(run("helm", "template", "f", os.path.join(tmp, "crds", "frontend-crds"))):
        if d and d.get("kind") == "CustomResourceDefinition" and d["spec"]["group"] == GROUP:
            for v in d["spec"]["versions"]:
                if v.get("served"):
                    schemas[(d["spec"]["names"]["kind"], v["name"])] = v["schema"]["openAPIV3Schema"]
    check(len(schemas) > 0, f"loaded {len(schemas)} widget CRD schemas from frontend-crds {CRDS_VERSION}")
    shutil.copytree(CHART, os.path.join(tmp, "c"))
    for f in ("Chart.yaml", "values.yaml"):
        p = os.path.join(tmp, "c", f)
        text = open(p).read()
        open(p, "w").write(text.replace("CHART_VERSION", "0.0.0"))
    off = [d for d in yaml.safe_load_all(run("helm", "template", "ar", os.path.join(tmp, "c"), "-n", "krateo-system")) if d]
    docs = [d for d in yaml.safe_load_all(run("helm", "template", "ar", os.path.join(tmp, "c"), "-n", "krateo-system", "--set", "portal.enabled=true")) if d]
finally:
    shutil.rmtree(tmp)

check(not [d for d in off if d["apiVersion"].startswith(("widgets.templates", "templates.krateo"))], "portal.enabled=false (the default) renders no widget and no RESTAction")

def strict(schema):
    """Unknown keys are errors where the CRD declares properties and does not preserve unknown fields."""
    if isinstance(schema, dict):
        s = dict(schema)
        if s.get("type") == "object" and "properties" in s and not s.get("x-kubernetes-preserve-unknown-fields"):
            s.setdefault("additionalProperties", False)
        for k in ("properties",):
            if k in s:
                s[k] = {a: strict(b) for a, b in s[k].items()}
        if "items" in s:
            s["items"] = strict(s["items"])
        return s
    return schema

widgets = [d for d in docs if d["apiVersion"].startswith(GROUP)]
check(len(widgets) == 8, f"eight widgets rendered (2 Flex, 2 PageHeader, 3 Table, 1 Form; got {len(widgets)}): " + ", ".join(sorted(f'{d["kind"]}/{d["metadata"]["name"]}' for d in widgets)))
for d in widgets:
    key = (d["kind"], d["apiVersion"].split("/")[1])
    if key not in schemas:
        check(False, f"{d['kind']} {d['metadata']['name']}: no CRD for {key}")
        continue
    spec_schema = strict(schemas[key]["properties"]["spec"])
    try:
        jsonschema.validate(d["spec"], spec_schema)
        check(True, f"{d['kind']}/{d['metadata']['name']} validates against its CRD")
    except jsonschema.ValidationError as e:
        check(False, f"{d['kind']}/{d['metadata']['name']}: {e.message} at {list(e.absolute_path)}")
    check("required" not in schemas[key]["properties"]["spec"] or all(k in d["spec"] for k in schemas[key]["properties"]["spec"].get("required", [])),
          f"{d['metadata']['name']} carries every required spec field")

# Every named ref resolves.
by = {(d["kind"], d["metadata"]["name"]): d for d in docs}
plural = {"flexes": "Flex", "pageheaders": "PageHeader", "tables": "Table", "forms": "Form"}
for d in widgets:
    for it in (d["spec"].get("resourcesRefs") or {}).get("items", []):
        if it["apiVersion"].startswith(GROUP):
            check((plural[it["resource"]], it["name"]) in by, f"{d['metadata']['name']} ref {it['id']} -> {it['resource']}/{it['name']} is rendered")
    ids = {i["id"] for i in (d["spec"].get("resourcesRefs") or {}).get("items", [])}
    for a in ((d["spec"].get("widgetData") or {}).get("actions") or {}).get("rest", []):
        check(a["resourceRefId"] in ids, f"{d['metadata']['name']} action {a['id']} names a declared ref")
    for it in (d["spec"].get("widgetData") or {}).get("items", []) or []:
        check(it["resourceRefId"] in ids, f"{d['metadata']['name']} item {it['resourceRefId']} names a declared ref")

# The write targets are sentinels or cluster-scoped, never a real campaign, and carry no namespace.
for name in ("access-review-grants-pending",):
    refs = by[("Table", name)]["spec"]["resourcesRefs"]["items"]
    check(len(refs) == 1 and refs[0]["resource"] == "accessreviewdecisions" and refs[0]["verb"] == "POST" and "namespace" not in refs[0] and "name" not in refs[0],
          "Approve/Revoke POST a new AccessReviewDecision, cluster-scoped, naming nothing that exists")
    for a in by[("Table", name)]["spec"]["widgetData"]["actions"]["rest"]:
        ov = {o["name"]: o["value"] for o in a["payloadToOverride"]}
        check("spec.decisions" not in ov and "metadata.name" in ov and "spec" in ov, f"action {a['id']} builds a decision object, not an array patch")
        check(not any("patch" in h.lower() for h in a["headers"]), f"action {a['id']} is a create, not a patch")
form = by[("Form", "access-reviews-start")]["spec"]["resourcesRefs"]["items"]
check(len(form) == 1 and form[0]["verb"] == "POST" and "namespace" not in form[0] and form[0]["resource"] == "accessreviewcampaigns", "Start review POSTs a campaign, cluster-scoped")
check(by[("Flex", "page-access-reviews")]["metadata"]["annotations"]["krateo.io/nav-path"] == "/access-reviews", "list page is in the sidebar at /access-reviews")
_nav = by[("Flex", "page-access-reviews")]["metadata"]["annotations"]
check(_nav.get("krateo.io/nav-label-key") == "app.access-reviews.header.title"
      and _nav.get("krateo.io/nav-group-key") == "app.portal.nav-group.administration", "sidebar entry carries nav-label-key and nav-group-key for translation")
check("krateo.io/nav-label" not in by[("Flex", "page-access-review-detail")]["metadata"]["annotations"], "the detail page has no sidebar entry")
for a in by[("Table", "access-review-grants-pending")]["spec"]["widgetData"]["rowActions"]:
    check(a.get("visibleWhenKey") == "canDecide", f"row action {a['actionId']} is shown only where canDecide is true")
check(by[("Table", "access-review-grants-pending")]["spec"]["identityContext"] == ["username"], "the grants table asks snowplow for the caller's username")

# --- jq filters ---
def jq(filter_, inp):
    return json.loads(run("jq", "-c", filter_, inp=json.dumps(inp)))

ra = {d["metadata"]["name"]: d for d in docs if d["kind"] == "RESTAction"}
lst = jq(ra["access-reviews"]["spec"]["filter"], {"campaigns": {"items": [
    {"metadata": {"name": "old", "creationTimestamp": "2026-01-01T00:00:00Z"}, "spec": {"scope": {"namespaces": ["a", "b"], "includeClusterRoleBindings": True}, "deadline": "2026-03-01T00:00:00Z", "onExpiry": "Revoke", "title": "Old one"}, "status": {"phase": "Closed", "totalGrants": 4, "decided": 4, "revoked": 1}},
    {"metadata": {"name": "new", "creationTimestamp": "2026-06-01T00:00:00Z"}, "spec": {}, "status": {}}]}})
rows = lst["campaigns"]
check([r["name"] for r in rows] == ["new", "old"], "campaigns list newest first")
check(rows[0]["title"] == "new" and rows[0]["scope"] == "All namespaces" and rows[0]["phase"] == "Open" and rows[0]["onExpiry"] == "Keep" and rows[0]["total"] == 0, "a bare campaign reads as Open, all namespaces, Keep, 0 grants")
check(rows[1]["title"] == "Old one" and rows[1]["scope"] == "a, b + cluster-wide bindings" and rows[1]["revoked"] == 1 and rows[1]["decided"] == 4, "a closed campaign shows its title, scope and counts")
check(jq(ra["access-reviews"]["spec"]["filter"], {})["campaigns"] == [], "no campaigns reads as an empty list")

grants = [
    {"id": "g1", "bindingKind": "RoleBinding", "namespace": "t", "name": "rb", "roleRef": {"kind": "ClusterRole", "name": "krateo-role-operator"}, "subjectKind": "User", "subjectName": "dan", "reviewer": "carol"},
    {"id": "g2", "bindingKind": "ClusterRoleBinding", "name": "crb", "roleRef": {"kind": "ClusterRole", "name": "x"}, "subjectKind": "ServiceAccount", "subjectName": "sa", "subjectNamespace": "ns", "reviewer": "erin"},
]
def campaign(phase, decisions=None):
    return {"metadata": {"name": "q"}, "spec": {"title": "Q", "deadline": "2030-01-01T00:00:00Z", "onExpiry": "Keep", "decisions": decisions or []},
            "status": {"phase": phase, "totalGrants": 2, "decided": 0, "revoked": 0, "snapshotRef": {"namespace": "krateo-system", "name": "q-snapshot"}}}
def decision(grant, by, what="Revoke", camp="q"):
    return {"metadata": {"name": f"{camp}-{grant}", "creationTimestamp": "2026-06-01T00:00:00Z"}, "spec": {"campaign": camp, "grantID": grant, "decision": what, "reviewedBy": by}}
snap = {"data": {"grants.json": json.dumps(grants)}}
f = ra["access-review-detail"]["spec"]["filter"]
def read(me, phase="InReview", decs=None, legacy=None, snapshot=snap, camp=None):
    inp = {"campaign": camp or campaign(phase, legacy), "decisions": {"items": decs or []}}
    if snapshot is not None:
        inp["snapshot"] = snapshot
    if me is not None:
        inp["username"] = me
    return jq(f, inp)
d = read("carol")
check(d["found"] and len(d["pending"]) == 2 and d["decidedRows"] == [] and not d["snapshotMissing"], "InReview, nothing decided: both grants pending")
by = {r["grantId"]: r for r in d["pending"]}
check(by["g1"]["canDecide"] == "true" and by["g2"]["canDecide"] == "false", "only the assigned reviewer is offered Approve and Revoke on a grant")
check(all(r["me"] == "carol" and r["campaignName"] == "q" for r in d["pending"]) and "existing" not in d["pending"][0], "rows carry the caller and the campaign, and no list of existing decisions to resend")
check(by["g2"]["subject"] == "ServiceAccount sa (ns)" and by["g1"]["binding"] == "RoleBinding t/rb" and by["g1"]["role"] == "ClusterRole krateo-role-operator", "subject, binding and role read plainly")
d = read("carol", decs=[decision("g1", "carol")])
check([r["grantId"] for r in d["pending"]] == ["g2"] and [r["grantId"] for r in d["decidedRows"]] == ["g1"] and d["decidedRows"][0]["decision"] == "Revoke" and d["decidedRows"][0]["reviewedBy"] == "carol" and d["decidedRows"][0]["reviewedAt"] == "2026-06-01T00:00:00Z", "a decision by the assigned reviewer moves the grant to the decided list, timed by the object")
d = read("carol", decs=[decision("g1", "mallory")])
check([r["grantId"] for r in d["pending"]] == ["g1", "g2"] and d["decidedRows"] == [], "a decision by someone other than the assigned reviewer is not shown as decided")
d = read("carol", decs=[decision("g1", "carol", camp="other")])
check(d["decidedRows"] == [], "another campaign's decision is not this campaign's")
d = read("carol", legacy=[{"grantID": "g2", "decision": "Approve", "reviewedBy": "erin", "reviewedAt": "2026-06-02T00:00:00Z"}])
check([r["grantId"] for r in d["decidedRows"]] == ["g2"], "a decision written into the campaign is shown, as the controller applies it")
d = read("carol", phase="Closed")
check(all(r["canDecide"] == "false" for r in d["pending"]), "a Closed campaign offers no decision")
d = read("carol", phase="Open")
check(all(r["canDecide"] == "false" for r in d["pending"]), "an Open campaign (snapshot not taken) offers no decision")
d = read("carol", snapshot=None)
check(d["snapshotMissing"] and d["pending"] == [] and d["found"], "a snapshot that could not be read is reported, not shown as no grants")
d = read("carol", camp=[campaign("InReview")], snapshot=[snap])
check(len(d["pending"]) == 2, "an iterator's one-element array is read the same as the object")
d = jq(f, {"username": "carol"})
check(not d["found"] and d["pending"] == [] and not d["snapshotMissing"], "no campaign: not found, nothing else")
d = read(None)
check(all(r["me"] == "" and r["canDecide"] == "false" for r in d["pending"]), "no injected username: me is empty and nothing is offered, never invented")

sys.exit(1 if fails else 0)
