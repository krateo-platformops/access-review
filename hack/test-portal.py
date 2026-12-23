#!/usr/bin/env python3
"""The Access reviews portal page: widgets against the real widget CRDs, and the RESTAction filters.

1. Every rendered widgets.templates.krateo.io object is validated against its CRD's openAPIV3Schema, from the
   published frontend-crds chart (required fields, types, enums; a field the CRD does not declare is PRUNED by
   the apiserver and rejected by snowplow, so it is an error here).
2. Every ref a page or form names resolves to a widget the chart renders, with the kind the ref names.
3. The two RESTActions' jq filters run over recorded-shape inputs and produce what the tables read: campaign
   rows, pending and decided grants, the snapshot-missing and not-found cases, no grants for a missing snapshot.
4. The portal renders nothing when portal.enabled is false.

Requires: helm, jq, python3 + PyYAML + jsonschema.
env FRONTEND_CRDS_VERSION  the frontend-crds chart the widgets are validated against (default 1.8.193, the chart's floor before `plain`)
env RENDERED_PORTAL        a file holding the chart rendered with portal.enabled=true, instead of rendering offline. hack/e2e-report-form.sh
                           renders against a cluster that has the Markdown CRD of the version under test, which is the only way
                           the chart can see whether `plain` exists (helm `lookup` returns nothing offline).
env EXPECT_FORM            fenced (default) or plain: the form of the report text the render must hold. Offline it is always fenced.
"""
import json, os, re, shutil, subprocess, sys, tempfile
import jsonschema, yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHART = os.path.join(ROOT, "helm", "access-review")
CRDS_VERSION = os.environ.get("FRONTEND_CRDS_VERSION", "1.8.193")
EXPECT_FORM = os.environ.get("EXPECT_FORM", "fenced")
RENDERED = os.environ.get("RENDERED_PORTAL", "")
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
    if RENDERED:
        docs = [d for d in yaml.safe_load_all(open(RENDERED)) if d]
    else:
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
check(len(widgets) == 16, f"sixteen widgets rendered (2 Flex, 2 PageHeader, 5 Table, 1 Form, 3 Alert, 2 Markdown, 1 Collapse; got {len(widgets)}): " + ", ".join(sorted(f'{d["kind"]}/{d["metadata"]["name"]}' for d in widgets)))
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
docs_by = by  # `by` is rebound further down, to rows by grant id
plural = {"flexes": "Flex", "pageheaders": "PageHeader", "tables": "Table", "forms": "Form", "alerts": "Alert", "markdowns": "Markdown", "collapses": "Collapse"}
for d in widgets:
    for it in (d["spec"].get("resourcesRefs") or {}).get("items", []):
        if it["apiVersion"].startswith(GROUP):
            check((plural[it["resource"]], it["name"]) in by, f"{d['metadata']['name']} ref {it['id']} -> {it['resource']}/{it['name']} is rendered")
    ids = {i["id"] for i in (d["spec"].get("resourcesRefs") or {}).get("items", [])}
    for a in ((d["spec"].get("widgetData") or {}).get("actions") or {}).get("rest", []):
        check(a["resourceRefId"] in ids, f"{d['metadata']['name']} action {a['id']} names a declared ref")
    for it in (d["spec"].get("widgetData") or {}).get("items", []) or []:
        check(it["resourceRefId"] in ids, f"{d['metadata']['name']} item {it['resourceRefId']} names a declared ref")

# The reader Role lists exactly the widget kinds the chart renders: a kind rendered and not listed is a 403 in the
# portal, a kind listed and not rendered is a grant for nothing.
rendered_kinds = {k for k, v in plural.items() if v in {d["kind"] for d in widgets}}
granted = {r for d in docs if d["kind"] == "Role" for rule in d["rules"] if GROUP in rule.get("apiGroups", []) for r in rule["resources"]}
check(granted == rendered_kinds, f"the reader Role grants exactly the rendered widget kinds ({sorted(granted)} vs {sorted(rendered_kinds)})")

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
check(by["g1"]["scope"] == "in namespace t" and by["g2"]["scope"] == "cluster-wide", "each row says where the right applies: its namespace, or the whole cluster")
# The confirmation of a final decision names WHOSE and WHICH right is meant, from the row's own cells.
_cells = {c["valueKey"] for c in docs_by[("Table", "access-review-grants-pending")]["spec"]["widgetData"]["columns"]} | {"scope"}
for a in docs_by[("Table", "access-review-grants-pending")]["spec"]["widgetData"]["actions"]["rest"]:
    c = a["confirmation"]
    text = c["title"] + " " + c["message"]
    check(all(t in text for t in ("${subject}", "${role}", "${scope}")) and "titleKey" not in c and "messageKey" not in c,
          f"the {a['id']} dialog names the person, the role and where, from the row (no catalog text that cannot hold them)")
    check(c["title"].startswith(c["okLabel"] + " "), f"the {a['id']} dialog's button repeats the verb of its title ({c['okLabel']!r})")
    check(set(re.findall(r"\$\{(\w+)\}", text)) <= _cells, f"the {a['id']} dialog uses only cells the row has")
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

# --- the report on a closed campaign ---
import hashlib
fixture = json.load(open(os.path.join(ROOT, "hack", "fixtures", "evidence-configmap.json")))
sha = fixture["metadata"]["annotations"]["accessreview.krateo.io/sha256"]
payload_text = fixture["data"]["evidence.json"]
check(hashlib.sha256(payload_text.encode()).hexdigest() == sha, "the fixture is what the controller writes: its text hashes to its annotation")

def tmpl(widget, path):
    for t in widget["spec"]["widgetDataTemplate"]:
        if t["forPath"] == path:
            e = t["expression"].strip()
            assert e.startswith("${") and e.endswith("}"), e
            return e[2:-1]
    raise KeyError(path)

def jq_bytes(filter_, inp):
    r = subprocess.run(["jq", "-j", filter_], input=json.dumps(inp).encode(), capture_output=True)
    if r.returncode != 0:
        print(r.stderr.decode()); sys.exit(1)
    return r.stdout

def closed_campaign(status_sha=sha, ref=True, manual=True):
    st = {"phase": "Closed", "totalGrants": 5, "decided": 3, "revoked": 2, "evidenceSHA256": status_sha}
    if ref:
        st["evidenceRef"] = {"namespace": "krateo-system", "name": "quarterly-evidence"}
    if manual:
        st["manualActions"] = [{"grantID": "g5", "reason": "remove hugo by hand"}]
    return {"metadata": {"name": "quarterly"}, "spec": {"title": "Q", "deadline": "2030-02-01T00:00:00Z", "onExpiry": "Revoke"}, "status": st}
def read_closed(camp=None, evidence=fixture):
    inp = {"campaign": camp or closed_campaign(), "decisions": {"items": []}, "username": "carol"}
    if evidence is not None:
        inp["evidence"] = evidence
    return jq(f, inp)

d = read_closed()
check(d["closed"] and d["reportState"] == "ok" and d["reportSha"] == sha == d["reportStatusSha"], "a closed campaign with a readable report: state ok, checksum shown")
rows = {r["grantId"]: r for r in d["reportRows"]}
check(set(rows) == {"g1", "g2", "g3", "g4", "g5"}, "every grant of the report is a row, none dropped")
check([rows[i]["outcome"] for i in ("g1", "g2", "g3", "g4", "g5")] == ["Approved: kept", "Revoked", "Nobody decided: kept", "Nobody decided: revoked", "Revoke not applied: needs a person"],
      "each outcome reads in words, including the grants nobody decided and the revocation left to a person")
check(rows["g1"]["comment"].startswith('still on the team, "ok"\nthanks <b> [click here](https://evil.example/login)') and rows["g5"]["reason"].startswith("the binding keeps other subjects"), "the comment and the manual action's reason are shown as written")
check(rows["g3"]["reviewedBy"] == "" and rows["g4"]["reviewedBy"] == "system:deadline", "an expired grant is decided by nobody (kept) or by the deadline (revoked), not by a person")
check(d["manualCount"] == 1 and d["manualRows"] == [{"grantId": "g5", "subject": "User hugo", "reason": "remove hugo by hand"}], "an unapplied revocation is listed with who still holds the access and what to do")
check(d["reportSummary"] == "5 grants: 1 kept, 1 revoked, 1 undecided and kept, 1 undecided and revoked, 1 need a person", "the summary counts every outcome")
# THE TEXT SHOWN, in one of two forms. The Markdown widget renders images, links and <a href> anchors, and the report
# holds text people without admin rights choose (a subject's name, a comment).
#   plain  : the widget's `plain: true` shows the string as text and Copy and Download give it unchanged. The string the
#            widget holds is then the file a person downloads, so it must hash to the checksum.
#   fenced : a code block, whose content is literal, and no Download (it would carry the fence and never hash to the
#            checksum). Used when the Markdown CRD has no `plain`, which the apiserver would drop without an error.
md = {w["metadata"]["name"]: w for w in widgets}
import re
wd = md["access-review-report-json"]["spec"]["widgetData"]
crd_props = schemas[("Markdown", "v1beta1")]["properties"]["spec"]["properties"]["widgetData"]["properties"]
form = "plain" if wd.get("plain") else "fenced"
check(form == EXPECT_FORM, f"the report is rendered in the {EXPECT_FORM} form (got {form})")
check(form == "fenced" or "plain" in crd_props, f"the plain form is rendered only against a Markdown CRD that declares `plain` (frontend-crds {CRDS_VERSION}: {'declares' if 'plain' in crd_props else 'does not declare'} it)")
check("plain" in crd_props or form == "fenced", "against a Markdown CRD without `plain` the report is the fenced form: the apiserver would drop the flag and a bare text would be shown as Markdown")
shown = jq_bytes(tmpl(md["access-review-report-json"], "markdown"), d).decode()
check("![x](https://evil.example/a.png)" in payload_text and "\\u003ca href" in payload_text and "[click here](" in payload_text, "the fixture plants an image, a link and an anchor in tenant-chosen text")
runs = [len(m) for m in re.findall(r"`+", payload_text)]
check(max(runs) >= 3, "the fixture plants a run of backticks that could close a fence")
info_l = jq_bytes(tmpl(md["access-review-report-info"], "markdown"), d).decode()
if form == "plain":
    check(shown.encode() == payload_text.encode(), "the text the widget holds is the report's text, byte for byte (no fence, nothing added)")
    check(hashlib.sha256(shown.encode("utf-8")).hexdigest() == sha == d["reportSha"], "the string Download hands over hashes to the checksum the page shows")
    check(wd.get("allowCopy") is True and wd.get("allowDownload") is True and wd.get("downloadFileExtension") == "json", "Copy and Download are offered, and the file is .json")
    check(shown.count("evil.example") == payload_text.count("evil.example") and not shown.startswith("`"), "tenant-chosen text appears once, as written, with nothing around it")
    check("Download" in info_l and "sha256sum" in info_l and "kubectl -n krateo-system get configmap quarterly-evidence" in info_l, "the info line says the downloaded file's sha256 is the checksum, and gives the kubectl command as the second way")
    check("1.8.232" not in info_l, "the plain form does not say the portal is too old")
else:
    fence = re.match(r"(`+)json\n", shown)
    check(fence is not None and len(fence.group(1)) > max(runs) and len(fence.group(1)) >= 3, "the report opens a code fence longer than any run of backticks in it")
    body = shown[len(fence.group(0)):] if fence else ""
    check(body == payload_text + "\n" + fence.group(1), "the fence holds the report's text exactly and nothing else follows it")
    check(not any(line.lstrip(" ").startswith("`") for line in payload_text.split("\n")), "no line of the report begins with a backtick, so nothing inside can close the fence")
    check(shown.count("evil.example") == payload_text.count("evil.example"), "tenant-chosen text appears once, inside the fence, nowhere else in the widget")
    check(not wd.get("allowDownload") and not wd.get("allowCopy") and "plain" not in wd, "the fenced report offers no Download and sets no `plain` (it would carry the fence and not hash to the checksum)")
    check("1.8.232" in info_l and "no Download" in info_l and "kubectl -n krateo-system get configmap quarterly-evidence" in info_l, "the page says in one line that this portal has no Download, and the info line gives the kubectl command")
for name, w in md.items():
    if w["kind"] == "Markdown" and name != "access-review-report-json":
        check(not w["spec"]["widgetData"].get("allowDownload") and not w["spec"]["widgetData"].get("plain"), f"{name}: no Download, not plain")
check("evil.example" not in info_l and "kubectl -n krateo-system get configmap quarterly-evidence -o jsonpath='{.data.evidence\\.json}' | sha256sum" in info_l, "the info line carries no tenant text and the exact command that hashes the ConfigMap's own text")
check(hashlib.sha256(payload_text.encode()).hexdigest() == sha, "what that command prints (the ConfigMap's text) is the recorded checksum")
# Every cell of the tables is a plain string cell: the Table renders it as text, never as Markdown.
for tname in ("access-review-outcomes", "access-review-manual-actions"):
    cells = json.loads(jq_bytes(tmpl(md[tname], "dataSource") + " | tojson", d))
    flat = [c for row in cells for c in row]
    check(flat and all(c["kind"] == "jsonSchemaType" and c["type"] == "string" and "stringValue" in c for c in flat), f"{tname}: every cell is a plain string cell")
cells = json.loads(jq_bytes(tmpl(md["access-review-outcomes"], "dataSource") + " | tojson", d))
check(any(c.get("stringValue", "").startswith("User ![x](https://evil.example") for row in cells for c in row), "a subject named like an image reaches the table as that text, in a string cell")
tampered = json.loads(json.dumps(fixture)); tampered["data"]["evidence.json"] = payload_text.replace("hugo", "hugp", 1)
check(hashlib.sha256(tampered["data"]["evidence.json"].encode()).hexdigest() != sha, "a planted one-character change in the report does not hash to the checksum (the comparison discriminates)")
shown_t = jq_bytes(tmpl(md["access-review-report-json"], "markdown"), read_closed(evidence=tampered)).decode()
check("hugp" in shown_t and shown_t.count("hugo") == payload_text.count("hugo") - 1, "a changed report is shown as changed (the page shows what the ConfigMap holds)")
# The page says so when the two copies of the checksum differ, or the report cannot be read.
alert = md["access-review-report-alert"]
for label, dd, state in (
    ("the status checksum differs from the report's", read_closed(closed_campaign(status_sha="0" * 64)), "mismatch"),
    ("the status carries no checksum", read_closed(closed_campaign(status_sha="")), "mismatch"),
    ("the report ConfigMap could not be read", read_closed(evidence=None), "unreadable"),
    ("the report is not JSON", read_closed(evidence={"data": {"evidence.json": "{nope"}, "metadata": {"annotations": {"accessreview.krateo.io/sha256": sha}}}), "unreadable"),
    ("the campaign names no report", read_closed(closed_campaign(ref=False), evidence=None), "unreadable")):
    t = jq_bytes(tmpl(alert, "title"), dd).decode(); desc = jq_bytes(tmpl(alert, "description"), dd).decode()
    check(dd["reportState"] == state and t != "" and desc != "", f"{label}: the page says {state} ({t!r})")
check(read_closed(closed_campaign(status_sha="0" * 64))["reportRows"] != [], "a mismatch still shows the rows it read (with the warning), it does not hide them")
check(read_closed(evidence=None)["reportRows"] == [] and read_closed(evidence=None)["reportPayload"] == "", "an unreadable report shows no rows and no report text, only the reason")
check(jq(f, {"campaign": campaign("InReview"), "decisions": {"items": []}, "snapshot": snap})["reportState"] == "none", "an open review has no report state")
# Which widgets the page holds, in which cases.
flex = md["page-access-review-detail"]
items_f = tmpl(flex, "items")
def page(dd):
    return [i["resourceRefId"] for i in json.loads(jq_bytes(items_f + " | tojson", dd))]
check(page(read_closed()) == ["header", "manual-alert", "manual-actions", "outcomes", "report-info", "report-collapse"], "closed, report ok, a revocation left to a person: header, the warning at the top, the outcomes, the checksum, the report")
check(page(read_closed(closed_campaign(manual=False))) == ["header", "outcomes", "report-info", "report-collapse"], "closed, report ok, nothing left to a person: no warning, and no pending list")
check(page(read_closed(closed_campaign(status_sha="0" * 64, manual=False))) == ["header", "report-alert", "outcomes", "report-info", "report-collapse"], "closed, checksums differ: the error comes before the table")
d_un = read_closed(closed_campaign(manual=False), evidence=None)
check(page(d_un) == ["header", "report-alert"], "closed, unreadable, no decisions: the error is the page, never an empty table")
d_un2 = jq(f, {"campaign": closed_campaign(manual=False), "decisions": {"items": [decision("g1", "carol", camp="quarterly")]}, "snapshot": snap, "username": "carol"})
check(page(d_un2) == ["header", "report-alert", "decided"], "closed, unreadable, with decisions: the error, then the decisions as before")
check(page(read("carol")) == ["header", "pending"], "an open review is unchanged: header and the pending list")
check(page(read("carol", decs=[decision("g1", "carol")])) == ["header", "pending", "decided"], "an open review with a decision is unchanged: pending and decided")
ma = md["access-review-manual-alert"]
check(jq_bytes(tmpl(ma, "title"), d).decode() == "1 revocation couldn't be applied and needs a person", "the warning counts the revocations")
info = jq_bytes(tmpl(md["access-review-report-info"], "markdown"), d).decode()
check(sha in info and "sha256sum" in info, "the checksum is shown next to the report, with how to compare it")
col = md["access-review-report-collapse"]["spec"]["widgetData"]
check(col["items"][0].get("labelKey") and col.get("defaultActiveKey") == [] and col["items"][0]["resourceRefId"] == "report-json", "the raw JSON sits in a Collapse that starts closed")
check(md["access-review-outcomes"]["spec"]["widgetData"].get("exportable") is True, "the outcome table can be exported")

# A campaign the controller says cannot go on (its review is too large): the reason is the first thing on the page.
blocked_reason = "this review has 1400 grants in scope, and the report that records it would be about 1363 KiB. Split the review into smaller ones"
camp_b = campaign("Open"); camp_b["status"] = {"phase": "Open", "blockedReason": blocked_reason}
d_b = jq(f, {"campaign": camp_b, "decisions": {"items": []}, "username": "carol"})
check(d_b["blocked"] == blocked_reason, "the controller's reason is passed on as it is")
check(page(d_b) == ["header", "blocked-alert"], "a blocked campaign shows the reason first, then nothing it has not got")
check(jq_bytes(tmpl(md["access-review-blocked-alert"], "description"), d_b).decode() == blocked_reason, "the alert says the reason in the controller's words")
check(md["access-review-blocked-alert"]["spec"]["widgetData"]["type"] == "error", "the reason is an error alert")
check(read("carol")["blocked"] == "" and "blocked-alert" not in page(read("carol")), "an ordinary campaign shows no such alert")
camp_c = closed_campaign(); camp_c["status"]["blockedReason"] = "x"
check(page(read_closed(camp_c))[:2] == ["header", "blocked-alert"], "the reason comes before everything else on any campaign")
lst_b = jq(ra["access-reviews"]["spec"]["filter"], {"campaigns": {"items": [{"metadata": {"name": "b", "creationTimestamp": "2026-01-01T00:00:00Z"}, "spec": {}, "status": {"phase": "Open", "blockedReason": "too large"}}]}})
check(lst_b["campaigns"][0]["phase"] == "Open (blocked)", "the list says a blocked campaign is blocked")

sys.exit(1 if fails else 0)
