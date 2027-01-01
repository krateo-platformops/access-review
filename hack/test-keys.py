#!/usr/bin/env python3
"""The Access reviews portal page's on-screen text is keyed, and the keyed fields are pinned (run in CI).

A widget field `foo` may carry a sibling `fooKey` naming a catalog key (frontend ui/src/i18n en.json, it.json);
the frontend shows the person's language for it and falls back to the literal `foo`. The conversion is silent
when it is lost: a widget that drops its `fooKey` still renders, in English, for everyone. So every keyed
field of every rendered widget is pinned in hack/fixtures/keys.json, both ways.

  1. every `<field>Key` names a key `app.access-reviews.<component>.<purpose>` (lowercase, kebab inside a
     segment; the last segment of a key that names a value the controller writes, such as a phase, is that
     value as written, with its capitals) or the shared `app.common.action.cancel`, and the literal `<field>`
     is still beside it, except where the text names the row it belongs to (`${subject}`, filled in when the
     button is clicked; hack/test-portal.py checks those);
  2. a keyed field is never a forPath of its widget (the key would REPLACE the computed text);
  3. the keys used in the templates (widgets, the jq expressions that choose a key, and the keys a jq
     expression builds from a prefix, listed in DYNAMIC below) are exactly the keys of
     hack/fixtures/i18n-en.json (the English catalog source) and of helm/access-review/tests/translation-keys.txt,
     both directions. A prefix the test does not know fails it: a new value gets its key listed here;
  4. the literal beside each key is the English of that key;
  5. the page header carries titleKey only while portal.nav.label is the chart's default (a customised label
     is never shadowed by the catalog text).
And optionally, with FRONTEND_I18N=<dir holding en.json and it.json>: every key exists in both catalogs.

  hack/test-keys.py         check against the fixtures
  hack/test-keys.py --write    regenerate hack/fixtures/keys.json and the translation-keys.txt (review the diff)
Requires: helm, python3 + PyYAML.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHART = os.path.join(ROOT, "helm", "access-review")
FIXT = os.path.join(ROOT, "hack", "fixtures")
SCHEME = re.compile(r"^app\.access-reviews\.(?:[a-z0-9]+(?:-[a-z0-9]+)*\.){1,3}[A-Za-z0-9]+(?:-[a-z0-9]+)*$")
# Keys a jq expression builds as prefix + a value the controller or the form writes. The values are the whole set.
DYNAMIC = {
    "app.access-reviews.phase.": ["Open", "InReview", "Closed"],
    "app.access-reviews.on-expiry.": ["Keep", "Revoke"],
    "app.access-reviews.decision.": ["Approve", "Revoke"],
    "app.access-reviews.outcomes-table.outcome.": ["Kept", "Revoked", "ExpiredKept", "ExpiredRevoked", "ManualActionRequired", "StillGranted", "NotConfirmed", "Unknown"],
}
TXT = os.path.join(CHART, "tests", "translation-keys.txt")
COMMON = set()
KEY_IN_TEXT = re.compile(r"app\.(?:access-reviews|common)\.[a-z0-9.-]+")
DEFAULT_TITLE = "Access reviews"
fails = []


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        fails.append(msg)


def render(*sets):
    tmp = tempfile.mkdtemp()
    try:
        shutil.copytree(CHART, os.path.join(tmp, "c"))
        for f in ("Chart.yaml", "values.yaml"):
            p = os.path.join(tmp, "c", f)
            text = open(p).read()
            open(p, "w").write(text.replace("CHART_VERSION", "0.0.0"))
        args = ["helm", "template", "ar", os.path.join(tmp, "c"), "-n", "krateo-system", "--set", "portal.enabled=true"]
        for s in sets:
            args += ["--set", s]
        r = subprocess.run(args, capture_output=True, text=True)
    finally:
        shutil.rmtree(tmp)
    if r.returncode != 0:
        print(r.stderr)
        sys.exit(1)
    return r.stdout


def keyed(node, path=""):
    """(path, key, literal) for every `<x>Key` string naming a catalog key, at any depth."""
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else k
            if k.endswith("Key") and len(k) > 3 and isinstance(v, str) and v.startswith("app."):
                lit = node.get(k[:-3])
                out.append((p, v, lit if isinstance(lit, str) else None))
            out += keyed(v, p)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += keyed(v, f"{path}[{i}]")
    return out


text = render()
docs = [d for d in yaml.safe_load_all(text) if d]
en = json.load(open(os.path.join(FIXT, "i18n-en.json")))
found, problems, used, wrong_literal, row_texts = {}, [], set(), [], []
for d in docs:
    if not d["apiVersion"].startswith("widgets.templates.krateo.io/"):
        continue
    name = f"{d['kind']}/{d['metadata']['name']}"
    spec = d["spec"]
    forpaths = {t["forPath"] for t in spec.get("widgetDataTemplate") or []}
    for p, key, lit in keyed(spec.get("widgetData") or {}):
        found.setdefault(name, {})[p] = key
        used.add(key)
        if not (SCHEME.match(key) or key in COMMON):
            problems.append(f"{name}: {p} -> {key} does not follow the scheme")
        if lit is None:
            problems.append(f"{name}: {p} has no literal beside it")
        elif "${" in lit:
            row_texts.append((name, p, key, lit))
        elif key in en and en[key] != lit:
            wrong_literal.append(f"{name}: {p} literal {lit!r} != catalog {en[key]!r}")
        if p[:-3] in forpaths:
            problems.append(f"{name}: {p[:-3]} is a forPath and keyed")
    # keys written inside a jq expression (the Descriptions items are rebuilt there)
    for t in spec.get("widgetDataTemplate") or []:
        for k in KEY_IN_TEXT.findall(str(t.get("expression", ""))):
            if k.endswith("."):
                if k not in DYNAMIC:
                    problems.append(f"{name}: expression builds a key from {k}, which DYNAMIC does not list")
                    continue
                used.update(k + v for v in DYNAMIC[k])
            else:
                used.add(k)
                if not (SCHEME.match(k) or k in COMMON):
                    problems.append(f"{name}: expression emits {k}, which does not follow the scheme")
            found.setdefault(name, {})["expr:" + t["forPath"]] = sorted(set(KEY_IN_TEXT.findall(str(t["expression"]))))
    # keys inside the static widgetData that sit in a jq string (a Table's payload) are none; the dynamic ones are the cells' keys above

INFO = {"app.access-reviews.report.info-plain", "app.access-reviews.report.info-fenced",
        "app.access-reviews.report.info-plain-checked", "app.access-reviews.report.info-fenced-checked"}
if used & INFO:
    used |= INFO
if "--write" in sys.argv:
    open(TXT, "w").write("".join(k + "\n" for k in sorted(k for k in used if k.startswith("app.access-reviews."))))
    json.dump(found, open(os.path.join(FIXT, "keys.json"), "w"), indent=2, sort_keys=True)
    open(os.path.join(FIXT, "keys.json"), "a").write("\n")
    print("wrote keys.json")
    sys.exit(1 if problems else 0)

check(not problems, "every keyed field follows the scheme, has its literal, and is not a forPath" + ("" if not problems else ": " + "; ".join(problems[:4])))
check(not wrong_literal, "the literal beside each key is its English catalog text" + ("" if not wrong_literal else ": " + "; ".join(wrong_literal[:3])))
pinned = json.load(open(os.path.join(FIXT, "keys.json")))
check(found == pinned, "the keyed widget fields equal the fixture exactly" + ("" if found == pinned else
      f" (differ: {sorted(set(map(str, found.items())) ^ set(map(str, pinned.items())))[:3]})"))
# The report line has two forms, chosen at render time by the Markdown CRD (offline: fenced); both keys are the chart's.
mine = {k for k in used if k.startswith("app.access-reviews.")}
check(mine == set(en), "the keys used in the templates equal the English catalog source, both ways" +
      f" (unused: {sorted(set(en) - mine)[:3]}, missing: {sorted(mine - set(en))[:3]})")
listed = set(open(TXT).read().split()) if os.path.exists(TXT) else set()
check(mine == listed, "the keys used in the templates equal tests/translation-keys.txt, both ways" +
      f" (not listed: {sorted(mine - listed)[:3]}, listed and unused: {sorted(listed - mine)[:3]})")
check(len(row_texts) == 4 and all(re.search(r"\$\{(subject|role|binding)\}", lit) for _, _, _, lit in row_texts),
      f"the four dialog texts that name the row are the only keyed literals with a placeholder ({len(row_texts)})")
# the closed choice: enum and oneOf const sets equal, default inside, payload expression unchanged
form = next(d for d in docs if d["kind"] == "Form" and d["metadata"]["name"] == "access-reviews-start")
prop = form["spec"]["widgetData"]["schema"]["properties"]["onExpiry"]
check(set(prop["enum"]) == {o["const"] for o in prop["oneOf"]} == {"Keep", "Revoke"} and len(prop["oneOf"]) == len(prop["enum"]),
      "onExpiry: enum and oneOf const sets are equal (Keep, Revoke)")
check(prop["default"] in prop["enum"] and all(isinstance(o["const"], str) and o.get("title") and o.get("titleKey") for o in prop["oneOf"]),
      "onExpiry: default is a choice, every option has a string const, a title and a titleKey")
spec_override = next(o for o in form["spec"]["widgetData"]["actions"]["rest"][0]["payloadToOverride"] if o["name"] == "spec")["value"]
check('onExpiry: (.json.onExpiry // "Keep")' in spec_override, "the payload still posts the const (.json.onExpiry // \"Keep\")")
check(all(SCHEME.match(k) for k in en), f"{len(en)} catalog keys, all in the scheme")

# the page header: titleKey only on the default label
def header(*sets):
    ds = [d for d in yaml.safe_load_all(render(*sets)) if d and d["kind"] == "PageHeader"]
    return ds[0]["spec"]["widgetData"]
h = header()
check(h.get("title") == DEFAULT_TITLE and h.get("titleKey") == "app.access-reviews.header.title", "default nav label: the header carries titleKey")
h = header("portal.nav.label=Platform reviews")
check(h.get("title") == "Platform reviews" and "titleKey" not in h, "customised nav label: no titleKey, the label is not shadowed")
check(h.get("subtitleKey") == "app.access-reviews.header.subtitle", "subtitle stays keyed with a customised label")

if os.environ.get("FRONTEND_I18N"):
    fe = os.environ["FRONTEND_I18N"]
    for lang in ("en", "it"):
        cat = json.load(open(os.path.join(fe, lang + ".json")))
        miss = [k for k in sorted(used) if k not in cat]
        check(not miss, f"every key is in the frontend {lang}.json" + str(miss[:5]))

print()
if fails:
    print(f"{len(fails)} check(s) failed")
    sys.exit(1)
print("all key checks passed")
