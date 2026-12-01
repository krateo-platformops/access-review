#!/usr/bin/env bash
# Every chart whose values.schema.json is closed (top-level additionalProperties: false) must declare
# a `global` property that accepts any key. Helm and chart-inspector (the composition controller)
# inject the reserved `global` key at INSTALL time, so a closed schema without it validates in every
# offline check (values.yaml has no `global`) and then fails the real install with
# "additional properties 'global' not allowed". access-review 0.1.7 shipped exactly that.
#
# Per closed schema, three checks:
#   1. the schema declares properties.global;
#   2. it does not close it (global.additionalProperties is not false);
#   3. an install-shaped render, with `global` injected (a flat and a nested key), validates.
# Any render failure fails the check, whatever its reason: a check that passes when the chart does
# not render at all would prove nothing.
#
# Usage: hack/schema-global-check.sh [root]   (default: the repository root)
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail=0
checked=0
while IFS= read -r -d '' schema; do
  dir=$(dirname "$schema")
  [ "$(jq -r '.additionalProperties == false' "$schema")" = "true" ] || continue
  checked=$((checked + 1))

  if [ "$(jq -r '(.properties // {}) | has("global")' "$schema")" != "true" ]; then
    echo "::error file=${schema}::closed values.schema.json does not declare 'global' (Helm and chart-inspector inject it at install)"
    fail=1
    continue
  fi
  if [ "$(jq -r '.properties.global.additionalProperties == false' "$schema")" = "true" ]; then
    echo "::error file=${schema}::'global' is declared closed (additionalProperties: false); the keys injected at install are not known in advance"
    fail=1
    continue
  fi

  # Render a copy with the release placeholder stamped, as release-tag.yaml does.
  name=$(basename "$dir")
  rm -rf "${tmp:?}/${name}"
  cp -R "$dir" "$tmp/$name"
  find "$tmp/$name" -maxdepth 1 \( -name Chart.yaml -o -name values.yaml \) -exec sed -i.bak 's/CHART_VERSION/0.0.0/g' {} +
  if ! helm template schema-global "$tmp/$name" \
    --set global.injectedByInstall=true \
    --set global.injected.nested=x >/dev/null 2>"$tmp/err"; then
    echo "::error file=${schema}::install-shaped render with an injected 'global' failed:"
    sed 's/^/    /' "$tmp/err"
    fail=1
    continue
  fi
  echo "ok: ${dir#"$root"/}"
done < <(find "$root" -type f -name values.schema.json -not -path '*/charts/*' -not -path '*/.git/*' -print0)

if [ "$checked" -eq 0 ]; then
  echo "::error::no closed values.schema.json found under ${root}: the check checked nothing"
  exit 1
fi
exit "$fail"
