{{/*
Expand the name of the chart.
*/}}
{{- define "access-review.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "access-review.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "access-review.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "access-review.selectorLabels" -}}
app.kubernetes.io/name: {{ include "access-review.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Service account name
*/}}
{{- define "access-review.serviceAccountName" -}}
{{- default "access-review-controller" .Values.serviceAccount.name }}
{{- end }}

{{/*
A role name the controller may bind. `bind` must stay scoped to named roles: a wildcard would
grant it on every role, and so would an empty resourceNames list, so both fail the render.
Usage: include "access-review.rebindableName" (list "<what>" <name>)
*/}}
{{- define "access-review.rebindableName" -}}
{{- $what := index . 0 -}}
{{- $n := index . 1 -}}
{{- if not (kindIs "string" $n) -}}
{{- fail (printf "%s: %v is not a role name" $what $n) -}}
{{- end -}}
{{- if or (eq (trim $n) "") (contains "*" $n) (contains "/" $n) -}}
{{- fail (printf "%s: %q is not allowed: bind must be scoped to named roles (no wildcard, no empty name)" $what $n) -}}
{{- end -}}
{{- $n -}}
{{- end }}

{{/*
ACCESS_REVIEW_REBINDABLE_CLUSTER_ROLES: the validated ClusterRole names, comma-separated.
*/}}
{{- define "access-review.rebindableClusterRolesEnv" -}}
{{- $out := list -}}
{{- range .Values.rbac.rebindableClusterRoles -}}
{{- $out = append $out (include "access-review.rebindableName" (list "rbac.rebindableClusterRoles" .)) -}}
{{- end -}}
{{- join "," $out -}}
{{- end }}

{{/*
ACCESS_REVIEW_REBINDABLE_ROLES: the validated namespaced Roles as <namespace>/<name>,
comma-separated.
*/}}
{{- define "access-review.rebindableRolesEnv" -}}
{{- $out := list -}}
{{- range .Values.rbac.rebindableRoles -}}
{{- $ns := .namespace -}}
{{- range .names -}}
{{- $out = append $out (printf "%s/%s" $ns (include "access-review.rebindableName" (list (printf "rbac.rebindableRoles[%s]" $ns) .))) -}}
{{- end -}}
{{- end -}}
{{- join "," $out -}}
{{- end }}

{{- /*
Name segment for a Kubernetes object derived from a group string. Canonical definition, identical
in every Krateo chart that names an object after a group (audit with: grep -rn "groupName").
  - A group without "/" is returned unchanged ("admins"), so existing renders stay byte-identical.
  - A group with "/" (a full path such as "/acme/dev") becomes <sanitised>-<first 8 hex of sha256 of
    the ORIGINAL string>: lower-cased, runs of characters outside [a-z0-9-] replaced by "-", trimmed,
    cut to 40 characters ("g" when nothing is left). At most 49 characters. The subject keeps the
    exact string.
Argument: the group string.
*/ -}}
{{- define "access-review.groupName" -}}
{{- $g := . -}}
{{- if not (contains "/" $g) -}}
{{- $g -}}
{{- else -}}
{{- $s := regexReplaceAll "[^a-z0-9-]+" (lower $g) "-" | trimAll "-" | trunc 40 | trimSuffix "-" -}}
{{- printf "%s-%s" (default "g" $s) (sha256sum $g | trunc 8) -}}
{{- end -}}
{{- end -}}

{{/*
Whether the portal's Markdown widget can show a text as it is: prints "true" when the cluster has the widget CRD and
EVERY served version of it declares spec.widgetData.plain, and prints nothing in every other case.

Why this is looked up. A field the CRD does not declare is dropped by the apiserver without an error, so on a portal
older than frontend 1.8.232 a Markdown widget written with `plain: true` is stored WITHOUT it, and the report text
would be rendered as Markdown (images, links), which the fenced form exists to prevent. An annotation cannot stop that.
So the chart takes the plain form only when it has seen the field in the CRD, and takes the fenced form when the CRD
has no such field, when the CRD is absent, and when there is no cluster to ask (`helm template` offline, and
`helm install --dry-run=client`, where `lookup` returns nothing). The fenced form is the default for that reason.
*/}}
{{- define "access-review.markdownPlain" -}}
{{- $crd := lookup "apiextensions.k8s.io/v1" "CustomResourceDefinition" "" "markdowns.widgets.templates.krateo.io" -}}
{{- $ok := false -}}
{{- if $crd -}}
{{- $served := 0 -}}
{{- $withPlain := 0 -}}
{{- range $v := (dig "spec" "versions" (list) $crd) -}}
{{- if $v.served -}}
{{- $served = add1 $served -}}
{{- if hasKey (dig "schema" "openAPIV3Schema" "properties" "spec" "properties" "widgetData" "properties" (dict) $v) "plain" -}}
{{- $withPlain = add1 $withPlain -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (gt $served 0) (eq $served $withPlain) -}}{{- $ok = true -}}{{- end -}}
{{- end -}}
{{- if $ok -}}true{{- end -}}
{{- end }}
