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
Name segment for a Kubernetes object derived from a group string (the same convention in every
Krateo chart that names an object after a group). Arguments: a dict with "group" and "reserve"
(the length of what the caller appends after the segment, so the whole name fits 63 characters).
  - A group that is already a legal DNS-1123 name and fits is returned UNCHANGED, so the render for
    plain group names ("admins") is byte-identical to what it was before.
  - Anything else (a path such as "/acme/dev", upper case, "/" ...) becomes
    <sanitised>-<first 8 hex of sha256 of the full string>: lower-cased, every character outside
    [a-z0-9-] replaced by "-", trimmed of "-", truncated so the whole name fits. The hash keeps
    "/a/b" and "/a-b" apart.
*/ -}}
{{- define "access-review.groupName" -}}
{{- $g := .group -}}
{{- $reserve := int .reserve -}}
{{- if and (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $g) (le (add (len $g) $reserve) 63) -}}
{{- $g -}}
{{- else -}}
{{- $hash := sha256sum $g | trunc 8 -}}
{{- $s := regexReplaceAll "[^a-z0-9-]" (lower $g) "-" | trimAll "-" | trunc (int (sub 54 $reserve)) | trimAll "-" -}}
{{- if $s -}}{{ $s }}-{{ $hash }}{{- else -}}{{ $hash }}{{- end -}}
{{- end -}}
{{- end -}}
