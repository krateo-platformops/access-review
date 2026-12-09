{{/* The widgets this page ships, by plural resource, so the reader Role can name them exactly. */}}
{{- define "access-review.portal.flexes" -}}page-access-reviews page-access-review-detail{{- end -}}
{{- define "access-review.portal.pageheaders" -}}access-reviews-page-header access-review-detail-header{{- end -}}
{{- define "access-review.portal.tables" -}}access-reviews-campaigns access-review-grants-pending access-review-grants-decided{{- end -}}
{{- define "access-review.portal.forms" -}}access-reviews-start{{- end -}}
{{- define "access-review.portal.restactions" -}}access-reviews access-review-detail{{- end -}}
