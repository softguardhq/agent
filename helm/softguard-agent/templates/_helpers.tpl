{{/* vim: set filetype=mustache: */}}

{{/* Expand the name of the chart. */}}
{{- define "softguard-agent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Fully-qualified release name. */}}
{{- define "softguard-agent.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Common labels. */}}
{{- define "softguard-agent.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "softguard-agent.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/component: agent
app.kubernetes.io/part-of: softguard-runtime-security
{{- end -}}

{{/* Selector labels (name + instance only). */}}
{{- define "softguard-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "softguard-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* ServiceAccount name helper. */}}
{{- define "softguard-agent.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "softguard-agent.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Secret name (generated vs external). */}}
{{- define "softguard-agent.secretName" -}}
{{- if .Values.ingest.existingSecret -}}
{{- .Values.ingest.existingSecret -}}
{{- else -}}
{{- printf "%s-ingest" (include "softguard-agent.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* Secret key for the bearer token. */}}
{{- define "softguard-agent.secretKey" -}}
{{- default "token" .Values.ingest.existingSecretKey -}}
{{- end -}}
