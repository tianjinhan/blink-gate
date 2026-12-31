{{- define "blink-gate.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "blink-gate.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- range $name, $_ := .Values.lists -}}
{{- if contains "/" $name -}}
{{- fail (printf "lists key %q must be a file name without slashes" $name) -}}
{{- end -}}
{{- if hasPrefix "." $name -}}
{{- fail (printf "lists key %q must not start with a dot" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "blink-gate.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "blink-gate.labels" -}}
helm.sh/chart: {{ include "blink-gate.chart" . }}
{{ include "blink-gate.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "blink-gate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "blink-gate.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "blink-gate.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "blink-gate.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- range $name, $_ := .Values.lists -}}
{{- if contains "/" $name -}}
{{- fail (printf "lists key %q must be a file name without slashes" $name) -}}
{{- end -}}
{{- if hasPrefix "." $name -}}
{{- fail (printf "lists key %q must not start with a dot" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "blink-gate.policyConfigMap" -}}
{{- default (include "blink-gate.fullname" .) .Values.policyConfigMap -}}
{{- end -}}

{{- define "blink-gate.validate" -}}
{{- if and .Values.challenge.enabled (eq .Values.challenge.existingSecret "") (eq .Values.challenge.key "") -}}
{{- fail "challenge.enabled=true needs challenge.existingSecret (recommended) or challenge.key; keys are never generated at random so upgrades do not invalidate every pass cookie" -}}
{{- end -}}
{{- range $name, $_ := .Values.packs -}}
{{- if contains "/" $name -}}
{{- fail (printf "packs key %q must be a file name without slashes" $name) -}}
{{- end -}}
{{- if not (or (hasSuffix ".yaml" $name) (hasSuffix ".yml" $name)) -}}
{{- fail (printf "packs key %q must end in .yaml or .yml" $name) -}}
{{- end -}}
{{- end -}}
{{- range $name, $_ := .Values.lists -}}
{{- if contains "/" $name -}}
{{- fail (printf "lists key %q must be a file name without slashes" $name) -}}
{{- end -}}
{{- if hasPrefix "." $name -}}
{{- fail (printf "lists key %q must not start with a dot" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
