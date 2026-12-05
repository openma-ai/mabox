{{- define "mabox.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "mabox.fullname" -}}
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

{{- define "mabox.labels" -}}
app.kubernetes.io/name: {{ include "mabox.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "mabox.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mabox.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "mabox.controlName" -}}
{{ include "mabox.fullname" . }}-control
{{- end -}}

{{- define "mabox.controlSecretName" -}}
{{- default (include "mabox.controlName" .) .Values.storage.existingSecret -}}
{{- end -}}

{{- define "mabox.objectStoreSecretName" -}}
{{- default (include "mabox.controlSecretName" .) .Values.storage.objectStore.credentialsSecret -}}
{{- end -}}

{{- define "mabox.validateStorage" -}}
{{- $backend := .Values.storage.backend -}}
{{- if and (ne $backend "local") (ne $backend "object") -}}
{{- fail "storage.backend must be local or object" -}}
{{- end -}}
{{- if eq $backend "object" -}}
{{- if empty .Values.storage.objectStore.endpoint -}}
{{- fail "storage.objectStore.endpoint is required when storage.backend=object" -}}
{{- end -}}
{{- if hasPrefix "file://" .Values.storage.objectStore.endpoint -}}
{{- $posixPath := trimPrefix "file://" .Values.storage.objectStore.endpoint -}}
{{- if or (empty $posixPath) (not (hasPrefix "/" $posixPath)) -}}
{{- fail "file:// storage.objectStore.endpoint must use an absolute POSIX path" -}}
{{- end -}}
{{- else -}}
{{- if empty .Values.storage.objectStore.bucket -}}
{{- fail "storage.objectStore.bucket is required when storage.backend=object" -}}
{{- end -}}
{{- if and (ne .Values.storage.objectStore.provider "gcs") (ne .Values.storage.objectStore.provider "s3") (ne .Values.storage.objectStore.provider "oss") -}}
{{- fail "storage.objectStore.provider must be gcs, s3, or oss" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "mabox.databaseDsn" -}}
{{- if .Values.storage.databaseDsn -}}
{{- .Values.storage.databaseDsn -}}
{{- else if .Values.postgresql.enabled -}}
{{- printf "postgres://%s:%s@%s:5432/%s?sslmode=%s" .Values.postgresql.username .Values.postgresql.password (include "mabox.postgresName" .) .Values.postgresql.database .Values.postgresql.sslmode -}}
{{- end -}}
{{- end -}}

{{- define "mabox.validateCloud" -}}
{{- if eq .Values.profile "cloud" -}}
{{- if not .Values.node.cloudOnly -}}
{{- fail "cloud profile requires node.cloudOnly=true" -}}
{{- end -}}
{{- if and (not .Values.storage.existingSecret) (empty (include "mabox.databaseDsn" .)) -}}
{{- fail "cloud profile requires storage.databaseDsn, storage.existingSecret, or postgresql.enabled" -}}
{{- end -}}
{{- if and .Values.postgresql.enabled (or (empty .Values.postgresql.password) (eq .Values.postgresql.password "change-me") (eq .Values.postgresql.password "REPLACE_ME")) -}}
{{- fail "cloud profile refuses an empty or default PostgreSQL password" -}}
{{- end -}}
{{- if not .Values.storage.existingSecret -}}
{{- if empty .Values.storage.nodeRegistrationToken -}}
{{- fail "cloud profile requires storage.nodeRegistrationToken or storage.existingSecret" -}}
{{- end -}}
{{- if lt (len .Values.storage.nodeRegistrationToken) 16 -}}
{{- fail "storage.nodeRegistrationToken must contain at least 16 characters" -}}
{{- end -}}
{{- if empty .Values.storage.controlApiToken -}}
{{- fail "cloud profile requires storage.controlApiToken or storage.existingSecret" -}}
{{- end -}}
{{- if lt (len .Values.storage.controlApiToken) 16 -}}
{{- fail "storage.controlApiToken must contain at least 16 characters" -}}
{{- end -}}
{{- end -}}

{{- if .Values.networkPolicy.enabled -}}
{{- if empty .Values.networkPolicy.controlIngress -}}
{{- fail "cloud profile requires explicit networkPolicy.controlIngress rules" -}}
{{- end -}}
{{- if empty .Values.networkPolicy.nodeIngress -}}
{{- fail "cloud profile requires explicit networkPolicy.nodeIngress rules" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "mabox.validateControlTransport" -}}
{{- if .Values.node.enabled -}}
{{- if and (empty .Values.node.controlEndpoint) (not .Values.control.enabled) -}}
{{- fail "node.enabled requires node.controlEndpoint when control.enabled=false" -}}
{{- end -}}
{{- if and (empty .Values.node.controlEndpoint) .Values.control.enabled (not .Values.control.service.enabled) -}}
{{- fail "node.enabled requires control.service.enabled=true when node.controlEndpoint is empty" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "mabox.nodeName" -}}
{{ include "mabox.fullname" . }}-node
{{- end -}}

{{- define "mabox.edgeName" -}}
{{ include "mabox.fullname" . }}-edge
{{- end -}}

{{- define "mabox.postgresName" -}}
{{ include "mabox.fullname" . }}-postgres
{{- end -}}

{{- define "mabox.objectStoreName" -}}
{{ include "mabox.fullname" . }}-object-store
{{- end -}}

{{- define "mabox.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "mabox.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "mabox.image" -}}
{{- $image := .image -}}
{{- if $image.digest -}}
{{ printf "%s@%s" $image.repository $image.digest }}
{{- else -}}
{{ printf "%s:%s" $image.repository $image.tag }}
{{- end -}}
{{- end -}}
