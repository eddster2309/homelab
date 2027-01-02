#!/usr/bin/env bash
# Runs a cleanup script as soon as a virtual cluster is gone: on-delete.sh <script>. Gone means
# that neither a provider nor a Cluster is left, which the scripts go by as well. It looks every
# 10 seconds. It also runs the script at the start and once an hour, in case something was missed.
#
# If the script fails this ends too. Kubernetes starts it again, after longer and longer.
set -uo pipefail
K8S=${K8S:-https://kubernetes.default.svc}
sa=${SA:-/var/run/secrets/kubernetes.io/serviceaccount}
alive=${ALIVE:-/tmp/alive} # the liveness probe looks at its age
every=${EVERY:-10}

items() { # API path, jq filter on each item
  printf 'header = "Authorization: Bearer %s"\n' "$(cat "$sa/token")" |
    curl -sSf --max-time 20 -K - --cacert "$sa/ca.crt" "$K8S/apis/$1" |
    jq -r "if (.items | type) == \"array\" then .items[] else error(\"no items\") end | $2"
}
names() {
  local providers clusters
  # Names are stripped as resourceset.yaml does it.
  providers=$(items fluxcd.controlplane.io/v1/namespaces/capi-clusters/resourcesetinputproviders \
    '.spec.defaultValues.name // empty | tostring | gsub("[^a-z0-9-]"; "")') || return 1
  clusters=$(items cluster.x-k8s.io/v1beta2/namespaces/capi-clusters/clusters .metadata.name) || return 1
  printf '%s\n' "$providers" "$clusters" | LC_ALL=C sort -u
}

before='' last=
while true; do
  if now=$(names); then
    gone=$(LC_ALL=C comm -23 <(echo "$before") <(echo "$now"))
    if [ -z "$last" ] || [ -n "$gone" ] || ((SECONDS - last >= 3600)); then
      bash "$1" || exit 1
      last=$SECONDS
    fi
    before=$now
    touch "$alive"
  fi
  sleep "$every"
done
