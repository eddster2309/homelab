#!/usr/bin/env bash
# Removes the TLS secrets (<name>-api-tls) of virtual clusters that no longer exist: cert-manager
# leaves them when their Certificate goes. See dns-cleanup.yaml. With DRY_RUN=1 it only prints them.
set -euo pipefail
K8S=${K8S:-https://kubernetes.default.svc}
sa=${SA:-/var/run/secrets/kubernetes.io/serviceaccount}
ns=capi-clusters

# Any failure stops here, before anything is removed. The token goes through stdin, not arguments.
k8s() { # method path [curl arguments]
  local method=$1 path=$2; shift 2
  printf 'header = "Authorization: Bearer %s"\n' "$(cat "$sa/token")" |
    curl -sSf --retry 3 --retry-max-time 60 --max-time 20 -K - --cacert "$sa/ca.crt" -X "$method" "$K8S$path" "$@"
}

# Only the secrets' metadata, so their keys aren't even sent here. The secrets come first: one made
# after this isn't looked at. An empty list of this kind can have "items": null.
secrets=$(k8s GET "/api/v1/namespaces/$ns/secrets?labelSelector=capi.example.com%2Fapi-tls" \
  -H 'Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1' |
  jq -er 'if .kind == "PartialObjectMetadataList" and has("items") then . else error("no list of metadata") end
    | [(.items // [])[] | .metadata | (.labels["capi.example.com/api-tls"] // "") as $c
       | select(($c | test("^[a-z0-9-]+$")) and .name == $c + "-api-tls") | $c] | join("\n")')

items() { # API path, jq filter on each item
  k8s GET "$1" | jq -er "if (.items | type) == \"array\" then . else error(\"no items\") end | [.items[] | $2] | join(\"\\n\")"
}
# Names are stripped as resourceset.yaml does it.
wanted=$(items "/apis/fluxcd.controlplane.io/v1/namespaces/$ns/resourcesetinputproviders" \
  '.spec.defaultValues.name // empty | tostring | gsub("[^a-z0-9-]"; "")')
# Also those still being deleted: their control plane still uses the certificate.
existing=$(items "/apis/cluster.x-k8s.io/v1beta2/namespaces/$ns/clusters" .metadata.name)

while read -r cluster; do
  [ -n "$cluster" ] || continue
  grep -qxF -- "$cluster" <<<"$wanted"$'\n'"$existing" && continue
  echo "removing the secret $cluster-api-tls, of the deleted cluster $cluster"
  [ -z "${DRY_RUN:-}" ] || continue
  k8s DELETE "/api/v1/namespaces/$ns/secrets/$cluster-api-tls" -o /dev/null
done <<<"$secrets"
