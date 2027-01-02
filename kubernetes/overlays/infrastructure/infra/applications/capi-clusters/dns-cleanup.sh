#!/usr/bin/env bash
# Removes DNS records of virtual clusters that no longer exist. See dns-cleanup.yaml.
# With DRY_RUN=1 it only prints them.
set -euo pipefail
server=ipa01.internal
zone=example.com
sa=/var/run/secrets/kubernetes.io/serviceaccount

# Any failure stops here, before anything is removed. The API server answers 429 when it is
# busy, so those are tried again. -f keeps the body of a failed try out of the output.
names() {
  curl -sSf --retry 3 --retry-max-time 60 --max-time 20 --cacert "$sa/ca.crt" -H "Authorization: Bearer $(cat "$sa/token")" \
    "https://kubernetes.default.svc/apis/$1/namespaces/capi-clusters/$2" | jq -er "$3"
}
# Names are stripped as resourceset.yaml does it, as that is what the owner marks hold.
wanted=$(names fluxcd.controlplane.io/v1 resourcesetinputproviders \
  '[.items[].spec.defaultValues.name // empty | tostring | gsub("[^a-z0-9-]"; "")] | join("\n")')
# Also those still being deleted: their external-dns may still be running.
existing=$(names cluster.x-k8s.io/v1beta2 clusters '[.items[].metadata.name] | join("\n")')

key() { printf 'key "acme-update" {\n  algorithm hmac-sha512;\n  secret "%s";\n};\n' "$TSIG_SECRET"; }
records=$(dig @"$server" "$zone" AXFR -k <(key) +noall +answer +onesoa)
grep -qw SOA <<<"$records" || { echo "The zone transfer failed: $records" >&2; exit 1; }

updates=
while read -r record owner; do
  [ -n "$record" ] || continue
  cluster=${owner#capi-}
  grep -qxF -- "$cluster" <<<"$wanted"$'\n'"$existing" && continue
  # Its own names only, whatever the mark says.
  [[ $record == *".$cluster.k8s.$zone." ]] || continue
  # The mark on app.x is a TXT record at a-app.x (aaaa-, cname-).
  type=${record%%-*}
  echo "removing ${record#*-} ($type), of the deleted cluster $cluster"
  updates+="update delete ${record#*-} ${type^^}"$'\n'"update delete $record TXT"$'\n'
done < <(sed -nE 's/^((a|aaaa|cname)-[^ \t]+)[ \t].*[ \t]TXT[ \t].*external-dns\/owner=(capi-[a-z0-9-]+).*/\1 \3/p' <<<"$records")

[ -n "$updates" ] || { echo "Nothing to remove."; exit 0; }
[ -z "${DRY_RUN:-}" ] || exit 0
printf 'server %s\nzone %s\n%ssend\n' "$server" "$zone" "$updates" | nsupdate -k <(key)
