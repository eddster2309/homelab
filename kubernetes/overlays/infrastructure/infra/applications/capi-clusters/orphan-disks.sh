#!/usr/bin/env bash
# Lists volumes of virtual clusters (capi-clusters) on Proxmox that no cluster uses, for
# example after deleting a volume with the reclaim policy Retain. It only lists them;
# remove one with: pvesm free <storage>:<disk>
#
# A cluster's storage is capi-<slot>-<name>. capi-storage on hydrogen removes that with all
# volumes 2 hours after the cluster is gone, so "its cluster is gone" can show for that long.
# Longer means it failed (journalctl -u capi-storage there), or that several clusters
# disappeared at once: then they are kept until released (alert CapiStorageHeld).
set -euo pipefail
pve=${PVE:-root@REDACTED_IP}
ns=capi-clusters
ca=${CA:-/etc/ssl/certs/ca-certificates.crt} # must trust the IPA CA

disks=$(ssh -o BatchMode=yes "$pve" 'for s in $(pvesm status --content images | grep -oE "^capi-[0-9]+-\S+"); do pvesm list $s; done' |
  awk '/:vm-/ {print $1, $4}')
[ -n "$disks" ] || { echo "No volumes at all."; exit 0; }

# Slot and name of every cluster, also those still being deleted.
clusters=$(kubectl -n "$ns" get cluster -o json |
  jq -r '.items[] | [.metadata.labels["capi.example.com/slot"], .metadata.name] | @tsv')

declare -A volumes
while IFS=$'\t' read -r slot name; do
  [ -n "$slot" ] || continue
  kubeconfig=$(kubectl -n "$ns" get secret "$name-kubeconfig" -o jsonpath='{.data.value}' | base64 -d)
  # Stops the script if the cluster can't be asked, rather than calling its disks orphans.
  # By its name, through Traefik: its own address only accepts the cluster's workers.
  # The = shows that the cluster exists, even without volumes.
  volumes[capi-$slot-$name]="=$(kubectl --kubeconfig <(printf %s "$kubeconfig") --request-timeout=10s \
    --server="https://api.$name.example.com" --certificate-authority="$ca" \
    get pv -o jsonpath='{.items[*].spec.csi.volumeHandle}')"
done <<<"$clusters"

while read -r disk size; do
  storage=${disk%%:*}
  if [ -z "${volumes[$storage]:-}" ]; then
    why="its cluster is gone"
  elif [[ "${volumes[$storage]}" != *"$storage/${disk#*:}"* ]]; then
    why="not a volume of the cluster"
  else
    continue
  fi
  printf '%s\t%s GiB\t%s\n' "$disk" "$((size / 1024 ** 3))" "$why"
done <<<"$disks"
