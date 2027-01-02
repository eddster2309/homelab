#!/usr/bin/env bash
# Hand-run: rebuild the last days of flows_k8s_1h (schema/17) from raw flows, after
# labels that arrived late. It runs dns-tail's own code (rebuild-k8s, netflowui
# services/dns-tail) inside the dns-maint pod, so the image there must have that mode.
#
#   1. Labels the raw flows of Traefik requests of 30 minutes or more that are still
#      unlabelled (ALTER TABLE netflow.flows UPDATE k8s_workload, k8s_pod, k8s_via,
#      only where k8s_workload = '').
#   2. Day by day, oldest first, inserts into flows_k8s_1h what raw flows hold beyond
#      what it already has.
#   3. Prints raw against rollup per day and k8s_via.
#
# Nothing is deleted or replaced, so it is safe to run again (also after it failed
# halfway), and beside the running dns-maint: ClickHouse refuses a second top-up while
# one runs, and the script waits its turn. --dry-run changes nothing: it prints how
# many flows step 1 would label and today's comparison.
#
#   rebuild-k8s-rollup.sh [--dry-run] [DAYS]      DAYS defaults to 30, raw flows' TTL
set -euo pipefail

DAYS=30
DRY=()
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=(--dry-run) ;;
    *[!0-9]* | '') echo "usage: $0 [--dry-run] [DAYS]" >&2; exit 2 ;;
    *) DAYS="$a" ;;
  esac
done

kubectl -n netflow exec deploy/dns-maint -- python /app/dns_tail.py rebuild-k8s "$DAYS" "${DRY[@]}"
