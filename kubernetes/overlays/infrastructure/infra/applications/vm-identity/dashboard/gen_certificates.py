#!/usr/bin/env python3
"""Generates the Grafana dashboard "Certificates": the client certificates of servers and VMs, and what issues them.

  python3 gen_certificates.py && gcx resources push -p certificates.json

Thresholds are those of ../../monitoring/alerts/{host-certs,vm-identity}.yaml: change them there too. Metric sources:
  host_cert_*            each server (garage: vault/ansible/roles/host_cert). Some report twice, hence `max by (name)`
  vm_identity_*          the signer, vm_dns_* vm-dns (GitLab homelab/vm-identity)
  kube_cronjob_*         kube-state-metrics, for host-cert-prune
  traefik_*              requests to log.internal
  vmalert_*, ALERTS      the alerts
"""
import json
import os

VM = {"type": "prometheus", "uid": "P4169E866C3094E38"}
LOKI = {"type": "loki", "uid": "P8E80F9AEF21F6940"}

DAY = 86400
SERVER_WARN = 0.333  # of its lifetime left: HostCertExpiringSoon
FORWARDER_WARN = 10  # days left: VmIdentityForwarderCertExpiring
VM_LIFE, VM_WARN = 30, 22  # days, and days since it was issued: VmCertificateNotRenewed, which is earlier with short SSH certificates
REFUSED = "uuid_mismatch|certificate_refused|host_uuid_mismatch|host_refused|host_revoked|name_refused|duplicate_name|no_uuid|unknown_vm|bad_request|rate_limited|confirm_refused|ssh_proof_missing|ssh_proof_refused"
# Fixed, so that a reason keeps its colour, and none is green. The others are rare.
REASONS = {"uuid_mismatch": "orange", "host_uuid_mismatch": "dark-orange", "duplicate_name": "purple",
           "name_refused": "light-purple", "host_refused": "yellow", "host_revoked": "dark-yellow",
           "certificate_refused": "blue", "confirm_refused": "light-blue", "unavailable": "red"}

def reported(metric):
    """The value by server now, or the last one of a server that has gone quiet. Over 7 days alone, a series that ended,
    of a replaced node-exporter pod for example, would win with an older certificate that is valid for longer."""
    return f"(max by (name) (last_over_time({metric}[15m])) or max by (name) (last_over_time({metric}[7d])))"


SERVERS = reported("host_cert_not_after_seconds")
# Servers that don't report host_cert_not_before_seconds yet have a certificate for a year.
SERVERS_ISSUED = f"({reported('host_cert_not_before_seconds')} or ({SERVERS} - 365 * {DAY}))"
SERVERS_LEFT = f"(({SERVERS} - time()) / ({SERVERS} - {SERVERS_ISSUED}))"  # 1: just issued, 0: expired
# By short name, as VMs are named in Proxmox.
SERVERS_SHORT = f'max by (name) (label_replace({SERVERS}, "name", "$1", "name", "([^.]+)[.].*"))'
RUNNING = "max by (name, vmid, uuid) (vm_dns_vm_running)"
ISSUED = 'max by (uuid) (last_over_time(vm_identity_last_issued_timestamp_seconds{uuid!=""}[31d]))'
LOG_CORE = 'exported_service=~"monitoring-log-core-.*"'
PRUNE = 'namespace="vm-identity",cronjob="host-cert-prune"'
GROUPS = 'group=~"host-certs|vm-identity"'

panels = []
_y = 0


def row(title):
    global _y
    panels.append({"type": "row", "title": title, "collapsed": False, "id": len(panels) + 1, "panels": [],
                   "gridPos": {"x": 0, "y": _y, "w": 24, "h": 1}})
    _y += 1


def advance(h):
    global _y
    _y += h


def prom(expr, legend="", instant=False, fmt="time_series"):
    return {"datasource": VM, "expr": expr, "legendFormat": legend or "__auto", "range": not instant,
            "instant": instant, "format": fmt}


def table_query(expr):
    return prom(expr, instant=True, fmt="table")


def panel(title, kind, x, w, h, targets, desc, options=None, defaults=None, overrides=None, ds=VM, **extra):
    for i, t in enumerate(targets):
        t["refId"] = chr(ord("A") + i)
    panels.append({"id": len(panels) + 1, "title": title, "type": kind, "description": desc, "datasource": ds,
                   "gridPos": {"x": x, "y": _y, "w": w, "h": h}, "targets": targets, "options": options or {},
                   "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []}, **extra})


def thresholds(base, *steps):
    return {"mode": "absolute",
            "steps": [{"color": base, "value": None}] + [{"color": c, "value": v} for v, c in steps]}


def stat(title, x, w, expr, unit, desc, th, decimals=0, mappings=None):
    defaults = {"unit": unit, "decimals": decimals, "thresholds": th, "color": {"mode": "thresholds"}}
    if mappings:
        defaults["mappings"] = mappings
    panel(title, "stat", x, w, 4, [prom(expr, instant=True)], desc,
          {"colorMode": "background", "graphMode": "none", "justifyMode": "center", "textMode": "value",
           "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}, defaults)


def ts(title, x, w, h, targets, unit, desc, bars=False, colors=None, interval=None, none=None):
    custom = {"drawStyle": "bars" if bars else "line", "fillOpacity": 70 if bars else 0, "lineWidth": 0 if bars else 2,
              "showPoints": "never", "spanNulls": False, "stacking": {"mode": "normal" if bars else "none", "group": "A"}}
    defaults = {"unit": unit, "min": 0, "custom": custom, "color": {"mode": "palette-classic"}}
    if bars:
        defaults["decimals"] = 0
    if none:
        defaults["noValue"] = none
    panel(title, "timeseries", x, w, h, targets, desc,
          {"legend": {"displayMode": "list", "placement": "bottom", "calcs": []},
           "tooltip": {"mode": "multi", "sort": "desc"}},
          defaults, [by_name(n, color={"mode": "fixed", "fixedColor": c}) for n, c in (colors or {}).items()],
          **({"interval": interval} if interval else {}))


def by_name(name, **properties):
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": k.replace("__", "."), "value": v} for k, v in properties.items()]}


def mapping(**values):
    """value -> (text, colour), with the values as _0, _1..."""
    return [{"type": "value", "options": {k[1:]: {"text": t, "color": c, "index": i}
                                          for i, (k, (t, c)) in enumerate(values.items())}}]


def table(title, x, w, h, targets, desc, key, columns, overrides, sort, desc_order=False, none=None, transform=None):
    """columns: field -> title, in order. Everything else is hidden."""
    panel(title, "table", x, w, h, targets, desc,
          {"cellHeight": "sm", "showHeader": True, "sortBy": [{"displayName": sort, "desc": desc_order}]},
          {"custom": {"align": "left", "filterable": False}, **({"noValue": none} if none else {})}, overrides,
          transformations=(transform or []) + [
              {"id": "joinByField", "options": {"byField": key, "mode": "outer"}},
              {"id": "filterFieldsByName", "options": {"include": {"names": list(columns)}}},
              {"id": "organize", "options": {"indexByName": {c: i for i, c in enumerate(columns)},
                                             "renameByName": columns}}])


# ── Is anything wrong ─────────────────────────────────────────────────────────
row("Is anything wrong?")
stat("Alerts firing", 0, 4, f"sum(vmalert_alerts_firing{{{GROUPS}}})", "none",
     "Alerts about certificates that fire now. The last row lists them.", thresholds("green", (1, "red")))
stat("Least lifetime left on a server", 4, 4, f"min({SERVERS_LEFT})", "percentunit",
     "Of all servers' certificates, the least that is left of its lifetime. Most renew by themselves at 50%. "
     "Under a third means that this fails.",
     thresholds("red", (0, "orange"), (SERVER_WARN, "green")))
stat("Servers gone quiet", 8, 4,
     f"count({SERVERS}) - count(max by (name) (host_cert_not_after_seconds))", "none",
     "Servers that reported their certificate in the past week, but not now. A server whose certificate has expired "
     "can't push metrics any more.", thresholds("green", (1, "orange")))
stat("VMs without a certificate", 12, 4,
     f"count({RUNNING} unless on (uuid) {ISSUED} unless on (name) {SERVERS_SHORT}) or vector(0)", "none",
     "Running VMs that have neither a VM certificate nor a server's. They send no logs or metrics. "
     "A new VM may show for a minute.", thresholds("green", (1, "orange")))
stat("Requests refused, past 24 h", 16, 4,
     f'sum(increase(vm_identity_requests_total{{result=~"{REFUSED}"}}[24h]))', "none",
     "Requests for a certificate that the signer refused because of who asked or what it sent. Not expected, except "
     "while testing. The log below says why.", thresholds("green", (1, "orange")))
stat("Failed requests, past 24 h", 20, 4, 'sum(increase(vm_identity_requests_total{result="unavailable"}[24h]))', "none",
     "Requests that failed because Vault or Proxmox didn't answer. VMs try again by themselves; more than 6 in an hour "
     "is an alert.", thresholds("green", (1, "orange"), (7, "red")))
advance(4)

# ── Servers ───────────────────────────────────────────────────────────────────
row("Servers: certificates from Vault's host-pki, for 30 days")
SERVER_TH = thresholds("red", (0, "orange"), (SERVER_WARN, "green"))
table("Certificate in use on each server", 0, 15, 20, [
    table_query(f"({SERVERS} - time()) / {DAY}"),
    table_query(f"{SERVERS} * 1000"),
    table_query(f"{SERVERS_ISSUED} * 1000"),
    table_query("time() - max by (name) (tlast_over_time(host_cert_not_after_seconds[7d]))"),
    table_query(SERVERS_LEFT),
    table_query(reported("host_tpm_key_usable")),
    table_query("max by (name, firmware) (host_tpm_info)"),
], "What each server says it has installed. A server stays listed for a week after its last report. The bar shows how "
   "much of the lifetime is left: most renew at half. TPM: whether a machine that gets its certificate with a key in its "
   "TPM can still use that. Nuvoton's firmware before REDACTED_IP can leak such keys (CVE-2020-25082).", "name",
    {"name": "Server", "Value #E": "Lifetime left", "Value #A": "Days left", "Value #C": "Issued", "Value #B": "Expires", "Value #D": "Last report",
     "Value #F": "TPM", "firmware": "TPM firmware"},
    [by_name("Lifetime left", unit="percentunit", decimals=0, max=1, min=0, thresholds=SERVER_TH,
             color={"mode": "thresholds"},
             custom__cellOptions={"type": "gauge", "mode": "basic", "valueDisplayMode": "text"}),
     by_name("Days left", unit="none", decimals=0, custom__width=90),
     by_name("Issued", unit="dateTimeFromNow", custom__width=130),
     by_name("Expires", unit="time:D MMM YYYY", custom__width=120),
     by_name("Last report", unit="s", decimals=0, custom__width=110, thresholds=thresholds("text", (900, "orange")),
             custom__cellOptions={"type": "color-text"}),
     by_name("TPM", custom__width=70, custom__cellOptions={"type": "color-text"},
             mappings=mapping(_0=("Broken", "red"), _1=("OK", "text"))),
     by_name("TPM firmware", custom__width=110),
     by_name("Server", custom__width=270)], "Lifetime left")
ts("Server certificates renewed through hydrogen", 15, 9, 8, [
    prom('sum(increase(vm_identity_requests_total{result="host_issued"}[$__interval]))', "renewed"),
    prom('sum(increase(vm_identity_requests_total{result=~"host_refused|host_revoked|host_uuid_mismatch"}[$__interval]))',
         "refused")], "none",
    "Renewals of servers that are VMs, which hydrogen vouches for. Those of hydrogen, the NVR and the Kubernetes nodes "
    "go to Vault directly, and those by Ansible aren't counted here.", True, {"renewed": "blue", "refused": "orange"}, "15m")
advance(8)
stat("Old certificates last cleaned up", 15, 5,
     f"time() - max(kube_cronjob_status_last_successful_time{{{PRUNE}}}) or vector(-1)", "s",
     "Since host-cert-prune last succeeded. It runs every hour, and revokes a server's older certificates once the "
     "server uses the newest.", thresholds("green", (2 * 3600, "orange"), (6 * 3600, "red")),
     mappings=[{"type": "value", "options": {"-1": {"text": "Not run yet", "color": "orange", "index": 0}}}])
stat("Failed cleanup jobs", 20, 4,
     'sum(kube_job_failed{namespace="vm-identity",job_name=~"host-cert-prune-.*",condition="true"}) or vector(0)', "none",
     "Failed runs of host-cert-prune in the past two hours. It also fails if a server keeps using an older certificate "
     "for two days: `kubectl -n vm-identity logs -l app=host-cert-prune --tail=-1`.", thresholds("green", (1, "orange")))
advance(4)
ts("Least lifetime left", 15, 9, 8, [prom(f"min({SERVERS_LEFT})", "lifetime left")], "percentunit",
   "The server certificate with the least of its lifetime left. It should jump up at about 50%, and never reach a third.",
   colors={"lifetime left": "blue"})
advance(8)

# ── VMs ───────────────────────────────────────────────────────────────────────
row("VMs: 30-day certificates from Vault's vm-pki")
table("Running VMs", 0, 12, 12, [
    table_query(f"max by (name, vmid) ({RUNNING} * 0) + on (name, vmid) group_left ()"
                f" (max by (name, vmid) ({RUNNING} * 0 + 1 and on (name) {SERVERS_SHORT})"
                f" or max by (name, vmid) ({RUNNING} * 0 + 2 and on (uuid) {ISSUED})"
                f" or max by (name, vmid) ({RUNNING} * 0))"),
    table_query(f"({SERVERS_SHORT} and on (name) {RUNNING}) / {DAY} - time() / {DAY}"
                f" or max by (name) ({VM_LIFE} - (time() - {ISSUED}) / {DAY}"
                f" + on (uuid) group_right () ({RUNNING} * 0))"),
], "Running VMs on hydrogen that should have a certificate. Servers replace theirs with a server certificate. CI's "
   f"runners aren't listed. A VM's own should be renewed with 10 days left, or as soon as its SSH certificate is due; at {VM_LIFE - VM_WARN} an alert fires.",
    "name", {"name": "VM", "vmid": "ID", "Value #A": "Certificate", "Value #B": "Days left"},
    [by_name("ID", custom__width=70),
     by_name("Certificate", custom__width=150, custom__cellOptions={"type": "color-text"},
             mappings=mapping(_0=("None", "orange"), _1=("Server", "text"), _2=("VM, 30 days", "text"))),
     by_name("Days left", unit="none", decimals=0, custom__width=110)], "VM")
table("Latest certificates issued to VMs", 12, 12, 12, [
    table_query("topk(25, max by (name, vmid) (last_over_time(vm_identity_last_issued_timestamp_seconds[31d]))) * 1000"),
], "The last one for each VM in the past 31 days, including CI's runners and VMs that are gone.", "name",
    {"name": "VM", "vmid": "ID", "Value": "Issued"},
    [by_name("ID", custom__width=70), by_name("Issued", unit="dateTimeFromNow", custom__width=150)], "Issued", True)
advance(12)
ts("Certificates issued to VMs", 0, 12, 7, [
    prom('sum(increase(vm_identity_requests_total{result="issued"}[$__interval]))', "issued"),
    prom('sum(increase(vm_identity_requests_total{result="confirmed"}[$__interval]))', "old one revoked")], "none",
    "New VMs and renewals. A VM renews after 20 days, or after 4 with SSH certificates for 7, and then has its old certificate revoked. Servers that renew "
    "through hydrogen do that too, and are counted in the second one.", True,
    {"issued": "blue", "old one revoked": "purple"}, "15m")
ts("Refused and failed requests", 12, 12, 7, [
    prom(f'sum by (result) (increase(vm_identity_requests_total{{result=~"{REFUSED}|unavailable"}}[$__interval])) > 0',
         "{{result}}")], "none",
    "By reason. Empty is healthy.", True, REASONS, "15m", "None in this time range")
advance(7)
panel("Why requests were refused", "logs", 0, 24, 6, [
    {"datasource": LOKI, "expr": '{namespace="vm-identity", container="signer"} |~ "^(WARNING|ERROR)"', "queryType": "range",
     "maxLines": 200}],
    "The signer's warnings and errors, with the VM ID. Empty is healthy.",
    {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True, "showLabels": False,
     "dedupStrategy": "none"}, ds=LOKI)
advance(6)

# ── Services ──────────────────────────────────────────────────────────────────
row("The services behind it")
stat("Signer pods up", 0, 4, 'sum(up{job="vm-identity/vm-identity"}) or vector(0)', "none",
     "Of 2. Without any, VMs get no new certificates; existing ones keep working.",
     thresholds("red", (1, "orange"), (2, "green")))
stat("DNS last updated", 4, 4, "time() - max(vm_dns_last_success_timestamp_seconds)", "s",
     "Since vm-dns last went through all guests. Over 15 minutes is an alert.",
     thresholds("green", (300, "orange"), (900, "red")))
stat("VMs' DNS records", 8, 4, "max(vm_dns_records)", "none", "Names in vm.internal that vm-dns keeps.",
     thresholds("blue"))
stat("Forwarder's certificate", 12, 4,
     f"((max(last_over_time(vm_identity_forwarder_cert_not_after_seconds[15m]))"
     f" or max(last_over_time(vm_identity_forwarder_cert_not_after_seconds[7d]))) - time()) / {DAY}", "suffix: days",
     "Time left for the certificate of hydrogen's forwarder, as the signer last saw it. Once it expires, no VM can get or renew a certificate.",
     thresholds("red", (3, "orange"), (FORWARDER_WARN, "green")))
CERT_MANAGER = "certmanager_certificate_expiration_timestamp_seconds"
for title, x, name, what in (("log.core's own certificate", 16, "log-core", "log.internal"),
                             ("Signer's own certificate", 20, "vm-identity", "vm-identity.internal")):
    stat(title, x, 4, f'(max({CERT_MANAGER}{{name="{name}",issuer_name="ipa-acme"}}) - time()) / {DAY}', "suffix: days",
         f"Time left for {what}, which cert-manager gets from IPA and renews with a third of its life left.",
         thresholds("red", (7, "orange"), (21, "green")))
advance(4)
ts("Logs and metrics pushed to log.core, by answer", 0, 12, 8, [
    prom(f"sum by (code) (rate(traefik_service_requests_total{{{LOG_CORE}}}[$__rate_interval]))", "{{code}}")], "reqps",
    "Pushes that came with a valid certificate. 204 means accepted. Traefik ends connections without one before it counts "
    "them, so those don't show here.", colors={"204": "blue", "400": "orange", "422": "purple"})
ts("Problems signing and updating DNS", 12, 12, 8, [
    prom("sum by (step) (increase(vm_identity_signing_failures_total[$__interval])) > 0", "Vault: {{step}}"),
    prom('sum(increase(vm_dns_passes_total{result="failed"}[$__interval])) > 0', "DNS pass failed"),
    prom('sum(increase(vm_identity_dns_wakes_total{result="failed"}[$__interval])) > 0', "signer couldn't reach vm-dns"),
    prom('sum(increase(vm_identity_requests_total{result=~"handshake|forwarder_refused"}[$__interval])) > 0',
         "connection refused")],
    "none", "Failures inside the services. Empty is healthy.", True,
    {"connection refused": "orange", "DNS pass failed": "purple", "signer couldn't reach vm-dns": "blue",
     "Vault: login": "dark-red", "Vault: vm-pki": "red", "Vault: ssh-host": "light-red", "Vault: host-pki": "yellow"}, "15m", "None in this time range")
advance(8)

# ── Alerts ────────────────────────────────────────────────────────────────────
row("Alerts")
table("State now", 0, 9, 13, [
    table_query(f"2 * (sum by (alertname) (vmalert_alerts_firing{{{GROUPS}}}) > bool 0)"
                f" + ((sum by (alertname) (vmalert_alerts_pending{{{GROUPS}}}) > bool 0)"
                f" * (sum by (alertname) (vmalert_alerts_firing{{{GROUPS}}}) == bool 0))")],
    "All alert rules about certificates. Pending: the condition holds, but not for long enough yet.", "alertname",
    {"alertname": "Alert", "Value": "State"},
    [by_name("State", custom__width=100, custom__cellOptions={"type": "color-text"},
             mappings=mapping(_0=("OK", "green"), _1=("Pending", "orange"), _2=("Firing", "red")))], "State", True)
panel("When they fired", "state-timeline", 9, 15, 13, [
    prom(f'max by (alertname) (ALERTS{{alertgroup=~"host-certs|vm-identity",alertstate="firing"}}) * 2'
         f' or max by (alertname) (ALERTS{{alertgroup=~"host-certs|vm-identity",alertstate="pending"}})', "{{alertname}}")],
    "Red: firing. Orange: pending. Only alerts that were either in this time range, so empty is healthy.",
    {"showValue": "never", "mergeValues": True, "rowHeight": 0.6, "legend": {"displayMode": "list", "placement": "bottom",
     "showLegend": False}, "tooltip": {"mode": "single"}},
    {"noValue": "None in this time range", "custom": {"fillOpacity": 80, "lineWidth": 0}, "color": {"mode": "thresholds"},
     "thresholds": thresholds("orange", (2, "red")),
     "mappings": mapping(_1=("Pending", "orange"), _2=("Firing", "red"))})
advance(13)

dash = {
    "apiVersion": "dashboard.grafana.app/v1beta1",
    "kind": "Dashboard",
    "metadata": {"name": "certificates"},
    "spec": {
        "title": "Certificates",
        "description": "Client certificates of servers and VMs, and the services that issue them. Source: homelab-infra, "
                       "kubernetes/overlays/infrastructure/infra/applications/vm-identity/dashboard/gen_certificates.py",
        "tags": ["gcx", "certificates", "vault", "vm-identity"],
        "timezone": "browser", "schemaVersion": 42, "refresh": "1m", "editable": True, "graphTooltip": 1,
        "time": {"from": "now-24h", "to": "now"},
        "links": [{"title": "How it works (wiki)", "type": "link", "icon": "doc", "targetBlank": True,
                   "url": "https://wiki.0b.au/platform/vm-certificates"}],
        "templating": {"list": []},
        "panels": panels,
    },
}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certificates.json")
with open(out, "w") as f:
    json.dump(dash, f, indent=2)
print(out)
