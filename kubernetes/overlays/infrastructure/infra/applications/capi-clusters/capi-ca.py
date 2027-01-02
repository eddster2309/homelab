#!/usr/bin/env python3
"""capi-ca: gives each virtual cluster its own CA in Vault, under the Kubernetes CA, and a login for it.

Vault makes the CA's key and keeps it. See garage: vault/terraform/configure/capi_ca.tf.

  capi-pki/<name>   the CA, and the role "cluster", which signs *.<name>.example.com
  auth/capi/<name>  the login of the cluster's cert-manager. Its key, which the cluster signs its service accounts'
                    tokens with, is only loaded after the CA is made: cert-manager keeps trying to log in, but waits
                    an hour after a refused certificate

When a cluster is gone, with neither a provider nor a Cluster left, both are removed at the next look, 10 seconds later
at most. That needs no delay or hold: if it was wrong, the next look makes a new CA, and the certificates of the old one
stay valid.

What is done is kept in memory, so Vault isn't asked every 10 seconds. At the start and once an hour it checks
everything.

An error with one cluster doesn't stop the others. That cluster is tried again after longer and longer, up to 5 minutes.

`capi-ca.py once` checks everything one time, for testing.
"""

import base64
import calendar
import json
import os
import re
import signal
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

NAMESPACE = "capi-clusters"
PROVIDERS = (f"/apis/fluxcd.controlplane.io/v1/namespaces/{NAMESPACE}/resourcesetinputproviders"
             "?labelSelector=capi.example.com%2Fcluster%3Dtrue")
CLUSTERS = f"/apis/cluster.x-k8s.io/v1beta2/namespaces/{NAMESPACE}/clusters"
SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
VAULT_CA = "/etc/ipa/ca-certificates.crt"
# The same rule as in resourceset.yaml: slot-1 to slot-63.
SLOT = re.compile(r"slot-([1-9]|[1-5][0-9]|6[0-3])")
RENEW = 120 * 86400  # certificates last 90 days, and can't outlive the CA
FULL_EVERY = 3600
POLL = 10
MAX_BACKOFF = 300
STALE = 300  # /healthz fails when no pass has finished for this long
PORT = 9100
# What Vault answers, with status 500, for the default issuer of a mount that has none.
NO_ISSUER = "no default issuer currently configured"
# In errors, what isn't one cluster's: the whole round, and finding out which clusters are gone.
ROUND, GONE = "*", "*gone"


def log(message):
    print(message, flush=True)


def describe(error):
    return f"{type(error).__name__}: {error}" + (f" ({error.url})" if getattr(error, "url", None) else "")


# ── Certificates ─────────────────────────────────────────────────────────────

def der_elements(data):
    """(tag, content) of each element in a run of DER."""
    while data:
        length, start = data[1], 2
        if length & 0x80:
            start += length & 0x7f
            length = int.from_bytes(data[2:start], "big")
        if len(data) < start + length:
            raise ValueError("certificate is cut short")
        yield data[0], data[start:start + length]
        data = data[start + length:]


def not_after(pem):
    """When a certificate ends, in seconds since 1970. Read here, as the ssl module only does this for a peer's."""
    _, certificate = next(der_elements(ssl.PEM_cert_to_DER_cert(pem.strip())))
    _, signed = next(der_elements(certificate))
    # After the optional version: serial, signature algorithm, issuer, validity.
    fields = [content for tag, content in der_elements(signed) if tag != 0xa0]
    tag, value = list(der_elements(fields[3]))[1]
    form = {0x17: "%y%m%d%H%M%SZ", 0x18: "%Y%m%d%H%M%SZ"}[tag]
    return calendar.timegm(time.strptime(value.decode("ascii"), form))


# ── Kubernetes and Vault ─────────────────────────────────────────────────────

def request(url, context, method="GET", headers=None, body=None, timeout=20):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout, context=context) as response:
        text = response.read()
    return json.loads(text) if text else {}


class Kubernetes:
    def __init__(self, url, directory=SERVICE_ACCOUNT, sleep=time.sleep):
        self.url, self.directory, self.sleep = url, Path(directory), sleep

    def get(self, path):
        for attempt in range(4):
            # Both read each time: they are replaced while the pod runs.
            context = ssl.create_default_context(cafile=str(self.directory / "ca.crt"))
            token = (self.directory / "token").read_text().strip()
            try:
                return request(self.url + path, context, headers={"Authorization": f"Bearer {token}"})
            except urllib.error.HTTPError as error:
                # The API server answers 429 when it is busy.
                if error.code != 429 or attempt == 3:
                    raise
                self.sleep(2 ** attempt)

    def providers(self):
        return self.get(PROVIDERS)["items"]

    def clusters(self):
        return self.get(CLUSTERS)["items"]

    def public_key(self, name):
        """The key that the cluster signs its service accounts' tokens with, or None while it isn't there."""
        try:
            secret = self.get(f"/api/v1/namespaces/{NAMESPACE}/secrets/{name}-sa-certificate")
        except urllib.error.HTTPError as error:
            # 403 too: the Role that allows it is rendered with the cluster.
            if error.code in (403, 404):
                return None
            raise
        key = (secret.get("data") or {}).get("sa.pub")
        return base64.b64decode(key).decode() if key else None


class VaultError(Exception):
    def __init__(self, method, path, status, reason):
        super().__init__(f"{method} {path}: {status} {reason}")
        self.status, self.reason = status, reason


class Vault:
    """Logs in with this pod's service account, for one round at a time."""

    def __init__(self, url, token_file=f"{SERVICE_ACCOUNT}/token", ca_file=VAULT_CA):
        self.url, self.token_file, self.ca_file, self.token = url, Path(token_file), ca_file, None

    def call(self, method, path, body=None):
        context = ssl.create_default_context(cafile=self.ca_file)
        headers = {"X-Vault-Token": self.token} if self.token else {}
        try:
            return request(f"{self.url}/v1/{path}", context, method, headers, body, timeout=30)
        except urllib.error.HTTPError as error:
            try:
                reason = "; ".join(json.loads(error.read())["errors"])
            except (OSError, ValueError, KeyError, TypeError):
                reason = error.reason
            raise VaultError(method, path, error.code, " ".join(str(reason).split())[:300]) from None

    def login(self):
        self.token = None
        answer = self.call("POST", "auth/kubernetes/login",
                           {"role": "capi-ca", "jwt": self.token_file.read_text().strip()})
        self.token = answer["auth"]["client_token"]

    def logout(self):
        if not self.token:
            return
        try:
            self.call("POST", "auth/token/revoke-self")
        except (OSError, VaultError):
            pass  # it expires in minutes
        self.token = None


# ── One cluster ──────────────────────────────────────────────────────────────

def accessor(logins, name):
    return (logins.get(f"capi/{name}/") or {}).get("accessor", "")


def ca_expires(vault, name):
    """0 without a CA. Any other error is raised: it must not lead to a new one."""
    try:
        answer = vault.call("GET", f"capi-pki/{name}/issuer/default")
    except VaultError as error:
        if error.status == 404 or NO_ISSUER in error.reason:
            return 0
        raise
    return not_after(answer["data"]["certificate"])


def make_ca(vault, name):
    """A new key and certificate, which become the default."""
    common_name = f"{name} cluster CA"
    csr = vault.call("POST", f"capi-pki/{name}/issuers/generate/intermediate/internal",
                     {"common_name": common_name, "key_type": "ec", "key_bits": 256})["data"]
    signed = vault.call("POST", "k8s-pki/root/sign-intermediate", {
        "csr": csr["csr"], "common_name": common_name, "ttl": "8760h", "max_path_length": 0,
        "permitted_dns_domains": [f"{name}.example.com"], "excluded_ip_ranges": ["REDACTED_IP/0", "::/0"]})["data"]
    imported = vault.call("POST", f"capi-pki/{name}/issuers/import/bundle",
                          {"pem_bundle": "\n".join([signed["certificate"], *signed["ca_chain"]])})["data"]
    issuers = [issuer for issuer, key in imported["mapping"].items() if key == csr["key_id"]]
    if not issuers:
        raise RuntimeError("the imported certificate has no issuer with the new key")
    vault.call("POST", f"capi-pki/{name}/config/issuers", {"default": issuers[0]})
    log(f"{name}: new CA")


def set_up(vault, name, mounts, logins, now):
    """Make the login and the CA, or bring them up to date. Returns when the CA ends."""
    if not accessor(logins, name):
        vault.call("POST", f"sys/auth/capi/{name}", {"type": "jwt"})
        logins = vault.call("GET", "sys/auth")["data"]
    mount_accessor = accessor(logins, name)
    if not mount_accessor:
        raise RuntimeError("its login has no accessor")
    # The audience is from the name of the ClusterIssuer cluster-ca (tenant/).
    vault.call("POST", f"auth/capi/{name}/role/{name}", {
        "role_type": "jwt", "bound_audiences": ["vault://cluster-ca"], "user_claim": "sub",
        "bound_subject": "system:serviceaccount:cert-manager:vault-login",
        "token_policies": "capi-cluster", "token_no_default_policy": True, "token_ttl": 600, "token_max_ttl": 600})

    if f"capi-pki/{name}/" not in mounts:
        vault.call("POST", f"sys/mounts/capi-pki/{name}", {"type": "pki", "config": {"max_lease_ttl": "8760h"}})
    # All clusters' logins have the same policy, so the domain must come from the login: Vault fills
    # in the name of the role that was used at this cluster's own. The others' have none there.
    # cert-manager leaves out the common name. No addresses: the CA excludes them as well.
    domain = f"{{{{identity.entity.aliases.{mount_accessor}.metadata.role}}}}.example.com"
    vault.call("POST", f"capi-pki/{name}/roles/cluster", {
        "allowed_domains": [domain], "allowed_domains_template": True,
        "allow_subdomains": True, "allow_bare_domains": False, "allow_localhost": False,
        "allow_wildcard_certificates": True, "allow_ip_sans": False, "require_cn": False,
        "server_flag": True, "client_flag": False, "key_type": "any", "ttl": "2160h", "max_ttl": "2160h"})
    # Vault keeps certificates, so that they can be revoked, until a month after they expire.
    vault.call("POST", f"capi-pki/{name}/config/auto-tidy", {
        "enabled": True, "tidy_cert_store": True, "tidy_revoked_certs": True,
        "interval_duration": "24h", "safety_buffer": "720h"})

    expires = ca_expires(vault, name)
    if expires < now + RENEW:
        make_ca(vault, name)
        expires = ca_expires(vault, name)
    return expires


def remove(vault, name):
    vault.call("DELETE", f"sys/auth/capi/{name}")
    vault.call("DELETE", f"sys/mounts/capi-pki/{name}")
    log(f"{name}: removed its CA and login")


# ── Passes ───────────────────────────────────────────────────────────────────

def cluster_name(provider):
    """As resourceset.yaml makes it: only a-z, 0-9 and dashes."""
    values = provider.get("spec", {}).get("defaultValues") or {}
    return re.sub(r"[^a-z0-9-]", "", str(values.get("name", "")))


def wanted(providers):
    """The names of the clusters to have a CA and a login."""
    names = {cluster_name(item) for item in providers
             if not item["metadata"].get("deletionTimestamp") and SLOT.fullmatch(item["metadata"]["name"])}
    return sorted(names - {""})


class Reconciler:
    def __init__(self, kubernetes, vault, clock=time.time):
        self.kubernetes, self.vault, self.clock = kubernetes, vault, clock
        self.done = {}  # name: {"expires": when its CA ends, "key": the key that its login has}
        self.errors = {}  # name or ROUND: (message, tries, when to try again)
        self.known = set()  # the clusters that have something in Vault
        self.last_full = self.last_success = 0

    @property
    def failing(self):
        return len(set(self.errors) - {ROUND})

    def _fail(self, who, error):
        message = describe(error)
        old, tries, _ = self.errors.get(who, (None, 0, 0))
        if message != old:
            log(f"error: {message}" if who in (ROUND, GONE) else f"error: {who}: {message}")
        self.errors[who] = (message, tries + 1, self.clock() + min(POLL * 2 ** min(tries, 10), MAX_BACKOFF))
        self.done.pop(who, None)  # so it is done again

    def _waiting(self, who):
        return who in self.errors and self.clock() < self.errors[who][2]

    def step(self, full=False):
        """Read the clusters, and ask Vault only if there is something to do or it is time to check everything."""
        if not full and self._waiting(ROUND):
            return
        full = full or self.clock() - self.last_full >= FULL_EVERY
        try:
            providers = self.kubernetes.providers()
            names = wanted(providers)
            for who in set(self.errors) - set(names) - self.known - {ROUND, GONE}:
                del self.errors[who]
            todo = self._todo(names, full)
            if full or todo or self._gone(providers):
                self.vault.login()
                try:
                    self._round(providers, names, todo, full)
                finally:
                    self.vault.logout()
        except Exception as error:
            self._fail(ROUND, error)
            return
        self.errors.pop(ROUND, None)
        if not self.errors:
            self.last_success = self.clock()

    def _todo(self, names, full):
        """(name, whether to check its CA, the key to load or None) of the clusters with something to do."""
        todo = []
        for name in names:
            if self._waiting(name):
                continue
            try:
                # Read each time: a cluster that is made again under the same name has a new one.
                key = self.kubernetes.public_key(name)
            except Exception as error:
                self._fail(name, error)
                continue
            done = self.done.get(name)
            check = full or not done or done["expires"] < self.clock() + RENEW
            # Kamaji makes the key with the control plane, so a little later than the cluster.
            load = key if key and (check or done["key"] != key) else None
            if check or load:
                todo.append((name, check, load))
            else:
                self.errors.pop(name, None)
        return todo

    def _round(self, providers, names, todo, full):
        mounts = self.vault.call("GET", "sys/mounts")["data"]
        logins = self.vault.call("GET", "sys/auth")["data"]
        self.known = {path[len(prefix):].rstrip("/")
                      for prefix, paths in (("capi-pki/", mounts), ("capi/", logins))
                      for path in paths if path.startswith(prefix)}
        for name, check, key in todo:
            try:
                if check:
                    self.known.add(name)  # also if it fails halfway
                    expires = set_up(self.vault, name, mounts, logins, self.clock())
                    self.done[name] = {"expires": expires, "key": None}
                if key:
                    self.vault.call("POST", f"auth/capi/{name}/config", {"jwt_validation_pubkeys": [key]})
                    self.done[name]["key"] = key
                    if not full:
                        log(f"{name}: can log in to Vault")
                self.errors.pop(name, None)
            except Exception as error:  # one cluster must not hold up the others
                self._fail(name, error)
        for name in self._gone(providers):
            try:
                remove(self.vault, name)
                self.known.discard(name)
                self.done.pop(name, None)
                self.errors.pop(name, None)
            except Exception as error:
                self._fail(name, error)
        if full:
            self.last_full = self.clock()

    def _gone(self, providers):
        """The clusters to remove from Vault now."""
        # A provider or Cluster that is still being deleted keeps what it has.
        gone = self.known - {cluster_name(item) for item in providers}
        if not gone:
            self.errors.pop(GONE, None)
            return []
        if self._waiting(GONE):
            return []
        try:
            gone -= {item["metadata"]["name"] for item in self.kubernetes.clusters()}
        except Exception as error:
            self._fail(GONE, error)
            return []
        self.errors.pop(GONE, None)
        return sorted(name for name in gone if not self._waiting(name))


# ── Metrics and health ───────────────────────────────────────────────────────

def render_metrics(reconciler):
    return "\n".join([
        "# HELP capi_ca_last_success_timestamp_seconds When a pass last went through without an error.",
        "# TYPE capi_ca_last_success_timestamp_seconds gauge",
        f"capi_ca_last_success_timestamp_seconds {reconciler.last_success:.0f}",
        "# HELP capi_ca_failing Clusters that the last pass could not finish.",
        "# TYPE capi_ca_failing gauge",
        f"capi_ca_failing {reconciler.failing}"]) + "\n"


def serve(reconciler, finished, port=PORT, clock=time.monotonic):
    """/metrics and /healthz in a thread. finished[0] is when the last pass ended."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/metrics":
                status, text = 200, render_metrics(reconciler)
            elif self.path == "/healthz":
                ok = clock() - finished[0] < STALE
                status, text = (200, "ok\n") if ok else (503, "no pass has finished lately\n")
            else:
                status, text = 404, "not found\n"
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(text.encode())))
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *arguments):
            pass

    server = ThreadingHTTPServer(("REDACTED_IP", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main(arguments):
    if arguments not in ([], ["once"]):
        log("usage: capi-ca.py [once]")
        return 2
    reconciler = Reconciler(Kubernetes(os.environ.get("K8S", "https://kubernetes.default.svc")),
                            Vault(os.environ["VAULT_ADDR"]))
    if arguments:
        reconciler.step(full=True)
        return 1 if reconciler.errors else 0
    # As the first process in the container it would ignore SIGTERM.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    finished = [time.monotonic()]
    serve(reconciler, finished)
    while True:
        reconciler.step()
        finished[0] = time.monotonic()
        time.sleep(POLL)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
