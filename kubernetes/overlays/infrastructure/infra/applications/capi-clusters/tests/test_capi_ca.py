import base64
import calendar
import contextlib
import importlib.util
import io
import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("capi_ca", Path(__file__).parent.parent / "capi-ca.py")
capi_ca = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capi_ca)

# Made with openssl req -x509 -newkey ec ... -not_after <time>. The second is past 2049, which DER writes differently.
PEM = """\
-----BEGIN CERTIFICATE-----
MIIBVzCB/qADAgECAhRJNbzVZY/f/ytA9LEtIttYCqYpoTAKBggqhkjOPQQDAjAS
MRAwDgYDVQQDDAd0ZXN0IENBMB4XDTI3MDEwMTAwMDAwMFoXDTI4MDEwMjAzMDQw
NVowEjEQMA4GA1UEAwwHdGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BL+iExIojzFLPTx1NWtrElRYksom1m2/uyTUiRGClTlnf2YtDh32OmK58gKI3Qa/
X9G+aQMgA/c/QKxaeJy6k7yjMjAwMB0GA1UdDgQWBBQFR0rNz0S154tO146oM4cg
zqFByTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIHTa4gpe1HV4
gy186PVWSPHu+ePjjimXys5Oa69OltsKAiEAl5gfzZgqUrRHrD3nQogRBMqGohib
evWjKCaT9Df1+7c=
-----END CERTIFICATE-----
"""
LATE_PEM = """\
-----BEGIN CERTIFICATE-----
MIIBWjCCAQCgAwIBAgIUUIWABiclgf2iv+sawYf/+m6iM/0wCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHdGVzdCBDQTAgFw0yNzAxMDEwMDAwMDBaGA8yMDYxMDIwMzA0
MDUwNlowEjEQMA4GA1UEAwwHdGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABBY86mtjOsT//3OQsILE/tOk22nyKbGypCFrv3i37wiVVaaUEA8nypJbj3pB
rjLTQ4Bu82i0/lQ5hKV3jpNsb9KjMjAwMB0GA1UdDgQWBBRwivAOyuLrSE5KqJl6
Q+oIeIqPKDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDNdRzB
FGteP9+QJlZAs5qVP+QhsjE2LlJLN457qRksqAIgenV7aOgpRD//SptZ674YyR6X
I64tMe52rV6NwCH+/88=
-----END CERTIFICATE-----
"""
PEM_ENDS = calendar.timegm((2028, 1, 2, 3, 4, 5))
NOW = calendar.timegm((2027, 1, 1, 12, 0, 0))
DAY = 86400


def http_error(code):
    return urllib.error.HTTPError("https://kubernetes/x", code, "nope", {}, io.BytesIO(b""))


def provider(slot, name, deleting=False):
    metadata = {"name": f"slot-{slot}"}
    if deleting:
        metadata["deletionTimestamp"] = "2027-01-01T00:00:00Z"
    return {"metadata": metadata, "spec": {"defaultValues": {"name": name}}}


class FakeKubernetes:
    def __init__(self):
        self.items, self.objects, self.keys, self.broken = [], [], {}, {}

    def providers(self):
        if "providers" in self.broken:
            raise self.broken["providers"]
        return self.items

    def clusters(self):
        if "clusters" in self.broken:
            raise self.broken["clusters"]
        return [{"metadata": {"name": name}} for name in self.objects]

    def public_key(self, name):
        return self.keys.get(name)


class FakeVault:
    """Keeps mounts, logins and CAs. Certificates all have PEM's date, so the clock decides about renewal."""

    def __init__(self):
        self.mounts, self.logins, self.issuers, self.calls, self.broken, self.log_ins = {}, {}, set(), [], {}, 0
        self.logged_in = False

    def login(self):
        if "login" in self.broken:
            raise self.broken["login"]
        self.log_ins, self.logged_in = self.log_ins + 1, True

    def logout(self):
        self.logged_in = False

    def call(self, method, path, body=None):
        assert self.logged_in
        self.calls.append((method, path, body))
        for part, error in self.broken.items():
            if part in f"{method} {path}":
                raise error
        words = path.split("/")
        if (method, path) == ("GET", "sys/mounts"):
            return {"data": dict(self.mounts)}
        if (method, path) == ("GET", "sys/auth"):
            return {"data": dict(self.logins)}
        if path.startswith("sys/auth/capi/"):
            if method == "POST":
                self.logins[f"capi/{words[-1]}/"] = {"accessor": f"auth_jwt_{words[-1]}"}
            else:
                self.logins.pop(f"capi/{words[-1]}/", None)
        elif path.startswith("sys/mounts/capi-pki/"):
            if method == "POST":
                self.mounts[f"capi-pki/{words[-1]}/"] = {}
            else:
                self.mounts.pop(f"capi-pki/{words[-1]}/", None)
                self.issuers.discard(words[-1])
        elif path.endswith("/issuer/default"):
            if words[1] not in self.issuers:
                raise capi_ca.VaultError(method, path, 500, f"1 error occurred: * {capi_ca.NO_ISSUER}")
            return {"data": {"certificate": PEM}}
        elif path.endswith("/generate/intermediate/internal"):
            return {"data": {"csr": "CSR", "key_id": "key-1"}}
        elif path == "k8s-pki/root/sign-intermediate":
            return {"data": {"certificate": "CERT", "ca_chain": ["CHAIN"]}}
        elif path.endswith("/issuers/import/bundle"):
            return {"data": {"mapping": {"root": "", "issuer-1": "key-1"}}}
        elif path.endswith("/config/issuers"):
            self.issuers.add(words[1])
        return {}

    def paths(self, method="POST"):
        return [path for m, path, _ in self.calls if m == method]

    def made(self, name):
        return self.paths().count(f"capi-pki/{name}/issuers/generate/intermediate/internal")


class Case(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.k8s, self.vault = FakeKubernetes(), FakeVault()
        self.reconciler = capi_ca.Reconciler(self.k8s, self.vault, clock=lambda: self.now)
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def step(self, later=10):
        self.now += later
        self.vault.calls.clear()
        self.reconciler.step()

    def add(self, *names, key=True):
        for name in names:
            self.k8s.items.append(provider(len(self.k8s.items) + 1, name))
            if key:
                self.k8s.keys[name] = f"KEY {name}\n"


class CertificateTest(unittest.TestCase):
    def test_not_after(self):
        self.assertEqual(capi_ca.not_after(PEM), PEM_ENDS)
        self.assertEqual(capi_ca.not_after(LATE_PEM + "\n"), calendar.timegm((2061, 2, 3, 4, 5, 6)))

    def test_not_a_certificate(self):
        for text in ("", "nonsense", PEM[:200] + "\n-----END CERTIFICATE-----"):
            with self.assertRaises(Exception):
                capi_ca.not_after(text)


class ReconcilerTest(Case):
    def test_new_cluster(self):
        self.add("dev")
        self.step()
        self.assertEqual(self.vault.paths(), [
            "sys/auth/capi/dev", "auth/capi/dev/role/dev", "sys/mounts/capi-pki/dev", "capi-pki/dev/roles/cluster",
            "capi-pki/dev/config/auto-tidy", "capi-pki/dev/issuers/generate/intermediate/internal",
            "k8s-pki/root/sign-intermediate", "capi-pki/dev/issuers/import/bundle", "capi-pki/dev/config/issuers",
            "auth/capi/dev/config"])
        bodies = {path: body for _, path, body in self.vault.calls}
        self.assertEqual(bodies["sys/auth/capi/dev"], {"type": "jwt"})
        self.assertEqual(bodies["capi-pki/dev/roles/cluster"]["allowed_domains"],
                         ["{{identity.entity.aliases.auth_jwt_dev.metadata.role}}.example.com"])
        self.assertEqual(bodies["capi-pki/dev/issuers/import/bundle"], {"pem_bundle": "CERT\nCHAIN"})
        self.assertEqual(bodies["capi-pki/dev/config/issuers"], {"default": "issuer-1"})
        self.assertEqual(bodies["auth/capi/dev/config"], {"jwt_validation_pubkeys": ["KEY dev\n"]})
        self.assertFalse(self.vault.logged_in)
        self.assertEqual(self.reconciler.last_success, self.now)

    def test_names(self):
        self.k8s.items = [provider(1, "A dev_{x}"), provider(64, "high"), provider(2, ""), provider(3, "gone", True),
                          {"metadata": {"name": "other"}, "spec": {"defaultValues": {"name": "other"}}}]
        self.assertEqual(capi_ca.wanted(self.k8s.items), ["devx"])

    def test_idle_asks_vault_nothing(self):
        self.add("dev")
        self.step()
        for _ in range(3):
            self.step()
        self.assertEqual((self.vault.log_ins, self.vault.calls), (1, []))
        self.assertEqual(self.reconciler.last_success, self.now)

    def test_hourly_check(self):
        self.add("dev")
        self.step()
        self.step(3600)
        self.assertEqual(self.vault.log_ins, 2)
        self.assertEqual(self.vault.made("dev"), 0)
        self.assertIn("auth/capi/dev/config", self.vault.paths())

    def test_key_later_than_ca(self):
        self.add("dev", key=False)
        self.step()
        self.assertEqual(self.vault.made("dev"), 1)
        self.assertNotIn("auth/capi/dev/config", self.vault.paths())
        self.step()
        self.assertEqual(self.vault.calls, [])
        self.k8s.keys["dev"] = "KEY"
        self.step()
        self.assertEqual(self.vault.paths(), ["auth/capi/dev/config"])
        self.assertIn("dev: can log in to Vault", self.output.getvalue())

    def test_key_change(self):
        self.add("dev")
        self.step()
        self.k8s.keys["dev"] = "NEW"
        self.step()
        self.assertEqual(self.vault.calls[-1], ("POST", "auth/capi/dev/config", {"jwt_validation_pubkeys": ["NEW"]}))
        self.assertEqual(self.vault.paths(), ["auth/capi/dev/config"])

    def test_renewal(self):
        self.add("dev")
        self.step()
        self.reconciler.last_full = PEM_ENDS  # only the renewal, not the hourly check
        self.now = PEM_ENDS - 121 * DAY
        self.step()
        self.assertEqual(self.vault.calls, [])
        self.now = PEM_ENDS - 120 * DAY
        self.step()
        self.assertEqual(self.vault.made("dev"), 1)
        self.assertIn("auth/capi/dev/config", self.vault.paths())

    def test_one_failing_cluster(self):
        self.add("bad", "good")
        self.vault.broken["capi-pki/bad/roles"] = capi_ca.VaultError("POST", "x", 400, "broken")
        self.step()
        self.assertEqual(self.vault.made("good"), 1)
        self.assertIn("auth/capi/good/config", self.vault.paths())
        self.assertNotIn("auth/capi/bad/config", self.vault.paths())
        self.assertEqual((self.reconciler.failing, self.reconciler.last_success), (1, 0))

        # Not every 10 seconds, but after 10, 20, 40 ... 300.
        logins, start = self.vault.log_ins, self.now
        tried = []
        for _ in range(100):
            before = self.vault.log_ins
            self.step()
            if self.vault.log_ins > before:
                tried.append(self.now - start)
        self.assertEqual(tried[:6], [10, 30, 70, 150, 310, 610])
        self.assertEqual(self.vault.log_ins - logins, len(tried))
        self.assertEqual(self.output.getvalue().count("error: bad:"), 1)
        self.assertEqual(self.reconciler.failing, 1)

        self.vault.broken.clear()
        self.step(300)
        self.assertEqual((self.vault.made("bad"), self.reconciler.failing), (1, 0))
        self.assertEqual(self.reconciler.last_success, self.now)

    def test_other_error_on_the_issuer_makes_no_ca(self):
        self.add("dev")
        for status, reason in ((500, "internal error"), (403, "permission denied"), (503, "Vault is sealed")):
            self.vault.broken["issuer/default"] = capi_ca.VaultError("GET", "x", status, reason)
            self.step(300)
            self.assertEqual(self.vault.made("dev"), 0)
            self.assertNotIn("auth/capi/dev/config", self.vault.paths())
        self.assertEqual(self.reconciler.failing, 1)
        self.vault.broken["issuer/default"] = capi_ca.VaultError("GET", "x", 404, "")
        self.vault.broken["sign-intermediate"] = capi_ca.VaultError("POST", "y", 500, "stop here")
        self.step(300)
        self.assertEqual(self.vault.made("dev"), 1)

    def test_login_refused(self):
        self.add("dev")
        self.vault.broken["login"] = capi_ca.VaultError("POST", "auth/kubernetes/login", 403, "permission denied")
        tries = 0
        for _ in range(60):
            with mock.patch.object(self.vault, "login", wraps=self.vault.login) as login:
                self.step()
                tries += login.call_count
        self.assertLess(tries, 8)
        self.assertEqual(self.output.getvalue().count("permission denied"), 1)
        self.assertEqual(self.reconciler.last_success, 0)
        del self.vault.broken["login"]
        self.step(300)
        self.assertEqual(self.vault.made("dev"), 1)

    def test_removal_at_once(self):
        self.add("dev", "old")
        self.step()
        del self.k8s.items[1]
        self.step()
        self.assertEqual(self.vault.paths("DELETE"), ["sys/auth/capi/old", "sys/mounts/capi-pki/old"])
        self.step()
        self.assertEqual(self.vault.calls, [])

    def test_all_removed_at_once(self):
        self.add("a", "b")
        self.step()
        self.k8s.items = []
        self.step()
        self.assertEqual(len(self.vault.paths("DELETE")), 4)

    def test_removed_while_it_was_not_running(self):
        self.vault.mounts["capi-pki/old/"] = {}
        self.step()
        self.assertEqual(self.vault.paths("DELETE"), ["sys/auth/capi/old", "sys/mounts/capi-pki/old"])

    def test_made_again_under_the_same_name(self):
        self.add("dev")
        self.step()
        items, self.k8s.items = self.k8s.items, []
        self.step()
        self.k8s.items = items
        self.step()
        self.assertEqual(self.vault.made("dev"), 1)
        self.assertIn("auth/capi/dev/config", self.vault.paths())

    def test_still_deleting_is_kept(self):
        self.add("dev", "old")
        self.step()
        self.k8s.items[1] = provider(2, "old", deleting=True)
        self.step()
        self.assertEqual(self.vault.calls, [])
        del self.k8s.items[1]
        self.k8s.objects = ["old"]
        self.step()
        self.assertEqual(self.vault.calls, [])
        self.k8s.objects = []
        self.step()
        self.assertEqual(len(self.vault.paths("DELETE")), 2)

    def test_nothing_removed_without_both_lists(self):
        self.add("dev")
        self.step()
        self.k8s.items = []
        for which in ("providers", "clusters"):
            self.k8s.broken = {which: http_error(500)}
            self.step(300)
            self.assertEqual(self.vault.paths("DELETE"), [])
        self.assertEqual(self.reconciler.failing, 1)
        self.k8s.broken = {}
        self.step(300)
        self.assertEqual((len(self.vault.paths("DELETE")), self.reconciler.failing), (2, 0))

    def test_failed_removal_is_tried_again_and_holds_up_nobody(self):
        self.add("old")
        self.step()
        self.k8s.items = []
        self.add("new")
        self.vault.broken = {"DELETE sys/auth/capi/old": capi_ca.VaultError("DELETE", "x", 500, "busy")}
        self.step()
        self.assertEqual((self.vault.made("new"), self.reconciler.failing), (1, 1))
        self.vault.broken = {}
        self.step()
        self.assertEqual((len(self.vault.paths("DELETE")), self.reconciler.failing), (2, 0))

    def test_metrics_and_health(self):
        finished = [100]
        server = capi_ca.serve(self.reconciler, finished, port=0, clock=lambda: self.monotonic)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://REDACTED_IP:{server.server_address[1]}"
        self.add("dev")
        self.step()
        self.monotonic = 399
        with urllib.request.urlopen(base + "/metrics") as response:
            text = response.read().decode()
        self.assertIn(f"capi_ca_last_success_timestamp_seconds {self.now}\n", text)
        self.assertIn("capi_ca_failing 0\n", text)
        with urllib.request.urlopen(base + "/healthz") as response:
            self.assertEqual(response.status, 200)
        self.monotonic = 400
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(base + "/healthz")
        self.assertEqual(caught.exception.code, 503)
        caught.exception.close()


class ClientTest(unittest.TestCase):
    """The real clients, with only urlopen faked."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        (self.directory / "token").write_text("SECRET-JWT-1")
        self.requests, self.answers = [], []
        for target, replacement in ((capi_ca.ssl, "create_default_context"), (capi_ca.urllib.request, "urlopen")):
            patch = mock.patch.object(target, replacement,
                                      self.urlopen if replacement == "urlopen" else mock.MagicMock())
            patch.start()
            self.addCleanup(patch.stop)

    def urlopen(self, request, timeout, context):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, tuple):
            code, body = answer
            raise urllib.error.HTTPError(request.full_url, code, "nope", {}, io.BytesIO(json.dumps(body).encode()))
        return contextlib.nullcontext(io.BytesIO(json.dumps(answer).encode()))

    def test_public_key_and_new_token(self):
        k8s = capi_ca.Kubernetes("https://k8s", self.directory, sleep=lambda _: None)
        self.answers = [(404, {}), (403, {}), (429, {}), {"data": {"sa.pub": base64.b64encode(b"KEY").decode()}}]
        self.assertIsNone(k8s.public_key("dev"))
        self.assertIsNone(k8s.public_key("dev"))
        (self.directory / "token").write_text("SECRET-JWT-2")
        self.assertEqual(k8s.public_key("dev"), "KEY")
        self.assertEqual(self.requests[-1].full_url,
                         "https://k8s/api/v1/namespaces/capi-clusters/secrets/dev-sa-certificate")
        self.assertEqual(self.requests[-1].get_header("Authorization"), "Bearer SECRET-JWT-2")
        self.answers = [(500, {})]
        with self.assertRaises(urllib.error.HTTPError):
            k8s.public_key("dev")

    def test_vault_and_no_secret_in_logs(self):
        vault = capi_ca.Vault("https://vault", self.directory / "token", "ca")
        kubernetes = FakeKubernetes()
        kubernetes.items = [provider(1, "dev")]
        reconciler = capi_ca.Reconciler(kubernetes, vault, clock=lambda: NOW)
        self.answers = [{"auth": {"client_token": "SECRET-VAULT"}}, {"data": {}}, {"data": {}},
                        (500, {"errors": ["it broke"]}), (500, {"errors": ["revoke broke"]})]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            reconciler.step()
        self.assertEqual(json.loads(self.requests[0].data), {"role": "capi-ca", "jwt": "SECRET-JWT-1"})
        self.assertEqual(self.requests[1].get_header("X-vault-token"), "SECRET-VAULT")
        self.assertEqual(self.requests[-1].full_url, "https://vault/v1/auth/token/revoke-self")
        self.assertIn("error: dev: VaultError: POST sys/auth/capi/dev: 500 it broke", output.getvalue())
        self.assertNotIn("SECRET", output.getvalue())
        self.assertIsNone(vault.token)


if __name__ == "__main__":
    unittest.main()
