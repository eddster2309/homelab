#!/usr/bin/env python3
"""capi-allocator: gives each VirtualCluster and WorkspaceNetwork its addresses. Runs as a pod in capi-clusters.

For a VirtualCluster it makes the ResourceSetInputProvider slot-N.

N (1-63) is every address the cluster has. The name slot-N is the lock on it, as Kubernetes refuses a second one. A
number is free when no provider is called that and no Cluster is labelled with it, so a cluster that is still being
deleted keeps its addresses. A new cluster starts looking at a number made from its name, so one that is made again
usually gets the same addresses.

It follows later changes of a VirtualCluster's spec into its provider, and writes the status. It never deletes: the
provider is owned by its VirtualCluster, so Kubernetes removes it with that.

A WorkspaceNetwork (a Coder VM's network) gets an index W (0-63), which is its /30 of REDACTED_IP/24. No provider is
made: the status is the only record, so this is the only thing that writes it, and it never runs twice. An index is
held by every object that has it, one being deleted too, and is never changed once given. Like a slot, a new one
starts at a number made from the name.

The two kinds are separate steps of a pass, so that a failure in one does not stop the other.
"""

import hashlib
import json
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

NAMESPACE = "capi-clusters"
ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc"
GROUP = "capi.example.com"
VERSION = "v1alpha1"
VIRTUALCLUSTERS = f"/apis/{GROUP}/{VERSION}/namespaces/{NAMESPACE}/virtualclusters"
WORKSPACENETWORKS = f"/apis/{GROUP}/{VERSION}/namespaces/{NAMESPACE}/workspacenetworks"
PROVIDERS = f"/apis/fluxcd.controlplane.io/v1/namespaces/{NAMESPACE}/resourcesetinputproviders"
CLUSTERS = f"/apis/cluster.x-k8s.io/v1beta2/namespaces/{NAMESPACE}/clusters"
SLOT = re.compile(r"slot-([1-9]|[1-5][0-9]|6[0-3])")
SLOTS = 63
INDEXES = 64
PORT = 9100
INTERVAL = 5
STALE = 300


def log(message):
    print(message, flush=True)


def describe(error):
    return f"{type(error).__name__}: {error}" + (f" ({error.url})" if getattr(error, "url", None) else "")


class Conflict(Exception):
    """An object with that name already exists."""


class Waiting(Exception):
    """No provider can be made yet. The reason and message go into the status."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


# ── What a VirtualCluster turns into ─────────────────────────────────────────

def candidates(name, pinned):
    """The numbers to try, in order."""
    if pinned:
        return [pinned]
    start = int(hashlib.sha256(name.encode()).hexdigest(), 16) % SLOTS
    return [(start + i) % SLOTS + 1 for i in range(SLOTS)]


def slot_of(provider):
    match = SLOT.fullmatch(provider["metadata"]["name"])
    return int(match[1]) if match else None


def cluster_name(provider):
    """As resourceset.yaml makes the cluster's name."""
    values = (provider.get("spec") or {}).get("defaultValues") or {}
    return re.sub(r"[^a-z0-9-]", "", str(values.get("name", "")))


def values_of(vc, slot):
    spec = vc["spec"]
    numbers = ("workers", "cores", "memoryMiB", "controlPlaneReplicas", "storageGiB")
    return {"name": vc["metadata"]["name"], "slot": str(slot), "version": spec["version"],
            **{key: str(spec[key]) for key in numbers}, "owner": ",".join(spec.get("owners") or [])}


def provider_of(vc, slot):
    meta = vc["metadata"]
    return {"apiVersion": "fluxcd.controlplane.io/v1", "kind": "ResourceSetInputProvider",
            "metadata": {"name": f"slot-{slot}", "namespace": NAMESPACE,
                         "labels": {f"{GROUP}/cluster": "true", f"{GROUP}/virtualcluster": meta["name"]},
                         "ownerReferences": [{"apiVersion": f"{GROUP}/{VERSION}", "kind": "VirtualCluster",
                                              "name": meta["name"], "uid": meta["uid"], "controller": True,
                                              "blockOwnerDeletion": True}]},
            "spec": {"type": "Static", "defaultValues": values_of(vc, slot)}}


def addresses(name, slot):
    """As resourceset.yaml derives them."""
    third, fourth = divmod(16 * slot, 256)
    return {"slot": slot,
            "workerSubnet": f"10.20.{100 + third}.{fourth}/28",
            "loadBalancerRange": f"10.20.{104 + third}.{fourth}/28",
            "apiAddress": f"10.20.1.{100 + slot}",
            "apiServer": f"https://api.{name}.example.com"}


def condition_of(cluster, condition_type):
    conditions = ((cluster or {}).get("status") or {}).get("conditions") or []
    return next((c for c in conditions if c.get("type") == condition_type), {})


def readiness(vc, cluster):
    """(status, reason, message) of Ready, from the Cluster's condition Available."""
    available = condition_of(cluster, "Available")
    status = available.get("status", "False")
    message = available.get("message") or ("" if cluster else "Waiting for the Cluster to be made")
    if vc["spec"]["workers"] == 0 and condition_of(cluster, "ControlPlaneAvailable").get("status") == "True":
        return status, "Stopped", "No workers. The control plane and the volumes are kept"
    return status, "Ready" if status == "True" else "Provisioning", message


def status_of(obj, fields, ready, now):
    status, reason, message = ready
    generation = obj["metadata"].get("generation", 1)
    old = condition_of(obj, "Ready")
    since = old["lastTransitionTime"] if old.get("status") == status else now
    return {**fields, "observedGeneration": generation,
            "conditions": [{"type": "Ready", "status": status, "reason": reason, "message": message[:1024],
                            "observedGeneration": generation, "lastTransitionTime": since}]}


# ── What a WorkspaceNetwork turns into ───────────────────────────────────────

def index_candidates(name):
    """The indexes to try, in order."""
    start = int(hashlib.sha256(name.encode()).hexdigest(), 16) % INDEXES
    return [(start + i) % INDEXES for i in range(INDEXES)]


def index_of(network):
    """0 is an index too: compare with None."""
    index = (network.get("status") or {}).get("index")
    return index if isinstance(index, int) and 0 <= index < INDEXES else None


def network_of(index):
    """capigw01 makes the same /30 from the index."""
    base = 4 * index
    return {"index": index, "address": f"10.20.99.{base + 2}", "gateway": f"10.20.99.{base + 1}",
            "bridge": f"capiw{index}"}


# ── Kubernetes ───────────────────────────────────────────────────────────────

class Kubernetes:
    def __init__(self, api=API, account=ACCOUNT):
        self.api, self.account = api, account

    def _request(self, method, path, body=None, content_type="application/json"):
        # Both read each time: they are renewed.
        context = ssl.create_default_context(cafile=str(self.account / "ca.crt"))
        headers = {"Authorization": f"Bearer {(self.account / 'token').read_text().strip()}",
                   "Content-Type": content_type}
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.api + path, data=data, method=method, headers=headers)
        with urllib.request.urlopen(request, timeout=15, context=context) as response:
            return json.loads(response.read())

    def virtualclusters(self):
        return self._request("GET", VIRTUALCLUSTERS)["items"]

    def workspacenetworks(self):
        return self._request("GET", WORKSPACENETWORKS)["items"]

    def providers(self):
        return self._request("GET", PROVIDERS)["items"]

    def clusters(self):
        return self._request("GET", CLUSTERS)["items"]

    def create_provider(self, provider):
        try:
            return self._request("POST", PROVIDERS, provider)
        except urllib.error.HTTPError as error:
            if error.code == 409:
                raise Conflict(provider["metadata"]["name"]) from None
            raise

    def patch_provider(self, name, patch):
        self._request("PATCH", f"{PROVIDERS}/{name}", patch, "application/merge-patch+json")

    def patch_status(self, name, status):
        self._request("PATCH", f"{VIRTUALCLUSTERS}/{name}/status", {"status": status}, "application/merge-patch+json")

    def patch_network_status(self, name, status, resource_version=None):
        """With a resourceVersion, it is refused if the object has changed since."""
        body = {"status": status}
        if resource_version:
            body["metadata"] = {"resourceVersion": resource_version}
        self._request("PATCH", f"{WORKSPACENETWORKS}/{name}/status", body, "application/merge-patch+json")


# ── Passes ───────────────────────────────────────────────────────────────────

class Allocator:
    def __init__(self, kubernetes, clock=time.time, monotonic=time.monotonic):
        self.kubernetes, self.clock, self.monotonic = kubernetes, clock, monotonic
        self.last_success, self.failing, self.errors = 0, 0, {}
        self.finished, self.broken = monotonic(), {}

    def run_pass(self):
        """One pass. It counts as finished even if it ended in an error."""
        failed, broken = {}, {}
        for kind, step in (("clusters", self._clusters), ("workspace networks", self._networks)):
            try:
                failed.update(step())
            except Exception as error:  # the other kind still gets its step
                broken[kind] = describe(error)
                if self.broken.get(kind) != broken[kind]:
                    log(f"error: {kind}: {broken[kind]}")
        for name, error in failed.items():
            if self.errors.get(name) != error:
                log(f"error: {name}: {error}")
        self.errors, self.broken, self.failing = failed, broken, len(failed) + len(broken)
        if not self.failing:
            self.last_success = self.clock()
        self.finished = self.monotonic()

    def _clusters(self):
        """The VirtualClusters. Returns what failed, by name."""
        wanted = self.kubernetes.virtualclusters()
        # Providers before Clusters: a number whose provider is just gone is then still held by its Cluster.
        providers = self.kubernetes.providers()
        clusters = self.kubernetes.clusters()
        held = {slot_of(p) for p in providers} - {None}
        held |= {int(label) for c in clusters
                 if (label := (c["metadata"].get("labels") or {}).get(f"{GROUP}/slot", "")).isdecimal()}
        failed = {}
        # Pinned ones first, so that no other new cluster takes their number in this pass.
        for vc in sorted(wanted, key=lambda v: (not v["spec"].get("slot"), v["metadata"].get("creationTimestamp", ""),
                                                 v["metadata"]["name"])):
            if vc["metadata"].get("deletionTimestamp"):
                continue
            name = vc["metadata"]["name"]
            try:
                self._one(vc, providers, clusters, held)
            except Exception as error:  # one cluster must not hold up the others
                failed[name] = describe(error)
        return failed

    def _networks(self):
        """The WorkspaceNetworks, listed afresh each time. Returns what failed, by name."""
        wanted = sorted(self.kubernetes.workspacenetworks(),
                        key=lambda n: (n["metadata"].get("creationTimestamp", ""), n["metadata"]["name"]))
        # All of them before any is given out. Of two with one index, the older one keeps it.
        held = {}
        for network in wanted:
            if (index := index_of(network)) is not None:
                held.setdefault(index, network["metadata"]["name"])
        failed = {}
        for network in wanted:
            if network["metadata"].get("deletionTimestamp"):
                continue
            name = network["metadata"]["name"]
            try:
                self._network(network, held)
            except Exception as error:
                failed[name] = describe(error)
        return failed

    def _network(self, network, held):
        name, index = network["metadata"]["name"], index_of(network)
        version = None
        if index is None:
            index = next((i for i in index_candidates(name) if i not in held), None)
            if index is None:
                self._write_network(network, dict.fromkeys(network_of(0)),
                                    ("False", "NoFreeIndex", f"All {INDEXES} networks are taken"))
                return
            # Held from here even if the write fails, as it may have arrived.
            held[index] = name
            version = network["metadata"].get("resourceVersion")
        elif held[index] != name:
            message = f"Index {index} is also {held[index]}'s, which is older. Delete and remake this one"
            self._write_network(network, {}, ("False", "DuplicateIndex", message))
            raise RuntimeError(message)
        self._write_network(network, network_of(index), ("True", "Assigned", ""), version)

    def _one(self, vc, providers, clusters, held):
        name, uid = vc["metadata"]["name"], vc["metadata"]["uid"]
        own = [p for p in providers
               if any(o.get("uid") == uid for o in p["metadata"].get("ownerReferences") or [])]
        if len(own) > 1:
            message = "Owns more than one provider: " + ", ".join(sorted(p["metadata"]["name"] for p in own))
            old = vc.get("status") or {}
            self._write(vc, status_of(vc, {k: v for k, v in old.items() if k != "conditions"},
                                      ("False", "DuplicateProvider", message), self._now()))
            raise RuntimeError(message)
        if own and slot_of(own[0]) is None:
            raise RuntimeError(f"Owns the provider {own[0]['metadata']['name']}, which is not slot-N")
        try:
            if own:
                slot = slot_of(own[0])
                self._follow(vc, own[0], slot)
            else:
                slot = self._allocate(vc, providers, clusters, held)
        except Waiting as waiting:
            fields = dict.fromkeys(addresses(name, 1))
            self._write(vc, status_of(vc, fields, ("False", waiting.reason, str(waiting)), self._now()))
            return
        cluster = next((c for c in clusters if c["metadata"]["name"] == name
                        and (c["metadata"].get("labels") or {}).get(f"{GROUP}/slot") == str(slot)), None)
        self._write(vc, status_of(vc, addresses(name, slot), readiness(vc, cluster), self._now()))

    def _follow(self, vc, provider, slot):
        """Bring the provider's values up to date, leaving everything else of it alone."""
        have = (provider.get("spec") or {}).get("defaultValues") or {}
        changed = {key: value for key, value in values_of(vc, slot).items() if have.get(key) != value}
        if changed:
            self.kubernetes.patch_provider(provider["metadata"]["name"], {"spec": {"defaultValues": changed}})
            log(f"{vc['metadata']['name']}: changed {', '.join(sorted(changed))} in slot-{slot}")

    def _allocate(self, vc, providers, clusters, held):
        name, pinned = vc["metadata"]["name"], vc["spec"].get("slot")
        # Two clusters with one name would share all their objects.
        if any(c["metadata"]["name"] == name for c in clusters):
            raise Waiting("NameInUse", f"A Cluster called {name} still exists. Waiting until it is gone")
        other = next((p["metadata"]["name"] for p in providers if cluster_name(p) == name), None)
        if other:
            raise Waiting("NameInUse", f"The provider {other} already makes a cluster called {name}")
        for slot in candidates(name, pinned):
            if slot in held:
                continue
            provider = provider_of(vc, slot)
            held.add(slot)
            try:
                self.kubernetes.create_provider(provider)
            except Conflict:
                continue  # made just now by someone else
            providers.append(provider)
            log(f"{name}: made slot-{slot}")
            return slot
        if pinned:
            raise Waiting("SlotTaken", f"Slot {pinned}, set in spec.slot, is taken")
        raise Waiting("NoFreeSlot", f"All {SLOTS} slots are taken")

    def _now(self):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock()))

    def _write_network(self, network, fields, ready, resource_version=None):
        self._write(network, status_of(network, fields, ready, self._now()),
                    lambda name, status: self.kubernetes.patch_network_status(name, status, resource_version))

    def _write(self, obj, status, patch=None):
        """Only when it differs: a field to remove is None, which is equal to not there."""
        old = obj.get("status") or {}
        if all(old.get(key) == value for key, value in status.items()):
            return
        name, ready = obj["metadata"]["name"], status["conditions"][0]
        (patch or self.kubernetes.patch_status)(name, status)
        if ready["reason"] != condition_of(obj, "Ready").get("reason"):
            log(f"{name}: {ready['reason']}" + (f": {ready['message']}" if ready["message"] else ""))

    # ── Metrics and health ───────────────────────────────────────────────────

    def metrics(self):
        return "\n".join([
            "# HELP capi_allocator_last_success_timestamp_seconds When a pass last went through without an error.",
            "# TYPE capi_allocator_last_success_timestamp_seconds gauge",
            f"capi_allocator_last_success_timestamp_seconds {self.last_success:.0f}",
            "# HELP capi_allocator_failing Clusters, workspace networks and steps that the last pass could not finish.",
            "# TYPE capi_allocator_failing gauge",
            f"capi_allocator_failing {self.failing}"]) + "\n"

    def healthy(self):
        return self.monotonic() - self.finished < STALE


def server(allocator, port=PORT):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/metrics":
                code, body = 200, allocator.metrics()
            elif self.path == "/healthz":
                code, body = (200, "ok\n") if allocator.healthy() else (503, "no pass has finished lately\n")
            else:
                code, body = 404, "not found\n"
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *arguments):
            pass  # probes and scrapes, every few seconds

    return ThreadingHTTPServer(("", port), Handler)


def main():
    allocator = Allocator(Kubernetes())
    threading.Thread(target=server(allocator).serve_forever, daemon=True).start()
    while True:
        allocator.run_pass()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main())
