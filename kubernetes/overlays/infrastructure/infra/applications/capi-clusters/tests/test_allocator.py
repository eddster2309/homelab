"""allocator.py against a fake API server. Run: python3 -m unittest discover -s tests"""

import contextlib
import copy
import io
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import allocator  # noqa: E402


def virtualcluster(name, **spec):
    full = {"version": "v1.37.4", "workers": 1, "cores": 4, "memoryMiB": 8192, "controlPlaneReplicas": 1,
            "storageGiB": 200, "owners": []}
    return {"metadata": {"name": name, "uid": f"uid-{name}", "generation": 1}, "spec": {**full, **spec}}


def provider(slot, name="other", owner=None):
    refs = [{"uid": owner}] if owner else []
    return {"metadata": {"name": f"slot-{slot}", "ownerReferences": refs},
            "spec": {"defaultValues": {"name": name}}}


def cluster(name, slot, **conditions):
    return {"metadata": {"name": name, "labels": {"capi.example.com/slot": str(slot)}},
            "status": {"conditions": [{"type": k, "status": v} for k, v in conditions.items()]}}


def network(name, created=0, index=None, **metadata):
    made = {"metadata": {"name": name, "generation": 1, "resourceVersion": "1",
                         "creationTimestamp": f"2027-01-01T00:{created:02}:00Z", **metadata}}
    if index is not None:
        made["status"] = {"index": index}
    return made


def start_of(name):
    return allocator.candidates(name, None)[0]


class Fake:
    def __init__(self, vcs=(), providers=(), clusters=(), networks=()):
        self.vcs, self.made, self.running = list(vcs), list(providers), list(clusters)
        self.nets = list(networks)
        self.writes, self.racing, self.broken = [], set(), set()

    def virtualclusters(self):
        return copy.deepcopy(self.vcs)

    def workspacenetworks(self):
        return copy.deepcopy(self.nets)

    def patch_network_status(self, name, status, resource_version=None):
        found = self.net(name)
        if resource_version and resource_version != found["metadata"]["resourceVersion"]:
            raise OSError("conflict")
        merged = {**found.get("status", {}), **copy.deepcopy(status)}
        found["status"] = {k: v for k, v in merged.items() if v is not None}
        found["metadata"]["resourceVersion"] = str(int(found["metadata"]["resourceVersion"]) + 1)
        self.writes.append(("network", name))

    def net(self, name):
        return next(n for n in self.nets if n["metadata"]["name"] == name)

    def providers(self):
        return copy.deepcopy(self.made)

    def clusters(self):
        return copy.deepcopy(self.running)

    def create_provider(self, new):
        name = new["metadata"]["name"]
        if name in self.racing or any(p["metadata"]["name"] == name for p in self.made):
            raise allocator.Conflict(name)
        if new["spec"]["defaultValues"]["name"] in self.broken:
            raise OSError("boom")
        self.made.append(copy.deepcopy(new))
        self.writes.append(("create", name))

    def patch_provider(self, name, patch):
        found = next(p for p in self.made if p["metadata"]["name"] == name)
        found["spec"]["defaultValues"].update(patch["spec"]["defaultValues"])
        self.writes.append(("patch", name, patch["spec"]["defaultValues"]))

    def patch_status(self, name, status):
        vc = next(v for v in self.vcs if v["metadata"]["name"] == name)
        merged = {**vc.get("status", {}), **copy.deepcopy(status)}
        vc["status"] = {k: v for k, v in merged.items() if v is not None}
        self.writes.append(("status", name))

    def status(self, name):
        return next(v for v in self.vcs if v["metadata"]["name"] == name)["status"]

    def ready(self, name):
        condition = self.status(name)["conditions"][0]
        return condition["status"], condition["reason"]

    def slot_of(self, name):
        return [allocator.slot_of(p) for p in self.made if p["spec"]["defaultValues"]["name"] == name]


class Tests(unittest.TestCase):
    def setUp(self):
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.time = 1000000

    def run_pass(self, fake):
        made = allocator.Allocator(fake, clock=lambda: self.time, monotonic=lambda: self.time)
        made.run_pass()
        return made

    def test_new_cluster(self):
        fake = Fake([virtualcluster("dev", owners=["a@b.c", "d@e.f"])])
        self.run_pass(fake)
        slot = start_of("dev")
        made = fake.made[0]
        self.assertEqual(made["metadata"]["name"], f"slot-{slot}")
        self.assertEqual(made["metadata"]["labels"],
                         {"capi.example.com/cluster": "true", "capi.example.com/virtualcluster": "dev"})
        self.assertEqual(made["metadata"]["ownerReferences"][0]["uid"], "uid-dev")
        self.assertTrue(made["metadata"]["ownerReferences"][0]["controller"])
        self.assertEqual(made["spec"], {"type": "Static", "defaultValues": {
            "name": "dev", "slot": str(slot), "version": "v1.37.4", "workers": "1", "cores": "4",
            "memoryMiB": "8192", "controlPlaneReplicas": "1", "storageGiB": "200", "owner": "a@b.c,d@e.f"}})
        self.assertEqual(fake.status("dev")["slot"], slot)
        self.assertEqual(fake.ready("dev"), ("False", "Provisioning"))

    def test_addresses(self):
        self.assertEqual(allocator.addresses("dev", 1), {
            "slot": 1, "workerSubnet": "REDACTED_IP/28", "loadBalancerRange": "REDACTED_IP/28",
            "apiAddress": "REDACTED_IP", "apiServer": "https://api.dev.example.com"})
        self.assertEqual(allocator.addresses("dev", 63)["workerSubnet"], "REDACTED_IP/28")
        self.assertEqual(allocator.addresses("dev", 16)["loadBalancerRange"], "REDACTED_IP/28")

    def test_taken_number_of_provider_or_cluster(self):
        order = allocator.candidates("dev", None)
        fake = Fake([virtualcluster("dev")], [provider(order[0])], [cluster("old", order[1])])
        self.run_pass(fake)
        self.assertEqual(fake.slot_of("dev"), [order[2]])

    def test_wraps_around(self):
        name = next(f"c{i}" for i in range(2000) if start_of(f"c{i}") == 63)
        fake = Fake([virtualcluster(name)], [provider(63)])
        self.run_pass(fake)
        self.assertEqual(fake.slot_of(name), [1])

    def test_all_taken(self):
        fake = Fake([virtualcluster("dev")], [provider(n, f"c{n}") for n in range(1, 64)])
        made = self.run_pass(fake)
        self.assertEqual(fake.ready("dev"), ("False", "NoFreeSlot"))
        self.assertNotIn("slot", fake.status("dev"))
        self.assertEqual((made.failing, len(fake.made)), (0, 63))

    def test_pinned(self):
        fake = Fake([virtualcluster("dev", slot=7)])
        self.run_pass(fake)
        self.assertEqual(fake.slot_of("dev"), [7])

    def test_pinned_and_taken(self):
        for fake in (Fake([virtualcluster("dev", slot=7)], [provider(7)]),
                     Fake([virtualcluster("dev", slot=7)], clusters=[cluster("old", 7)])):
            before = len(fake.made)
            self.run_pass(fake)
            self.assertEqual(fake.ready("dev"), ("False", "SlotTaken"))
            self.assertEqual(len(fake.made), before)

    def test_conflict_takes_the_next(self):
        order = allocator.candidates("dev", None)
        fake = Fake([virtualcluster("dev")])
        fake.racing = {f"slot-{order[0]}"}
        self.run_pass(fake)
        self.assertEqual(fake.slot_of("dev"), [order[1]])

    def test_conflict_on_pinned(self):
        fake = Fake([virtualcluster("dev", slot=7)])
        fake.racing = {"slot-7"}
        self.run_pass(fake)
        self.assertEqual(fake.ready("dev"), ("False", "SlotTaken"))
        self.assertEqual(fake.made, [])

    def test_restart_and_unchanged_spec_write_nothing(self):
        fake = Fake([virtualcluster("dev")])
        self.run_pass(fake)
        fake.writes.clear()
        self.time += 60
        self.run_pass(fake)  # a new Allocator, with no memory
        self.assertEqual(fake.writes, [])

    def test_other_fields_of_the_provider_are_left_alone(self):
        fake = Fake([virtualcluster("dev")])
        self.run_pass(fake)
        fake.made[0]["spec"]["defaultValues"]["extra"] = "x"
        fake.writes.clear()
        self.run_pass(fake)
        self.assertEqual(fake.writes, [])

    def test_spec_change_is_patched(self):
        fake = Fake([virtualcluster("dev")])
        self.run_pass(fake)
        fake.vcs[0]["spec"]["workers"] = 0
        fake.vcs[0]["metadata"]["generation"] = 2
        fake.writes.clear()
        self.run_pass(fake)
        self.assertEqual(fake.writes[0], ("patch", f"slot-{start_of('dev')}", {"workers": "0"}))
        self.assertEqual(fake.status("dev")["observedGeneration"], 2)

    def test_cluster_still_being_deleted_then_same_slot(self):
        slot = start_of("dev")
        fake = Fake([virtualcluster("dev")], clusters=[cluster("dev", slot)])
        self.run_pass(fake)
        self.assertEqual(fake.ready("dev"), ("False", "NameInUse"))
        self.assertEqual(fake.made, [])
        fake.running = []
        self.run_pass(fake)
        self.assertEqual(fake.slot_of("dev"), [slot])
        self.assertEqual(fake.ready("dev"), ("False", "Provisioning"))

    def test_name_of_another_provider(self):
        fake = Fake([virtualcluster("dev")], [provider(1, "dev", owner="uid-gone")])
        self.run_pass(fake)
        self.assertEqual(fake.ready("dev"), ("False", "NameInUse"))
        self.assertEqual(len(fake.made), 1)

    def test_two_new_clusters_get_different_numbers(self):
        first = "c0"
        second = next(f"c{i}" for i in range(1, 2000) if start_of(f"c{i}") == start_of(first))
        fake = Fake([virtualcluster(first), virtualcluster(second)])
        self.run_pass(fake)
        self.assertNotEqual(fake.slot_of(first), fake.slot_of(second))
        self.assertEqual([w[0] for w in fake.writes].count("create"), 2)

    def test_pinned_goes_first(self):
        fake = Fake([virtualcluster("aaa"), virtualcluster("zzz", slot=start_of("aaa"))])
        self.run_pass(fake)
        self.assertEqual(fake.slot_of("zzz"), [start_of("aaa")])
        self.assertNotEqual(fake.slot_of("aaa"), fake.slot_of("zzz"))

    def test_one_failing_does_not_stop_the_others(self):
        fake = Fake([virtualcluster("bad"), virtualcluster("good")])
        fake.broken = {"bad"}
        made = self.run_pass(fake)
        self.assertEqual(len(fake.slot_of("good")), 1)
        self.assertEqual((made.failing, made.last_success), (1, 0))
        self.assertIn("capi_allocator_failing 1\n", made.metrics())
        fake.broken = set()
        made.run_pass()
        self.assertEqual((made.failing, made.last_success), (0, self.time))

    def test_two_providers_of_one_cluster(self):
        fake = Fake([virtualcluster("dev")],
                    [provider(1, "dev", owner="uid-dev"), provider(2, "dev", owner="uid-dev")])
        made = self.run_pass(fake)
        self.assertEqual([w[0] for w in fake.writes], ["status"])
        self.assertEqual(fake.ready("dev"), ("False", "DuplicateProvider"))
        self.assertEqual(made.failing, 1)

    def test_being_deleted_is_skipped(self):
        vc = virtualcluster("dev")
        vc["metadata"]["deletionTimestamp"] = "2027-01-01T00:00:00Z"
        fake = Fake([vc])
        self.run_pass(fake)
        self.assertEqual(fake.writes, [])

    def test_ready_stopped_and_transition_time(self):
        slot = start_of("dev")
        fake = Fake([virtualcluster("dev")])
        self.run_pass(fake)
        first = fake.status("dev")["conditions"][0]["lastTransitionTime"]
        self.time += 60
        fake.running = [cluster("dev", slot, Available="False")]
        self.run_pass(fake)
        self.assertEqual(fake.status("dev")["conditions"][0]["lastTransitionTime"], first)
        fake.running = [cluster("dev", slot, Available="True", ControlPlaneAvailable="True")]
        self.run_pass(fake)
        self.assertEqual(fake.ready("dev"), ("True", "Ready"))
        changed = fake.status("dev")["conditions"][0]["lastTransitionTime"]
        self.assertNotEqual(changed, first)
        self.time += 60
        fake.vcs[0]["spec"]["workers"] = 0
        self.run_pass(fake)
        self.assertEqual(fake.ready("dev"), ("True", "Stopped"))
        self.assertEqual(fake.status("dev")["conditions"][0]["lastTransitionTime"], changed)

    def test_failed_pass_still_counts_as_finished(self):
        fake = Fake()
        fake.providers = lambda: (_ for _ in ()).throw(OSError("down"))
        made = allocator.Allocator(fake, clock=lambda: self.time, monotonic=lambda: self.time)
        self.time += 400
        self.assertFalse(made.healthy())
        made.run_pass()
        self.assertTrue(made.healthy())
        self.assertEqual(made.last_success, 0)

    def test_http(self):
        made = allocator.Allocator(Fake(), monotonic=lambda: self.time)
        httpd = allocator.server(made, port=0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        url = f"http://REDACTED_IP:{httpd.server_address[1]}"
        with urllib.request.urlopen(url + "/metrics") as response:
            self.assertIn(b"capi_allocator_last_success_timestamp_seconds 0", response.read())
        with urllib.request.urlopen(url + "/healthz") as response:
            self.assertEqual(response.status, 200)
        self.time += 301
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(url + "/healthz")
        self.assertEqual(caught.exception.code, 503)
        caught.exception.close()

    def indexes(self, fake):
        return {n["metadata"]["name"]: allocator.index_of(n) for n in fake.nets}

    def net_ready(self, fake, name):
        condition = fake.net(name)["status"]["conditions"][0]
        return condition["status"], condition["reason"]

    def test_network_status(self):
        name = next(f"coder-{i}" for i in range(2000) if allocator.index_candidates(f"coder-{i}")[0] == 5)
        fake = Fake(networks=[network(name)])
        made = self.run_pass(fake)
        status = fake.net(name)["status"]
        self.assertEqual({k: status[k] for k in ("index", "address", "gateway", "bridge", "observedGeneration")},
                         {"index": 5, "address": "REDACTED_IP", "gateway": "REDACTED_IP", "bridge": "capiw5",
                          "observedGeneration": 1})
        self.assertEqual(self.net_ready(fake, name), ("True", "Assigned"))
        self.assertEqual((fake.made, made.failing, made.last_success), ([], 0, self.time))

    def test_networks_fill_every_index_once(self):
        fake = Fake(networks=[network(f"coder-{i:02}", i % 60) for i in range(65)])
        made = self.run_pass(fake)
        given = [i for i in self.indexes(fake).values() if i is not None]
        self.assertEqual(sorted(given), list(range(64)))
        left = next(n for n, i in self.indexes(fake).items() if i is None)
        self.assertEqual(self.net_ready(fake, left), ("False", "NoFreeIndex"))
        self.assertEqual(set(fake.net(left)["status"]), {"conditions", "observedGeneration"})
        self.assertEqual(made.failing, 0)

    def test_network_index_is_kept_after_a_restart(self):
        fake = Fake(networks=[network("a"), network("b", 1)])
        self.run_pass(fake)
        before = self.indexes(fake)
        fake.writes.clear()
        self.time += 60
        self.run_pass(fake)  # a new Allocator, with no memory
        self.assertEqual((fake.writes, self.indexes(fake)), ([], before))

    def test_network_index_is_free_once_the_object_is_gone(self):
        wanted = allocator.index_candidates("coder-new")[0]
        fake = Fake(networks=[network("coder-old", index=wanted, deletionTimestamp="2027-01-01T01:00:00Z"),
                              network("coder-new", 1)])
        self.run_pass(fake)
        self.assertNotEqual(allocator.index_of(fake.net("coder-new")), wanted)
        self.assertEqual([w[1] for w in fake.writes], ["coder-new"])
        fake.nets = [network("coder-new", 1)]
        self.run_pass(fake)
        self.assertEqual(allocator.index_of(fake.net("coder-new")), wanted)

    def test_network_being_deleted_gets_none(self):
        fake = Fake(networks=[network("a", deletionTimestamp="2027-01-01T01:00:00Z")])
        self.run_pass(fake)
        self.assertEqual(fake.writes, [])

    def test_network_index_0_is_held_and_derived_fields_are_repaired(self):
        name = next(f"coder-{i}" for i in range(2000) if allocator.index_candidates(f"coder-{i}")[0] == 0)
        fake = Fake(networks=[network("coder-zero", index=0), network(name, 1)])
        self.run_pass(fake)
        self.assertEqual(self.indexes(fake), {"coder-zero": 0, name: 1})
        self.assertEqual(fake.net("coder-zero")["status"]["address"], "REDACTED_IP")
        self.assertEqual(fake.net("coder-zero")["status"]["bridge"], "capiw0")

    def test_network_newer_one_does_not_take_a_held_index(self):
        # The one without an index is older than the holder, and starts at the held number.
        wanted = allocator.index_candidates("a")[0]
        fake = Fake(networks=[network("a"), network("b", 1, index=wanted)])
        self.run_pass(fake)
        self.assertEqual(allocator.index_of(fake.net("b")), wanted)
        self.assertNotEqual(allocator.index_of(fake.net("a")), wanted)

    def test_network_duplicate_index(self):
        fake = Fake(networks=[network("young", 5, index=3), network("old", 1, index=3)])
        made = self.run_pass(fake)
        self.assertEqual(self.indexes(fake), {"young": 3, "old": 3})
        self.assertEqual(self.net_ready(fake, "old"), ("True", "Assigned"))
        self.assertEqual(self.net_ready(fake, "young"), ("False", "DuplicateIndex"))
        self.assertEqual((made.failing, made.last_success), (1, 0))
        fake.nets = [fake.net("young")]
        made.run_pass()
        self.assertEqual(self.net_ready(fake, "young"), ("True", "Assigned"))
        self.assertEqual((made.failing, allocator.index_of(fake.net("young"))), (0, 3))

    def test_network_changed_meanwhile_is_not_overwritten(self):
        fake = Fake(networks=[network("a")])
        stale = fake.workspacenetworks()
        fake.net("a")["metadata"]["resourceVersion"] = "2"
        fake.workspacenetworks = lambda: copy.deepcopy(stale)
        made = self.run_pass(fake)
        self.assertEqual((fake.writes, made.failing), ([], 1))

    def test_network_step_failing_does_not_stop_the_clusters(self):
        fake = Fake([virtualcluster("dev")])
        fake.workspacenetworks = lambda: (_ for _ in ()).throw(OSError("no CRD"))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            made = self.run_pass(fake)
            made.run_pass()
        self.assertEqual(len(fake.slot_of("dev")), 1)
        self.assertEqual((made.failing, made.last_success), (1, 0))
        self.assertEqual(output.getvalue().count("error: workspace networks: OSError: no CRD"), 1)

    def test_cluster_step_failing_does_not_stop_the_networks(self):
        fake = Fake(networks=[network("a")])
        fake.virtualclusters = lambda: (_ for _ in ()).throw(OSError("down"))
        made = self.run_pass(fake)
        self.assertEqual(self.net_ready(fake, "a"), ("True", "Assigned"))
        self.assertEqual((made.failing, made.last_success), (1, 0))


if __name__ == "__main__":
    unittest.main()
