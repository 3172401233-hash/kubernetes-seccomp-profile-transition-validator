import unittest

from seccomp_transition import (
    STATE_BLOCKED,
    STATE_ERRONEOUS_ALLOW,
    STATE_MISSING_PROFILE,
    STATE_OK,
    STATE_STALE,
    evaluate_cluster,
    parse_version,
)

STRICT_PROFILE = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "syscalls": {"read": "SCMP_ACT_ALLOW", "write": "SCMP_ACT_ALLOW",
                 "openat": "SCMP_ACT_ALLOW", "exit_group": "SCMP_ACT_ALLOW"},
}

LOCALHOST_SPEC = {"type": "Localhost", "localhostProfile": "strict"}
RUNTIME_DEFAULT_SPEC = {"type": "RuntimeDefault"}

NEW_NODE = {"name": "node-a", "version": "v1.27.3", "profile_sync": {}}
OLD_NODE = {"name": "node-old", "version": "v1.18.9", "profile_sync": {}}


def make_pod(name, spec, observed=(), started_at=0, initial=None):
    container = {
        "name": "app",
        "seccompProfile": spec,
        "observed_syscalls": list(observed),
    }
    if initial is not None:
        container["initialSeccompProfile"] = initial
    return {"name": name, "started_at": started_at, "containers": [container]}


def container_state(report, pod, container="app"):
    for entry in report["containers"]:
        if entry["pod"] == pod and entry["container"] == container:
            return entry
    raise AssertionError("container not found: %s/%s" % (pod, container))


class VersionParsingTest(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(parse_version("v1.27.3"), (1, 27, 3))
        self.assertEqual(parse_version("1.18"), (1, 18, 0))
        self.assertEqual(parse_version("v1.19.0-rc.1"), (1, 19, 0))


class ProfileUpdateTest(unittest.TestCase):
    def test_synced_profile_applies_on_restart(self):
        node = dict(NEW_NODE, profile_sync={"strict": 5})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("web", LOCALHOST_SPEC,
                              observed=["read", "ptrace"])],
            "restart_events": [
                {"pod": "web", "container": "app", "time": 10},
            ],
            "now": 20,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_OK)
        self.assertEqual(entry["running_profile"], "strict")
        self.assertEqual(entry["erroneously_allowed_syscalls"], [])
        self.assertEqual(report["recovery_order"], [])

    def test_runtime_default_unchanged(self):
        cluster = {
            "node": NEW_NODE,
            "profiles": {},
            "pods": [make_pod("web", RUNTIME_DEFAULT_SPEC,
                              observed=["read", "write"])],
            "restart_events": [],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_OK)
        self.assertEqual(entry["running_profile"], "runtime/default")


class NodeSyncDelayTest(unittest.TestCase):
    def test_restart_before_sync_blocks_on_new_kubelet(self):
        node = dict(NEW_NODE, profile_sync={"strict": 100})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("web", LOCALHOST_SPEC)],
            "restart_events": [
                {"pod": "web", "container": "app", "time": 10},
            ],
            "now": 20,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_BLOCKED)
        self.assertIsNone(entry["running_profile"])
        self.assertEqual(report["blocked_pods"], ["web"])
        self.assertEqual(report["recovery_order"][0]["action"],
                         "sync profile to node, then delete and recreate the pod")

    def test_restart_before_sync_falls_back_to_empty_on_old_kubelet(self):
        node = dict(OLD_NODE, profile_sync={"strict": 100})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("web", LOCALHOST_SPEC,
                              observed=["read", "ptrace", "mount"])],
            "restart_events": [
                {"pod": "web", "container": "app", "time": 10},
            ],
            "now": 20,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_ERRONEOUS_ALLOW)
        self.assertEqual(entry["running_profile"], "empty")
        self.assertEqual(entry["erroneously_allowed_syscalls"],
                         ["mount", "ptrace"])
        self.assertEqual(report["erroneous_allows"], [{
            "pod": "web", "container": "app",
            "syscalls": ["mount", "ptrace"],
        }])
        self.assertIn("wait for profile 'strict' to sync",
                      report["recovery_order"][0]["action"])

    def test_restart_after_sync_recovers(self):
        node = dict(NEW_NODE, profile_sync={"strict": 15})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("web", LOCALHOST_SPEC)],
            "restart_events": [
                {"pod": "web", "container": "app", "time": 10},
                {"pod": "web", "container": "app", "time": 20},
            ],
            "now": 30,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_OK)
        self.assertEqual(entry["running_profile"], "strict")
        self.assertEqual(entry["running_since"], 20)


class MissingProfileTest(unittest.TestCase):
    def test_missing_profile_file_blocks_new_kubelet(self):
        cluster = {
            "node": NEW_NODE,
            "profiles": {},
            "pods": [make_pod("web", LOCALHOST_SPEC)],
            "restart_events": [],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_BLOCKED)
        self.assertEqual(report["blocked_pods"], ["web"])

    def test_missing_profile_file_falls_back_on_old_kubelet(self):
        cluster = {
            "node": OLD_NODE,
            "profiles": {},
            "pods": [make_pod("web", LOCALHOST_SPEC, observed=["ptrace"])],
            "restart_events": [],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_ERRONEOUS_ALLOW)
        self.assertEqual(entry["erroneously_allowed_syscalls"], ["ptrace"])

    def test_localhost_without_name_is_missing(self):
        cluster = {
            "node": NEW_NODE,
            "profiles": {},
            "pods": [make_pod("web", {"type": "Localhost"})],
            "restart_events": [],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_MISSING_PROFILE)
        self.assertEqual(report["blocked_pods"], ["web"])


class OldPodTest(unittest.TestCase):
    def test_old_pod_keeps_runtime_default_until_restart(self):
        node = dict(NEW_NODE, profile_sync={"strict": 5})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("legacy", LOCALHOST_SPEC,
                              initial=RUNTIME_DEFAULT_SPEC)],
            "restart_events": [],
            "now": 20,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "legacy")
        self.assertEqual(entry["state"], STATE_STALE)
        self.assertEqual(entry["running_profile"], "runtime/default")
        self.assertEqual(entry["desired_profile"], "strict")
        self.assertEqual(report["erroneous_allows"], [])
        self.assertEqual(len(report["recovery_order"]), 1)


class RollbackTest(unittest.TestCase):
    def test_rollback_to_runtime_default_needs_restart(self):
        node = dict(OLD_NODE, profile_sync={})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("web", RUNTIME_DEFAULT_SPEC,
                              initial=LOCALHOST_SPEC,
                              observed=["read", "ptrace", "reboot"])],
            "restart_events": [
                {"pod": "web", "container": "app", "time": 5},
            ],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_ERRONEOUS_ALLOW)
        self.assertEqual(entry["running_profile"], "empty")
        self.assertEqual(entry["desired_profile"], "runtime/default")
        self.assertEqual(entry["erroneously_allowed_syscalls"],
                         ["ptrace", "reboot"])
        action = report["recovery_order"][0]["action"]
        self.assertIn("rollback", action)

    def test_restart_after_rollback_recovers(self):
        node = dict(OLD_NODE, profile_sync={})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [make_pod("web", RUNTIME_DEFAULT_SPEC,
                              initial=LOCALHOST_SPEC,
                              observed=["ptrace"])],
            "restart_events": [
                {"pod": "web", "container": "app", "time": 5},
                {"pod": "web", "container": "app", "time": 8,
                 "seccompProfile": RUNTIME_DEFAULT_SPEC},
            ],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        entry = container_state(report, "web")
        self.assertEqual(entry["state"], STATE_OK)
        self.assertEqual(entry["running_profile"], "runtime/default")


class RecoveryOrderTest(unittest.TestCase):
    def test_erroneous_allow_ranked_before_blocked_and_stale(self):
        node = dict(NEW_NODE, profile_sync={"strict": 100})
        old_node = dict(OLD_NODE, profile_sync={"strict": 100})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [
                make_pod("blocked-pod", LOCALHOST_SPEC),
                make_pod("stale-pod", LOCALHOST_SPEC,
                         initial=RUNTIME_DEFAULT_SPEC),
            ],
            "restart_events": [
                {"pod": "blocked-pod", "container": "app", "time": 10},
            ],
            "now": 20,
        }
        report = evaluate_cluster(cluster)
        self.assertEqual([a["pod"] for a in report["recovery_order"]],
                         ["blocked-pod", "stale-pod"])

        cluster["node"] = old_node
        cluster["pods"][0]["containers"][0]["observed_syscalls"] = \
            ["ptrace", "mount"]
        report = evaluate_cluster(cluster)
        self.assertEqual(report["recovery_order"][0]["pod"], "blocked-pod")
        self.assertEqual(report["recovery_order"][0]["state"],
                         STATE_ERRONEOUS_ALLOW)

    def test_higher_exposure_recovers_first(self):
        node = dict(OLD_NODE, profile_sync={})
        cluster = {
            "node": node,
            "profiles": {"strict": STRICT_PROFILE},
            "pods": [
                make_pod("low", LOCALHOST_SPEC, observed=["ptrace"]),
                make_pod("high", LOCALHOST_SPEC,
                         observed=["ptrace", "mount", "reboot"]),
            ],
            "restart_events": [],
            "now": 10,
        }
        report = evaluate_cluster(cluster)
        self.assertEqual([a["pod"] for a in report["recovery_order"]],
                         ["high", "low"])


if __name__ == "__main__":
    unittest.main()
