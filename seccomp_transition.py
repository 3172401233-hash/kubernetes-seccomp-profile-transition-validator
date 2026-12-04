"""Offline validator for seccomp RuntimeDefault -> Localhost transitions.

Pure local simulation: this module never talks to the Kubernetes API.
All inputs (pod security contexts, profile files, node version, container
statuses, restart events) are passed in as plain dicts or JSON.
"""

import json
import sys

ALLOW = "allow"
ERRNO = "errno"

STATE_OK = "ok"
STATE_ERRONEOUS_ALLOW = "erroneous_allow"
STATE_BLOCKED = "blocked"
STATE_STALE = "stale"
STATE_MISSING_PROFILE = "missing_profile"

SECCOMP_FIELD_SINCE = (1, 19, 0)

_RUNTIME_DEFAULT_ALLOWED = frozenset([
    "read", "write", "openat", "close", "stat", "fstat", "lseek", "mmap",
    "mprotect", "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "ioctl",
    "access", "pipe", "select", "sched_yield", "mremap", "msync", "mincore",
    "madvise", "dup", "nanosleep", "getpid", "socket", "connect", "accept",
    "sendto", "recvfrom", "bind", "listen", "getsockname", "getpeername",
    "setsockopt", "getsockopt", "clone", "fork", "vfork", "execve", "exit",
    "wait4", "kill", "uname", "fcntl", "flock", "fsync", "fdatasync",
    "getcwd", "chdir", "mkdir", "rmdir", "unlink", "readlink",
    "gettimeofday", "getrlimit", "getuid", "getgid", "geteuid", "getegid",
    "getppid", "arch_prctl", "futex", "set_tid_address", "exit_group",
    "epoll_wait", "epoll_ctl", "epoll_create1", "prlimit64", "getrandom",
    "statx",
])


def normalize_action(action):
    text = str(action).lower().replace("scmp_act_", "")
    return ALLOW if text in ("allow", "log") else ERRNO


def make_profile(name, default_action=ERRNO, rules=None):
    return {
        "name": name,
        "default_action": normalize_action(default_action),
        "rules": {k: normalize_action(v) for k, v in (rules or {}).items()},
    }


def load_profile(name, raw):
    """Accepts either {'default_action', 'rules'} or seccomp-style
    {'defaultAction', 'syscalls'} input."""
    if "defaultAction" in raw or "syscalls" in raw:
        return make_profile(
            name,
            raw.get("defaultAction", "SCMP_ACT_ERRNO"),
            raw.get("syscalls", {}),
        )
    return make_profile(
        name,
        raw.get("default_action", ERRNO),
        raw.get("rules", {}),
    )


def runtime_default_profile():
    return make_profile(
        "runtime/default", ERRNO, {s: ALLOW for s in _RUNTIME_DEFAULT_ALLOWED}
    )


def empty_profile():
    return make_profile("empty", ALLOW)


def profile_allows(profile, syscall):
    return profile["rules"].get(syscall, profile["default_action"]) == ALLOW


def parse_version(text):
    nums = []
    for part in str(text).lstrip("v").split(".")[:3]:
        digits = ""
        for ch in part:
            if ch.isdigit():
                digits += ch
            else:
                break
        nums.append(int(digits or 0))
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def kubelet_refuses_missing_profile(version):
    """Newer kubelets fail container creation when a Localhost profile is
    absent on the node; older ones silently fall back to an empty profile."""
    return parse_version(version) >= SECCOMP_FIELD_SINCE


def resolve_profile(spec, node, profiles, at_time):
    """Resolve the effective profile for a security-context spec on a node
    at a given time. Returns (profile, status, detail) where status is one
    of 'ok', 'fallback', 'blocked', 'missing'."""
    ptype = spec.get("type", "RuntimeDefault")
    if ptype == "Unconfined":
        return empty_profile(), "ok", "unconfined by spec"
    if ptype == "RuntimeDefault":
        return runtime_default_profile(), "ok", ""
    if ptype != "Localhost":
        raise ValueError("unknown seccompProfile type: %r" % ptype)
    name = spec.get("localhostProfile")
    if not name:
        return None, "missing", "localhostProfile name not set"
    profile = profiles.get(name)
    if profile is None:
        if kubelet_refuses_missing_profile(node["version"]):
            return None, "blocked", "profile %r has no profile file" % name
        return empty_profile(), "fallback", \
            "profile %r unknown; kubelet ignored it" % name
    synced_at = node.get("profile_sync", {}).get(name)
    if synced_at is None or synced_at > at_time:
        if kubelet_refuses_missing_profile(node["version"]):
            return None, "blocked", "profile %r not synced to node yet" % name
        return empty_profile(), "fallback", \
            "profile %r not synced; empty profile used" % name
    return profile, "ok", ""


def intended_profile_for(spec, profiles):
    ptype = spec.get("type", "RuntimeDefault")
    if ptype == "Localhost":
        profile = profiles.get(spec.get("localhostProfile"))
        return profile if profile is not None else runtime_default_profile()
    if ptype == "Unconfined":
        return empty_profile()
    return runtime_default_profile()


def _spec_timeline(pod, container, restart_events, now):
    """Return (running_spec, running_since) for a container, applying any
    restart events (which may carry a new seccompProfile spec)."""
    desired = container.get("seccompProfile", {"type": "RuntimeDefault"})
    running_spec = container.get("initialSeccompProfile", desired)
    running_since = pod.get("started_at", 0)
    events = [e for e in restart_events
              if e["pod"] == pod["name"]
              and e["container"] == container["name"]
              and e["time"] <= now]
    for event in sorted(events, key=lambda e: e["time"]):
        running_spec = event.get("seccompProfile", running_spec)
        running_since = event["time"]
    return running_spec, running_since


def evaluate_container(pod, container, node, profiles, restart_events, now):
    desired_spec = container.get("seccompProfile", {"type": "RuntimeDefault"})
    running_spec, running_since = _spec_timeline(
        pod, container, restart_events, now)
    running_profile, running_status, detail = resolve_profile(
        running_spec, node, profiles, running_since)
    intended = intended_profile_for(desired_spec, profiles)

    observed = set(container.get("observed_syscalls", []))
    erroneously_allowed = []
    if running_profile is not None:
        erroneously_allowed = sorted(
            s for s in observed
            if profile_allows(running_profile, s)
            and not profile_allows(intended, s))

    if running_status == "blocked":
        state = STATE_BLOCKED
    elif running_status == "missing":
        state = STATE_MISSING_PROFILE
    elif erroneously_allowed:
        state = STATE_ERRONEOUS_ALLOW
    elif running_spec != desired_spec:
        state = STATE_STALE
    else:
        state = STATE_OK

    return {
        "pod": pod["name"],
        "container": container["name"],
        "state": state,
        "running_profile": running_profile["name"] if running_profile else None,
        "desired_profile": intended["name"],
        "running_since": running_since,
        "erroneously_allowed_syscalls": erroneously_allowed,
        "detail": detail,
    }


def _recovery_action(result, pod_map, node, now):
    pod = pod_map[result["pod"]]
    container = next(c for c in pod["containers"]
                     if c["name"] == result["container"])
    spec = container.get("seccompProfile", {"type": "RuntimeDefault"})
    ptype = spec.get("type", "RuntimeDefault")
    if result["state"] == STATE_BLOCKED:
        action = "sync profile to node, then delete and recreate the pod"
    elif ptype == "Localhost":
        name = spec.get("localhostProfile")
        synced_at = node.get("profile_sync", {}).get(name)
        if synced_at is None or synced_at > now:
            action = ("wait for profile %r to sync to node, "
                      "then restart the container" % name)
        else:
            action = "restart the container to pick up profile %r" % name
    elif ptype == "RuntimeDefault":
        action = "restart the container to re-apply RuntimeDefault (rollback)"
    else:
        action = "restart the container"
    return {
        "pod": result["pod"],
        "container": result["container"],
        "state": result["state"],
        "erroneously_allowed_syscalls": result["erroneously_allowed_syscalls"],
        "action": action,
    }


def evaluate_cluster(cluster, now=None):
    """Evaluate every container of every pod.

    cluster = {
      "node": {"name": ..., "version": "v1.27.3",
               "profile_sync": {"my-profile": 12}},
      "profiles": {"my-profile": {...}},
      "pods": [{"name": ..., "started_at": 0,
                "containers": [{"name": ..., "seccompProfile": {...},
                                "initialSeccompProfile": {...},
                                "observed_syscalls": [...]}]}],
      "restart_events": [{"pod": ..., "container": ..., "time": ...,
                          "seccompProfile": {...}}],
    }
    """
    node = cluster["node"]
    profiles = {name: load_profile(name, raw)
                for name, raw in cluster.get("profiles", {}).items()}
    restart_events = cluster.get("restart_events", [])
    if now is None:
        now = cluster.get("now", 0)

    results = []
    pod_map = {}
    for pod in cluster.get("pods", []):
        pod_map[pod["name"]] = pod
        for container in pod["containers"]:
            results.append(evaluate_container(
                pod, container, node, profiles, restart_events, now))

    rank = {STATE_ERRONEOUS_ALLOW: 0, STATE_BLOCKED: 1,
            STATE_MISSING_PROFILE: 1, STATE_STALE: 2}
    recovery = [_recovery_action(r, pod_map, node, now)
                for r in results if r["state"] != STATE_OK]
    recovery.sort(key=lambda a: (
        rank[a["state"]],
        -len(a["erroneously_allowed_syscalls"]),
        a["pod"], a["container"]))

    return {
        "node": node.get("name", "node"),
        "now": now,
        "containers": results,
        "erroneous_allows": [
            {"pod": r["pod"], "container": r["container"],
             "syscalls": r["erroneously_allowed_syscalls"]}
            for r in results if r["state"] == STATE_ERRONEOUS_ALLOW
        ],
        "blocked_pods": sorted({
            r["pod"] for r in results
            if r["state"] in (STATE_BLOCKED, STATE_MISSING_PROFILE)
        }),
        "recovery_order": recovery,
    }


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: python seccomp_transition.py INPUT.json\n")
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        cluster = json.load(fh)
    now = cluster.get("now", 0)
    report = evaluate_cluster(cluster, now=now)
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
