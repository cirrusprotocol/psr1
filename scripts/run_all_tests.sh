#!/usr/bin/env bash
# Integration test lifecycle manager.
# Each of the 8 validator-backed integration suites runs in its own isolated validator session
# (start validator → deploy → test → teardown) to prevent verifier config state
# from bleeding between suites.
#
# Usage:
#   bash scripts/run_all_tests.sh              # build + test
#   bash scripts/run_all_tests.sh --skip-build # skip anchor build (reuse existing .so)
#   bash scripts/run_all_tests.sh --psr1-e2e   # PSR-1 B14 local-validator rehearsal (no build)

set -euo pipefail
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"

red()    { printf "\033[1;31m%s\033[0m\n" "$*"; }
yellow() { printf "\033[1;33m%s\033[0m\n" "$*"; }
green()  { printf "\033[1;32m%s\033[0m\n" "$*"; }
bold()   { printf "\033[1m%s\033[0m\n"    "$*"; }

SKIP_BUILD=false
PSR1_E2E=false
for arg in "$@"; do
  case "$arg" in
    --skip-build) SKIP_BUILD=true ;;
    --psr1-e2e) PSR1_E2E=true ;;
    *) red "Unknown argument: $arg"; echo "Usage: $0 [--skip-build]"; exit 1 ;;
  esac
done

SO_PATH="target/deploy/shielded_pool_anchor.so"
KEYPAIR_PATH="target/deploy/shielded_pool_anchor-keypair.json"
LOCALNET_URL="http://127.0.0.1:8899"
# solana-test-validator pre-funds ~/.config/solana/id.json with SOL
TEST_WALLET="${HOME}/.config/solana/id.json"

export ANCHOR_PROVIDER_URL="$LOCALNET_URL"
export ANCHOR_WALLET="$TEST_WALLET"

PASS_COUNT=0
FAIL_COUNT=0
SUITE_RESULTS=()
VALIDATOR_PID=""

cleanup() {
  if [ -n "$VALIDATOR_PID" ]; then
    kill "$VALIDATOR_PID" 2>/dev/null || true
    wait "$VALIDATOR_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

# ── PSR-1 Lite V1 B14: local-validator end-to-end rehearsal (--psr1-e2e) ──────
# Dispatched before the build section, so the mock-verifier build below never runs in
# this mode and the reviewed target/deploy/shielded_pool_anchor.so is never overwritten.
# The program is loaded at genesis at the IDL address (B14 SA-B14-03); nothing is deployed.
#
# Venue (V7-NETNS-1, adopted): an N0 supervisor and one fixed N1 session worker, both the
# program embedded below, run with the installed /usr/bin/python3 -I. The supervisor records
# the invoking context, starts the worker through /usr/bin/unshare --user --map-root-user --net
# (no PID or mount namespace) and durably records the corroborated identity handshake before
# it permits private-loopback setup. The worker then checks N1's topology, starts the validator
# with the V7 §5.1 step-4 argv unchanged, and runs the 30-second health check and the venue
# gate (three-port ownership and containment, separate N0 connection classification). Only
# then does it run the suite. Venue evidence is written under PSR1_B14_EVIDENCE_DIR, which is
# required. The exit status is the suite's only when venue, cleanup and post-checks all pass.
if [ "$PSR1_E2E" = true ]; then
  if [ "$#" -ne 1 ]; then
    red "--psr1-e2e takes no other argument (got: $*)"
    exit 1
  fi
  B14_MOCK_MARKER="target/deploy/.shielded_pool_anchor_mock_verifier_local_test_only"
  if [ -e "$B14_MOCK_MARKER" ]; then
    red "Refusing --psr1-e2e: mock-verifier marker present ($B14_MOCK_MARKER)"
    exit 1
  fi
  if [ ! -f "$SO_PATH" ]; then
    red "Refusing --psr1-e2e: $SO_PATH is absent"
    exit 1
  fi
  if ! bash scripts/ops/check_deploy_artifact_not_mock.sh "$SO_PATH"; then
    red "Refusing --psr1-e2e: the non-mock artifact guard failed for $SO_PATH"
    exit 1
  fi
  IFS= read -r -d '' B14_VENUE_PY <<'B14_VENUE_PY_END' || true
# PSR-1 Lite V1 B14 — V7-NETNS-1 venue: the N0 supervisor and the fixed N1 session worker.
# Embedded in scripts/run_all_tests.sh and run only by its --psr1-e2e mode, as
#   python3 -I -c <this code> supervisor          (N0, started by the script)
#   python3 -I -c <this code> worker <fixed args> (N1, started by the supervisor through unshare)
# Every stage record is created exclusively and fsynced with its directory. Nothing here edits
# the repository, host networking, firewall, sysctls, permissions or settings.
import ctypes
import errno
import hashlib
import ipaddress
import json
import os
import platform
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

NS_NAMES = ("user", "net", "pid", "mnt", "uts", "ipc", "cgroup", "time")
SHARED_NS = ("pid", "mnt", "uts", "ipc", "cgroup", "time")
STATUS_FIELDS = ("Name", "Pid", "PPid", "Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb",
                 "NoNewPrivs", "Seccomp", "Seccomp_filters")
UNTRANSLATED = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "Seccomp_filters")
UNSHARE, IP, SS, PY = "/usr/bin/unshare", "/usr/bin/ip", "/usr/bin/ss", "/usr/bin/python3"
RPC_URL = "http://127.0.0.1:8899"
PORTS = (8899, 8900, 9900)
VALIDATOR_SHA256 = "3e95fbfaf4c2b2b4a2892b3e4dfad43e542450ca949e523591d5f669c55c2ec0"
VALIDATOR_REVISION = "437252fc4371f0050072cd4db44c295e3317e871"
VALIDATOR_VERSION = "3.1.13"
SO_PATH = "target/deploy/shielded_pool_anchor.so"
RTF_REJECT = 0x0200
REJECT_TYPES = ("unreachable", "prohibit", "blackhole", "throw")
UNREACHABLE = ("Network is unreachable", "No route to host")
ZERO128 = "0" * 32
PR_SET_PDEATHSIG = 1
PR_SET_CHILD_SUBREAPER = 36
HEALTH_DEADLINE_S = 30  # V7 §5.1 step 5: one 30-second bound, including time inside blocking slot probes
# Supervisor waits for worker events: liveness bounds per stage, distinct from the health deadline.
WAIT_IDENTITY_S, WAIT_TOPOLOGY_S, WAIT_VALIDATOR_STARTED_S = 60, 60, 120
WAIT_READY_S, WAIT_RUNNER_STARTED_S, WAIT_TEARDOWN_S = 300, 300, 180
WAIT_FEATURE_STATUS_S = 180
FEATURE_STATUS_ARGV = ["solana", "feature", "status", "--url", RPC_URL]  # V7 §9.5, run in N1 only
E01_REQUEST = re.compile(r"^e01_request_pid(\d+)\.json$")
CODE_BEGIN = "IFS= read -r -d '' B14_VENUE_PY <<'B14_VENUE_PY_END' || true\n"
CODE_END = "\nB14_VENUE_PY_END\n"
PROTECTED = ("lib/psr1/accounts.ts", "lib/psr1/transition_intent.ts", "lib/psr1/replacement_gate.ts",
             "lib/psr1/history.ts", "lib/psr1/recipient.ts", "lib/psr1/instruction.ts", "lib/psr1/deployment.ts",
             "lib/psr1/proof_compression.ts", "lib/psr1/attempt_lifecycle.ts", "tests/psr1_client_flow.ts",
             "scripts/ops/check_hard_freeze_diff.sh", "scripts/ops/check_deploy_artifact_not_mock.sh",
             "scripts/ops/check_security_test_inventory.sh", SO_PATH, "idl/shielded_pool_anchor.json",
             "package.json", "package-lock.json", ".github/workflows/ci.yml")
AUTHORIZED = ("scripts/ops/psr1_lite_v1_submission.ts", "tests/psr1_lite_v1_e2e.ts", "scripts/run_all_tests.sh",
              "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md")


class Stop(Exception):
    """A failed prerequisite or required observation: the session stops; no retry."""


class Term(BaseException):
    pass


def on_signal(signum, frame):
    raise Term("signal %d" % signum)


def stamp():
    n = time.time_ns()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(n // 10**9)) + "." + str(n % 10**9).zfill(9) + "Z"


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_text(path):
    with open(path) as f:
        return f.read()


def read_or_unknown(path):
    try:
        return read_text(path)
    except OSError as e:
        return "UNKNOWN " + repr(e)


def status_fields(text):
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key in STATUS_FIELDS:
            out[key] = value.strip()
    return out


def ns_ids(pid="self"):
    out = {}
    for n in NS_NAMES:
        try:
            out[n] = os.readlink("/proc/%s/ns/%s" % (pid, n))
        except OSError as e:
            out[n] = "UNKNOWN " + repr(e)
    return out


def identity(pid="self"):
    base = "/proc/%s" % pid
    st = read_text(base + "/status")
    return dict(namespace_ids=ns_ids(pid), uid_map=read_text(base + "/uid_map"), gid_map=read_text(base + "/gid_map"),
                setgroups=read_text(base + "/setgroups"), status_fields=status_fields(st), status_raw=st)


def ancestry(start):
    chain, pid, seen = [], start, set()
    while pid > 0 and pid not in seen and len(chain) < 40:
        seen.add(pid)
        try:
            fields = status_fields(read_text("/proc/%d/status" % pid))
        except OSError as e:
            chain.append(dict(pid=pid, unknown=repr(e)))
            break
        chain.append(dict(pid=pid, status_fields=fields, namespace_ids=ns_ids(pid)))
        pid = int(fields.get("PPid", "0"))
    return chain


def parse_map(text):
    return [tuple(int(x) for x in line.split()) for line in text.splitlines() if line.strip()]


def run(argv, timeout=60, **kw):
    start = stamp()
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, **kw)
        rec = dict(argv=argv, start_utc=start, end_utc=stamp(), exit_status=r.returncode, stdout=r.stdout,
                   stderr=r.stderr)
    except (OSError, subprocess.TimeoutExpired) as e:
        rec = dict(argv=argv, start_utc=start, end_utc=stamp(), exit_status=None, stdout="", stderr="",
                   error=repr(e))
    return rec


def required(rec, what):
    if rec["exit_status"] != 0:
        raise Stop("%s failed: %r exit %r %s" % (what, rec["argv"], rec["exit_status"], rec.get("error", "")))
    return rec["stdout"]


def json_list(text):
    return json.loads(text) if text.strip() else []


# ── topology predicates ──────────────────────────────────────────────────────
def netdev_names(text):
    return sorted(line.split(":", 1)[0].strip() for line in text.splitlines()[2:] if ":" in line)


def fib_local_ipv4(text):
    out, last = set(), None
    for line in text.splitlines():
        m = re.match(r"^\s*[|+]-- (\d+\.\d+\.\d+\.\d+)", line)
        if m:
            last = m.group(1)
            continue
        if last and re.match(r"^\s*/32 host LOCAL\s*$", line):
            out.add(last)
    return sorted(out)


def netlink_violations(links, addresses, routes4, routes6, lookups):
    v = []
    names = [link.get("ifname") for link in links]
    if names != ["lo"]:
        v.append("links are not exactly [lo]: %r" % names)
    for link in links:
        if link.get("ifname") == "lo":
            if "UP" not in link.get("flags", []):
                v.append("lo flags lack UP: %r" % link.get("flags"))
            if link.get("link_type") != "loopback":
                v.append("lo link_type %r" % link.get("link_type"))
    has_v4_loopback = False
    for a in addresses:
        if a.get("ifname") != "lo":
            v.append("address entry on %r" % a.get("ifname"))
        for info in a.get("addr_info", []):
            addr = ipaddress.ip_address(info["local"])
            if not addr.is_loopback:
                v.append("non-loopback address %s" % info["local"])
            if info["local"] == "127.0.0.1":
                has_v4_loopback = True
    if not has_v4_loopback:
        v.append("127.0.0.1 absent")
    for fam, routes in (("inet", routes4), ("inet6", routes6)):
        for r in routes:
            if r.get("type") in REJECT_TYPES:
                continue
            if r.get("dev") != "lo":
                v.append("%s route not on lo: %r" % (fam, r))
            for key in ("gateway", "via", "nexthops", "encap", "newdst"):
                if key in r:
                    v.append("%s route has %s: %r" % (fam, key, r))
            dst = r.get("dst")
            if dst in (None, "default"):
                v.append("%s default route: %r" % (fam, r))
            else:
                net = ipaddress.ip_network(dst, strict=False)
                if not (net.is_loopback or net.is_multicast):
                    v.append("%s route to %s" % (fam, dst))
    for rec in lookups:
        if not (rec["exit_status"] not in (0, None) and rec["stdout"].strip() in ("", "[]")
                and any(m in rec["stderr"] for m in UNREACHABLE)):
            v.append("route lookup not unreachable: %r" % rec["argv"])
    return v


def proc_view_violations(v):
    out = []
    if netdev_names(v["dev"]) != ["lo"]:
        out.append("net/dev interfaces %r" % netdev_names(v["dev"]))
    for line in v["if_inet6"].splitlines():
        f = line.split()
        if len(f) != 6 or f[5] != "lo" or f[0] != ZERO128[:-1] + "1":
            out.append("if_inet6 entry %r" % line)
    for line in v["route"].splitlines()[1:]:
        f = line.split()
        if f and (f[0] != "lo" or f[1] == "00000000"):
            out.append("IPv4 main route %r" % line)
    for line in v["ipv6_route"].splitlines():
        f = line.split()
        if len(f) != 10:
            out.append("malformed ipv6_route %r" % line)
        elif f[9] != "lo":
            out.append("IPv6 route not on lo %r" % line)
        elif f[4] != ZERO128:
            out.append("IPv6 next hop %r" % line)
        elif f[0] == ZERO128 and f[1] == "00" and not int(f[8], 16) & RTF_REJECT:
            out.append("IPv6 non-reject default %r" % line)
    local4 = fib_local_ipv4(v["fib_trie"])
    if "127.0.0.1" not in local4 or any(not ipaddress.ip_address(a).is_loopback for a in local4):
        out.append("fib_trie local IPv4 %r" % local4)
    return out


def reject_null_routes(ipv6_route):
    return [line for line in ipv6_route.splitlines()
            if line.split()[:2] == [ZERO128, "00"] and int(line.split()[8], 16) & RTF_REJECT]


def proc_net_views(pid):
    return {k: read_text("/proc/%s/net/%s" % (pid, k)) for k in ("dev", "if_inet6", "route", "ipv6_route", "fib_trie")}


def netlink_topology():
    recs = dict(links=run([IP, "-j", "link", "show"]), addresses=run([IP, "-j", "address", "show"]),
                routes4=run([IP, "-j", "-4", "route", "show", "table", "all"]),
                routes6=run([IP, "-j", "-6", "route", "show", "table", "all"]))
    parsed = {k: json_list(required(r, "netlink " + k)) for k, r in recs.items()}
    return parsed, recs


# ── sockets ──────────────────────────────────────────────────────────────────
def tcp_rows(text):
    rows = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        addr_hex, port_hex = f[1].rsplit(":", 1)
        rows.append(dict(raw=line.strip(), local_addr_hex=addr_hex, local_port=int(port_hex, 16), state=f[3],
                         inode=f[9]))
    return rows


def listen_rows(rows, port):
    return [r for r in rows if r["state"] == "0A" and r["local_port"] == port]


def addr_label(hexaddr):
    if hexaddr == "00000000":
        return "0.0.0.0 (IPv4 wildcard; not a literal loopback bind)"
    if hexaddr == "0100007F":
        return "127.0.0.1 (IPv4 literal loopback)"
    return "OTHER %s" % hexaddr


def fd_socket_inodes(pid):
    out = {}
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            link = os.readlink("/proc/%d/fd/%s" % (pid, fd))
        except OSError:
            continue
        if link.startswith("socket:[") and link.endswith("]"):
            out.setdefault(link[8:-1], []).append(int(fd))
    return out


def inode_holders(inodes):
    holders, unreadable = {i: [] for i in inodes}, 0
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            fds = os.listdir("/proc/%s/fd" % name)
        except OSError:
            unreadable += 1
            continue
        for fd in fds:
            try:
                link = os.readlink("/proc/%s/fd/%s" % (name, fd))
            except OSError:
                continue
            if link.startswith("socket:[") and link[8:-1] in holders:
                holders[link[8:-1]].append(int(name))
    return {i: sorted(set(p)) for i, p in holders.items()}, unreadable


def port_checks(vpid, tcp, tcp6, vinodes, holders, ss_by_port):
    """Per port: IPv4 listener(s) only at 0.0.0.0/127.0.0.1, exclusively held by the validator."""
    rows4, rows6 = tcp_rows(tcp), tcp_rows(tcp6)
    result, ok = {}, True
    for p in PORTS:
        l4, l6 = listen_rows(rows4, p), listen_rows(rows6, p)
        ss = ss_by_port[str(p)]
        ss_lines = [line for line in ss["stdout"].splitlines() if line.strip()]
        ss_pids = sorted({int(x) for x in re.findall(r"pid=(\d+),", ss["stdout"])})
        c = dict(
            ipv4_listener_present=len(l4) >= 1,
            ipv4_addresses_permitted=all(r["local_addr_hex"] in ("00000000", "0100007F") for r in l4),
            no_ipv6_listener=l6 == [],
            inodes_in_validator_fds=all(r["inode"] in vinodes for r in l4 + l6),
            holders_exclusively_validator=all(holders.get(r["inode"]) == [vpid] for r in l4 + l6),
            ss_rows_owned_by_validator=(ss["exit_status"] == 0 and len(ss_lines) == len(l4) + len(l6)
                                        and ss_pids == [vpid]),
        )
        result[str(p)] = dict(checks=c, listen_rows_ipv4=l4, listen_rows_ipv6=l6,
                              actual_addresses=[addr_label(r["local_addr_hex"]) for r in l4], ss=ss,
                              holders={r["inode"]: holders.get(r["inode"]) for r in l4 + l6})
        ok = ok and all(c.values())
    return ok, result


def ss_ports():
    return {str(p): run([SS, "-H", "-ltnpe", "( sport = :%d )" % p]) for p in PORTS}


# ── N0 connection evidence (REFUSED_ALL is the only conclusive negative) ─────
def classify_connect(exc):
    if exc is None:
        return "CONNECTED"
    if isinstance(exc, OSError) and exc.errno == errno.ECONNREFUSED:
        return "REFUSED"
    return "INCONCLUSIVE"


def try_connect(addr, port):
    rec, s, exc = dict(target=[addr, port], start_utc=stamp()), None, None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect((addr, port))
        rec.update(local=list(s.getsockname()), peer=list(s.getpeername()))
    except OSError as e:
        exc = e
    finally:
        if s is not None:
            s.close()
    code = getattr(exc, "errno", None)
    rec.update(classification=classify_connect(exc), errno=code,
               errno_name=errno.errorcode.get(code) if code is not None else None,
               exception=None if exc is None else repr(exc), end_utc=stamp())
    return rec


def connection_evidence(attempts, skipped_reason):
    classes = [a["classification"] for a in attempts]
    if skipped_reason is not None:
        status, reason = "NOT_RUN", skipped_reason
    elif not attempts:
        status, reason = "NOT_RUN", "no N0 IPv4 target address; no attempt made"
    elif "CONNECTED" in classes:
        status, reason = "CONNECTED", "an N0 connection to a service port was established"
    elif all(c == "REFUSED" for c in classes):
        status, reason = "REFUSED_ALL", "every N0 attempt was refused with ECONNREFUSED"
    else:
        status = "INCONCLUSIVE"
        reason = "non-refusal outcome(s): %r" % sorted(
            {str(a.get("errno_name") or a.get("exception")) for a in attempts if a["classification"] != "REFUSED"})
    return dict(status=status, reason=reason, attempt_count=len(attempts), classifications=classes,
                conclusive_negative=status == "REFUSED_ALL")


# ── identity handshake ───────────────────────────────────────────────────────
def identity_checks(parent, child_self, observed, launched_pid, uid, gid):
    checks = []

    def add(name, ok, detail):
        checks.append(dict(check=name, ok=bool(ok), detail=detail))

    pn, cn, on = parent["namespace_ids"], child_self["namespace_ids"], observed["namespace_ids"]
    add("worker_is_launched_process", child_self["pid"] == launched_pid,
        dict(reported=child_self["pid"], launched=launched_pid))
    add("worker_parent_is_supervisor", child_self["ppid"] == parent["pid"],
        dict(reported_ppid=child_self["ppid"], supervisor=parent["pid"]))
    add("namespace_ids_readable", all(isinstance(v, str) and v.startswith(k + ":[") for d in (pn, cn, on)
                                      for k, v in d.items()), dict(parent=pn, child_self=cn, observed=on))
    add("self_report_equals_supervisor_observation", cn == on, dict(child_self=cn, observed=on))
    add("net_differs_from_n0", on.get("net") != pn.get("net"), dict(n0=pn.get("net"), n1=on.get("net")))
    add("user_differs_from_n0", on.get("user") != pn.get("user"), dict(n0=pn.get("user"), n1=on.get("user")))
    for n in SHARED_NS:
        add(n + "_namespace_shared", on.get(n) == pn.get(n), dict(n0=pn.get(n), n1=on.get(n)))
    for kind, idv in (("uid", uid), ("gid", gid)):
        maps = [parse_map(observed[kind + "_map"]), parse_map(child_self[kind + "_map"])]
        add(kind + "_map_root_to_invoker", maps == [[(0, idv, 1)], [(0, idv, 1)]],
            dict(observed=observed[kind + "_map"], child_self=child_self[kind + "_map"]))
    add("setgroups_deny", observed["setgroups"].strip() == child_self["setgroups"].strip() == "deny",
        dict(observed=observed["setgroups"], child_self=child_self["setgroups"]))
    add("worker_self_ids_namespace_root", child_self["resuid"] == [0, 0, 0] and child_self["resgid"] == [0, 0, 0],
        dict(resuid=child_self["resuid"], resgid=child_self["resgid"]))
    of, sf = observed["status_fields"], child_self["status_fields"]
    add("supervisor_view_worker_ids_invoker",
        of.get("Uid", "").split() == [str(uid)] * 4 and of.get("Gid", "").split() == [str(gid)] * 4,
        dict(Uid=of.get("Uid"), Gid=of.get("Gid")))
    add("capability_nnp_seccomp_fields_present",
        all(k in of and k in sf and k in parent["status_fields"] for k in UNTRANSLATED), {})
    add("capability_nnp_seccomp_self_equals_observed", all(of.get(k) == sf.get(k) for k in UNTRANSLATED),
        {k: dict(observed=of.get(k), child_self=sf.get(k)) for k in UNTRANSLATED})
    return checks


# ── durable records ──────────────────────────────────────────────────────────
class Records:
    def __init__(self, directory):
        self.dir, self.n = directory, 0

    def fsync_dir(self):
        fd = os.open(self.dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def write(self, name, obj, numbered=True):
        if numbered:
            self.n += 1
            name = "%02d_%s" % (self.n, name)
        data = obj if isinstance(obj, bytes) else (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()
        fd = os.open(os.path.join(self.dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        self.fsync_dir()
        return name, hashlib.sha256(data).hexdigest()


class Channel:
    """JSON lines over inherited pipe fds."""

    def __init__(self, rfd, wfd):
        self.rfd, self.wfd, self.buf, self.eof = rfd, wfd, b"", False

    def send(self, obj):
        data = (json.dumps(obj, sort_keys=True) + "\n").encode()
        while data:
            data = data[os.write(self.wfd, data):]

    def recv(self, timeout):
        deadline = None if timeout is None else time.monotonic() + timeout
        while b"\n" not in self.buf:
            if self.eof:
                return None
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise Stop("no message within %.0f s" % timeout)
            readable, _, _ = select.select([self.rfd], [], [], remaining)
            if readable:
                chunk = os.read(self.rfd, 1 << 16)
                if chunk:
                    self.buf += chunk
                else:
                    self.eof = True
        line, _, self.buf = self.buf.partition(b"\n")
        return json.loads(line)


def poll_message(ch, timeout):
    """One complete message if available within timeout; {'cmd': 'EOF'} when the peer closed."""
    if b"\n" not in ch.buf and not ch.eof:
        readable, _, _ = select.select([ch.rfd], [], [], timeout)
        if readable:
            chunk = os.read(ch.rfd, 1 << 16)
            if chunk:
                ch.buf += chunk
            else:
                ch.eof = True
    if b"\n" in ch.buf:
        line, _, ch.buf = ch.buf.partition(b"\n")
        return json.loads(line)
    return {"cmd": "EOF"} if ch.eof else None


def proc_table():
    rows = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            stat = read_text("/proc/%s/stat" % name)
            f = stat[stat.rindex(")") + 2:].split()
            rows[int(name)] = dict(state=f[0], ppid=int(f[1]), pgrp=int(f[2]))
        except (OSError, ValueError, IndexError):
            continue
    return rows


def terminate_group(proc, label, td):
    """SIGTERM, then SIGKILL, to the process group of a Popen started with process_group=0; wait for its leader.
    Zombies awaiting the subreaper are not live members; reap_orphans collects them afterwards."""
    if proc is None:
        return
    pg = proc.pid
    members = lambda: sorted(p for p, r in proc_table().items() if r["pgrp"] == pg and r["state"] != "Z")
    if proc.poll() is None or members():
        try:
            os.killpg(pg, signal.SIGTERM)
            td["actions"].append("SIGTERM to %s process group %d" % (label, pg))
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and (proc.poll() is None or members()):
            time.sleep(0.2)
        if proc.poll() is None or members():
            try:
                os.killpg(pg, signal.SIGKILL)
                td["actions"].append("SIGKILL to %s process group %d" % (label, pg))
            except ProcessLookupError:
                pass
            proc.wait(30)
    td[label + "_exit_status"] = proc.returncode
    td[label + "_group_members_after"] = members()


def reap_orphans(td, key, deadline_s=30):
    """As child subreaper, after every Popen leader has been waited: kill and reap remaining descendants."""
    reaped, me, deadline = [], os.getpid(), time.monotonic() + deadline_s
    while True:
        try:
            pid, st = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid:
            reaped.append(dict(pid=pid, wait_status=st))
            continue
        kids = sorted(p for p, r in proc_table().items() if r["ppid"] == me and r["state"] != "Z")
        if not kids or time.monotonic() > deadline:
            break
        for k in kids:
            try:
                os.kill(k, signal.SIGKILL)
                td["actions"].append("SIGKILL to remaining descendant %d" % k)
            except ProcessLookupError:
                pass
        time.sleep(0.1)
    td[key] = reaped
    td[key + "_remaining_children"] = sorted(p for p, r in proc_table().items() if r["ppid"] == me)


def say(msg):
    sys.stdout.write("[psr1-b14 venue %s] %s\n" % (stamp(), msg))
    sys.stdout.flush()


# ── tool and validator identities ────────────────────────────────────────────
def resolve_validator():
    path = shutil.which("solana-test-validator")
    if path is None:
        raise Stop("solana-test-validator not on PATH")
    real = os.path.realpath(path)
    version_yml = os.path.join(os.path.dirname(os.path.dirname(real)), "version.yml")
    yml = read_or_unknown(version_yml)
    rec = dict(path=path, realpath=real, sha256=sha256_file(real), version_yml=version_yml, version_yml_text=yml)
    rec["ok"] = (rec["sha256"] == VALIDATOR_SHA256
                 and re.search(r"(?m)^commit: %s\s*$" % VALIDATOR_REVISION, yml) is not None)
    return rec


def tool_identities():
    files = {}
    for name in ("unshare", "ip", "ss", "python3", "solana", "solana-test-validator", "node", "npx", "git"):
        p = shutil.which(name)
        files[name] = dict(path=p, realpath=None if p is None else os.path.realpath(p),
                           sha256=None if p is None else sha256_file(os.path.realpath(p)))
    versions = [run(a, timeout=60) for a in ([UNSHARE, "--version"], [IP, "-V"], [SS, "-V"], [PY, "--version"],
                                              ["solana", "--version"], ["solana-test-validator", "--version"],
                                              ["node", "--version"], ["npx", "--version"], ["git", "--version"])]
    return dict(files=files, versions=versions, fixed_paths=dict(unshare=UNSHARE, ip=IP, ss=SS, python3=PY))


def snapshot_repo(repo):
    files = {}
    for rel in PROTECTED + AUTHORIZED + (".git/index", ".git/HEAD"):
        p = os.path.join(repo, rel)
        if os.path.lexists(p):
            st = os.stat(p)
            files[rel] = dict(sha256=sha256_file(p), size=st.st_size, mtime_ns=str(st.st_mtime_ns))
        else:
            files[rel] = "ABSENT"
    git = dict(head=run(["git", "--no-optional-locks", "rev-parse", "HEAD"], cwd=repo),
               tree=run(["git", "--no-optional-locks", "rev-parse", "HEAD^{tree}"], cwd=repo),
               status=run(["git", "--no-optional-locks", "status", "--porcelain=v1", "-uall"], cwd=repo))
    return dict(files=files, git={k: (v["exit_status"], v["stdout"]) for k, v in git.items()}, utc=stamp())


def normalized_topology(t):
    t = json.loads(json.dumps(t))
    for a in t["addresses"]:
        for info in a.get("addr_info", []):
            info.pop("valid_life_time", None)
            info.pop("preferred_life_time", None)
    return t


def process_scan(n1_net, pgid):
    """Live processes in N1 or in the group; zombies awaiting a subreaper are listed separately."""
    in_n1, in_group, unreadable, zombies = [], [], 0, []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            if n1_net is not None and os.readlink("/proc/%s/ns/net" % name) == n1_net:
                in_n1.append(int(name))
        except OSError:
            unreadable += 1
        try:
            stat = read_text("/proc/%s/stat" % name)
            f = stat[stat.rindex(")") + 2:].split()
            if pgid is not None and int(f[2]) == pgid:
                (zombies if f[0] == "Z" else in_group).append(int(name))
        except (OSError, ValueError, IndexError):
            pass
    return dict(n1_net=n1_net, processes_in_n1=sorted(in_n1), processes_in_worker_group=sorted(in_group),
                zombies_in_worker_group=sorted(zombies), netns_unreadable_count=unreadable, note="unreadable namespaces are unknown, not checked absence")


def validator_view(vpid, expected_argv, expected_ppid, n1_net):
    cmd = read_or_unknown("/proc/%d/cmdline" % vpid)
    exe = None
    try:
        exe = os.path.realpath("/proc/%d/exe" % vpid)
        exe_sha = sha256_file("/proc/%d/exe" % vpid)
    except OSError as e:
        exe_sha = "UNKNOWN " + repr(e)
    st = status_fields(read_or_unknown("/proc/%d/status" % vpid))
    view = dict(pid=vpid, cmdline=cmd.split("\0")[:-1] if not cmd.startswith("UNKNOWN") else cmd, exe=exe,
                exe_sha256=exe_sha, ppid=st.get("PPid"), namespace_ids=ns_ids(vpid))
    view["checks"] = dict(argv_exact=view["cmdline"] == expected_argv, parent_is_worker=st.get("PPid") == str(expected_ppid),
                          net_is_n1=view["namespace_ids"]["net"] == n1_net, exe_digest_pinned=exe_sha == VALIDATOR_SHA256)
    view["ok"] = all(view["checks"].values())
    return view


# ── E-01 venue observations on the runner's request (V7-NETNS-1 §5 B, C) ─────
# The runner names itself and a nonce in one file in the venue directory. The worker then captures N1 afresh
# and the supervisor adds its own N0-side observations; both record raw command output and raw /proc text only.
# Nothing is judged here: the runner evaluates the raw fields itself, and an unreadable item stays unknown.
def e01_request(venue_dir):
    """The runner's E-01 request, once its file is completely written; otherwise None."""
    names = sorted(f for f in os.listdir(venue_dir) if E01_REQUEST.match(f))
    if not names:
        return None
    try:
        body = json.loads(read_text(os.path.join(venue_dir, names[0])))
    except (OSError, ValueError):
        return None
    return dict(files=names, file=names[0], json=body)


def e01_n1_capture(vpid, vargv):
    """Worker side, in N1: every link, address and routing table through netlink, the route lookups, the
    namespace-relative /proc views, the socket tables and the validator's sockets."""
    cap = dict(error=None)
    try:
        cap["netlink_records"] = dict(links=run([IP, "-j", "link", "show"]),
                                      addresses=run([IP, "-j", "address", "show"]),
                                      routes4=run([IP, "-j", "-4", "route", "show", "table", "all"]),
                                      routes6=run([IP, "-j", "-6", "route", "show", "table", "all"]))
        cap["route_lookups"] = [run([IP, "-j", "route", "get", "192.0.2.1"]),
                                run([IP, "-j", "-6", "route", "get", "2001:db8::1"])]
        cap["proc_views"] = proc_net_views("self")
        cap["tcp_raw"], cap["tcp6_raw"] = read_text("/proc/self/net/tcp"), read_text("/proc/self/net/tcp6")
        cap["ss"] = ss_ports()
        cap["validator"] = validator_view(vpid, vargv, os.getpid(), ns_ids()["net"])
        cap["validator_socket_inodes"] = fd_socket_inodes(vpid)
    except (OSError, ValueError) as e:
        cap["error"] = repr(e)
    return cap


def n0_e01(vinfo, wpid, n1_net, ev, runner_obs):
    """Supervisor side, from N0: its /proc corroboration of N1, the N0 socket tables and ss records, and one
    connection attempt per N0 IPv4 address and service port."""
    sup = dict(pid=os.getpid(), namespace_ids=ns_ids(), error=None)
    try:
        vpid = vinfo["pid"]
        rpid = None if runner_obs is None else runner_obs.get("pid")
        sup["observed_worker"] = dict(pid=wpid, namespace_ids=ns_ids(wpid))
        sup["observed_runner"] = dict(pid=rpid, namespace_ids=None if rpid is None else ns_ids(rpid))
        sup["n1_proc_views"] = proc_net_views(wpid)
        sup["n1_tcp_raw"] = read_text("/proc/%d/net/tcp" % wpid)
        sup["n1_tcp6_raw"] = read_text("/proc/%d/net/tcp6" % wpid)
        sup["validator"] = validator_view(vpid, vinfo["argv"], wpid, n1_net)
        sup["validator_socket_inodes"] = fd_socket_inodes(vpid)
        sup["n0_tcp_raw"], sup["n0_tcp6_raw"] = read_text("/proc/self/net/tcp"), read_text("/proc/self/net/tcp6")
        sup["n0_ss"] = ss_ports()
        sup["n0_addresses_record"] = run([IP, "-j", "address", "show"])
        targets = [i["local"] for a in json_list(sup["n0_addresses_record"]["stdout"])
                   for i in a.get("addr_info", []) if i.get("family") == "inet"]
        sup["n0_ipv4_targets"] = targets
        rows0 = tcp_rows(sup["n0_tcp_raw"]) + tcp_rows(sup["n0_tcp6_raw"])
        same = {str(p): listen_rows(rows0, p) for p in PORTS}
        sup["n0_same_port_listeners"] = same
        if any(same.values()):
            attempts, skipped = [], "unrelated N0 listener(s) on a service port; no traffic sent"
        else:
            attempts, skipped = [try_connect(a, p) for p in PORTS for a in targets], None
        sup["n0_connection_attempts"] = attempts
        sup["connection_evidence"] = connection_evidence(attempts, skipped)
    except (OSError, ValueError) as e:
        sup["error"] = repr(e)
    return dict(request=ev.get("request"), worker_event=ev, supervisor=sup, utc=stamp())


# ── the N1 worker ────────────────────────────────────────────────────────────
def worker_main(argv):
    cmd_fd, evt_fd, n0_net, sup_pid, venue_dir = int(argv[0]), int(argv[1]), argv[2], int(argv[3]), argv[4]
    ch = Channel(cmd_fd, evt_fd)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGTERM), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl")
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl subreaper")
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, on_signal)
    state = dict(vproc=None, mocha=None, ledger=None, vout=None, stage="identity", records=[])
    status = dict(completed=False, suite_status=None, failure=None)

    def expect_cmd(name, timeout=None):
        m = ch.recv(timeout)
        if m is None or m.get("cmd") != name:
            raise Stop("supervisor sent %r; expected %r" % (m, name))

    try:
        if os.getppid() != sup_pid:
            raise Stop("parent %d is not the supervisor %d" % (os.getppid(), sup_pid))
        ident = identity()
        ident.update(pid=os.getpid(), ppid=os.getppid(), resuid=list(os.getresuid()), resgid=list(os.getresgid()),
                     groups=os.getgroups())
        if ident["namespace_ids"]["net"] == n0_net:
            raise Stop("worker is in N0; no mutation attempted")
        ch.send(dict(event="identity", identity=ident, utc=stamp()))
        expect_cmd("proceed_loopback", 120)

        state["stage"] = "loopback_setup"
        lo = run([IP, "link", "set", "dev", "lo", "up"])
        state["records"].append(lo)
        required(lo, "private loopback setup")
        state["stage"] = "topology"
        topo, recs = netlink_topology()
        lookups = [run([IP, "-j", "route", "get", "192.0.2.1"]), run([IP, "-j", "-6", "route", "get", "2001:db8::1"])]
        views = proc_net_views("self")
        nv = netlink_violations(topo["links"], topo["addresses"], topo["routes4"], topo["routes6"], lookups)
        pv = proc_view_violations(views)
        ch.send(dict(event="topology", loopback_setup=lo, netlink=topo, netlink_records=recs, route_lookups=lookups,
                     proc_views=views, netlink_violations=nv, proc_view_violations=pv,
                     reject_null_routes=reject_null_routes(views["ipv6_route"]), namespace_ids=ns_ids(), utc=stamp()))
        if nv or pv:
            raise Stop("N1 topology violations: %r %r" % (nv, pv))
        expect_cmd("proceed_validator", 120)

        state["stage"] = "validator_start"
        vid = resolve_validator()
        if not vid["ok"]:
            raise Stop("validator executable identity mismatch in N1: %r" % {k: vid[k] for k in ("realpath", "sha256")})
        pid_rec = run(["node", "-p", "require('./idl/shielded_pool_anchor.json').address"])
        program_id = required(pid_rec, "program id").strip()
        tmp = os.environ.get("TMPDIR") or "/tmp"
        state["ledger"] = tempfile.mkdtemp(prefix="psr1-b14-ledger.", dir=tmp)
        fd, state["vout"] = tempfile.mkstemp(prefix="psr1-b14-validator-out.", dir=tmp)
        vargv = ["solana-test-validator", "--reset", "--quiet", "--ledger", state["ledger"],
                 "--bind-address", "127.0.0.1", "--rpc-port", "8899", "--faucet-port", "9900",
                 "--limit-ledger-size", "1000000", "--bpf-program", program_id, SO_PATH]
        state["vproc"] = subprocess.Popen(vargv, stdin=subprocess.DEVNULL, stdout=fd, stderr=subprocess.STDOUT,
                                          process_group=0)
        os.close(fd)
        vpid = state["vproc"].pid
        ch.send(dict(event="validator_started", validator_pid=vpid, argv=vargv, ledger=state["ledger"],
                     validator_out=state["vout"], program_id=program_id, program_id_record=pid_rec,
                     executable=vid, utc=stamp()))

        state["stage"] = "health"
        probes, ready = [], False
        t0 = time.monotonic()
        deadline = t0 + HEALTH_DEADLINE_S
        while True:
            if state["vproc"].poll() is not None:
                raise Stop("validator exited during startup (status %r)" % state["vproc"].returncode)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            probe = run(["solana", "--url", RPC_URL, "slot"], timeout=remaining)
            rows4 = tcp_rows(read_text("/proc/self/net/tcp"))
            present = {str(p): bool(listen_rows(rows4, p)) for p in PORTS}
            probes.append(dict(attempt=len(probes) + 1, slot_probe=probe, ports_listening=present,
                               remaining_s_at_start=round(remaining, 3)))
            if probe["exit_status"] == 0 and all(present.values()) and time.monotonic() <= deadline:
                ready = True
                break
            time.sleep(max(0.0, min(1.0, deadline - time.monotonic())))
        slot_status = dict(succeeded=ready, attempts=len(probes), deadline_s=HEALTH_DEADLINE_S,
                           elapsed_s=round(time.monotonic() - t0, 3),
                           last_exit_status=probes[-1]["slot_probe"]["exit_status"] if probes else None)
        if not ready:
            raise Stop("no successful slot probe with all three listeners within the %d-second health bound"
                       % HEALTH_DEADLINE_S)
        obs = n1_observation(vpid, vargv, state)
        ch.send(dict(event="ready", validator_pid=vpid, argv=vargv, slot_probes=probes, slot_status=slot_status,
                     observation=obs, utc=stamp()))
        if not obs["ok"]:
            raise Stop("N1 venue predicates failed at readiness")
        expect_cmd("proceed_runner", 300)

        # V7 §9.5: the validator's feature status, captured in full here in N1 before the suite starts.
        state["stage"] = "feature_status"
        fstat = run(FEATURE_STATUS_ARGV, timeout=120)
        ch.send(dict(event="feature_status", record=fstat, pid=os.getpid(), namespace_ids=ns_ids(), utc=stamp()))
        if fstat["exit_status"] != 0 or not fstat["stdout"].strip():
            raise Stop("solana feature status failed in N1: exit %r %s" % (fstat["exit_status"], fstat.get("error", "")))

        state["stage"] = "pre_runner_recheck"
        if state["vproc"].poll() is not None:
            raise Stop("validator exited before the runner")
        recheck = n1_observation(vpid, vargv, state)
        env = dict(os.environ, PSR1_B14_RPC_URL=RPC_URL, PSR1_B14_VALIDATOR_PID=str(vpid),
                   PSR1_B14_VALIDATOR_ARGV=json.dumps(vargv), PSR1_B14_N0_NET=n0_net,
                   PSR1_B14_SUPERVISOR_PID=str(sup_pid), PSR1_B14_WORKER_PID=str(os.getpid()),
                   PSR1_B14_VENUE_DIR=venue_dir)
        margv = ["npx", "mocha", "-r", "ts-node/register", "--extensions", "ts", "-t", "1000000",
                 "tests/psr1_lite_v1_e2e.ts"]
        if not recheck["ok"]:
            ch.send(dict(event="runner_not_started", recheck=recheck, utc=stamp()))
            raise Stop("pre-runner recheck failed")
        state["stage"] = "suite"
        mocha = state["mocha"] = subprocess.Popen(margv, stdin=subprocess.DEVNULL, env=env, process_group=0)
        ch.send(dict(event="runner_started", recheck=recheck, launcher_pid=mocha.pid, argv=margv,
                     env_carriers={k: env[k] for k in env if k.startswith("PSR1_B14_")},
                     passthrough={k: (k in env) for k in ("B13_LOCAL_R1CS_PATH", "PSR1_B14_EVIDENCE_DIR")},
                     utc=stamp()))
        e01_served = False
        while mocha.poll() is None:
            m = poll_message(ch, 0.25)
            if m is not None:
                raise Stop("supervisor message during the suite: %r" % m)
            if not e01_served:
                req = e01_request(venue_dir)
                if req is not None:
                    e01_served = True
                    ch.send(dict(event="e01_observation", request=req, capture=e01_n1_capture(vpid, vargv),
                                 worker_pid=os.getpid(), namespace_ids=ns_ids(), utc=stamp()))
        status["suite_status"] = mocha.returncode
        ch.send(dict(event="suite_done", suite_status=status["suite_status"], utc=stamp()))
        status["completed"] = True
    except Term as e:
        status["failure"] = dict(stage=state["stage"], reason=str(e))
    except Stop as e:
        status["failure"] = dict(stage=state["stage"], reason=str(e))
    except BaseException as e:
        status["failure"] = dict(stage=state["stage"], reason=repr(e), internal=True)
    finally:
        td = worker_teardown(state, venue_dir)
        try:
            ch.send(dict(event="teardown", status=status, teardown=td, utc=stamp()))
            m = ch.recv(120)
        except BaseException:
            m = None
    return 0 if status["completed"] and td["ok"] and m is not None and m.get("cmd") == "exit" else 1


def n1_observation(vpid, vargv, state):
    topo, recs = netlink_topology()
    lookups = [run([IP, "-j", "route", "get", "192.0.2.1"]), run([IP, "-j", "-6", "route", "get", "2001:db8::1"])]
    views = proc_net_views("self")
    nv = netlink_violations(topo["links"], topo["addresses"], topo["routes4"], topo["routes6"], lookups)
    pv = proc_view_violations(views)
    vview = validator_view(vpid, vargv, os.getpid(), ns_ids()["net"])
    tcp, tcp6 = read_text("/proc/self/net/tcp"), read_text("/proc/self/net/tcp6")
    vinodes = fd_socket_inodes(vpid)
    listen = {r["inode"] for p in PORTS for r in listen_rows(tcp_rows(tcp) + tcp_rows(tcp6), p)}
    holders, unreadable = inode_holders(listen)
    ss = ss_ports()
    pok, ports = port_checks(vpid, tcp, tcp6, vinodes, holders, ss)
    return dict(ok=not nv and not pv and vview["ok"] and pok, netlink_violations=nv, proc_view_violations=pv,
                validator=vview, ports=ports, holder_scan_unreadable_processes=unreadable, tcp_raw=tcp,
                tcp6_raw=tcp6, validator_socket_inodes=vinodes, netlink=topo, route_lookups=lookups,
                proc_views=views, utc=stamp())


def worker_teardown(state, venue_dir):
    td = dict(actions=[], utc_start=stamp())
    terminate_group(state.get("mocha"), "suite", td)
    vp = state.get("vproc")
    terminate_group(vp, "validator", td)
    reap_orphans(td, "reaped_descendants")
    diag = []
    if state.get("vout") or state.get("ledger"):
        ddir = os.path.join(venue_dir, "validator_diagnostics")
        os.mkdir(ddir)
        for src, name in ((state.get("vout"), "validator_stdout_stderr.txt"),
                          (state.get("ledger") and os.path.join(state["ledger"], "validator.log"), "validator.log")):
            if src and os.path.isfile(src):
                dst = os.path.join(ddir, name)
                with open(src, "rb") as fi, open(dst, "xb") as fo:
                    shutil.copyfileobj(fi, fo)
                    fo.flush()
                    os.fsync(fo.fileno())
                diag.append(dict(name=name, sha256=sha256_file(dst), size=os.path.getsize(dst)))
            else:
                diag.append(dict(name=name, absent=True))
        listing = []
        if state.get("ledger") and os.path.isdir(state["ledger"]):
            for root, dirs, files in os.walk(state["ledger"]):
                for f in files:
                    p = os.path.join(root, f)
                    listing.append("%s %d" % (os.path.relpath(p, state["ledger"]), os.path.getsize(p)))
        with open(os.path.join(ddir, "ledger_listing.txt"), "x") as f:
            f.write("\n".join(sorted(listing)) + "\n")
            f.flush()
            os.fsync(f.fileno())
        dfd = os.open(ddir, os.O_RDONLY | os.O_DIRECTORY)
        os.fsync(dfd)
        os.close(dfd)
    td["diagnostics"] = diag
    if state.get("ledger") and os.path.isdir(state["ledger"]):
        shutil.rmtree(state["ledger"])
        td["actions"].append("ledger removed after validator termination")
    if state.get("vout") and os.path.isfile(state["vout"]):
        os.remove(state["vout"])
        td["actions"].append("validator output temp file removed after copy")
    td["ledger_absent"] = not (state.get("ledger") and os.path.exists(state["ledger"]))
    me_net = ns_ids()["net"]
    td["n1_processes_other_than_worker"] = [p for p in process_scan(me_net, None)["processes_in_n1"]
                                            if p != os.getpid()]
    mp = state.get("mocha")
    td["ok"] = ((vp is None or vp.returncode is not None) and (mp is None or mp.returncode is not None)
                and td["ledger_absent"] and not td.get("suite_group_members_after")
                and not td.get("validator_group_members_after")
                and not td["reaped_descendants_remaining_children"] and not td["n1_processes_other_than_worker"])
    td["utc_end"] = stamp()
    return td


# ── the N0 supervisor ────────────────────────────────────────────────────────
def supervisor_main():
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, on_signal)
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl subreaper")
    repo = os.getcwd()
    code = os.environ.pop("B14_VENUE_PY")
    script = os.environ.pop("B14_SCRIPT")
    script_bytes = open(script, "rb").read()
    sb = script_bytes.decode()
    if sb.count(CODE_BEGIN) != 1 or sb.count(CODE_END) != 1:
        raise SystemExit("venue code markers not found exactly once in %s" % script)
    embedded = sb[sb.index(CODE_BEGIN) + len(CODE_BEGIN):sb.index(CODE_END) + 1]
    if embedded != code:
        raise SystemExit("venue code differs from the code embedded in %s" % script)
    root = os.environ.get("PSR1_B14_EVIDENCE_DIR") or ""
    real_root = os.path.realpath(root) if root else ""
    temp_roots = {os.path.realpath(d) for d in ("/tmp", tempfile.gettempdir())}
    if not root or not os.path.isdir(real_root) or any(real_root == t or real_root.startswith(t + os.sep)
                                                         for t in temp_roots):
        sys.stderr.write("psr1-b14 venue: refusing: PSR1_B14_EVIDENCE_DIR must name an existing durable directory "
                         "outside the temporary directory; no worker launched\n")
        return 1
    name = "venue-%s-pid%d" % (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), os.getpid())
    venue_dir = os.path.join(real_root, name)
    os.mkdir(venue_dir)
    rec = Records(venue_dir)
    say("venue evidence directory: %s" % venue_dir)
    result = dict(venue_dir=venue_dir, started_utc=stamp(), stages=[], suite_status=None, venue_ok=False,
                  cleanup_ok=False, post_ok=False, failure=None)
    proc, ch, n1_net, wpid, vinfo, context, before = None, None, None, None, {}, None, None
    teardown_seen = None
    try:
        me = identity()
        me.update(pid=os.getpid(), ppid=os.getppid(), resuid=list(os.getresuid()), resgid=list(os.getresgid()),
                  groups=os.getgroups())
        n0_topo, n0_recs = netlink_topology()
        n0_tcp, n0_tcp6 = read_text("/proc/self/net/tcp"), read_text("/proc/self/net/tcp6")
        n0_same = {str(p): listen_rows(tcp_rows(n0_tcp) + tcp_rows(n0_tcp6), p) for p in PORTS}
        vid = resolve_validator()
        context = dict(identity=me, ancestry=ancestry(os.getpid()), cwd=repo, argv=sys.argv, uname=platform.uname()._asdict(),
                       script=dict(path=script, sha256=hashlib.sha256(script_bytes).hexdigest()),
                       venue_code_sha256=hashlib.sha256(code.encode()).hexdigest(), tools=tool_identities(),
                       validator_executable=vid, n0_topology=n0_topo, n0_netlink_records=n0_recs,
                       n0_proc_views=proc_net_views("self"), n0_same_port_listeners=n0_same,
                       sysctls={p: read_or_unknown(p) for p in ("/proc/sys/user/max_user_namespaces",
                                                                "/proc/sys/user/max_net_namespaces",
                                                                "/proc/sys/kernel/yama/ptrace_scope")},
                       utc=stamp())
        result["stages"].append(rec.write("n0_context.json", context))
        before = snapshot_repo(repo)
        result["stages"].append(rec.write("preserved_before.json", before))
        if not vid["ok"]:
            raise Stop("validator executable identity mismatch: %s %s" % (vid["realpath"], vid["sha256"]))
        if any(n0_same.values()):
            raise Stop("an N0 listener occupies a service port; connection evidence would be NOT_RUN: %r" % n0_same)

        c_r, c_w = os.pipe()
        e_r, e_w = os.pipe()
        wargv = [UNSHARE, "--user", "--map-root-user", "--net", "--", PY, "-I", "-c", code, "worker", str(c_r),
                 str(e_w), me["namespace_ids"]["net"], str(os.getpid()), venue_dir]
        shown = [a if a is not code else "<venue code sha256=%s>" % context["venue_code_sha256"] for a in wargv]
        launch = dict(argv=shown, cwd=repo, start_utc=stamp())
        proc = subprocess.Popen(wargv, cwd=repo, pass_fds=(c_r, e_w), start_new_session=True, stdin=subprocess.DEVNULL)
        os.close(c_r)
        os.close(e_w)
        ch = Channel(e_r, c_w)
        wpid = launch["pid"] = proc.pid
        result["stages"].append(rec.write("worker_launch.json", launch))
        say("worker launched: pid %d" % wpid)

        ev = ch.recv(WAIT_IDENTITY_S)
        if ev is None or ev.get("event") != "identity":
            raise Stop("no identity event from the worker: %r" % ev)
        observed = identity(wpid)
        n1_net = observed["namespace_ids"]["net"]
        now = dict(identity(), pid=os.getpid())
        checks = identity_checks(now, ev["identity"], observed, wpid, os.getuid(), os.getgid())
        ok = all(c["ok"] for c in checks) and now["namespace_ids"] == me["namespace_ids"]
        result["stages"].append(rec.write("pre_loopback_identities.json", dict(
            supervisor=now, worker_self_report=ev["identity"], supervisor_observed_worker=observed, checks=checks,
            all_ok=ok, worker_event_utc=ev["utc"], written_utc=stamp())))
        say("pre-loopback identities flushed: %s" % ("all checks pass" if ok else "FAILED"))
        if not ok:
            raise Stop("identity checks failed: %r" % [c["check"] for c in checks if not c["ok"]])
        ch.send(dict(cmd="proceed_loopback", utc=stamp()))

        ev = ch.recv(WAIT_TOPOLOGY_S)
        if ev is None or ev.get("event") != "topology":
            raise Stop("no topology event: %r" % ev)
        views = proc_net_views(wpid)
        pv = proc_view_violations(views)
        tok = not pv and not ev["netlink_violations"] and not ev["proc_view_violations"] and \
            ev["namespace_ids"] == observed["namespace_ids"]
        result["stages"].append(rec.write("n1_topology.json", dict(worker_event=ev, supervisor_proc_views=views,
                                                                    supervisor_violations=pv, ok=tok, utc=stamp())))
        say("N1 topology: %s" % ("only lo; no usable route" if tok else "FAILED"))
        if not tok:
            raise Stop("N1 topology failed")
        ch.send(dict(cmd="proceed_validator", utc=stamp()))

        ev = ch.recv(WAIT_VALIDATOR_STARTED_S)
        if ev is None or ev.get("event") != "validator_started":
            raise Stop("no validator_started event: %r" % ev)
        vinfo = dict(pid=ev["validator_pid"], argv=ev["argv"])
        result["stages"].append(rec.write("validator_started.json", ev))
        say("validator started: pid %d" % vinfo["pid"])
        ev = ch.recv(WAIT_READY_S)
        if ev is None or ev.get("event") != "ready":
            raise Stop("no ready event: %r" % ev)
        gate = n0_gate(vinfo, wpid, n1_net, ev)
        result["stages"].append(rec.write("venue_gate.json", dict(worker_ready=ev, supervisor=gate, utc=stamp())))
        say("venue gate: %s; N0 connections %s" % ("PASS" if gate["ok"] else "FAILED",
                                                   gate["connection_evidence"]["status"]))
        if not gate["ok"]:
            raise Stop("venue gate failed: %r" % gate["failed"])
        ch.send(dict(cmd="proceed_runner", utc=stamp()))

        ev = ch.recv(WAIT_FEATURE_STATUS_S)
        if ev is None or ev.get("event") != "feature_status":
            raise Stop("no feature_status event: %r" % (ev and ev.get("event")))
        frec = ev.get("record") or {}
        fchecks = dict(argv_exact=frec.get("argv") == FEATURE_STATUS_ARGV,
                       exit_status_zero=frec.get("exit_status") == 0,
                       stdout_nonempty=bool((frec.get("stdout") or "").strip()),
                       reported_by_worker=ev.get("pid") == wpid,
                       worker_reports_n1=(ev.get("namespace_ids") or {}).get("net") == n1_net,
                       supervisor_observes_worker_in_n1=ns_ids(wpid)["net"] == n1_net)
        fok = all(fchecks.values())
        result["stages"].append(rec.write("feature_status.json", dict(worker_event=ev, checks=fchecks, ok=fok,
                                                                       n1_net=n1_net, utc=stamp())))
        say("feature status captured in N1: %s" % ("exit 0, %d bytes of stdout" % len(frec.get("stdout") or "")
                                                   if fok else "FAILED %r" % [k for k, v in fchecks.items() if not v]))
        if not fok:
            raise Stop("solana feature status was not captured in N1")

        ev = ch.recv(WAIT_RUNNER_STARTED_S)
        if ev is None or ev.get("event") != "runner_started":
            raise Stop("runner not started: %r" % (ev and ev.get("event")))
        lpid = ev["launcher_pid"]
        ev["supervisor_observed_launcher"] = dict(pid=lpid, namespace_ids=ns_ids(lpid),
                                                  status_fields=status_fields(read_or_unknown("/proc/%d/status" % lpid)))
        result["stages"].append(rec.write("runner_started.json", ev))
        say("suite launcher started: pid %d (pre-runner recheck passed); awaiting the actual runner" % lpid)

        def observe_runner():
            """Discover the actual runner once; record it, require it in N1 and mark the venue established."""
            obs = discover_runner(venue_dir, lpid, wpid, n1_net)
            if obs is not None:
                result["stages"].append(rec.write("runner_observed.json", obs))
                say("actual runner pid %r: %s" % (obs.get("pid"), "in N1" if obs["ok"] else "FAILED %r" % obs["failed"]))
                if not obs["ok"]:
                    raise Stop("actual runner not established in N1: %r" % obs["failed"])
                result["venue_ok"] = True
            return obs

        runner_obs = None
        while True:
            if runner_obs is None:
                runner_obs = observe_runner()
            ev = poll_message(ch, 0.5)
            if ev is None:
                continue
            if ev.get("cmd") == "EOF":
                raise Stop("worker channel closed during the suite")
            if ev.get("event") == "suite_done":
                break
            if ev.get("event") == "e01_observation":
                # The request can arrive before the loop's own discovery has seen the runner; the same
                # discovery (with its record and its N1 requirement) then runs here first.
                if runner_obs is None:
                    runner_obs = observe_runner()
                result["stages"].append(rec.write("e01_venue_observation.json",
                                                  n0_e01(vinfo, wpid, n1_net, ev, runner_obs)))
                say("E-01 venue observation recorded on the runner's request")
                continue
            result["stages"].append(rec.write("late_event.json", ev))
        result["suite_done_seen"] = True
        result["suite_status"] = ev["suite_status"]
        result["stages"].append(rec.write("suite_done.json", ev))
        say("suite exit status %r" % ev["suite_status"])
        if runner_obs is None:
            raise Stop("the actual runner was never independently observed while the suite ran")
    except Term as e:
        result["failure"] = "TERMINATED: %s" % e
    except Stop as e:
        result["failure"] = "STOP: %s" % e
    except BaseException as e:
        result["failure"] = "INTERNAL: %r" % e
    finally:
        cleanup = dict(actions=[])
        if proc is not None and proc.poll() is None and result["failure"] is not None \
                and not result.get("suite_done_seen"):
            try:
                ch.send(dict(cmd="abort", reason=result["failure"], utc=stamp()))
                cleanup["actions"].append("abort sent to worker")
            except OSError as e:
                cleanup["actions"].append("abort not delivered: %r" % e)
        if proc is not None:
            try:
                ev = ch.recv(WAIT_TEARDOWN_S)
                while ev is not None and ev.get("event") != "teardown":
                    result["stages"].append(rec.write("late_event.json", ev))
                    ev = ch.recv(WAIT_TEARDOWN_S)
                teardown_seen = ev
            except BaseException as e:
                cleanup["actions"].append("no teardown event: %r" % e)
            if teardown_seen is not None:
                n1v = {k: read_or_unknown("/proc/%d/net/%s" % (wpid, k)) for k in ("tcp", "tcp6")}
                rows = tcp_rows(n1v["tcp"]) + tcp_rows(n1v["tcp6"])
                cleanup["n1_after_validator"] = dict(
                    listen_rows_on_service_ports=[r for p in PORTS for r in listen_rows(rows, p)],
                    readable=not any(v.startswith("UNKNOWN") for v in n1v.values()))
                result["stages"].append(rec.write("worker_teardown.json", teardown_seen))
                try:
                    ch.send(dict(cmd="exit", utc=stamp()))
                except OSError as e:
                    cleanup["actions"].append("exit not delivered: %r" % e)
            try:
                proc.wait(150)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGTERM)
                cleanup["actions"].append("SIGTERM to worker process group")
                try:
                    proc.wait(30)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    cleanup["actions"].append("SIGKILL to worker process group")
                    proc.wait(30)
            cleanup["worker_exit_status"] = proc.returncode
            scan = process_scan(n1_net, proc.pid)
            survivors = sorted(set(scan["processes_in_n1"]) | set(scan["processes_in_worker_group"]))
            for pid in survivors:
                try:
                    os.kill(pid, signal.SIGKILL)
                    cleanup["actions"].append("SIGKILL to surviving task process %d" % pid)
                except OSError as e:
                    cleanup["actions"].append("kill %d: %r" % (pid, e))
            reap_orphans(cleanup, "reaped_orphans", 10)
            cleanup["scan"] = scan
            cleanup["scan_after_kill"] = process_scan(n1_net, proc.pid) if survivors else None
            td = (teardown_seen or {}).get("teardown") or {}
            n1a = cleanup.get("n1_after_validator") or {}
            cleanup["ok"] = (teardown_seen is not None and td.get("ok") is True and proc.returncode == 0
                             and n1a.get("readable") is True and n1a.get("listen_rows_on_service_ports") == []
                             and not survivors)
        else:
            cleanup["ok"] = True
            cleanup["note"] = "no worker was launched"
        result["cleanup"] = cleanup
        result["cleanup_ok"] = cleanup["ok"]
        post = {}
        try:
            if context is None or before is None:
                raise Stop("N0 context or preservation baseline was never captured")
            after_topo, _ = netlink_topology()
            post["n0_topology_unchanged"] = normalized_topology(after_topo) == normalized_topology(context["n0_topology"])
            after = snapshot_repo(repo)
            result["stages"].append(rec.write("preserved_after.json", after))
            post["preservation_equal"] = after["files"] == before["files"] and after["git"] == before["git"]
            post["changed"] = sorted(k for k in before["files"] if before["files"][k] != after["files"].get(k))
        except BaseException as e:
            post["error"] = repr(e)
        result["post_checks"] = post
        result["post_ok"] = post.get("n0_topology_unchanged") is True and post.get("preservation_equal") is True
        suite = result["suite_status"]
        if result["venue_ok"] and result["cleanup_ok"] and result["post_ok"] and suite is not None \
                and result["failure"] is None:
            final = suite
        else:
            final = suite if suite not in (None, 0) else 1
        result.update(final_status=final, ended_utc=stamp(),
                      statuses=dict(suite=suite, venue="PASS" if result["venue_ok"] else "FAIL",
                                    cleanup="PASS" if result["cleanup_ok"] else "FAIL",
                                    post_checks="PASS" if result["post_ok"] else "FAIL"))
        rec.write("venue_result.json", result, numbered=False)
        say("statuses: suite=%r venue=%s cleanup=%s post=%s failure=%s -> exit %d" % (
            suite, result["statuses"]["venue"], result["statuses"]["cleanup"], result["statuses"]["post_checks"],
            result["failure"], final))
    return final


RUNNER_REPORT = re.compile(r"^runner_self_report_pid(\d+)\.json$")
SUITE_FILE = "tests/psr1_lite_v1_e2e.ts"


def discover_runner(venue_dir, launcher_pid, wpid, n1_net):
    """The actual runner names itself (pid only) in the venue directory; everything else is observed from N0."""
    names = sorted(f for f in os.listdir(venue_dir) if RUNNER_REPORT.match(f))
    if not names:
        return None
    obs = dict(self_report_files=names, utc=stamp())
    if len(names) != 1:
        obs.update(ok=False, failed=["exactly_one_self_report"])
        return obs
    pid = int(RUNNER_REPORT.match(names[0]).group(1))
    try:
        obs["self_report"] = json.loads(read_text(os.path.join(venue_dir, names[0])))
    except (OSError, ValueError) as e:
        obs["self_report"] = "UNKNOWN " + repr(e)
    cmd = read_or_unknown("/proc/%d/cmdline" % pid)
    try:
        exe = os.readlink("/proc/%d/exe" % pid)
    except OSError as e:
        exe = "UNKNOWN " + repr(e)
    chain = ancestry(pid)
    args = cmd.split("\0")[:-1] if not cmd.startswith("UNKNOWN") else None
    obs.update(pid=pid, namespace_ids=ns_ids(pid), cmdline=args if args is not None else cmd, exe=exe,
               ancestry=chain,
               launcher_group_live_members=sorted(p for p, r in proc_table().items()
                                                  if r["pgrp"] == launcher_pid and r["state"] != "Z"))
    chain_pids = [a["pid"] for a in chain]
    checks = dict(
        self_report_names_same_pid=isinstance(obs["self_report"], dict) and obs["self_report"].get("pid") == pid,
        live_and_readable=args is not None,
        net_is_n1=obs["namespace_ids"]["net"] == n1_net,
        descends_from_suite_launcher=launcher_pid in chain_pids[1:],
        descends_from_worker=wpid in chain_pids[1:],
        runs_mocha_on_the_suite_file=args is not None and any(a.endswith(SUITE_FILE) for a in args)
        and any("mocha" in a for a in args),
    )
    obs.update(checks=checks, failed=[k for k, v in checks.items() if not v])
    obs["ok"] = not obs["failed"]
    return obs


def n0_gate(vinfo, wpid, n1_net, ready):
    vpid = vinfo["pid"]
    g = dict(failed=[])
    g["validator"] = validator_view(vpid, vinfo["argv"], wpid, n1_net)
    vinodes = fd_socket_inodes(vpid)
    g["validator_socket_inodes"] = vinodes
    n1 = {k: read_text("/proc/%d/net/%s" % (wpid, k)) for k in ("tcp", "tcp6")}
    rows1 = tcp_rows(n1["tcp"]) + tcp_rows(n1["tcp6"])
    listen = {str(p): listen_rows(rows1, p) for p in PORTS}
    g["n1_listen_rows_supervisor_view"] = listen
    n1_ok = all(rs and all(r["inode"] in vinodes for r in rs) and
                all(r["local_addr_hex"] in ("00000000", "0100007F") for r in rs) and
                not listen_rows(tcp_rows(n1["tcp6"]), int(p)) for p, rs in listen.items())
    listening_inodes = sorted({r["inode"] for rs in listen.values() for r in rs})
    n0 = {k: read_text("/proc/self/net/%s" % k) for k in ("tcp", "tcp6")}
    rows0 = tcp_rows(n0["tcp"]) + tcp_rows(n0["tcp6"])
    g["n0_rows_with_validator_inodes"] = [r for r in rows0 if r["inode"] in vinodes]
    same = {str(p): listen_rows(rows0, p) for p in PORTS}
    g["n0_same_port_listeners"] = same
    ss0 = ss_ports()
    g["n0_ss"] = ss0
    ss_ok = all(r["exit_status"] == 0 and not any(("ino:%s" % i) in r["stdout"].split() for i in listening_inodes)
                and ("pid=%d," % vpid) not in r["stdout"] for r in ss0.values())
    topo, _ = netlink_topology()
    targets = [i["local"] for a in topo["addresses"] for i in a.get("addr_info", []) if i.get("family") == "inet"]
    g["n0_ipv4_targets"] = targets
    if any(same.values()):
        attempts, skipped = [], "unrelated N0 listener(s) on a service port; no traffic sent"
    else:
        attempts, skipped = [try_connect(a, p) for p in PORTS for a in targets], None
    g["n0_connection_attempts"] = attempts
    g["connection_evidence"] = connection_evidence(attempts, skipped)
    g["ready_observation_ok"] = ready["observation"]["ok"]
    g["slot_probe_succeeded"] = ready["slot_status"]["succeeded"]
    checks = dict(validator_identity=g["validator"]["ok"], n1_listeners_supervisor_view=n1_ok,
                  n0_tables_lack_validator_inodes=g["n0_rows_with_validator_inodes"] == [],
                  n0_ss_lacks_validator_sockets=ss_ok, n0_connections_refused_all=g["connection_evidence"]["status"] == "REFUSED_ALL",
                  worker_n1_observation=g["ready_observation_ok"], slot_probe=g["slot_probe_succeeded"])
    g["checks"] = checks
    g["failed"] = [k for k, v in checks.items() if not v]
    g["ok"] = not g["failed"]
    return g


def main():
    role = sys.argv[1] if len(sys.argv) > 1 else ""
    if role == "supervisor" and len(sys.argv) == 2:
        sys.exit(supervisor_main())
    if role == "worker" and len(sys.argv) == 7:
        sys.exit(worker_main(sys.argv[2:]))
    sys.stderr.write("psr1-b14 venue: refusing unknown invocation\n")
    sys.exit(2)


if __name__ == "__main__":
    main()
B14_VENUE_PY_END
  set +e
  B14_VENUE_PY="$B14_VENUE_PY" B14_SCRIPT="$PWD/scripts/run_all_tests.sh" \
    /usr/bin/python3 -I -c "$B14_VENUE_PY" supervisor
  B14_STATUS=$?
  set -e
  exit "$B14_STATUS"
fi

# ── Build ──────────────────────────────────────────────────────────────────────
# --features mock-verifier is required for the withdraw_zk integration suite.
# The resulting binary is LOCAL-TEST-ONLY.  It skips Groth16 proof verification
# entirely — any caller with valid-looking args can drain the pool.
# scripts/deploy_devnet.sh always rebuilds without this flag before any deploy,
# but do not manually deploy target/deploy/shielded_pool_anchor.so after this script.
MOCK_MARKER="target/deploy/.shielded_pool_anchor_mock_verifier_local_test_only"

if [ "$SKIP_BUILD" = false ]; then
  bold "▸ Building program with --features mock-verifier (local test binary)..."
  anchor build -- --features mock-verifier

  # Write a marker so deploy_devnet.sh can detect a stale mock artifact.
  # The marker is advisory; deploy_devnet.sh scans the .so itself regardless.
  mkdir -p target/deploy
  touch "$MOCK_MARKER"

  echo ""
  red "════════════════════════════════════════════════════════════════════"
  red "  WARNING: LOCAL-TEST-ONLY MOCK-VERIFIER BINARY"
  red ""
  red "  target/deploy/shielded_pool_anchor.so was built with"
  red "  --features mock-verifier and must NOT be deployed."
  red ""
  red "  Run  anchor build  (no feature flags) before any devnet deploy."
  red "  scripts/deploy_devnet.sh does this automatically."
  red "════════════════════════════════════════════════════════════════════"
  echo ""
else
  bold "▸ Skipping build (--skip-build)"
fi

if [ ! -f "$SO_PATH" ]; then
  red "Binary not found: $SO_PATH"
  red "Run 'anchor build' first, or drop --skip-build to build automatically."
  exit 1
fi
if [ ! -f "$KEYPAIR_PATH" ]; then
  red "Program keypair not found: $KEYPAIR_PATH — run 'anchor build' first"
  exit 1
fi
if [ ! -f "$TEST_WALLET" ]; then
  red "Default Solana keypair not found: $TEST_WALLET"
  red "Run: solana-keygen new --outfile '$TEST_WALLET'"
  exit 1
fi

# ── run_suite: isolated validator per suite ────────────────────────────────────
# Each suite gets a fresh validator because test suites modify shared PDAs
# (verifier config, pool state). Running them sequentially on one validator
# causes state bleed — attestation_threshold checks for a specific fresh config.
run_suite() {
  local name="$1" file="$2"

  bold "▸ Suite: $name"
  bold "  Starting fresh validator..."

  solana-test-validator --reset --quiet &
  VALIDATOR_PID=$!

  local ready=false
  for i in $(seq 1 30); do
    if solana --url "$LOCALNET_URL" slot &>/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 1
  done

  if [ "$ready" = false ]; then
    red "Validator did not respond within 30 seconds."
    kill "$VALIDATOR_PID" 2>/dev/null || true
    wait "$VALIDATOR_PID" 2>/dev/null || true
    VALIDATOR_PID=""
    FAIL_COUNT=$((FAIL_COUNT + 1))
    SUITE_RESULTS+=("  ✗ $name  (validator timeout)")
    return
  fi

  solana program deploy "$SO_PATH" \
    --url "$LOCALNET_URL" \
    --keypair "$TEST_WALLET" \
    --program-id "$KEYPAIR_PATH"

  if npx mocha -r ts-node/register --extensions ts -t 1000000 "$file"; then
    PASS_COUNT=$((PASS_COUNT + 1))
    SUITE_RESULTS+=("  ✓ $name")
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    SUITE_RESULTS+=("  ✗ $name")
  fi

  kill "$VALIDATOR_PID" 2>/dev/null || true
  wait "$VALIDATOR_PID" 2>/dev/null || true
  VALIDATOR_PID=""
  sleep 1  # allow port 8899 to free up before next suite
}

# ── Run suites ─────────────────────────────────────────────────────────────────
run_suite "withdraw"               "tests/withdraw.ts"
run_suite "admin_hardening"        "tests/admin_hardening.ts"
run_suite "attestation_threshold"  "tests/attestation_threshold.ts"
run_suite "migration"              "tests/migration.ts"
run_suite "deposit"                "tests/deposit.ts"
run_suite "init_note_tree"         "tests/init_note_tree.ts"
run_suite "deposit_note"           "tests/deposit_note.ts"
run_suite "withdraw_zk"            "tests/withdraw_zk.ts"

# ── Report ─────────────────────────────────────────────────────────────────────
echo ""
bold "════════════════════════════════════════════════════════════════════"
bold "  Integration test results  (8 suites)"
bold "════════════════════════════════════════════════════════════════════"
for result in "${SUITE_RESULTS[@]}"; do
  if [[ "$result" == *"✓"* ]]; then
    green "$result"
  else
    red "$result"
  fi
done
echo ""

if [ "$FAIL_COUNT" -eq 0 ]; then
  green "  All 8 suites passed."
  echo ""
  red "════════════════════════════════════════════════════════════════════"
  red "  REMINDER: target/deploy/shielded_pool_anchor.so is a"
  red "  LOCAL-TEST-ONLY mock-verifier build.  Do not deploy it."
  red "  Run  anchor build  (no feature flags) before any devnet deploy."
  red "════════════════════════════════════════════════════════════════════"
  exit 0
else
  red "  $FAIL_COUNT of 8 suite(s) FAILED."
  exit 1
fi
