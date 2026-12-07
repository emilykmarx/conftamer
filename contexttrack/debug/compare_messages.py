#!/usr/bin/env python3
"""Compare match_messages.py's type pairs (Go events) with pcap_message_types.py's (wire), and summarize: how much
of the wire the instrumented components logged, how much of what passed between two of them match_messages.py
paired, and how many message types there are before and after grouping by route pattern.

The comparison (compare.csv): for each observed wire pair (sender component, receiver component, method, path[,
code]), did match_messages.py pair a sender type and receiver type that cover it? And for each Go matched row,
which of the component pairs it implies were seen on the wire? Both sides are compared over the logged window
(README.md's "The logged window"): PCAP.csv should come from pcap_message_types.py --logged RUN_DIR, and a Go row
with no client-side message logged inside it is class "outside the logged window", not compared.

The summary counts message types as well as messages, and looks only at pairs with an instrumented end (a component
with a RUN_DIR/<node>/pods/*.jsonl events file, named by its container: match_messages.component):
  summary.md           wire totals; coverage (wire types whose instrumented end logged no covering type); expected
                       pairs (both ends instrumented) and how many match_messages paired, by type and by message;
                       the same with --fixed; types before and after grouping (group_types.py: the logs', GO.csv's
                       matched pairs, or --fixed's, over the whole run and in the logged window; and the expected
                       pairs'); why pairs fail
  unpaired.csv         each wire pair between two instrumented components that match_messages didn't pair, with its
                       reason ("api_id mismatch: <category>", the category from --reasons, else "unclassified"; or
                       "same api_id, path not paired") and, with --fixed, whether that comparison paired it
  coverage_misses.csv  each wire pair whose instrumented end logged no type covering it
  logged_groups.csv, wire_groups.csv  each counted type, before and after grouping
A component's messages to itself (sender and receiver the same instrumented component, e.g. kube-apiserver's own
client over [::1]:6443, which the capture sees because it's hostNetwork) are left out of all of these; --self counts
them, with the pairs between two components (and a component's logged requests to itself over loopback).

--fixed GO.fixed.csv: match_messages.py --api-ids' output (made-up api_ids for messages whose ends are logged by
different libraries), compared too (compare.fixed.csv). --reasons: lines `<METHOD or *> <path or pattern> =>
<category>` (match_messages.read_api_ids' format), matched against an api_id mismatch's method and concrete path;
the first matching line wins.

RULES.json (--config) names endpoints that aren't instrumented pods (default: kind_components.json beside this
script, for a kind cluster):
  address_components  [[regex, component], ...]: an "ip:port" fully matching regex is that component (e.g. a node's
                      pod gateway -> kubelet)
  processes           {ss process name (truncated to 15 chars): container name} for hostNetwork processes
  probe_paths         health-check paths; an unidentified node process requesting one is probe_component

RUN_DIR layout:
  <node>/pods/<namespace>_<pod>_<container>_<x>.jsonl  events files (names name the pod's containers; none may
                                     contain "_")
  <node>/pcap/any.pcap*              the node's tcpdump -U capture (rotated files)
  truth.conns.jsonl                  pcap_messages.py's connections
GO.csv's messages, from match_messages.py, are read from GO.messages.jsonl beside it.

Usage: compare_messages.py RUN_DIR GO.csv PCAP.csv [--fixed GO.fixed.csv] [--reasons FILE] [--self]
       [--config RULES.json] [-o DIR]
"""
import argparse
import collections
import csv
import fnmatch
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))
from group_types import LOGGED_FIELDS, WIRE_FIELDS, logged_types, type_counts, types, wire_types
from match_messages import (client_messages, component, first_match, logged_in_window, logged_window, pod,
                            read_api_ids, window_text, pattern_matches as _pattern_matches)

MATCHED = "matched by match_messages"
NOT_PAIRED = "both ends logged, not paired"
COMPARE_FIELDS = ["source", "message", "class", "n", "snd_component", "rcv_component", "method", "path", "code", "note"]
# Why a message can't be on the wire (by the client's view of it)
OUTSIDE = ("before capture", "after capture", "inside pod", "pre-capture connection")


def pattern_matches(pattern: str, path: str) -> bool:
    """match_messages.py's matching, plus Caddy's matcher syntax (path=["glob", ...])."""
    if pattern.startswith("path=["):
        try:
            return any(fnmatch.fnmatchcase(path, g) for g in json.loads(pattern[len("path="):]))
        except json.JSONDecodeError:
            return False
    return _pattern_matches(pattern, path)


def split(s):
    return [x for x in s.split(";") if x]


def pct(n, d):
    return f"{n:,}/{d:,} ({100 * n / d:.1f}%)" if d else f"{n}/0"


def write_csv(path, rows, fields):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def first_packet_ns(pcap: Path) -> int | None:
    """A pcap's first packet time (ns since the epoch), from its first record header."""
    with open(pcap, "rb") as fh:
        head = fh.read(24 + 8)
    if len(head) < 32:
        return None
    for order in "<>":
        magic = struct.unpack(order + "I", head[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):  # microsecond, nanosecond pcap
            sec, frac = struct.unpack(order + "II", head[24:32])
            return sec * 10**9 + (frac if magic == 0xa1b23c4d else frac * 1000)
    return None


def capture_windows(run: str) -> dict[str, tuple[int, int]]:
    """node -> (start, end) of its capture, ns since the epoch: its first packet,
    and its last pcap file's last write (tcpdump -U writes each packet as it's
    captured, so that's its last packet)."""
    windows = {}
    for d in Path(run).glob("*/pcap"):
        files = sorted(d.glob("any.pcap*"))
        if not files or (start := first_packet_ns(d / "any.pcap")) is None:
            continue
        windows[d.parent.name] = (start, max(f.stat().st_mtime_ns for f in files))
    return windows


def wire_connections(run: str) -> dict[tuple, list[dict]]:
    """(client "ip:port", server "ip:port") -> the wire's connections between them,
    under any of the addresses either end was seen with (NAT)."""
    conns = defaultdict(list)
    path = Path(run) / "truth.conns.jsonl"
    if path.exists():
        for line in open(path):
            c = json.loads(line)
            for ci, cp in c["clients"]:
                for si, sp in c["servers"]:
                    conns[(f"{ci}:{cp}", f"{si}:{sp}")].append(c)
    return conns


def ip(addr: str) -> str:
    return addr.rsplit(":", 1)[0].strip("[]")


def server_path_covers(row, server_path, path):
    """Whether the server's type (a path or route pattern) covers concrete `path`:
    as match_messages.py pairs, by the paths the server logged under it when it
    recorded them (a pattern alone can mislead: ServeMux's "/version/" serves
    "/version" too, by redirect or a mux registering both), else by the pattern."""
    if server_path == path:
        return True
    paths = row.get("server_paths")
    return path in split(paths) if paths else pattern_matches(server_path, path)


def go_side_covers(row, side, comp, method, path, code, message):
    if comp not in split(row[f"{side}_components"]) or row[f"{side}_method"] != method:
        return False
    if message == "response" and row[f"{side}_code"] != code:
        return False
    gp = row[f"{side}_path"]
    # Concrete path on the request sender's side (client), pattern or path on the server's
    concrete = (side == "snd") == (message == "request")
    return gp == path if concrete else server_path_covers(row, gp, path)


def compare(go_csv, pcap_csv, run, rules: dict, out_csv) -> list[dict]:
    """Compare GO.csv with PCAP.csv, write out_csv (compare.csv), print its totals per class to stderr, and return
    its wire rows (n an int)."""
    address_components = [(re.compile(rx), comp) for rx, comp in rules.get("address_components", [])]
    process = rules.get("processes", {})
    probe_paths = set(rules.get("probe_paths", []))
    probe_component = rules.get("probe_component", "kubelet")
    # pod (ns/name) -> container name, from the events files' names
    pod_container = {pod(f): component(f) for f in Path(run).glob("*/pods/*.jsonl") if pod(f)}
    windows, wire_conns, window = capture_windows(run), wire_connections(run), logged_window(run)
    go_messages = client_messages(go_csv)
    if not go_messages:
        print(f"warning: no {Path(go_csv).with_suffix('.messages.jsonl')}: Go rows aren't limited to the logged "
              "window", file=sys.stderr)
    # (node, local, remote) -> the connection's first use by any logged message
    first_use = {}
    for msgs in go_messages.values():
        for ts, node, local, remote in msgs:
            if ts is not None and local and remote:
                k = (node, local, remote)
                first_use[k] = min(ts, first_use.get(k, ts))

    def go_component(instance: str) -> str:
        if "/" in instance:
            return pod_container.get(instance, f"(uninstrumented pod {instance})")
        for rx, comp in address_components:
            if rx.fullmatch(instance):
                return comp
        if re.fullmatch(r"[\d.]+:\d+|\[.*\]:\d+", instance):
            return "(unknown node process)"
        return process.get(instance, instance)

    def where(ts, node, local, remote) -> str:
        """Why, or whether, the capture could have seen one message (its client's view)."""
        if node not in windows:
            return "no capture on node"
        start, end = windows[node]
        if ts is None or not local or not remote:
            return "connection unknown"
        if ts < start:
            return "before capture"
        if ts > end:
            return "after capture"
        conns = wire_conns.get((local, remote), [])
        if conns:
            # Opened before the capture: TLS can't be decrypted without its handshake
            # (HTTP/1 in the clear is still read from where the capture starts)
            if any(not c["syn"] and c["proto"] == "tls" for c in conns):
                return "pre-capture connection"
            return "captured connection"
        # Not in the wire's connections. pcap_messages.py records none it can't
        # identify, such as TLS picked up mid-stream (no ClientHello), so tell that
        # from the Go side: the connection was in use before the capture started
        if first_use.get((node, local, remote), ts) < start:
            return "pre-capture connection"
        # A pod's loopback or own IP stays in its network namespace, which the
        # capture (in the node's) can't see; a hostNetwork process's would be seen
        if ip(remote).startswith("127.") or ip(remote) in ("::1", ip(local)):
            return "inside pod"
        return "connection not on wire"

    def message_note(row, message) -> str:
        """'; outside capture: 2 before capture, 6 after capture' when none of the row's
        messages could have been captured; else '; messages: ...'."""
        side = "snd" if message == "request" else "rcv"
        msgs = go_messages.get(row.get(f"{side}_type_id", ""))
        if not msgs:
            return ""
        counts = Counter(where(*m) for m in msgs)
        detail = ", ".join(f"{n} {w}" for w, n in counts.most_common())
        return f"; outside capture: {detail}" if all(w in OUTSIDE for w in counts) else f"; messages: {detail}"

    def components(r, side):
        """The Go components of a wire row's side: one per instance, but an uninstrumented workload's several
        replicas (e.g. two fake-webserver pods) are one, its workload (the row's component)"""
        comps = {go_component(i) for i in split(r[f"{side}_components"])}
        if len(comps) > 1 and all(c.startswith("(uninstrumented pod ") for c in comps):
            comps = {f"(uninstrumented pod {r[f'{side}_component']})"}
        return comps

    go = list(csv.DictReader(open(go_csv)))
    # Wire pairs at component level: (message, snd comp, rcv comp, method, path, code) -> n
    wpairs = Counter()
    for r in csv.DictReader(open(pcap_csv)):
        s = components(r, "snd")
        probe = (r["snd_path"] or r["rcv_path"]) in probe_paths
        if s == {"(unknown node process)"} and probe and r["message"] == "request":
            s = {probe_component}  # inferred: an unidentified node process probing health
        if r["message"] == "response" and probe and components(r, "rcv") == {"(unknown node process)"}:
            r = dict(r, rcv_components=probe_component)
        d = components(r, "rcv")
        assert len(s) == 1 and len(d) == 1, r
        path = r["snd_path"]  # requests: sender's path; responses: the client's request path
        if r["message"] == "response":
            path = r["rcv_path"]
        wpairs[(r["message"], s.pop(), d.pop(), r["snd_method"] or r["rcv_method"], path,
                r["snd_code"] or "")] += int(r["n"])

    classes = Counter()  # (message, class) -> messages
    detail = []
    for (message, s, d, method, path, code), n in wpairs.items():
        def covers(row, side, comp):
            return go_side_covers(row, side, comp, method, path, code, message)
        rows = [r for r in go if r["message"] == message]
        matched = [r for r in rows if r["status"].startswith("matched") and covers(r, "snd", s)
                   and covers(r, "rcv", d)]
        snd_rows = [r for r in rows if r.get("snd_api_id") is not None and covers(r, "snd", s)]
        rcv_rows = [r for r in rows if covers(r, "rcv", d)]
        note = ""
        if matched:
            cls = MATCHED
            note = matched[0]["status"]
        elif snd_rows and rcv_rows:
            cls = NOT_PAIRED
            sa = sorted({r["snd_api_id"] for r in snd_rows})
            ra = sorted({r["rcv_api_id"] for r in rcv_rows})
            note = "api_id differs" if not set(sa) & set(ra) else "same api_id"
            note += f": sender {';'.join(sa) or '(none)'} / receiver {';'.join(ra) or '(none)'}"
        elif snd_rows:
            cls = "receiver not logged"
        elif rcv_rows:
            cls = "sender not logged"
        else:
            cls = "neither end logged"
        classes[(message, cls)] += n
        detail.append({"source": "wire", "message": message, "class": cls, "n": n, "snd_component": s,
                       "rcv_component": d, "method": method, "path": path, "code": code, "note": note})

    # Go matched rows: which implied component pairs were seen on the wire?
    wire_index = defaultdict(list)
    for (message, s, d, method, path, code), n in wpairs.items():
        wire_index[(message, s, d, method, code)].append((path, n))
    go_rows = Counter()
    for r in go:
        if not r["status"].startswith("matched"):
            continue
        message = r["message"]
        code = r["snd_code"] if message == "response" else ""
        client_path, server_path = ((r["snd_path"], r["rcv_path"]) if message == "request"
                                    else (r["rcv_path"], r["snd_path"]))
        row = {"source": "go", "message": message, "n": int(r["snd_n"] or 0), "snd_component": r["snd_components"],
               "rcv_component": r["rcv_components"], "method": r["snd_method"],
               "path": f"{client_path} -> {server_path}", "code": code}
        if go_messages and not logged_in_window(r, go_messages, window):
            go_rows[(message, "outside the logged window")] += 1
            detail.append({**row, "class": "outside the logged window", "note": ""})
            continue
        implied = [(s, d) for s in split(r["snd_components"]) for d in split(r["rcv_components"])]
        seen = []
        for s, d in implied:
            hits = [n for p, n in wire_index.get((message, s, d, r["snd_method"], code), [])
                    if p == client_path and server_path_covers(r, server_path, p)]
            if hits:
                seen.append((s, d, sum(hits)))
        cls = ("all implied pairs seen" if len(seen) == len(implied) else
               "some implied pairs seen" if seen else "no implied pair seen on the wire")
        go_rows[(message, cls)] += 1
        # Where the client's messages were (a request's sender, a response's
        # receiver: their types are specific to one request, the server's usually to
        # a route pattern spanning the whole run), for rows the wire doesn't confirm
        before = message_note(r, message) if cls != "all implied pairs seen" else ""
        detail.append({**row, "class": cls, "note": f"{len(seen)}/{len(implied)} component pairs seen: "
                       + ";".join(f"{s}->{d}" for s, d, _ in seen) + before})

    write_csv(out_csv, sorted(detail, key=lambda x: (x["source"], x["message"], x["class"], -x["n"])),
              COMPARE_FIELDS)
    totals = [f"{out_csv}:"]
    for message in ("request", "response"):
        total = sum(v for (m, _), v in classes.items() if m == message)
        totals.append(f"wire {message}s: {total} messages in "
                      f"{sum(1 for k in wpairs if k[0] == message)} component-level pairs")
        totals += [f"  {v:7d} ({100 * v / total:4.1f}%)  {cls}"
                   for (m, cls), v in sorted(classes.items(), key=lambda kv: -kv[1]) if m == message]
    totals.append(f"logged window: {window_text(window)}")
    for message in ("request", "response"):
        totals.append(f"go matched {message} rows:")
        totals += [f"  {v:7d}  {cls}" for (m, cls), v in sorted(go_rows.items(), key=lambda kv: -kv[1])
                   if m == message]
    print("\n".join(totals), file=sys.stderr)
    return [r for r in detail if r["source"] == "wire"]


def key(r):
    return r["message"], r["snd_component"], r["rcv_component"], r["method"], r["path"], r["code"]


def summarize(run_dir, wire, fixed_wire, groups_go, out_dir, instrumented, rules, self=False) -> list[str]:
    """summary.md's lines from compare() of GO.csv (wire) and of --fixed's (fixed_wire, or None), with grouping from
    groups_go; writes the CSVs beside it into out_dir"""
    for r in wire:
        snd, rcv = r["snd_component"] in instrumented, r["rcv_component"] in instrumented
        r["ends"] = ("both" if snd and rcv else "sender" if snd else "receiver" if rcv else "neither")
        if r["ends"] == "both" and r["snd_component"] == r["rcv_component"] and not self:
            r["ends"] = "self"  # left out
    # Each wire row is a type: (sender component, receiver component, method, path, code); n is its messages
    total, ntypes = collections.Counter(), collections.Counter()
    for r in wire:
        total[(r["message"], r["ends"], r["class"])] += r["n"]
        ntypes[(r["message"], r["ends"], r["class"])] += 1

    def count(message, ends=None, cls=None, types=False):
        return sum(n for (m, e, c), n in (ntypes if types else total).items()
                   if m == message and (ends is None or e in ends) and (cls is None or c == cls))
    ANY = ("both", "sender", "receiver")

    # Coverage: a wire pair whose instrumented end logged no covering type
    def missing_ends(r):
        ends = []
        if r["snd_component"] in instrumented and r["class"] in ("sender not logged", "neither end logged"):
            ends.append("sender")
        if r["rcv_component"] in instrumented and r["class"] in ("receiver not logged", "neither end logged"):
            ends.append("receiver")
        return ends
    misses = [dict(r, missing_end=";".join(missing_ends(r))) for r in wire if r["ends"] != "self" and missing_ends(r)]
    write_csv(out_dir / "coverage_misses.csv", sorted(misses, key=lambda r: -r["n"]),
              ["message", "n", "snd_component", "rcv_component", "method", "path", "code", "missing_end", "class"])

    # Pairing failures, and whether --fixed's comparison paired them
    fixed = {key(r): r for r in fixed_wire or []}
    unpaired = [r for r in wire if r["ends"] == "both" and r["class"] == NOT_PAIRED]
    for r in unpaired:
        r["reason"] = (f"api_id mismatch: {first_match(rules, r['method'], r['path']) or 'unclassified'}"
                       if r["note"].startswith("api_id differs") else "same api_id, path not paired")
        f = fixed.get(key(r))
        r["paired_with_api_ids"] = "" if fixed_wire is None else "yes" if f and f["class"] == MATCHED else "no"
    write_csv(out_dir / "unpaired.csv", sorted(unpaired, key=lambda r: (r["message"], r["reason"], -r["n"])),
              ["message", "reason", "paired_with_api_ids", "n", "snd_component", "rcv_component", "method", "path",
               "code", "note"])

    # A response pair whose status the capture didn't decode (no code) matches no logged type
    undecoded = [r for r in misses if r["message"] == "response" and not r["code"]]
    miss = {m: [r for r in misses if r["message"] == m and (m == "request" or r["code"])]
            for m in ("request", "response")}
    out = [f"# Message logging and pairing: {Path(run_dir).resolve()}", "",
           "Wire pairs from compare.csv. Instrumented: " + ", ".join(sorted(instrumented)) + ".", "",
           "A wire type is a (sender component, receiver component, method, path, code), as the comparison groups "
           "the wire's messages (concrete paths: the wire has no route patterns). Counts are types, with messages "
           "in parentheses.", "",
           f"- **On the wire:** {len(wire):,} types ({count('request', types=True):,} request, "
           f"{count('response', types=True):,} response; {count('request'):,} requests, {count('response'):,} "
           f"responses); with an instrumented end: {count('request', ANY, types=True):,} request types "
           f"({count('request', ANY):,} requests), {count('response', ANY, types=True):,} response types "
           f"({count('response', ANY):,} responses)"]
    selves = [r for r in wire if r["ends"] == "self"]
    out += ["- A component's messages to itself are counted (--self)" if self else
            f"- **Left out:** a component's messages to itself, {len(selves):,} types "
            f"({count('request', ('self',), types=True):,} request, {count('response', ('self',), types=True):,} "
            f"response; {sum(r['n'] for r in selves):,} messages): "
            f"{', '.join(sorted({r['snd_component'] for r in selves})) or 'none'} (--self counts them)"]
    out += [f"- **Coverage:** wire types whose instrumented end logged no type covering them: "
            + "; ".join(f"{m} types {len(miss[m]):,} of {count(m, ANY, types=True):,} "
                        f"({sum(r['n'] for r in miss[m]):,} of {count(m, ANY):,} {m}s)"
                        for m in ("request", "response")) + " (coverage_misses.csv)"
            + (f"; besides, {len(undecoded)} response type(s) ({sum(r['n'] for r in undecoded):,} responses) whose "
               "status the capture didn't decode, so no logged type can cover it (code empty in coverage_misses.csv)"
               if undecoded else "")]
    out += [f"- **Expected pairs** (both ends instrumented): {count('request', ('both',), types=True):,} request types "
            f"({count('request', ('both',)):,} requests); **matched:** "
            f"{pct(count('request', ('both',), MATCHED, True), count('request', ('both',), types=True))} "
            f"({pct(count('request', ('both',), MATCHED), count('request', ('both',)))} requests); response types "
            f"matched: {pct(count('response', ('both',), MATCHED, True), count('response', ('both',), types=True))} "
            f"({pct(count('response', ('both',), MATCHED), count('response', ('both',)))} responses)"]
    expected = [r for r in wire if r["ends"] == "both"]
    out += [f"- **Matched, request and response types:** "
            f"{pct(sum(r['class'] == MATCHED for r in expected), len(expected))}"]
    if fixed_wire is not None:
        both = [f for f in fixed_wire if f["snd_component"] in instrumented and f["rcv_component"] in instrumented
                and (self or f["snd_component"] != f["rcv_component"])]
        out += [f"- **Matched with --fixed's api_ids, request and response types:** "
                f"{pct(sum(f['class'] == MATCHED for f in both), len(both))}"]
        for m in ("request", "response"):
            ms = [f for f in both if f["message"] == m]
            mt = [f for f in ms if f["class"] == MATCHED]
            out += [f"- **{m.capitalize()} types matched with --fixed's api_ids** (compare.fixed.csv): "
                    f"{pct(len(mt), len(ms))} ({pct(sum(f['n'] for f in mt), sum(f['n'] for f in ms))} "
                    f"{m}s)"]

    logged = logged_types(groups_go, self)[0]
    windowed, outside, win = logged_types(groups_go, self, run_dir)
    wired = wire_types(expected, groups_go)

    def counts(rows):
        before, after = type_counts(rows)
        return f"before grouping {types(before)}; after grouping {types(after)}"
    out += ["", "## Grouping (message types before and after grouping by route pattern)", "",
            f"- **Logging, whole run** ({Path(groups_go).name}'s matched pairs): {counts(logged)}",
            f"- **Logging, in the logged window** ({window_text(win)}; {outside:,} pairs outside it; to compare "
            f"with the wire): {counts(windowed)}" if win else
            f"- **Logging, in the logged window:** not counted (no messages file beside {groups_go})",
            f"- **The wire** (expected pairs): {counts(wired)}"]
    key_ = lambda r: (r["message"], r["server"], r["after"], r["before"])  # noqa: E731
    write_csv(out_dir / "logged_groups.csv", sorted(logged, key=key_), LOGGED_FIELDS)
    write_csv(out_dir / "wire_groups.csv", sorted(wired, key=key_), WIRE_FIELDS)

    out += ["", "## Reasons we fail to pair (requests between two instrumented components; responses follow their "
            "requests)", ""]
    notpaired = count("request", ("both",), NOT_PAIRED)
    reasons = collections.Counter()
    for r in unpaired:
        if r["message"] == "request":
            reasons[r["reason"]] += r["n"]
    for reason, n in sorted(reasons.items(), key=lambda kv: -kv[1]):
        rs = [r for r in unpaired if r["reason"] == reason and r["message"] == "request"]
        fixed_n = sum(r["n"] for r in rs if r["paired_with_api_ids"] == "yes")
        out += [f"- {reason}: {pct(n, notpaired)} ({len(rs)} pairs)"
                + (f"; paired with --fixed's api_ids: {pct(fixed_n, n)}" if fixed_wire is not None else "")]
    if not reasons:
        out += ["- none"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("go_csv", help="match_messages.py's output")
    ap.add_argument("pcap_csv", help="pcap_message_types.py --logged's output")
    ap.add_argument("--fixed", metavar="GO_FIXED_CSV", help="match_messages.py --api-ids' output, compared too")
    ap.add_argument("--reasons", help="categories for api_id mismatches (read_api_ids' format)")
    ap.add_argument("--self", action="store_true",
                    help="count a component's messages to itself too (default: left out)")
    ap.add_argument("--config", default=Path(__file__).with_name("kind_components.json"),
                    help="endpoints that aren't instrumented pods (default: kind_components.json)")
    ap.add_argument("-o", "--out", help="output directory (default: GO.csv's)")
    a = ap.parse_args()
    out_dir = Path(a.out or Path(a.go_csv).resolve().parent)
    out_dir.mkdir(parents=True, exist_ok=True)
    instrumented = {component(f) for f in Path(a.run_dir).glob("*/pods/*.jsonl")}
    if not instrumented:
        sys.exit(f"no events files in {a.run_dir}/*/pods/")
    with open(a.config) as fh:
        config = json.load(fh)

    wire = compare(a.go_csv, a.pcap_csv, a.run_dir, config, out_dir / "compare.csv")
    fixed_wire = compare(a.fixed, a.pcap_csv, a.run_dir, config, out_dir / "compare.fixed.csv") if a.fixed else None
    out = summarize(a.run_dir, wire, fixed_wire, a.fixed or a.go_csv, out_dir, instrumented,
                    read_api_ids(a.reasons) if a.reasons else [], a.self)
    (out_dir / "summary.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
