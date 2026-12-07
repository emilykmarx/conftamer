#!/usr/bin/env python3
"""Summarize compare_message_types.py's wire rows: how much of the wire the instrumented components logged, and how
much of what passed between two of them match_messages.py paired.

compare_message_types.py prints totals per class by messages, over every wire pair. This counts message types as
well as messages, and looks only at pairs with an instrumented end (a component with a RUN_DIR/<node>/pods/*.jsonl
events file, named by its container: match_messages.component):
  summary.md           wire totals; coverage (wire types whose instrumented end logged no covering type); expected
                       pairs (both ends instrumented) and how many match_messages paired, by type and by message;
                       the same with --fixed; why pairs fail
  unpaired.csv         each wire pair between two instrumented components that match_messages didn't pair, with its
                       reason ("api_id mismatch: <category>", the category from --reasons, else "unclassified"; or
                       "same api_id, path not paired") and, with --fixed, whether that comparison paired it
  coverage_misses.csv  each wire pair whose instrumented end logged no type covering it
With --groups GO.csv (match_messages.py's output; go-types.fixed.csv to count --api-ids' pairs too), summary.md also
counts message types before and after grouping by route pattern (group_types.py): the logs' (GO.csv's matched pairs,
over the whole run and in the logged window) and the expected pairs', listed in logged_groups.csv and
wire_groups.csv.

A component's messages to itself (sender and receiver the same instrumented component, e.g. kube-apiserver's
own client over [::1]:6443, which the capture sees because it's hostNetwork) are left out of all of these; --self
counts them, with the pairs between two components (and, with --groups, a component's logged requests to itself
over loopback).

--fixed: a second compare_message_types.py output, from match_messages.py --api-ids (made-up api_ids for messages
whose ends are logged by different libraries). --reasons: lines `<METHOD or *> <path or pattern> => <category>`
(match_messages.read_api_ids' format), matched against an api_id mismatch's method and concrete path; the first
matching line wins.

Usage: compare_summary.py RUN_DIR COMPARE.csv [--fixed COMPARE.fixed.csv] [--reasons FILE] [--self] [--groups GO.csv]
       [-o DIR]
"""
import argparse
import collections
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))
from group_types import LOGGED_FIELDS, WIRE_FIELDS, logged_types, type_counts, types, wire_types
from match_messages import component, first_match, read_api_ids, window_text

MATCHED = "matched by match_messages"
NOT_PAIRED = "both ends logged, not paired"


def pct(n, d):
    return f"{n:,}/{d:,} ({100 * n / d:.1f}%)" if d else f"{n}/0"


def write_csv(path, rows, fields):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def wire_rows(path):
    return [r for r in csv.DictReader(open(path)) if r["source"] == "wire"]


def instrumented_components(run_dir) -> set:
    """The components with a RUN_DIR/<node>/pods/*.jsonl events file"""
    return {component(f) for f in Path(run_dir).glob("*/pods/*.jsonl")}


def expected_pairs(compare_csv, instrumented, self=False) -> list[dict]:
    """compare_csv's wire rows with both ends instrumented (n an int): between two different components, or with
    self, a component's to itself too"""
    return [dict(r, n=int(r["n"])) for r in wire_rows(compare_csv)
            if r["snd_component"] in instrumented and r["rcv_component"] in instrumented
            and (self or r["snd_component"] != r["rcv_component"])]


def key(r):
    return r["message"], r["snd_component"], r["rcv_component"], r["method"], r["path"], r["code"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("compare_csv")
    ap.add_argument("--fixed", help="compare_message_types.py's output for match_messages.py --api-ids")
    ap.add_argument("--reasons", help="categories for api_id mismatches (read_api_ids' format)")
    ap.add_argument("--self", action="store_true",
                    help="count a component's messages to itself too (default: left out)")
    ap.add_argument("--groups", metavar="GO_CSV", help="count types before and after grouping, from "
                                                       "match_messages.py's output")
    ap.add_argument("-o", "--out", help="output directory (default: COMPARE.csv's)")
    a = ap.parse_args()
    out_dir = Path(a.out or Path(a.compare_csv).resolve().parent)
    out_dir.mkdir(parents=True, exist_ok=True)
    instrumented = instrumented_components(a.run_dir)
    if not instrumented:
        sys.exit(f"no events files in {a.run_dir}/*/pods/")
    rules = read_api_ids(a.reasons) if a.reasons else []

    wire = wire_rows(a.compare_csv)
    for r in wire:
        r["n"] = int(r["n"])
        snd, rcv = r["snd_component"] in instrumented, r["rcv_component"] in instrumented
        r["ends"] = ("both" if snd and rcv else "sender" if snd else "receiver" if rcv else "neither")
        if r["ends"] == "both" and r["snd_component"] == r["rcv_component"] and not a.self:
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
    fixed = {key(r): r for r in wire_rows(a.fixed)} if a.fixed else {}
    unpaired = [r for r in wire if r["ends"] == "both" and r["class"] == NOT_PAIRED]
    for r in unpaired:
        r["reason"] = (f"api_id mismatch: {first_match(rules, r['method'], r['path']) or 'unclassified'}"
                       if r["note"].startswith("api_id differs") else "same api_id, path not paired")
        f = fixed.get(key(r))
        r["paired_with_api_ids"] = "" if not a.fixed else "yes" if f and f["class"] == MATCHED else "no"
    write_csv(out_dir / "unpaired.csv", sorted(unpaired, key=lambda r: (r["message"], r["reason"], -r["n"])),
              ["message", "reason", "paired_with_api_ids", "n", "snd_component", "rcv_component", "method", "path",
               "code", "note"])

    # A response pair whose status the capture didn't decode (no code) matches no logged type
    undecoded = [r for r in misses if r["message"] == "response" and not r["code"]]
    miss = {m: [r for r in misses if r["message"] == m and (m == "request" or r["code"])]
            for m in ("request", "response")}
    out = [f"# Message logging and pairing: {Path(a.run_dir).resolve()}", "",
           f"Wire pairs from {a.compare_csv} (compare_message_types.py). Instrumented: "
           + ", ".join(sorted(instrumented)) + ".", "",
           "A wire type is a (sender component, receiver component, method, path, code), as compare_message_types "
           "groups the wire's messages (concrete paths: the wire has no route patterns). Counts are types, with "
           "messages in parentheses.", "",
           f"- **On the wire:** {len(wire):,} types ({count('request', types=True):,} request, "
           f"{count('response', types=True):,} response; {count('request'):,} requests, {count('response'):,} "
           f"responses); with an instrumented end: {count('request', ANY, types=True):,} request types "
           f"({count('request', ANY):,} requests), {count('response', ANY, types=True):,} response types "
           f"({count('response', ANY):,} responses)"]
    selves = [r for r in wire if r["ends"] == "self"]
    out += ["- A component's messages to itself are counted (--self)" if a.self else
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
    if a.fixed:
        both = expected_pairs(a.fixed, instrumented, a.self)
        out += [f"- **Matched with --fixed's api_ids, request and response types:** "
                f"{pct(sum(f['class'] == MATCHED for f in both), len(both))}"]
        for m in ("request", "response"):
            ms = [f for f in both if f["message"] == m]
            mt = [f for f in ms if f["class"] == MATCHED]
            out += [f"- **{m.capitalize()} types matched with --fixed's api_ids** ({a.fixed}): "
                    f"{pct(len(mt), len(ms))} ({pct(sum(f['n'] for f in mt), sum(f['n'] for f in ms))} "
                    f"{m}s)"]
    if a.groups:
        logged = logged_types(a.groups, a.self)[0]
        windowed, outside, win = logged_types(a.groups, a.self, a.run_dir)
        wired = wire_types(expected, a.groups)

        def counts(rows):
            before, after = type_counts(rows)
            return f"before grouping {types(before)}; after grouping {types(after)}"
        out += ["", "## Grouping (message types before and after grouping by route pattern)", "",
                f"- **Logging, whole run** ({Path(a.groups).name}'s matched pairs): {counts(logged)}",
                f"- **Logging, in the logged window** ({window_text(win)}; {outside:,} pairs outside it; to compare "
                f"with the wire): {counts(windowed)}" if win else
                f"- **Logging, in the logged window:** not counted (no messages file beside {a.groups})",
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
                + (f"; paired with --fixed's api_ids: {pct(fixed_n, n)}" if a.fixed else "")]
    if not reasons:
        out += ["- none"]
    (out_dir / "summary.md").write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
