#!/usr/bin/env python3
"""
Count the wire's message types between instrumented components before and after grouping by route pattern.

Before grouping, a type is compare_message_types.py's wire type: (message, sender component, receiver component,
method, concrete path[, code]), the wire having no route patterns. It's counted only if both ends are
instrumented: they logged some message (they appear in GO.csv's components), as compare_summary.py's "expected
pairs" are. After grouping, the concrete path is replaced by the route pattern its receiver (a response's sender)
would route it to, and the client side is dropped: (message, server component, method, pattern[, code]). That's
the grouping match_messages.py's received types have.

The route: of the server component's received request types in GO.csv (match_messages.py's output, with or without
--api-ids: their patterns are the same) with the same method, those whose pattern equals the path or matches it
(match_messages.pattern_matches), the ones a router would pick (as match_messages.most_specific: a subtree
pattern only if nothing else matches, then the most specific). Equally specific patterns that tie are joined with
" | " into one group. A path no logged pattern of its server matches (its server logged nothing covering it) stays
a group of its own, flagged "unrouted".

Counts are printed for all of these types and for those between two different components (without a
component's requests to itself over the network, e.g. kube-apiserver to its own pod IP).

Run: python3 contexttrack/analysis/group_wire_types.py GO.csv COMPARE.csv [-o groups.csv]
-o writes each wire type with its group (pattern, and how it was found: exact, pattern, tie or unrouted).
"""

import argparse
import csv
import sys
from collections import Counter, defaultdict

from match_messages import is_subtree, pattern_matches, specificity


def receiver_patterns(go_csv: str) -> tuple[dict, set]:
    """(component, method) -> the patterns (or never-routed paths) of its received request types; and the
    instrumented components: every component in GO.csv"""
    patterns, components = defaultdict(set), set()
    for r in csv.DictReader(open(go_csv)):
        for side in ("snd", "rcv"):
            components.update(c for c in r[f"{side}_components"].split(";") if c)
        if r["message"] == "request" and r["rcv_path"]:
            for c in r["rcv_components"].split(";"):
                patterns[(c, r["rcv_method"])].add(r["rcv_path"])
    return patterns, components


def route(patterns: set, path: str) -> tuple[str, str]:
    """(the group's pattern, how it was found) for a concrete path, as match_messages.most_specific routes it"""
    cands = [p for p in patterns if p == path or pattern_matches(p, path)]
    if not cands:
        return path, "unrouted"
    if not all(is_subtree(p) for p in cands):
        cands = [p for p in cands if not is_subtree(p)]
    top = max(specificity(p) for p in cands)
    best = sorted(p for p in cands if specificity(p) == top)
    if len(best) > 1:
        return " | ".join(best), "tie"
    return best[0], "exact" if best[0] == path else "pattern"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("go_csv", help="match_messages.py's output")
    parser.add_argument("compare_csv", help="compare_message_types.py's output")
    parser.add_argument("-o", "--output", help="CSV of each wire type and its group")
    args = parser.parse_args()

    patterns, instrumented = receiver_patterns(args.go_csv)
    if not instrumented:
        sys.exit(f"no components in {args.go_csv}")
    rows = []
    for r in csv.DictReader(open(args.compare_csv)):
        if r["source"] != "wire" or r["snd_component"] not in instrumented \
                or r["rcv_component"] not in instrumented:
            continue
        # A request's server is its receiver; a response's, its sender
        server, client = ((r["rcv_component"], r["snd_component"]) if r["message"] == "request"
                          else (r["snd_component"], r["rcv_component"]))
        pattern, how = route(patterns[(server, r["method"])], r["path"])
        rows.append({**r, "server": server, "client": client, "pattern": pattern, "routed_by": how,
                     "group": (r["message"], server, r["method"], pattern, r["code"])})

    out = [f"Wire types with both ends instrumented ({args.compare_csv}), grouped by their server's route patterns "
           f"({args.go_csv}). Instrumented: {', '.join(sorted(instrumented))}.", ""]
    for title, sel in (("All", rows), ("Between two different components", [r for r in rows
                                                                            if r["server"] != r["client"]])):
        before = Counter(r["message"] for r in sel)
        after = Counter(m for m, *_ in {r["group"] for r in sel})
        out.append(f"- **{title}:** before grouping {sum(before.values()):,} types ({before['request']:,} request, "
                   f"{before['response']:,} response); after grouping {sum(after.values()):,} "
                   f"({after['request']:,} request, {after['response']:,} response)")
    how = Counter(r["routed_by"] for r in rows)
    out.append(f"- Routed: {how['exact']:,} by an equal path, {how['pattern']:,} by a pattern"
               + (f"; {how['tie']:,} to tied patterns (one group each)" if how["tie"] else "")
               + (f"; {how['unrouted']:,} unrouted (their server logged no type covering them: a group each)"
                  if how["unrouted"] else ""))
    undecoded = [r for r in rows if r["message"] == "response" and not r["code"]]
    if undecoded:
        out.append(f"- {len(undecoded)} response type(s) whose status the capture didn't decode (code empty) count "
                   "as types of their own, before and after grouping (as compare_summary.py's expected pairs count "
                   "them)")
    print("\n".join(out))

    if args.output:
        fields = ["message", "class", "n", "snd_component", "rcv_component", "method", "path", "code",
                  "server", "pattern", "routed_by"]
        with open(args.output, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(sorted(rows, key=lambda r: (r["message"], r["server"], r["method"], r["pattern"],
                                                    r["code"], r["path"])))


if __name__ == "__main__":
    main()
