"""
Message types before and after grouping by route pattern, for compare_summary.py --groups: the logs' (GO.csv's
matched pairs, from match_messages.py) and the wire's (compare_summary's expected pairs, from compare.csv).

- The logs': each matched row of GO.csv pairs a client-side type with a server-side one (a request's client is its
  sender, a response's its receiver). Before grouping, a type is the client's: (message, client component(s), server
  component(s), method, concrete path[, code]), without the host, so requests for one path to several addresses of a
  server (10.96.0.1:443, kubernetes.default.svc:443) are one type. After grouping, it's the server's: (message,
  server component(s), method, route pattern[, code]); a response's pattern is its request's. Pairs between two
  different components count; with self, also a component's requests to itself whose host is loopback
  (match_messages.is_loopback, e.g. kube-apiserver's own client over [::1]:6443). A component's other pairs with
  itself are left out: a proxy's forwarded request paired with the request it received (Caddy's to Grafana carries
  Caddy's api_id and route) is an artifact of the matching, not a message to itself. With run_dir, only pairs with a
  client-side message (GO.messages.jsonl) logged inside the logged window count (README.md's "The logged window"),
  the window the wire's types come from.
- The wire's: before grouping, compare_message_types.py's wire type (message, sender, receiver, method, concrete
  path[, code]). After grouping, the path is replaced by the route pattern its server would route it to, and the
  client dropped: (message, server, method, pattern[, code]). The route: of the server's received request types in
  GO.csv with the same method (with or without --api-ids, the patterns are the same), those whose pattern equals or
  matches the path (match_messages.pattern_matches) that a router would pick (as match_messages.most_specific: a
  subtree pattern only if nothing else matches, then the most specific). Equally specific patterns that tie are
  joined with " | " into one group; a path no logged pattern of its server matches stays its own group, "unrouted".
"""

import csv
from collections import Counter, defaultdict

from match_messages import (client_messages, is_loopback, is_subtree, logged_in_window, logged_window,
                            pattern_matches, specificity)

LOGGED_FIELDS = ["message", "status", "client", "server", "client_method", "client_host", "client_path",
                 "server_pattern", "code", "client_api_id", "server_api_id"]
WIRE_FIELDS = ["message", "class", "n", "snd_component", "rcv_component", "method", "path", "code", "server",
               "pattern", "routed_by"]


def sides(message: str) -> tuple[str, str]:
    """(client, server) column prefixes: a request's client is its sender, a response's its receiver"""
    return ("snd", "rcv") if message == "request" else ("rcv", "snd")


def counted(r: dict, self: bool) -> bool:
    if not r["status"].startswith("matched"):
        return False
    if r["snd_components"] != r["rcv_components"]:
        return True
    client, _ = sides(r["message"])
    return self and is_loopback(r[f"{client}_host"])


def logged_types(go_csv, self: bool = False, run_dir=None) -> tuple[list[dict], int, dict | None]:
    """GO.csv's counted pairs, each with LOGGED_FIELDS and its type before and after grouping; how many were left out
    for being outside the logged window; and the window (with run_dir and a GO.messages.jsonl), else None"""
    messages = client_messages(go_csv) if run_dir else {}
    win = logged_window(run_dir) if messages else None
    rows, outside = [], 0
    for r in csv.DictReader(open(go_csv)):
        if not counted(r, self):
            continue
        if win and not logged_in_window(r, messages, win):
            outside += 1
            continue
        client, server = sides(r["message"])
        t = {"client": r[f"{client}_components"], "server": r[f"{server}_components"],
             **{f"client_{k}": r[f"{client}_{k}"] for k in ("method", "host", "path", "api_id")},
             "server_pattern": r[f"{server}_path"], "server_api_id": r[f"{server}_api_id"],
             "code": r["snd_code"] or r["rcv_code"]}
        rows.append({**r, **t, "before": (r["message"], t["client"], t["server"], t["client_method"],
                                          t["client_path"], t["code"]),
                     "after": (r["message"], t["server"], r[f"{server}_method"], t["server_pattern"], t["code"])})
    return rows, outside, win


def receiver_patterns(go_csv) -> dict:
    """(component, method) -> the patterns (or never-routed paths) of its received request types in GO.csv"""
    patterns = defaultdict(set)
    for r in csv.DictReader(open(go_csv)):
        if r["message"] == "request" and r["rcv_path"]:
            for c in r["rcv_components"].split(";"):
                patterns[(c, r["rcv_method"])].add(r["rcv_path"])
    return patterns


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


def wire_types(rows: list[dict], go_csv) -> list[dict]:
    """compare.csv's wire rows (expected pairs), each with WIRE_FIELDS and its type before and after grouping by
    GO.csv's route patterns"""
    patterns = receiver_patterns(go_csv)
    out = []
    for r in rows:
        client, server = (r[f"{side}_component"] for side in sides(r["message"]))
        pattern, how = route(patterns[(server, r["method"])], r["path"])
        out.append({**r, "server": server, "pattern": pattern, "routed_by": how,
                    "before": (r["message"], client, server, r["method"], r["path"], r["code"]),
                    "after": (r["message"], server, r["method"], pattern, r["code"])})
    return out


def type_counts(rows: list[dict]) -> tuple[Counter, Counter]:
    """message -> types, before and after grouping (rows' "before" and "after" types)"""
    return tuple(Counter(t[0] for t in {r[k] for r in rows}) for k in ("before", "after"))


def types(c: Counter) -> str:
    return f"{sum(c.values()):,} types ({c['request']:,} request, {c['response']:,} response)"
