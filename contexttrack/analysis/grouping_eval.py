"""
Evaluate how received requests are grouped into message types, by the stack
each one's response was sent from and by the requests it led to.

A received request's type (match_messages.py's _recvd_req_type) is its route
pattern when a router matched one, else its path, so several concrete paths
can share one type. The rule checked here:
  We expect grouped messages to have the same or very similar stack traces,
  and ungrouped messages to have very different ones. Grouped messages with
  different stacks are reported as over-grouped; ungrouped messages with
  similar stacks as under-grouped. In addition, when a received message leads
  to follow-on sends (requests sharing its context), their types are compared
  too: grouped messages whose follow-on types differ are over-grouped (which
  catches proxies, whose response stacks are all alike), and ungrouped ones
  whose follow-on types differ aren't under-grouped (a proxy's routes to
  different upstreams).
Similar stacks share code, not cause: this is evidence for a judgment call,
not ground truth (e.g. a generic handler such as kube-apiserver's REST
registry runs the same code for every resource, so its types look alike).

A message's stack is its "Response sent" event's call_chain (logged at
WriteHeader: code that ran after the header was written isn't in it),
outermost frame first, without plumbing (_is_plumbing's packages, the Go
runtime and I/O wrappers, server middleware: SERVER_PLUMBING, ResponseWriter
wrappers) and without the frames every stack of its component starts with.
Function names are normalized (closures .funcN, generics [...]). Stacks are
compared within one status class, and only 1xx-2xx are judged: a rejection
(an auth filter's 4xx, a router's trailing-slash 3xx) is sent from the same place whatever
the endpoint. Each
concrete path's stack is its most common one in that class. Similarity is the
Jaccard index of two stacks' frame sets; "similar" is at least --threshold.

A message's follow-ons: the types (method, path with ID-like segments as
{id}) of the requests sent in its context (same pid and context_id).

Outputs (with -o OUT.csv):
  OUT.csv        one row per type (component, api_id, method, pattern) and
                 status class, and one per type shared by several components
                 (scope cross-component: match_messages' types don't include
                 the component): its paths, clusters of paths by stack, the
                 lowest stack and follow-on similarity, verdict (ok,
                 over-grouped) and category
  OUT.merge.csv  each pair of a component's types (same api_id, method and
                 status class) with similar stacks: under-grouped
  OUT.messages.csv  how received requests fell into types, one row per
                 (api_id, method, path, message_type): count, truncated
                 (message_type differs from the path), components
Categories (heuristics, for review): switch (paths diverge below a shared
handler frame), proxy (follow-on paths carry the received path),
catch-all (a subtree or "*" pattern); for pairs: route-prefix (the patterns
differ only before a shared tail), unrouted (both typed by a raw path),
shared-handler (other routed patterns with the same handler code: a
generic handler, or one handler on several routes).

Run: python3 contexttrack/analysis/grouping_eval.py RUN_DIR -o grouping_paths.csv
"""

import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

from event_io import dedup_responses, load_events
from match_messages import (_EXTRA_PLUMBING, _is_plumbing, _package, _recvd_req_type, _sent_req_type, component,
                            is_subtree, strip_pattern)
from message_graph import _req_identity, _stamp_routes

# Server middleware and other frames that don't say which handler ran: package -> whether its subpackages count too
SERVER_PLUMBING = {
    "runtime": False, "internal": True, "sync": True, "bufio": False, "io": False, "fmt": False,
    "compress": True, "net": False, "crypto/tls": False, "reflect": False, "context": False,
    "k8s.io/apiserver/pkg/server/filters": True, "k8s.io/apiserver/pkg/endpoints/filters": True,
    "k8s.io/apiserver/pkg/server/httplog": True, "k8s.io/apiserver/pkg/endpoints/responsewriter": True,
    "k8s.io/apiserver/pkg/server": False, "k8s.io/apiserver/pkg/endpoints/filterlatency": True,
    "k8s.io/apiserver/pkg/util/flowcontrol": True, "k8s.io/apiserver/pkg/endpoints/metrics": True,
    "k8s.io/apiserver/pkg/endpoints/request": True,
    # Response encoding: follows the client's Accept header (JSON, protobuf...), not the endpoint
    "k8s.io/apiserver/pkg/endpoints/handlers/responsewriters": True, "k8s.io/apimachinery/pkg/runtime": True,
    "encoding": True, "github.com/json-iterator/go": True,
    "github.com/prometheus/client_golang/prometheus/promhttp": False,
    "github.com/felixge/httpsnoop": True, "github.com/NYTimes/gziphandler": True,
    "github.com/klauspost/compress": True,
    "github.com/grafana/grafana/pkg/middleware": True, "github.com/grafana/grafana/pkg/api/routing": True,
    "github.com/grafana/grafana/pkg/services/contexthandler": True,
}
# Methods of ResponseWriter wrappers the header write passes through
WRITER_METHODS = {"WriteHeader", "writeHeader", "Write", "WriteString", "Flush", "ReadFrom", "Close"}
# Status classes judged: a response sent by the handler. Others (an auth filter's 401, a timeout's 504...) are sent
# from the same place whatever the endpoint, so their rows say "not judged" and they form no pairs
JUDGED = {"1xx", "2xx"}
_EXTRA = [p for ps in _EXTRA_PLUMBING.values() for p in ps]
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f-]{36}|.*\d.*[-.].*\d.*)$", re.I)


def normalize(function: str) -> str:
    """'a/b.(*T[int]).F.func3.1' -> 'a/b.(*T).F.func'"""
    function = re.sub(r"\[[^\[\]]*\]", "", function)
    function = re.sub(r"\.func\d+(\.\d+)*", ".func", function)
    function = re.sub(r"\.gowrap\d+", ".gowrap", function)
    return function.removesuffix("-fm")


def _server_plumbing(pkg: str) -> bool:
    return any(pkg == p or sub and pkg.startswith(p + "/") for p, sub in SERVER_PLUMBING.items())


def stack(ev: dict) -> tuple:
    """A "Response sent" event's frames, outermost first, without plumbing (before the common prefix is cut)"""
    out = []
    for frame in reversed(ev.get("call_chain") or []):
        fn = frame.get("function", "")
        pkg = _package(fn)
        method = fn.rsplit(".", 1)[-1]
        if (not pkg or "conftamer" in fn.lower() or method in WRITER_METHODS
                or _is_plumbing(pkg, _EXTRA) or _server_plumbing(pkg)):
            continue
        out.append(normalize(fn))
    return tuple(out)


def followon_type(ev: dict) -> tuple:
    """(method, path with ID-like segments as {id}) of a "Request sent" """
    _, method, _, path = _sent_req_type(ev)
    segs = ["{id}" if s and _ID_SEGMENT.match(s) else s for s in path.split("/")]
    return method, "/".join(segs)


class Msg:
    __slots__ = ("comp", "api_id", "method", "pattern", "path", "routed", "code", "stack", "followons")

    def __init__(self, comp, ev):
        self.comp = comp
        self.api_id, self.method, _, self.pattern = _recvd_req_type(ev)
        self.path = (ev.get("message") or {}).get("req.URL.Path", "")
        self.routed = bool(ev.get("route_pattern"))
        self.code = None
        self.stack = None
        self.followons = set()

    @property
    def key(self):
        return self.comp, self.api_id, self.method, self.pattern

    @property
    def status_class(self):
        return (self.code or "?")[0] + "xx" if self.code else "none"


def collect(path: Path, msgs: list) -> None:
    """Every received request in one events file, with its response's stack and its follow-on types"""
    comp = component(path)
    events = dedup_responses(list(load_events(str(path))))
    _stamp_routes(events)
    recvd: dict[tuple, list[Msg]] = defaultdict(list)
    for ev in events:
        kind = ev.get("kind")
        ctx = (ev.get("context") or {}).get("context_id")
        group = (ev.get("pid"), ctx)
        if kind == "Request received":
            m = Msg(comp, ev)
            msgs.append(m)
            if ctx:
                recvd[group].append(m)
        elif kind == "Response sent" and ctx:
            # As match_messages.collect: by method and path, else the only request in the context
            open_ = [m for m in recvd[group] if m.code is None]
            reqs = [m for m in open_ if (m.method, m.path) == _req_identity(ev)] or (
                open_ if len(open_) == 1 else [])
            if reqs:
                reqs[0].code = (ev.get("message") or {}).get("code", "")
                reqs[0].stack = stack(ev)
        elif kind == "Request sent" and ctx:
            for m in recvd[group]:
                m.followons.add(followon_type(ev))


def cut_common_prefix(msgs: list) -> None:
    """Drop the frames every stack of a component starts with (its server loop and middleware), when it answered
    several types (with one, the common prefix would be its handler)"""
    by_comp, types = defaultdict(set), defaultdict(set)
    for m in msgs:
        if m.stack is not None:
            by_comp[m.comp].add(m.stack)
            types[m.comp].add(m.key)
    for comp, stacks in by_comp.items():
        if len(types[comp]) < 2 or len(stacks) < 2:
            continue
        stacks = list(stacks)
        n = 0
        while all(len(s) > n for s in stacks) and len({s[n] for s in stacks}) == 1:
            n += 1
        for m in msgs:
            if m.comp == comp and m.stack is not None:
                m.stack = m.stack[n:]


def jaccard(a, b) -> float:
    a, b = set(a), set(b)
    return 1.0 if not a and not b else len(a & b) / len(a | b)


def clusters(items: dict, threshold: float) -> list[list]:
    """Single-linkage clusters of items (name -> stack) whose stacks are similar"""
    names = list(items)
    parent = {n: n for n in names}

    def find(n):
        while parent[n] != n:
            parent[n] = parent[parent[n]]
            n = parent[n]
        return n
    for a, b in combinations(names, 2):
        if jaccard(items[a], items[b]) >= threshold:
            parent[find(a)] = find(b)
    out = defaultdict(list)
    for n in names:
        out[find(n)].append(n)
    return sorted(out.values(), key=len, reverse=True)


def divergence(a: tuple, b: tuple) -> str:
    """Where two stacks part: 'shared frame > a's frame | b's frame'"""
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    short = lambda f: f.rsplit("/", 1)[-1]
    head = short(a[n - 1]) + " > " if n else ""
    return f"{head}{short(a[n]) if n < len(a) else '(end)'} | {short(b[n]) if n < len(b) else '(end)'}"


def shared_frame(a: tuple, b: tuple) -> str:
    """The deepest frame two stacks share before they part (the handler both run, for grouping pairs)"""
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return a[n - 1].rsplit("/", 1)[-1] if n else ""


def is_proxy(m: Msg) -> bool:
    """Whether a follow-on request carries the received path (its tail): a proxy forwarding it"""
    tail = [s for s in m.path.split("/") if s][-2:]
    if not tail:
        return False
    return any("/".join(tail) in fp or fp.endswith("/" + tail[-1]) and len(tail[-1]) > 2
               for _, fp in m.followons)


def mode(values) -> tuple:
    return Counter(values).most_common(1)[0][0]


def evaluate(msgs: list, threshold: float, judged=frozenset(JUDGED), followon_pairs: bool = False) -> tuple[list, list]:
    """(rows per type and status class, under-grouped pairs). judged: the status classes judged (default JUDGED);
    followon_pairs: keep pairs whose follow-ons differ (column followons_differ) instead of leaving them out"""
    cut_common_prefix(msgs)
    groups = defaultdict(list)  # (key, status class) -> responded messages
    unanswered = Counter()
    for m in msgs:
        if m.stack is None:
            unanswered[m.key] += 1
        else:
            groups[(m.key, m.status_class)].append(m)

    rows, profiles = [], {}  # profiles: (key, class) -> (path -> stack, path -> follow-ons)
    for (key, cls), ms in groups.items():
        if cls not in judged:
            rows.append({"scope": "component", "component": key[0], "api_id": key[1], "method": key[2],
                         "pattern": key[3], "status_class": cls, "verdict": "not judged", "n_messages": len(ms),
                         "n_paths": len({m.path for m in ms}), "n_stacks": len({m.stack for m in ms}),
                         "routed": any(m.routed for m in ms), "unanswered": unanswered[key]})
            continue
        by_path = defaultdict(list)
        for m in ms:
            by_path[m.path].append(m)
        path_stack = {p: mode(m.stack for m in pm) for p, pm in by_path.items()}
        path_fol = {p: frozenset().union(*(m.followons for m in pm)) for p, pm in by_path.items()}
        profiles[(key, cls)] = (path_stack, path_fol)
        rows.append(_type_row("component", key, cls, ms, path_stack, path_fol, threshold,
                              routed=any(m.routed for m in ms), unanswered=unanswered[key]))

    # Types shared by several components (match_messages' types don't include the component)
    shared = defaultdict(dict)
    for (key, cls), (path_stack, _) in profiles.items():
        shared[(key[1:], cls)][key[0]] = mode(path_stack.values())
    for (tkey, cls), by_comp in shared.items():
        if len(by_comp) < 2:
            continue
        ms = [m for c in by_comp for m in groups[((c, *tkey), cls)]]
        cl = clusters(by_comp, threshold)
        low = min(jaccard(a, b) for a, b in combinations(by_comp.values(), 2))
        reps = [by_comp[c[0]] for c in cl]
        rows.append({"scope": "cross-component", "component": ";".join(sorted(by_comp)), "api_id": tkey[0],
                     "method": tkey[1], "pattern": tkey[2], "status_class": cls, "n_messages": len(ms),
                     "n_paths": len({m.path for m in ms}), "n_stacks": len(set(by_comp.values())),
                     "n_clusters": len(cl), "min_stack_similarity": round(low, 3), "min_followon_similarity": "",
                     "verdict": "over-grouped" if len(cl) > 1 else "ok",
                     "category": "cross-component" if len(cl) > 1 else "",
                     "divergence": divergence(reps[0], reps[1]) if len(reps) > 1 else "",
                     "clusters": " || ".join(";".join(c) for c in cl)})

    # Under-grouping: a component's types with similar stacks
    pairs = []
    differing_followons = [0]
    by_scope = defaultdict(list)
    for (key, cls) in profiles:
        by_scope[(key[0], key[1], key[2], cls)].append(key)
    for (comp, api_id, method, cls), keys in by_scope.items():
        for a, b in combinations(sorted(keys, key=lambda k: k[3]), 2):
            sa, fa = profiles[(a, cls)]
            sb, fb = profiles[(b, cls)]
            sim, (pa, pb) = max(((jaccard(x, y), (px, py)) for px, x in sa.items() for py, y in sb.items()
                                 if x and y), key=lambda t: t[0], default=(0.0, (None, None)))
            if sim < threshold:
                continue
            ra, rb = any(m.routed for m in groups[(a, cls)]), any(m.routed for m in groups[(b, cls)])
            foa, fob = frozenset().union(*fa.values()), frozenset().union(*fb.values())
            fol = jaccard(foa, fob)
            # Follow-ons count both ways: types whose follow-on requests differ (e.g. a proxy's routes to different
            # upstreams, whose stacks are alike) are very different, so not under-grouped
            fol_differ = bool(foa and fob and fol < threshold)
            if fol_differ:
                differing_followons[0] += 1
                if not followon_pairs:
                    continue
            pairs.append({"component": comp, "api_id": api_id, "method": method, "status_class": cls,
                          "pattern_a": a[3], "pattern_b": b[3], "n_a": len(groups[(a, cls)]),
                          "n_b": len(groups[(b, cls)]), "stack_similarity": round(sim, 3),
                          "followon_similarity": round(fol, 3), "category": pair_category(a[3], b[3], ra, rb),
                          "handler": shared_frame(sa[pa], sb[pb]), "followons_differ": fol_differ,
                          "example_a": pa, "example_b": pb})
    rows.sort(key=lambda r: (r["verdict"] != "over-grouped", r["verdict"], r["scope"], r["component"],
                             -r["n_paths"]))
    pairs.sort(key=lambda r: (r["component"], r["category"], -r["stack_similarity"], -(r["n_a"] + r["n_b"])))
    if differing_followons[0] and not followon_pairs:
        print(f"{differing_followons[0]} pairs with similar stacks left out: their follow-on requests differ",
              file=sys.stderr)
    return rows, pairs


def _type_row(scope, key, cls, ms, path_stack, path_fol, threshold, routed, unanswered) -> dict:
    cl = clusters(path_stack, threshold)
    stacks = list(path_stack.values())
    low = min((jaccard(a, b) for a, b in combinations(stacks, 2)), default=1.0)
    fols = list(path_fol.values())
    any_fol = any(fols)
    low_fol = min((jaccard(a, b) for a, b in combinations(fols, 2)), default=1.0) if any_fol else 1.0
    stack_over = len(cl) > 1
    fol_over = any_fol and low_fol < threshold
    cats = []
    if stack_over:
        reps = [path_stack[c[0]] for c in cl]
        # Some clusters part below a shared handler frame (others may lack it: e.g. pprof's CPU profile is written
        # from its own goroutine)
        if any(shared_frame(a, b) for a, b in combinations(reps, 2)):
            cats.append("switch")
    if fol_over and any(is_proxy(m) for m in ms):
        cats.append("proxy")
    if (stack_over or fol_over) and (is_subtree(key[3]) or key[3] == "*" or strip_pattern(key[3]).endswith("*")):
        cats.append("catch-all")
    reps = [path_stack[c[0]] for c in cl]
    return {"scope": scope, "component": key[0], "api_id": key[1], "method": key[2], "pattern": key[3],
            "status_class": cls, "n_messages": len(ms), "n_paths": len(path_stack), "n_stacks": len(set(stacks)),
            "n_clusters": len(cl), "min_stack_similarity": round(low, 3),
            "min_followon_similarity": round(low_fol, 3) if any_fol else "",
            # No handler frames (e.g. grpc-go writes a unary response after its handler returned): stacks can't tell
            "verdict": "over-grouped" if stack_over or fol_over else "ok" if any(stacks) else "no handler frames",
            "category": ";".join(cats),
            "divergence": divergence(reps[0], reps[1]) if len(reps) > 1 else "",
            "clusters": " || ".join(";".join(sorted(c)[:5]) + (f" (+{len(c) - 5})" if len(c) > 5 else "")
                                    for c in cl) if len(cl) > 1 else "",
            "routed": routed, "unanswered": unanswered}


def _segments(pattern: str) -> list[str]:
    return [s for s in strip_pattern(pattern).split("/") if s]


def pair_category(a: str, b: str, routed_a: bool, routed_b: bool) -> str:
    """unrouted: both typed by a raw path; route-prefix: the same tail after literal heads that differ from their
    first segment, the tail not only parameters (e.g. a route prefix set at startup); shared-handler: other routed patterns running the same code (a generic handler,
    e.g. kube-apiserver's REST registry for every resource, or one handler registered on several routes)"""
    if not routed_a and not routed_b:
        return "unrouted"
    sa, sb = _segments(a), _segments(b)
    param = lambda s: s.startswith((":", "{", "*"))
    n = 0
    while n < min(len(sa), len(sb)) and sa[-1 - n] == sb[-1 - n]:
        n += 1
    ha, hb = sa[:-n] if n else sa, sb[:-n] if n else sb
    if n and ha and hb and ha[0] != hb[0] and not all(map(param, sa[-n:])) and not any(map(param, ha + hb)):
        return "route-prefix"
    return "shared-handler" if routed_a and routed_b else ""


FIELDS = ["scope", "component", "api_id", "method", "pattern", "status_class", "verdict", "category", "n_messages",
          "n_paths", "n_stacks", "n_clusters", "min_stack_similarity", "min_followon_similarity", "divergence",
          "clusters", "routed", "unanswered"]
MESSAGE_FIELDS = ["api_id", "method", "path", "message_type", "count", "truncated", "components"]
PAIR_FIELDS = ["component", "api_id", "method", "status_class", "pattern_a", "pattern_b", "category", "handler", "n_a",
               "n_b",
               "stack_similarity", "followon_similarity", "followons_differ", "example_a", "example_b"]


def message_rows(msgs: list) -> list[dict]:
    """OUT.messages.csv's rows: each received (api_id, method, path) and the type it was typed as"""
    counts, components = Counter(), defaultdict(set)
    for m in msgs:
        key = (m.api_id, m.method, m.path, m.pattern)
        counts[key] += 1
        components[key].add(m.comp)
    rows = []
    for (api_id, method, path, typ), n in counts.items():
        # A ServeMux pattern may lead with method and host ("GET /metrics"), and
        # a Caddy one may name just this path (path=["/healthz"])
        truncated = typ not in (path, f'path=["{path}"]') and strip_pattern(typ) != path
        rows.append({"api_id": api_id, "method": method, "path": path, "message_type": typ, "count": n,
                     "truncated": truncated, "components": ";".join(sorted(components[(api_id, method, path, typ)]))})
    return sorted(rows, key=lambda r: (r["api_id"], r["message_type"], r["method"], -r["count"], r["path"]))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("inputs", nargs="+", type=Path, help="events .jsonl files, or directories searched recursively")
    parser.add_argument("-o", "--output", help="CSV output path (default: stdout; pairs then aren't written)")
    parser.add_argument("--threshold", type=float, default=0.8, help="Jaccard similarity of 'similar' stacks")
    parser.add_argument("--status-classes", default=",".join(sorted(JUDGED)),
                        help="status classes judged, comma-separated (default %(default)s; 'all' for every class)")
    parser.add_argument("--keep-followon-pairs", action="store_true",
                        help="keep pairs with similar stacks whose follow-on requests differ (followons_differ)")
    args = parser.parse_args()

    files = []
    for inp in args.inputs:
        files += sorted(f for f in inp.rglob("*.jsonl") if f.stat().st_size) if inp.is_dir() else [inp]
    if not files:
        sys.exit("No events files found.")
    msgs: list[Msg] = []
    for f in files:
        collect(f, msgs)
    judged = ({"1xx", "2xx", "3xx", "4xx", "5xx", "?xx"} if args.status_classes == "all"
              else set(args.status_classes.split(",")))
    rows, pairs = evaluate(msgs, args.threshold, judged, args.keep_followon_pairs)

    out = open(args.output, "w", newline="") if args.output else sys.stdout
    with out:
        w = csv.DictWriter(out, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    if args.output:
        with open(Path(args.output).with_suffix(".merge.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=PAIR_FIELDS)
            w.writeheader()
            w.writerows(pairs)
        with open(Path(args.output).with_suffix(".messages.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=MESSAGE_FIELDS)
            w.writeheader()
            w.writerows(message_rows(msgs))

    over = [r for r in rows if r["verdict"] == "over-grouped"]
    counts = lambda rs: ", ".join("%s: %d" % (c or "uncategorized", n)
                                  for c, n in Counter(r["category"] for r in rs).most_common())
    print(f"{len(msgs)} received messages, {sum(m.stack is not None for m in msgs)} with a response stack; "
          f"{len(rows)} type rows, {len(over)} over-grouped ({counts(over)}); "
          f"{len(pairs)} under-grouped pairs ({counts(pairs)})", file=sys.stderr)


if __name__ == "__main__":
    main()
