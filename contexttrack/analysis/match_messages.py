"""
Match sender and receiver message types across events files, and write them as CSV.

Each message is reduced to a deduplicated type:
  Request sent:      (api_id, method, host, path)
  Request received:  (api_id, method, route pattern or path)
  Response sent:     (api_id, code, type of the received request it answers)
  Response received: (api_id, code, type of the sent request it answers)

Request types pair when api_id and method are equal and the paths are equal
("matched-exact") or the receiver's route pattern matches the sender's path
("matched-pattern"; pattern_matches), the pattern a router would route the
path to (most_specific). A received type logged under a concrete path (never
routed, e.g. rejected first) counts as its receiver's pattern for that path
(fold_unrouted); an exact pair with one that stays unrouted is
"matched-exact-unrouted" (match_requests; its responses too: build_rows). Nothing assumes the sender and the
receiver logged in the same run: not the concrete paths a receiver logged
under a pattern, nor times or hosts.
Host is used for reference/debugging, not matching, except that with
loopback_within (match_requests; not from the command line) a component's
requests pair with its own only if their host is loopback.
Response types pair when api_id and code are equal and the requests they
answer were paired.
Types with no match get a row with the other side blank.

Run: python3 contexttrack/analysis/match_messages.py RUN_DIR -o types.csv [--api-ids FILE]
With -o, also writes types.messages.jsonl: each client-side type's messages
(time, node, connection), for debug/compare_message_types.py.
--api-ids gives the requests its lines match a made-up api_id on both sides
(read_api_ids), so a message whose two ends are logged by different libraries
(e.g. a client library and a server library) can pair.
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from event_io import dedup_responses, load_events
from message_graph import _req_identity, _stamp_routes


# Generic message plumbing (plumbing.json, next to this file, says what each list is): _RUNTIME_PLUMBING, package ->
# also its subpackages; _EXTRA_PLUMBING, api_id it gets -> packages (and their subpackages)
_PLUMBING = json.loads((Path(__file__).parent / "plumbing.json").read_text())
_RUNTIME_PLUMBING = _PLUMBING["runtime"]
_EXTRA_PLUMBING = _PLUMBING["extra"]
_MULTI_TENANT_HOSTS = {"github.com", "gitlab.com", "bitbucket.org"}


def _package(function: str) -> str:
    """As conftamerPackageName: 'a/b/c.(*T).F' -> 'a/b/c'."""
    name = function.split("[", 1)[0]
    end = max(name.rfind("/"), 0)
    dot = name.find(".", end)
    return name[:dot] if dot >= 0 else ""


def _api_id_of(pkg: str) -> str:
    """As conftamerApiID: 'github.com/prometheus/x' -> 'github.com/prometheus'."""
    segs = pkg.split("/", 2)
    if "." not in segs[0]:
        return pkg
    if len(segs) >= 2 and segs[0] in _MULTI_TENANT_HOSTS:
        return segs[0] + "/" + segs[1]
    return segs[0]


def _is_plumbing(pkg: str, extra: list[str]) -> bool:
    under = lambda p: pkg == p or pkg.startswith(p + "/")
    return (any(pkg == p or sub and pkg.startswith(p + "/") for p, sub in _RUNTIME_PLUMBING.items())
            or any(under(p) for p in extra))


def _api_id(ev: dict) -> str:
    """The event's api_id; for a "Request sent" naming extra plumbing, the first
    frame out of all plumbing in its call chain instead."""
    api_id = ev.get("api_id", "")
    chain = ev.get("call_chain")
    if api_id not in _EXTRA_PLUMBING or not chain:
        return api_id
    extra = [p for ps in _EXTRA_PLUMBING.values() for p in ps]
    for frame in chain:
        pkg = _package(frame.get("function", ""))
        if pkg and not _is_plumbing(pkg, extra):
            return _api_id_of(pkg)
    return api_id


# Type tuples. Requests: (api_id, method, host, path); host is "" for received.
# Responses: (api_id, code, request type).
def _sent_req_type(ev: dict) -> tuple:
    msg = ev.get("message", {})
    rid = ev.get("request_id") or {}
    return (_api_id(ev), rid.get("method") or msg.get("req.Method", ""),
            msg.get("req.URL.Host", ""), rid.get("path") or msg.get("req.URL.Path", ""))


def _recvd_req_type(ev: dict) -> tuple:
    msg = ev.get("message", {})
    return (ev.get("api_id", ""), msg.get("req.Method", ""), "",
            ev.get("route_pattern") or msg.get("req.URL.Path", ""))


_NO_REQ = ("", "", "", "")


def strip_pattern(pattern: str) -> str:
    """'GET host/path' -> '/path' (ServeMux patterns may lead with method and host)."""
    pattern = pattern.split(" ", 1)[-1]
    slash = pattern.find("/")
    return pattern[slash:] if slash >= 0 else pattern

def caddy_pattern_matches(pattern: str, path: str) -> bool | None:
    """Caddy patterns look different from other route patterns; must be parsed separately.
    Whether a Caddy route pattern (see caddy-route.patch: matchers as
    name=<JSON>, joined by " && " within a set and " || " between sets; "*"
    for none) matches `path`, or None if `pattern` isn't one. Only path
    matchers are checked: others (host, header...) can't be, as for host here."""
    if pattern == "*":
        return True
    if not re.match(r"[a-z_]+=", pattern):
        return None
    for matcher_set in pattern.split(" || "):
        ok = True
        for m in matcher_set.split(" && "):
            name, _, cfg = m.partition("=")
            if name != "path":
                continue
            try:
                globs = json.loads(cfg)
            except json.JSONDecodeError:
                globs = []
            # Caddy's path matcher: case-insensitive, "*" matches anything (incl. "/")
            ok = ok and any(re.fullmatch(".*".join(map(re.escape, g.split("*"))), path, re.I)
                            for g in globs)
        if ok:
            return True
    return False


def specificity(pattern: str) -> int:
    """How specific a route pattern is: its literal characters
    (without wildcards: {x}, :x, *x, *), as routers prefer the longest literal
    match"""
    pat = strip_pattern(pattern)
    pat = re.sub(r"\{[^{}]*\}|:[A-Za-z_]\w*|\*[A-Za-z_]\w*|\*", "", pat)
    return len(pat)


def is_subtree(pattern: str) -> bool:
    """Whether a route pattern matches everything below a prefix (a trailing
    `/`, `{x...}`, `{x:*}`, `*name` or `*`): a router's fallback, used only
    when no more specific route matches (most_specific)"""
    if caddy_pattern_matches(pattern, "") is not None:
        return False
    pat = strip_pattern(pattern)
    return (pat.endswith("/") and not pattern.endswith("{$}")) or bool(
        re.search(r"(\{[^{}]*(\.\.\.|:\s*\*\s*)\}|\*[A-Za-z_]?\w*)$", pat))


def most_specific(patterns: list, rcv: "Side") -> list:
    """Of the receiver types whose patterns match a path (`patterns`, literal
    routes included: a pattern equal to the path), the ones a router would
    route it to, per receiving component(s): a subtree pattern (is_subtree)
    only if no other pattern matched; then the most specific (specificity: a
    literal route is at least as specific as any pattern matching its path).
    So a sender type pairs with one receiver type per receiving component,
    unless equally specific patterns tie"""
    by_comp: dict = defaultdict(list)
    for r in patterns:
        by_comp[frozenset(rcv.components[r])].append(r)
    out = []
    for comp, rs in by_comp.items():
        if not all(is_subtree(r[3]) for r in rs):
            rs = [r for r in rs if not is_subtree(r[3])]
        if rs:
            top = max(specificity(r[3]) for r in rs)
            out += [r for r in rs if specificity(r[3]) == top]
    return out


def pattern_matches(pattern: str, path: str) -> bool:
    """Whether route `pattern` matches concrete `path`: the whole path must
    match. In `pattern`:
    - ServeMux's `{x}` matches one segment (`[^/]+`); `{x...}` and go-restful's
      `{x:*}` match anything, slashes included; go-restful's `{x:<regex>}`
      matches the regex; the name in the braces doesn't matter;
    - `{$}` at the end matches nothing more (no subtree, below);
    - httprouter's `:name` (a colon and an identifier), anywhere, matches one
      segment; so does a literal colon in a path (`services/alertmanager:am-web`
      matches `services/alertmanager<anything>-web`);
    - httprouter's `*name` at the end (catch-all) matches anything, and so does
      a bare `*` at the end (e.g. chi's `/hello/*`);
    - a trailing `/` also matches everything below it (ServeMux subtree),
      unless the pattern ends in `{$}`, and the path without that `/` (e.g.
      kube-apiserver's `/version/` and Grafana's `/api/search/` get `/version`
      and `/api/search`);
    - a pattern that is exactly `*`, or starts with `<name>=`, is a Caddy
      matcher pattern (caddy_pattern_matches; so `*` alone matches every path);
    - text before the first `/` is dropped (ServeMux patterns can lead with a
      method and host: strip_pattern);
    - everything else, regex characters included, is literal."""
    caddy = caddy_pattern_matches(pattern, path)
    if caddy is not None:
        return caddy
    pat = strip_pattern(pattern)
    # go-restful {x:*} (rest of the path) and {x:regex}, before escaping
    parts = re.split(r"(\{[^{}:]*:[^{}]*\})", pat)
    rx = ""
    for part in parts:
        m = re.fullmatch(r"\{[^{}:]*:([^{}]*)\}", part)
        if m:
            rx += ".*" if m.group(1).strip() == "*" else f"(?:{m.group(1)})"
        else:
            rx += re.escape(part)
    rx = re.sub(r"\\\{[^}]*\\\.\\\.\\\.\\\}", ".*", rx)   # {x...}
    rx = re.sub(r"\\\{\\\$\\\}$", "", rx)                  # {$}
    rx = re.sub(r"\\\{[^}]*\\\}", "[^/]+", rx)             # {x}
    rx = re.sub(r":[A-Za-z_]\w*", "[^/]+", rx)             # :x
    rx = re.sub(r"\\\*[A-Za-z_]\w*$", ".*", rx)            # *x
    rx = re.sub(r"\\\*$", ".*", rx)                         # * at the end
    if pat.endswith("/") and not pattern.endswith("{$}"):
        rx = rx[:-1] + "(?:/.*)?"
    return re.fullmatch(rx, path) is not None


def component(path: Path) -> str:
    """'pods/<ns>_<pod>_<container>_<hash>.jsonl' -> container; else file stem."""
    parts = path.stem.split("_")
    if path.parent.name == "pods" and len(parts) == 4:
        return parts[2]
    return path.stem


def pod(path: Path) -> str | None:
    """'pods/<ns>_<pod>_<container>_<hash>.jsonl' -> '<ns>/<pod>'; else None."""
    parts = path.stem.split("_")
    if path.parent.name == "pods" and len(parts) == 4:
        return f"{parts[0]}/{parts[1]}"
    return None


def logged_window(run_dir) -> dict:
    """The logged window: when every instrumented component was logging, as
    {"start", "end" (Unix seconds), "pods" (ns/name), "start_pod", "end_pod"}.
    start is the latest first event of RUN_DIR's <node>/pods/*.jsonl files
    (start_pod's), end the earliest last one (end_pod's); empty files are
    skipped. Comparisons with the wire count only messages sent inside it, on
    both sides (in_window, logged_in_window). README.md's "The logged window"
    says exactly what it does and doesn't mean."""
    start, end, pods = 0.0, float("inf"), []
    start_pod = end_pod = None
    for f in sorted(Path(run_dir).glob("*/pods/*.jsonl")):
        if not f.stat().st_size:
            continue
        ts = [ev["ts"] / 1e9 for ev in load_events(str(f)) if "ts" in ev]
        if not ts:
            continue
        if min(ts) > start:
            start, start_pod = min(ts), pod(f) or f.stem
        if max(ts) < end:
            end, end_pod = max(ts), pod(f) or f.stem
        if pod(f):
            pods.append(pod(f))
    if not pods:
        sys.exit(f"no events files in {run_dir}/*/pods/")
    return {"start": start, "end": end, "pods": pods, "start_pod": start_pod, "end_pod": end_pod}


def in_window(win: dict, ts_ns: int | None) -> bool:
    """Whether a logged message's time (ns since the epoch) is in the logged
    window. A message with no time counts as in it: nothing shows it isn't."""
    return ts_ns is None or win["start"] <= ts_ns / 1e9 <= win["end"]


def client_messages(go_csv: str) -> dict[str, list]:
    """type_id -> its client-side messages [ts, node, local, remote], from the
    messages file main() writes beside GO.csv (<GO>.messages.jsonl)."""
    path = Path(go_csv).with_suffix(".messages.jsonl")
    if not path.exists():
        sys.exit(f"{path} not found: match_messages.py -o {go_csv} writes it")
    return {d["type_id"]: d["messages"] for d in map(json.loads, open(path))}


def logged_in_window(row: dict, messages: dict[str, list], win: dict) -> bool:
    """Whether a GO.csv row has a client-side message (a request's sender's, a
    response's receiver's) in the logged window."""
    side = "snd" if row["message"] == "request" else "rcv"
    return any(in_window(win, m[0]) for m in messages.get(row.get(f"{side}_type_id", ""), []))


def read_api_ids(path: str) -> list[tuple[str, str, str]]:
    """--api-ids' lines, in order: (method or "*", path or route pattern,
    made-up api_id), from lines `<METHOD or *> <path or pattern> => <api_id>`
    (# starts a comment). The first line matching a request's method and path
    (equal, or pattern_matches: first_match) gives it the made-up api_id.
    debug/compare_summary.py's --reasons file has the same format."""
    out = []
    for n, line in enumerate(open(path), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        left, sep, made_up = line.partition("=>")
        fields = left.split(None, 1)
        if not sep or len(fields) != 2 or not made_up.strip():
            sys.exit(f"{path}:{n}: expected `<METHOD> <path> => <api_id>`: {line}")
        out.append((fields[0], fields[1].strip(), made_up.strip()))
    return out


def first_match(lines: list[tuple[str, str, str]], method: str, path: str) -> str | None:
    """The value of the first of read_api_ids' lines matching method and path."""
    for m, pattern, value in lines:
        if m in ("*", method) and (pattern == path or pattern_matches(pattern, path)):
            return value
    return None


def _replace_api_ids(events: list[dict], api_ids: list[tuple[str, str, str]]) -> None:
    """Give each request event a matching --api-ids line's made-up api_id
    (after _stamp_routes, which sets received requests' api_ids). Responses
    take their request's type, so they follow."""
    for ev in events:
        if ev.get("kind") not in ("Request sent", "Request received"):
            continue
        msg, rid = ev.get("message") or {}, ev.get("request_id") or {}
        made_up = first_match(api_ids, rid.get("method") or msg.get("req.Method", ""),
                              rid.get("path") or msg.get("req.URL.Path", ""))
        if made_up is not None:
            ev["api_id"] = made_up


class Side:
    """Types seen on one side (sent or received) of one message kind."""

    def __init__(self, name: str = "", keep_messages: bool = False):
        self.name = name
        self.ids: dict[tuple, int] = {}  # type -> its number, for the messages file
        # type -> its messages as (ts, node, local, remote): kept for the client
        # side (sent requests, received responses), whose types are specific to
        # one request, so a checker can tell when and where each could be seen
        self.keep_messages = keep_messages
        self.messages: dict[tuple, list] = defaultdict(list)
        self.n: Counter = Counter()
        self.components: dict[tuple, set] = defaultdict(set)
        self.paths: dict[tuple, set] = defaultdict(set)  # concrete paths per type
        self.first: dict[tuple, int] = {}  # earliest and latest event timestamp (ns) per type
        self.last: dict[tuple, int] = {}
        # From the server side's conn (received requests): the clients' IPs per
        # type, and the types some message of which came from the receiver's own
        # IP (remote IP == local IP: the component sent it to itself)
        self.client_ips: dict[tuple, set] = defaultdict(set)
        # The clients as (IP, User-Agent, kubectl command) (the server side's user_agent and kubectl_command)
        self.client_agents: dict[tuple, set] = defaultdict(set)
        self.self_sent: set[tuple] = set()
        # Received requests: the types logged with a route pattern (routed), and
        # the never-routed types fold_unrouted folded into one (type -> pattern's)
        self.routed: set[tuple] = set()
        self.folded: dict[tuple, tuple] = {}

    def merge(self, old: tuple, new: tuple) -> None:
        """Count type `old`'s messages as type `new`'s (fold_unrouted)"""
        self.ids.setdefault(new, self.ids[old])
        del self.ids[old]
        self.messages[new] += self.messages.pop(old, [])
        self.n[new] += self.n.pop(old)
        for d in (self.components, self.paths, self.client_ips, self.client_agents):
            d[new] |= d.pop(old, set())
        if old in self.self_sent:
            self.self_sent.discard(old)
            self.self_sent.add(new)
        for d, pick in ((self.first, min), (self.last, max)):
            if old in d:
                v = d.pop(old)
                d[new] = pick(v, d[new]) if new in d else v

    def add(self, typ: tuple, comp: str, path: str | None = None, ts: int | None = None,
            node: str = "", conn: dict | None = None) -> None:
        self.ids.setdefault(typ, len(self.ids))
        if self.keep_messages:
            conn = conn or {}
            self.messages[typ].append((ts, node, conn.get("local"), conn.get("remote")))
        self.n[typ] += 1
        self.components[typ].add(comp)
        if path:
            self.paths[typ].add(path)
        if ts is not None:
            self.first[typ] = min(ts, self.first.get(typ, ts))
            self.last[typ] = max(ts, self.last.get(typ, ts))

    def add_server_conn(self, typ: tuple, conn: dict | None, user_agent: str | None = None,
                        kubectl_command: str | None = None) -> None:
        """Records a received request's connection (its event's conn): the
        client's IP, and whether it is the receiver's own. A loopback IP isn't:
        a port-forward's and a command's in the container (kubectl exec) come
        from 127.0.0.1 to 127.0.0.1 too (and a component's own loopback
        requests pair by their host: match_requests)."""
        if not conn or not conn.get("remote"):
            return
        remote = _ip(conn["remote"])
        self.client_ips[typ].add(remote)
        self.client_agents[typ].add((remote, user_agent or "", kubectl_command or ""))
        if conn.get("local") and _ip(conn["local"]) == remote and not is_loopback(remote):
            self.self_sent.add(typ)


def _ip(addr: str) -> str:
    """'10.0.0.1:80' -> '10.0.0.1', '[::1]:80' -> '::1'"""
    host = addr.rsplit(":", 1)[0] if addr.count(":") == 1 or addr.startswith("[") else addr
    return host.strip("[]")


def collect(path: Path, sides: dict[str, Side], on_message=None, api_ids=None) -> None:
    """Add the types of every message in one events file to `sides`.
    on_message(side name, type, event), if given, is called for each message
    event with the type it was added as. api_ids: read_api_ids' lines, whose
    made-up api_ids replace the matching requests' (_replace_api_ids)."""
    comp = component(path)
    # <node>/pods/<pod>.jsonl or <node>/<process>.jsonl, as deploy.sh collects them
    node = path.parent.parent.name if path.parent.name == "pods" else path.parent.name
    events = dedup_responses(list(load_events(str(path))))
    _stamp_routes(events)
    if api_ids:
        _replace_api_ids(events, api_ids)

    # (pid, context_id) -> request events, to link each response to its request
    sent: dict[tuple, list] = defaultdict(list)
    recvd: dict[tuple, list] = defaultdict(list)

    for ev in events:
        kind = ev.get("kind")
        msg = ev.get("message") or {}
        group = (ev.get("pid"), (ev.get("context") or {}).get("context_id"))
        if kind == "Request sent":
            sent[group].append(ev)
            typ = _sent_req_type(ev)
            sides["snd_req"].add(typ, comp, ts=ev.get("ts"), node=node, conn=ev.get("conn"))
        elif kind == "Request received":
            recvd[group].append(ev)
            typ = _recvd_req_type(ev)
            sides["rcv_req"].add(typ, comp, msg.get("req.URL.Path"), ev.get("ts"))
            sides["rcv_req"].add_server_conn(typ, ev.get("conn"), ev.get("user_agent"), ev.get("kubectl_command"))
            if ev.get("route_pattern"):
                sides["rcv_req"].routed.add(typ)
        elif kind == "Response sent":
            # Match on method and path, else the only request in the context:
            # handlers may rewrite the path before responding (e.g. Prometheus serveDebug)
            reqs = [r for r in recvd[group] if _req_identity(r) == _req_identity(ev)]
            if not reqs and len(recvd[group]) == 1:
                reqs = recvd[group]
            req = _recvd_req_type(reqs[-1]) if reqs else _NO_REQ
            typ = (req[0], msg.get("code", ""), req)
            sides["snd_resp"].add(typ, comp, ts=ev.get("ts"))
            sides["snd_resp"].add_server_conn(typ, ev.get("conn"), ev.get("user_agent"), ev.get("kubectl_command"))
        elif kind == "Response received":
            reqs = [r for r in sent[group] if _req_identity(r) == _req_identity(ev)]
            req = _sent_req_type(reqs[-1]) if reqs else _NO_REQ
            # The connection is the request's: it's logged on the read loop, without one
            conn = reqs[-1].get("conn") if reqs else None
            # Take api_id from the request, as for "Response sent": Client.do's
            # own api_id can name a wrapper (e.g. golang.org for parca), and
            # transport-only responses (direct RoundTrip) carry none
            api_id = req[0] or ev.get("api_id", "")
            typ = (api_id, msg.get("resp.StatusCode", ""), req)
            sides["rcv_resp"].add(typ, comp, ts=ev.get("ts"), node=node, conn=conn)
        else:
            continue
        if on_message:
            on_message(_SIDE_OF[kind], typ, ev)


# Event kind -> the Side its types are added to (collect)
_SIDE_OF = {"Request sent": "snd_req", "Request received": "rcv_req",
            "Response sent": "snd_resp", "Response received": "rcv_resp"}


def is_loopback(host: str) -> bool:
    """Whether a request's host (host[:port], IPv6 in brackets) is this machine:
    127.0.0.0/8, ::1 or localhost."""
    h = _ip(host).lower()
    return h == "localhost" or h == "::1" or h.startswith("127.")


def match_requests(snd: Side, rcv: Side, loopback_within: bool = False) -> list[tuple]:
    """(status, sender type, receiver type) for every request type.

    loopback_within: a sender and a receiver type logged only by the same
    component pair only if the request's host is loopback (is_loopback), or
    the receiver logged the type from its own IP (Side.self_sent: needs the
    server side's conn): for components that each are one process, which
    sends to itself only those ways (e.g. Prometheus scraping itself at its
    pod IP). It's a rule about one component's own messages only: a request
    to a loopback host pairs with other components' types as any request
    does, by type, since which components share a network namespace depends
    on the testbed (the sender's and the receiver's events can come from
    separate runs). Without it, a proxy's forwarded request pairs with the request it received
    (both carry the proxy's api_id and route). Off by default: a component
    named after a container can be several pods (component), which do send to
    each other."""
    by_key = defaultdict(list)  # (api_id, method) -> receiver types
    for r in rcv.n:
        by_key[r[:2]].append(r)
    rows, matched = [], set()
    for s in snd.n:
        cands = by_key[s[:2]]
        if loopback_within and not is_loopback(s[2]):
            # (types can span components: unless both are the same one, some
            # sender component differs from some receiver component)
            cands = [r for r in cands if r in rcv.self_sent
                     or not (len(snd.components[s]) == 1 and snd.components[s] == rcv.components[r])]
        # (A receiver's never-routed types of paths its patterns match were
        # folded into them: fold_unrouted.) The pattern decides, not the paths the receiver happened to log under it:
        # the client's and the server's events can come from separate runs
        # (e.g. a testbed and the server's own tests), whose IDs in paths
        # differ. A catch-all pattern (ServeMux "/") matches every path; the
        # api_id, equal on both sides, is what keeps it to its own library's.
        # Of the patterns a receiver matches the path with, only those a router
        # would route it to (most_specific): e.g. not kube-apiserver's "/api/"
        # prefix (its discovery requests, GET /api) for GET /api/v1/pods.
        # A routed type of this very path is a literal route, one of the
        # patterns; a never-routed one (fold_unrouted couldn't fold it) pairs
        # exactly, flagged: it may not form with another run's events.
        exact = [r for r in cands if r[3] == s[3]]
        hits = [("matched-exact-unrouted", r) for r in exact if r not in rcv.routed]
        hits += [("matched-exact" if r[3] == s[3] else "matched-pattern", r) for r in most_specific(
            [r for r in exact if r in rcv.routed] +
            [r for r in cands if r[3] != s[3] and pattern_matches(r[3], s[3])], rcv)]
        for status, r in hits:
            rows.append((status, s, r))
            matched.add(r)
        if not hits:
            rows.append(("unmatched-sender", s, None))
    rows += [("unmatched-receiver", None, r) for r in rcv.n if r not in matched]
    return rows


def match_responses(snd: Side, rcv: Side, req_pairs: set[tuple]) -> list[tuple]:
    """Response types pair when api_id and code are equal and the requests they
    answer were paired. The response sender is the request receiver."""
    rows, matched = [], set()
    for s in snd.n:
        hits = [r for r in rcv.n
                if r[:2] == s[:2] and (r[2], s[2]) in req_pairs]
        for r in hits:
            status = "matched-exact" if r[2][3] == s[2][3] else "matched-pattern"
            rows.append((status, s, r))
            matched.add(r)
        if not hits:
            rows.append(("unmatched-sender", s, None))
    rows += [("unmatched-receiver", None, r) for r in rcv.n if r not in matched]
    return rows


FIELDS = ["message", "status",
          "snd_api_id", "snd_method", "snd_host", "snd_path", "snd_code", "snd_n",
          "rcv_api_id", "rcv_method", "rcv_host", "rcv_path", "rcv_code", "rcv_n",
          "snd_components", "rcv_components", "example_paths",
          "same_path_other_api_ids", "server_paths", "client_ips", "client_agents",
          "snd_first_ts", "snd_last_ts", "rcv_first_ts", "rcv_last_ts",
          "snd_type_id", "rcv_type_id"]


def _side_fields(prefix: str, typ: tuple | None, side: Side, is_resp: bool) -> dict:
    if typ is None:
        return {}
    api_id, method, host, path = typ[2] if is_resp else typ
    if is_resp:
        api_id = typ[0]
    return {f"{prefix}_api_id": api_id, f"{prefix}_method": method,
            f"{prefix}_host": host, f"{prefix}_path": path,
            f"{prefix}_code": typ[1] if is_resp else "",
            f"{prefix}_n": side.n[typ],
            f"{prefix}_first_ts": side.first.get(typ, ""),  # ns since the epoch
            f"{prefix}_last_ts": side.last.get(typ, ""),
            f"{prefix}_type_id": f"{side.name}#{side.ids[typ]}",  # in the messages file
            f"{prefix}_components": ";".join(sorted(side.components[typ]))}


def _other_api_ids(typ: tuple, others: Side, is_resp: bool) -> str:
    """api_ids the other side used for the same method and path, for unmatched types."""
    req = typ[2] if is_resp else typ
    ids = {(o[2] if is_resp else o)[0] for o in others.n
           if (o[2] if is_resp else o)[1::2] == req[1::2]}
    ids.discard(req[0])
    return ";".join(sorted(i or "(none)" for i in ids))


def fold_unrouted(sides: dict[str, Side]) -> None:
    """Fold each never-routed received request type (logged under its
    concrete path, e.g. a request kube-apiserver rejected before routing it)
    into the routed type a router would have routed its path to: one of the
    same receiver's (component, api_id, method) patterns that matches the path,
    the most specific (most_specific; if several tie, it stays as it is). Its
    responses' types follow. This uses only the receiver's own events, so the
    result doesn't depend on which clients ran with it: in another run, the
    same request would have a concrete path no client's equals."""
    rcv = sides["rcv_req"]
    folded = {}  # (this call's: a second call finds nothing more to fold)
    for u in [t for t in rcv.n if t not in rcv.routed]:
        cands = [r for r in rcv.routed if r[:2] == u[:2] and rcv.components[u] <= rcv.components[r]
                 and pattern_matches(r[3], u[3])]
        best = most_specific(cands, rcv)
        if len(best) == 1:
            folded[u] = best[0]
    for u, r in folded.items():
        rcv.merge(u, r)
    resp = sides["snd_resp"]
    for t in [t for t in resp.n if t[2] in folded]:
        resp.merge(t, (t[0], t[1], folded[t[2]]))
    rcv.folded.update(folded)


def build_rows(sides: dict[str, Side], loopback_within: bool = False) -> list[dict]:
    """Rows of every request and response type, paired (after fold_unrouted).
    A request pair whose receiver type was never routed (logged only under
    concrete paths, and not folded) has status matched-exact-unrouted, and so
    have its responses (match_requests flags the requests): such a type exists only because the receiver got that
    very path in this run, so the pair may not form with the receiver's
    events from another run, unless the path is a literal route (e.g.
    /healthz). loopback_within: see match_requests"""
    fold_unrouted(sides)
    req_rows = match_requests(sides["snd_req"], sides["rcv_req"], loopback_within)
    unrouted = {r for r in sides["rcv_req"].n if r not in sides["rcv_req"].routed}
    req_pairs = {(s, r) for status, s, r in req_rows if status.startswith("matched")}
    resp_rows = match_responses(sides["snd_resp"], sides["rcv_resp"], req_pairs)
    resp_rows = [("matched-exact-unrouted" if status == "matched-exact" and s[2] in unrouted else status, s, r)
                 for status, s, r in resp_rows]

    out = []
    for message, rows, snd, rcv in (
            ("request", req_rows, sides["snd_req"], sides["rcv_req"]),
            # A response is sent by the request's receiver
            ("response", resp_rows, sides["snd_resp"], sides["rcv_resp"])):
        is_resp = message == "response"
        for status, s, r in rows:
            row = {"message": message, "status": status,
                   **_side_fields("snd", s, snd, is_resp),
                   **_side_fields("rcv", r, rcv, is_resp)}
            if message == "request" and status == "matched-pattern":
                row["example_paths"] = ";".join(sorted(rcv.paths[r])[:3])
            # Every concrete path the server logged its request type with, so a
            # checker can confirm a pattern as the matcher does (see match_requests)
            server_req = (s[2] if s else None) if is_resp else r
            if server_req is not None:
                row["server_paths"] = ";".join(sorted(sides["rcv_req"].paths[server_req]))
                # The clients' IPs (the server side's conn): of a response type, those
                # its responses went to; else those the request type came from
                ips = (sides["snd_resp"].client_ips[s] if is_resp and s else set()) \
                    or sides["rcv_req"].client_ips[server_req]
                row["client_ips"] = ";".join(sorted(ips))
                # The same clients with their User-Agents and kubectl commands: JSON [[ip, user_agent,
                # kubectl_command], ...]
                agents = (sides["snd_resp"].client_agents[s] if is_resp and s else set()) \
                    or sides["rcv_req"].client_agents[server_req]
                row["client_agents"] = json.dumps(sorted(agents)) if agents else ""
            if status == "unmatched-sender":
                row["same_path_other_api_ids"] = _other_api_ids(s, rcv, is_resp)
            elif status == "unmatched-receiver":
                row["same_path_other_api_ids"] = _other_api_ids(r, snd, is_resp)
            out.append(row)
    out.sort(key=lambda row: (row["message"], row["status"],
                              -(row.get("snd_n") or 0), -(row.get("rcv_n") or 0)))
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("inputs", nargs="+", type=Path,
                        help="events .jsonl files, or directories searched recursively")
    parser.add_argument("-o", "--output", help="CSV output path (default: stdout)")
    parser.add_argument("--api-ids", metavar="FILE",
                        help="made-up api_ids for the requests its lines match (read_api_ids)")
    args = parser.parse_args()
    api_ids = read_api_ids(args.api_ids) if args.api_ids else None

    files = []
    for inp in args.inputs:
        if inp.is_dir():
            files += sorted(f for f in inp.rglob("*.jsonl") if f.stat().st_size)
        else:
            files.append(inp)
    if not files:
        sys.exit("No events files found.")

    sides = {k: Side(k, keep_messages=k in ("snd_req", "rcv_resp"))
             for k in ("snd_req", "rcv_req", "snd_resp", "rcv_resp")}
    for f in files:
        collect(f, sides, api_ids=api_ids)
    rows = build_rows(sides)

    out = open(args.output, "w", newline="") if args.output else sys.stdout
    with out:
        writer = csv.DictWriter(out, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    # The client side's messages, per type: <output>.messages.jsonl
    if args.output:
        with open(Path(args.output).with_suffix(".messages.jsonl"), "w") as f:
            for side in (sides["snd_req"], sides["rcv_resp"]):
                for typ, msgs in side.messages.items():
                    f.write(json.dumps({"type_id": f"{side.name}#{side.ids[typ]}", "messages": msgs}) + "\n")

    counts = Counter((row["message"], row["status"]) for row in rows)
    for (message, status), n in sorted(counts.items()):
        print(f"{message:8s} {status:20s} {n} type row(s)", file=sys.stderr)


if __name__ == "__main__":
    main()
