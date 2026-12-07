"""Tests for match_messages' request matching (match_requests), --api-ids, and its run-directory helpers (pod,
logged_window).

Run from this directory: python3 -m unittest test_match_messages
"""

import json
import tempfile
import unittest
from pathlib import Path

from match_messages import (Side, build_rows, collect, in_window, logged_in_window, logged_window, match_requests,
                            pattern_matches, pod, read_api_ids)

API_ID = "example.com/hello"


def sides(client_path, server_pattern, server_paths):
    """A client that sent GET client_path, and a server that received GET requests under server_pattern, logging
    the concrete paths server_paths (none: it logged no path under the pattern)"""
    snd, rcv = Side("snd_req"), Side("rcv_req")
    snd.add((API_ID, "GET", "hello-server:8080", client_path), "client")
    for p in server_paths or [None]:
        rcv.add((API_ID, "GET", "", server_pattern), "server", path=p)
    return snd, rcv


def statuses(rows):
    return sorted(status for status, _, _ in rows)


class HelloAcrossRuns(unittest.TestCase):
    """A message whose path has an ID (e.g. a UUID), handled under a route pattern. When the client's and the
    server's events come from the same run, the server logs the client's path, and they pair. When they come from
    separate runs (e.g. the client's from a testbed, the server's from its own integration tests), each run has its
    own ID: the client sent /hello/123, the server received /hello/456 under its pattern. They are the same message
    type, and pair: the pattern decides, not the paths the server logged under it (match_requests)."""

    def test_same_run_pairs(self):
        # (the control: the server logged the client's path)
        self.assertEqual(statuses(match_requests(*sides("/hello/123", "/hello/{id}", ["/hello/123"]))),
                         ["matched-pattern"])

    def test_no_logged_paths_pairs(self):
        # (with no path logged under the pattern, match_requests falls back to the pattern itself)
        self.assertEqual(statuses(match_requests(*sides("/hello/123", "/hello/{id}", []))), ["matched-pattern"])

    def test_separate_runs_pair(self):
        self.assertTrue(pattern_matches("/hello/{id}", "/hello/123"))
        self.assertEqual(statuses(match_requests(*sides("/hello/123", "/hello/{id}", ["/hello/456"]))),
                         ["matched-pattern"])

    # (a bare `*` at the end: pattern_matches)
    def test_separate_runs_pair_star_pattern(self):
        self.assertEqual(statuses(match_requests(*sides("/hello/123", "/hello/*", ["/hello/456"]))),
                         ["matched-pattern"])


    def test_separate_runs_pair_k8s(self):
        # The same, on a real route: Prometheus in prombench lists pods in a namespace its concrete config names
        # (Kubernetes service discovery); kube-apiserver in its own integration tests
        # (test/integration/replicationcontroller/replicationcontroller_test.go: a namespace
        # "test-spec-replicas-change", then c.CoreV1().Pods(ns.Name).List) logs that route's path under its go-restful
        # pattern
        snd, rcv = Side("snd_req"), Side("rcv_req")
        snd.add(("k8s.io", "GET", "kubernetes.default.svc:443",
                 "/api/v1/namespaces/ccfg-alerting-alertmanagers-kubernetes-sd-configs-namespaces-names/pods"),
                "prometheus")
        rcv.add(("k8s.io", "GET", "", "/api/v1/namespaces/{namespace}/pods"), "kube-apiserver",
                path="/api/v1/namespaces/test-spec-replicas-change/pods")
        self.assertEqual(statuses(match_requests(snd, rcv)), ["matched-pattern"])


class RoutedLikeARouter(unittest.TestCase):
    """Without the logged paths to go by, a path pairs with the patterns a router would route it to"""

    def test_subtree_yields_to_exact(self):
        # kube-apiserver logs its discovery request GET /api under the prefix "/api/", and GET /api/v1/pods under its
        # literal route: GET /api/v1/pods pairs with the latter only
        snd, rcv = Side("snd_req"), Side("rcv_req")
        snd.add(("k8s.io", "GET", "10.96.0.1:443", "/api/v1/pods"), "client")
        for t, p in ((("k8s.io", "GET", "", "/api/"), "/api"), (("k8s.io", "GET", "", "/api/v1/pods"), "/api/v1/pods")):
            rcv.add(t, "server", path=p)
            rcv.routed.add(t)  # (a literal route: go-restful's /api/v1/pods)
        rows = match_requests(snd, rcv)
        self.assertEqual([(st, r[3]) for st, _, r in rows if st.startswith("matched")],
                         [("matched-exact", "/api/v1/pods")])

    def test_most_specific_pattern(self):
        snd, rcv = Side("snd_req"), Side("rcv_req")
        snd.add((API_ID, "GET", "hello-server:8080", "/hello/123"), "client")
        rcv.add((API_ID, "GET", "", "/hello/"), "server", path="/hello/other")
        rcv.add((API_ID, "GET", "", "/hello/{id}"), "server", path="/hello/456")
        rows = match_requests(snd, rcv)
        self.assertEqual([r[3] for st, _, r in rows if st.startswith("matched")], ["/hello/{id}"])

    def test_trailing_slash_optional(self):
        # (kube-apiserver logs GET /version under "/version/")
        self.assertEqual(statuses(match_requests(*sides("/version", "/version/", ["/version"]))), ["matched-pattern"])



class Loopback(unittest.TestCase):
    """match_requests' loopback_within: a rule about one component's own messages only"""

    def test_loopback_pairs_across_components(self):
        # kube-apiserver reaches etcd over loopback (host network on one node), but whether two components share a
        # network namespace depends on the testbed: a loopback request pairs by type
        snd, rcv = Side("snd_req"), Side("rcv_req")
        snd.add(("go.etcd.io", "POST", "127.0.0.1:2379", "/etcdserverpb.KV/Range"), "kube-apiserver")
        rcv.add(("go.etcd.io", "POST", "", "/etcdserverpb.KV/Range"), "etcd", path="/etcdserverpb.KV/Range")
        rcv.routed.add(("go.etcd.io", "POST", "", "/etcdserverpb.KV/Range"))  # (gRPC: the method is the route)
        self.assertEqual(statuses(match_requests(snd, rcv, loopback_within=True)), ["matched-exact"])

    def test_proxy_not_paired_with_itself(self):
        # a proxy's forwarded request has the api_id and route of the request it received: it doesn't pair with it
        snd, rcv = Side("snd_req"), Side("rcv_req")
        snd.add(("github.com/caddyserver", "GET", "grafana.default.svc:3000", "/grafana/api/search"), "caddy")
        rcv.add(("github.com/caddyserver", "GET", "", 'path=["/grafana/*"]'), "caddy", path="/grafana/api/search")
        self.assertEqual(statuses(match_requests(snd, rcv, loopback_within=True)),
                         ["unmatched-receiver", "unmatched-sender"])


def rows_of(sides):
    return sorted((r["message"], r["status"], r.get("snd_path", ""), r.get("rcv_path", "")) for r in build_rows(sides))


class NeverRouted(unittest.TestCase):
    """A received request logged under its concrete path (never routed: e.g. kube-apiserver rejects it with 401 or
    403 before routing it) is folded into the receiver's own pattern for that path (fold_unrouted), so the pairs don't
    depend on whether the client's and the receiver's events came from one run"""

    PATH = "/api/v1/namespaces/ccfg-alerting-alertmanagers-kubernetes-sd-configs-namespaces-names/pods"

    def sides(self, receiver_types):
        sides = {k: Side(k) for k in ("snd_req", "rcv_req", "snd_resp", "rcv_resp")}
        sent = ("k8s.io", "GET", "kubernetes.default.svc:443", self.PATH)
        sides["snd_req"].add(sent, "prometheus")
        sides["rcv_resp"].add(("k8s.io", "403", sent), "prometheus")
        for typ, path, routed in receiver_types:
            sides["rcv_req"].add(typ, "kube-apiserver", path=path)
            if routed:
                sides["rcv_req"].routed.add(typ)
        rejected = receiver_types[0][0]
        sides["snd_resp"].add(("k8s.io", "403", rejected), "kube-apiserver")
        return sides

    def test_folded_into_pattern(self):
        # (prombench: kube-apiserver rejected Prometheus' requests, logged under the concrete path, and routed others'
        # under the pattern) => one pair, with the pattern, and the 403 pairs through it
        routed = ("k8s.io", "GET", "", "/api/v1/namespaces/{namespace}/pods")
        sides = self.sides([(("k8s.io", "GET", "", self.PATH), self.PATH, False),
                            (routed, "/api/v1/namespaces/default/pods", True)])
        self.assertEqual(rows_of(sides), [("request", "matched-pattern", self.PATH, routed[3]),
                                          ("response", "matched-pattern", routed[3], self.PATH)])
        self.assertEqual(rows_of(sides), [("request", "matched-pattern", self.PATH, routed[3]),
                                          ("response", "matched-pattern", routed[3], self.PATH)])  # (again: no change)

    def test_flagged_when_unfoldable(self):
        # (no pattern of the receiver's matches the path: the exact pair stays, flagged)
        sides = self.sides([(("k8s.io", "GET", "", self.PATH), self.PATH, False)])
        self.assertEqual(rows_of(sides), [("request", "matched-exact-unrouted", self.PATH, self.PATH),
                                          ("response", "matched-exact-unrouted", self.PATH, self.PATH)])

    def test_exact_route_wins(self):
        # (a literal route is more specific than any pattern: one pair)
        snd, rcv = Side("snd_req"), Side("rcv_req")
        snd.add(("k8s.io", "GET", "10.96.0.1:443", "/api/v1/pods"), "client")
        for t in (("k8s.io", "GET", "", "/api/v1/pods"), ("k8s.io", "GET", "", "/api/v1/{resource}")):
            rcv.add(t, "kube-apiserver", path="/api/v1/pods")
            rcv.routed.add(t)
        self.assertEqual([(st, r[3]) for st, _, r in match_requests(snd, rcv) if st.startswith("matched")],
                         [("matched-exact", "/api/v1/pods")])


def write_events(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return path


def request(kind, api_id, path, ts, host=""):
    msg = {"req.Method": "GET", "req.URL.Path": path, **({"req.URL.Host": host} if host else {})}
    return {"kind": kind, "pid": 1, "context": {"context_id": f"id:{ts}"}, "api_id": api_id, "message": msg, "ts": ts}


class ApiIds(unittest.TestCase):
    """A message whose two ends are logged by different libraries (Prometheus' client scraping kube-apiserver's
    /metrics) has different api_ids on its two sides, so it pairs only once --api-ids gives both the same one"""

    def statuses(self, api_ids):
        with tempfile.TemporaryDirectory() as d:
            client = write_events(Path(d) / "n1/pods/default_client-1_client_0.jsonl",
                                  [request("Request sent", "github.com/prometheus", "/metrics", 1, "server:443")])
            server = write_events(Path(d) / "n1/pods/kube-system_server-1_server_0.jsonl",
                                  [request("Request received", "k8s.io", "/metrics", 2)])
            lines = None
            if api_ids:
                Path(d, "api_ids.txt").write_text(api_ids)
                lines = read_api_ids(Path(d, "api_ids.txt"))
            sides = {k: Side(k) for k in ("snd_req", "rcv_req", "snd_resp", "rcv_resp")}
            for f in (client, server):
                collect(f, sides, api_ids=lines)
        return sorted(r["status"] for r in build_rows(sides) if r["message"] == "request")

    def test_unpaired_without(self):
        self.assertFalse([s for s in self.statuses(None) if s.startswith("matched")])

    # (the server never routed it: "-unrouted")
    def test_paired_with(self):
        self.assertEqual(self.statuses("# comment\nGET /metrics => <metrics>\n"), ["matched-exact-unrouted"])

    def test_pattern_and_method(self):
        self.assertEqual(self.statuses("POST /metrics => <no>\n* /{x} => <metrics>\n"), ["matched-exact-unrouted"])


class RunDir(unittest.TestCase):
    def test_pod(self):
        self.assertEqual(pod(Path("n1/pods/kube-system_etcd-node_etcd_0.jsonl")), "kube-system/etcd-node")
        self.assertIsNone(pod(Path("n1/kube-controller.jsonl")))

    def test_logged_window(self):
        with tempfile.TemporaryDirectory() as d:
            write_events(Path(d) / "n1/pods/default_a-1_a_0.jsonl", [{"ts": 1e9}, {"ts": 5e9}])
            write_events(Path(d) / "n2/pods/default_b-1_b_0.jsonl", [{"ts": 2e9}, {"ts": 9e9}])
            write_events(Path(d) / "n2/pods/default_c-1_c_0.jsonl", [])
            self.assertEqual(logged_window(d), {"start": 2.0, "end": 5.0, "pods": ["default/a-1", "default/b-1"],
                                                "start_pod": "default/b-1", "end_pod": "default/a-1"})

    def test_logged_in_window(self):
        win = {"start": 2.0, "end": 5.0}
        self.assertTrue(in_window(win, 2e9) and in_window(win, 5e9) and in_window(win, None))
        self.assertFalse(in_window(win, 1.9e9) or in_window(win, 5.1e9))
        messages = {"snd_req#0": [[1e9, "n", "a", "b"], [3e9, "n", "a", "b"]], "snd_req#1": [[1e9, "n", "a", "b"]],
                    "rcv_resp#0": [[6e9, "n", "a", "b"]]}
        self.assertTrue(logged_in_window({"message": "request", "snd_type_id": "snd_req#0"}, messages, win))
        self.assertFalse(logged_in_window({"message": "request", "snd_type_id": "snd_req#1"}, messages, win))
        # A response's client is its receiver
        self.assertFalse(logged_in_window({"message": "response", "snd_type_id": "snd_req#0",
                                           "rcv_type_id": "rcv_resp#0"}, messages, win))


if __name__ == "__main__":
    unittest.main()
