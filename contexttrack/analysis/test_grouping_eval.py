"""Tests for grouping_eval: over- and under-grouping by response stacks and follow-on requests.

Run from this directory: python3 -m unittest test_grouping_eval
"""

import json
import tempfile
import unittest
from pathlib import Path

from grouping_eval import collect, evaluate

API_ID = "example.com/app"
SERVE = "example.com/app/server.(*Server).ServeHTTP"  # every stack's outer frame: cut as the common prefix


class Events:
    """A component's events file, one request at a time"""

    def __init__(self):
        self.events, self.ctx = [], 0

    def request(self, method, path, pattern, stack, code="200", followons=()):
        """A received request routed to pattern (None: never routed), answered from stack (outermost first), which
        sent followons (paths) in its context"""
        self.ctx += 1
        ctx = {"context_id": f"id:{self.ctx}"}
        msg = {"req.Method": method, "req.URL.Path": path}
        self.events.append({"kind": "Request received", "pid": 1, "context": ctx, "message": msg, "api_id": API_ID})
        if pattern:
            self.events.append({"kind": "Request routed", "pid": 1, "context": ctx,
                                "message": {**msg, "pattern": pattern}, "api_id": API_ID})
        for fp in followons:
            self.events.append({"kind": "Request sent", "pid": 1, "context": ctx, "api_id": API_ID,
                                "message": {"req.Method": "GET", "req.URL.Host": "upstream:80", "req.URL.Path": fp}})
        chain = [{"function": f} for f in reversed([SERVE, *stack])]
        self.events.append({"kind": "Response sent", "pid": 1, "context": ctx, "message": {**msg, "code": code},
                            "call_chain": chain})
        return self


def run(**components):
    """evaluate() over one events file per component (name -> Events)"""
    msgs = []
    with tempfile.TemporaryDirectory() as d:
        for name, ev in components.items():
            path = Path(d) / f"{name}.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in ev.events))
            collect(path, msgs)
    return evaluate(msgs, 0.8)


def row(rows, pattern, scope="component"):
    return next(r for r in rows if r["pattern"] == pattern and r["scope"] == scope and r["status_class"] == "2xx")


class OverGrouping(unittest.TestCase):
    def test_switch(self):
        # Prometheus' serveDebug: one route, a switch on the rest of the path
        ev = Events().request("GET", "/debug/pprof/cmdline", "/debug/*subpath",
                              ["example.com/app/web.serveDebug", "net/http/pprof.Cmdline"])
        ev.request("GET", "/debug/pprof/heap", "/debug/*subpath",
                   ["example.com/app/web.serveDebug", "net/http/pprof.Index", "net/http/pprof.handler.ServeHTTP",
                    "runtime/pprof.writeHeap", "runtime/pprof.writeHeapProto"])
        r = row(run(prom=ev)[0], "/debug/*subpath")
        self.assertEqual(r["verdict"], "over-grouped")
        self.assertEqual(r["n_clusters"], 2)
        self.assertIn("switch", r["category"])
        self.assertIn("catch-all", r["category"])
        self.assertIn("serveDebug", r["divergence"])

    def test_proxy(self):
        # A reverse proxy: the same stack for every path, a different upstream request each
        stack = ["example.com/app/reverseproxy.(*Handler).ServeHTTP"]
        ev = Events().request("GET", "/grafana/api/search", "/grafana/*", stack, followons=["/api/search"])
        ev.request("GET", "/grafana/api/health", "/grafana/*", stack, followons=["/api/health"])
        r = row(run(caddy=ev)[0], "/grafana/*")
        self.assertEqual((r["verdict"], r["n_clusters"]), ("over-grouped", 1))
        self.assertIn("proxy", r["category"])

    def test_parameter_ok(self):
        # One handler, an ID in the path: grouped as it should be
        ev = Events()
        for name in ("a", "b", "c"):
            ev.request("GET", f"/pods/{name}", "/pods/{name}", ["example.com/app/api.getPod"],
                       followons=["/etcd/Range"])
        r = row(run(k8s=ev)[0], "/pods/{name}")
        self.assertEqual((r["verdict"], r["n_paths"]), ("ok", 3))

    def test_cross_component(self):
        # The same api_id, method and pattern on two components running different code
        a = Events().request("GET", "/metrics", "/metrics", ["example.com/app/a.metricsHandler"])
        b = Events().request("GET", "/metrics", "/metrics", ["example.com/app/b.otherHandler", "b.render"])
        rows = run(a=a, b=b)[0]
        r = row(rows, "/metrics", scope="cross-component")
        self.assertEqual((r["verdict"], r["category"]), ("over-grouped", "cross-component"))


class UnderGrouping(unittest.TestCase):
    def test_route_prefix(self):
        stack = ["example.com/app/web.serveDebug", "net/http/pprof.Index"]
        ev = Events().request("GET", "/meta/debug/pprof/", "/meta/debug/*subpath", stack)
        ev.request("GET", "/16075/pr/debug/pprof/", "/16075/pr/debug/*subpath", stack)
        ev.request("GET", "/meta/api/v1/query", "/meta/api/v1/query", ["example.com/app/api.query"])
        pairs = run(prom=ev)[1]
        self.assertEqual([(p["pattern_a"], p["pattern_b"], p["category"]) for p in pairs],
                         [("/16075/pr/debug/*subpath", "/meta/debug/*subpath", "route-prefix")])

    def test_shared_handler(self):
        # kube-apiserver's REST registry: the same code for every resource
        stack = ["example.com/app/handlers.GetResource", "example.com/app/registry.(*Store).Get"]
        ev = Events().request("GET", "/pods/a", "/pods/{name}", stack)
        ev.request("GET", "/services/b", "/services/{name}", stack)
        pairs = run(k8s=ev)[1]
        self.assertEqual([(p["category"], p["handler"]) for p in pairs], [("shared-handler", "registry.(*Store).Get")])

    def test_unrouted(self):
        stack = ["example.com/app/static.ServeFile"]
        ev = Events().request("GET", "/public/app.123.js", None, stack)
        ev.request("GET", "/public/app.456.css", None, stack)
        self.assertEqual([p["category"] for p in run(grafana=ev)[1]], ["unrouted"])

    def test_proxy_routes_to_different_upstreams_not_paired(self):
        # A proxy's routes: the same stack, but each forwards to its own upstream
        stack = ["example.com/app/reverseproxy.(*Handler).ServeHTTP"]
        ev = Events().request("GET", "/grafana/api/x", "/grafana/*", stack, followons=["/grafana/api/x"])
        ev.request("GET", "/prom/api/v1/query", "/prom/*", stack, followons=["/prom/api/v1/query"])
        self.assertEqual(run(caddy=ev)[1], [])

    def test_switch_with_goroutine_handoff(self):
        # Two cases share serveDebug; a third writes from its own goroutine (no handler frame): still a switch
        ev = Events().request("GET", "/debug/pprof/block", "/debug/*subpath",
                              ["example.com/app/web.serveDebug", "net/http/pprof.Index", "runtime/pprof.writeBlock"])
        ev.request("GET", "/debug/pprof/goroutine", "/debug/*subpath",
                   ["example.com/app/web.serveDebug", "net/http/pprof.Index", "runtime/pprof.writeGoroutine",
                    "runtime/pprof.writeRuntimeProfile", "runtime/pprof.printCountProfile"])
        ev.request("GET", "/debug/pprof/profile", "/debug/*subpath", ["runtime/pprof.profileWriter"])
        r = row(run(prom=ev)[0], "/debug/*subpath")
        self.assertEqual(r["n_clusters"], 3)
        self.assertIn("switch", r["category"])

    def test_different_stacks_not_paired(self):
        ev = Events().request("GET", "/a", "/a", ["example.com/app/api.a", "example.com/app/api.doA"])
        ev.request("GET", "/b", "/b", ["example.com/app/api.b", "example.com/app/api.doB"])
        self.assertEqual(run(app=ev)[1], [])


class StatusClasses(unittest.TestCase):
    def test_rejections_not_judged(self):
        # An auth filter's 401 comes from the same place whatever the endpoint: no verdict, no pair
        stack = ["example.com/app/auth.Reject"]
        ev = Events().request("GET", "/a", "/a", stack, code="401").request("GET", "/b", "/b", stack, code="401")
        rows, pairs = run(app=ev)
        self.assertEqual({r["verdict"] for r in rows}, {"not judged"})
        self.assertEqual(pairs, [])


class Unfiltered(unittest.TestCase):
    """evaluate's options that turn off the filters: every status class judged, pairs kept whose follow-ons differ"""

    def test_all_status_classes(self):
        stack = ["example.com/app/auth.Reject"]
        ev = Events().request("GET", "/a", "/a", stack, code="401").request("GET", "/b", "/b", stack, code="401")
        msgs = []
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "app.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in ev.events))
            collect(path, msgs)
        rows, pairs = evaluate(msgs, 0.8, judged={"4xx"})
        self.assertEqual({r["verdict"] for r in rows}, {"ok"})
        self.assertEqual([(p["pattern_a"], p["pattern_b"]) for p in pairs], [("/a", "/b")])

    def test_keep_followon_pairs(self):
        stack = ["example.com/app/reverseproxy.(*Handler).ServeHTTP"]
        ev = Events().request("GET", "/g/x", "/g/*", stack, followons=["/g/x"])
        ev.request("GET", "/p/y", "/p/*", stack, followons=["/p/y"])
        msgs = []
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "caddy.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in ev.events))
            collect(path, msgs)
        pairs = evaluate(msgs, 0.8, followon_pairs=True)[1]
        self.assertEqual([p["followons_differ"] for p in pairs], [True])


if __name__ == "__main__":
    unittest.main()
