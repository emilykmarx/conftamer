"""summarize_messages.py end to end, on a made-up run of three components: a -> b (/x/1 and /x/2 routed by /x/{id}; /m
logged with different api_ids at each end; /early, sent before c logged anything), a -> c (/c), and b -> b (/self over
loopback). The logged window is c's first event (105s) to a's last (200s)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("summarize_messages.py")


def make_run(run: Path) -> None:
    pods = run / "n1/pods"
    pods.mkdir(parents=True)
    ev = {"a": [], "b": [], "c": []}
    truth, ctx = [], [0]
    IP = {"a": "10.0.0.1", "b": "10.0.0.2", "c": "10.0.0.3"}
    def msg(client, server, path, t, api_c="lib", api_s="lib", pattern=None, host=None):
        ctx[0] += 1; n = ctx[0]; host = host or f"{server}:80"; ns = int(t * 1e9)
        conn_c = {"local": f"{IP[client]}:{5000 + n}", "remote": f"{IP[server]}:80"}
        req = {"req.Method": "GET", "req.URL.Path": path, "req.URL.Host": host}
        c = {"pid": 1, "context": {"context_id": f"id:{n}"}}
        s = {"pid": 2, "context": {"context_id": f"id:{n}"}}
        ev[client].append({**c, "kind": "Request sent", "api_id": api_c, "message": req, "ts": ns, "conn": conn_c})
        ev[server].append({**s, "kind": "Request received", "api_id": api_s, "ts": ns + 1,
                           "message": {"req.Method": "GET", "req.URL.Path": path}})
        if pattern:
            ev[server].append({**s, "kind": "Request routed", "api_id": api_s, "ts": ns + 2,
                               "message": {"req.Method": "GET", "req.URL.Path": path, "pattern": pattern}})
        ev[server].append({**s, "kind": "Response sent", "api_id": api_s, "ts": ns + 3,
                           "message": {"req.Method": "GET", "req.URL.Path": path, "code": 200}})
        ev[client].append({**c, "kind": "Response received", "api_id": api_c, "ts": ns + 4,
                           "file": "/x/net/http/client.go",
                           "message": {"req.Method": "GET", "req.URL.Path": path, "resp.StatusCode": 200}})
        ep = lambda w, port: {"pod": f"default/{w}-1", "ip": IP[w], "port": port}
        src, dst = ep(client, 5000 + n), ep(server, 80)
        truth.append({"msg_id": 2 * n, "kind": "request", "method": "GET", "path": path, "host": host, "proto": "http",
                      "sent": {"src": src, "dst": dst, "t": t}, "received": {"src": src, "dst": dst, "t": t}})
        truth.append({"msg_id": 2 * n + 1, "kind": "response", "request_msg_id": 2 * n, "status": 200, "proto": "http",
                      "sent": {"src": dst, "dst": src, "t": t}, "received": {"src": dst, "dst": src, "t": t}})
    # Events that aren't messages, to set the window (a's, b's first)
    ev["a"].append({"pid": 1, "kind": "Note", "ts": int(100e9)})
    ev["b"].append({"pid": 2, "kind": "Note", "ts": int(100e9)})
    msg("a", "b", "/early", 102)
    msg("a", "b", "/x/1", 110, pattern="/x/{id}")
    msg("a", "b", "/x/2", 120, pattern="/x/{id}")
    msg("a", "b", "/m", 130, api_c="cli", api_s="srv")
    msg("b", "b", "/self", 140, host="127.0.0.1:80")
    msg("a", "c", "/c", 150)
    ev["c"].insert(0, {"pid": 3, "kind": "Note", "ts": int(105e9)})  # c's first
    ev["a"].append({"pid": 1, "kind": "Note", "ts": int(200e9)})  # a's last
    ev["b"].append({"pid": 2, "kind": "Note", "ts": int(210e9)})
    ev["c"].append({"pid": 3, "kind": "Note", "ts": int(210e9)})
    for w, es in ev.items():
        es.sort(key=lambda e: e["ts"])
        (pods / f"default_{w}-1_{w}_0.jsonl").write_text("".join(json.dumps(e) + "\n" for e in es))
    (run / "truth.jsonl").write_text("".join(json.dumps(m) + "\n" for m in truth))
    (run / "truth.conns.jsonl").write_text("")


class SummarizeMessages(unittest.TestCase):
    def summarize(self, *args) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            make_run(Path(d, "run"))
            Path(d, "api_ids.txt").write_text("GET /m => <m>\n")
            subprocess.run([sys.executable, SCRIPT, Path(d, "run"), "-o", Path(d, "out"),
                            *[a.replace("API_IDS", str(Path(d, "api_ids.txt"))) for a in args]],
                           check=True, capture_output=True)
            return Path(d, "out/summary.md").read_text().splitlines()

    def line(self, lines, start) -> str:
        return next(l for l in lines if l.startswith(start))

    def test_with_api_ids(self):
        lines = self.summarize("--api-ids", "API_IDS")
        # /x/1 and /x/2 group into /x/{id}; /m pairs with the made-up api_id; b -> b is left out
        self.assertIn("before grouping 10 types (5 request, 5 response); after grouping 8 types (4 request, 4 "
                      "response)", self.line(lines, "- **Logging, whole run**"))
        # /early is outside the window
        self.assertIn("before grouping 8 types (4 request, 4 response); after grouping 6 types (3 request, 3 "
                      "response)", self.line(lines, "- **Logging, in the logged window**"))
        self.assertIn("before grouping 8 types (4 request, 4 response); after grouping 6 types (3 request, 3 "
                      "response)", self.line(lines, "- **The wire**"))
        # /m isn't paired automatically
        self.assertIn("6/8 (75.0%)", self.line(lines, "- **Matched, request and response types:**"))
        self.assertIn("8/8 (100.0%)", self.line(lines, "- **Matched with --fixed's api_ids"))

    def test_without_api_ids(self):
        lines = self.summarize()
        self.assertIn("before grouping 8 types (4 request, 4 response)", self.line(lines, "- **Logging, whole run**"))
        self.assertIn("6/8 (75.0%)", self.line(lines, "- **Matched, request and response types:**"))
        self.assertFalse([l for l in lines if l.startswith("- **Matched with --fixed's api_ids")])


if __name__ == "__main__":
    unittest.main()
