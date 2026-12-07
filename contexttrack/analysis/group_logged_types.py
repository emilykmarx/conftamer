#!/usr/bin/env python3
"""
Count the logged message types match_messages.py paired, before and after grouping by route pattern.

Each matched row of GO.csv (match_messages.py's output; with --api-ids, its made-up api_ids' pairs too) pairs a
client-side type with a server-side one. A request's client is its sender; a response's, its receiver.
- Before grouping, a type is the client side's: (message, client component(s), server component(s), method,
  concrete path[, code]). That's as the client logged it, without the host: requests for one path to several
  addresses of a server (e.g. 10.96.0.1:443 and kubernetes.default.svc:443) are one type. --host keeps the host in
  the type, as match_messages' sent request types have it.
- After grouping, a type is the server side's: (message, server component(s), method, route pattern[, code]). A
  received request's route pattern is what its server routed it by, and a response's is its request's.

Which pairs count (--self):
- none (default): pairs between two different components. Leaves out a component's requests to itself, including
  a proxy's forwarded request paired with the request it received (e.g. Caddy's to Grafana: both carry Caddy's
  api_id and route), which is an artifact of the matching, not a message to itself.
- loopback: also a component's requests to itself whose host is loopback (match_messages.is_loopback: 127.0.0.0/8,
  ::1, localhost), e.g. kube-apiserver's own client over [::1]:6443. A component's requests to its own pod IP
  (e.g. Prometheus scraping itself) aren't among them: GO.csv doesn't say which client IPs are the server's own.
- all: every matched pair.

These are logged types over the whole run, not only what crossed the wire: a pair can be false (e.g. Prometheus'
/metrics scrapes of other hosts paired with kube-apiserver's /metrics, both client_golang's).
group_wire_types.py counts the wire's types instead. To compare the two, pass --logged RUN_DIR: it counts a pair
only if one of its client-side messages (GO.messages.jsonl) was logged inside the logged window
(match_messages.logged_window; README.md's "The logged window"), the window pcap_message_types.py --logged keeps
the wire's messages from. Without it, the count is over the whole run (the logging's own numbers).

Run: python3 contexttrack/analysis/group_logged_types.py GO.csv [--self none|loopback|all] [--host] [--logged RUN_DIR]
     [-o groups.csv]
-o writes each counted pair with its type before and after grouping.
"""

import argparse
import csv
import sys
from collections import Counter

from match_messages import client_messages, is_loopback, logged_in_window, logged_window


def sides(message: str) -> tuple[str, str]:
    """(client, server) column prefixes: a request's client is its sender, a response's its receiver"""
    return ("snd", "rcv") if message == "request" else ("rcv", "snd")


def counted(r: dict, self_pairs: str) -> bool:
    if not r["status"].startswith("matched"):
        return False
    if r["snd_components"] != r["rcv_components"] or self_pairs == "all":
        return True
    client, _ = sides(r["message"])
    return self_pairs == "loopback" and is_loopback(r[f"{client}_host"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("go_csv", help="match_messages.py's output")
    parser.add_argument("--self", dest="self_pairs", choices=("none", "loopback", "all"), default="none",
                        help="which of a component's pairs with itself count (default: none)")
    parser.add_argument("--host", action="store_true", help="before grouping, types with the client's host")
    parser.add_argument("--logged", metavar="RUN_DIR",
                        help="only pairs with a client-side message in RUN_DIR's logged window (to compare with the "
                             "wire)")
    parser.add_argument("-o", "--output", help="CSV of each counted pair and its types")
    args = parser.parse_args()

    win = messages = None
    if args.logged:
        win, messages = logged_window(args.logged), client_messages(args.go_csv)
    rows, outside = [], 0
    for r in csv.DictReader(open(args.go_csv)):
        if not counted(r, args.self_pairs):
            continue
        if win and not logged_in_window(r, messages, win):
            outside += 1
            continue
        client, server = sides(r["message"])
        code = r["snd_code"] or r["rcv_code"]
        cc, sc = r[f"{client}_components"], r[f"{server}_components"]
        host = r[f"{client}_host"] if args.host else ""
        rows.append({**r, "client": cc, "server": sc, "code": code,
                     "before": (r["message"], cc, sc, r[f"{client}_method"], host, r[f"{client}_path"], code),
                     "after": (r["message"], sc, r[f"{server}_method"], r[f"{server}_path"], code)})
    if not rows:
        sys.exit(f"no matched rows in {args.go_csv}")

    before = Counter(t[0] for t in {r["before"] for r in rows})
    after = Counter(t[0] for t in {r["after"] for r in rows})
    selves = {"none": "between two different components", "loopback": "between two different components, and a "
              "component's to itself over loopback", "all": "every matched pair"}[args.self_pairs]
    print(f"Logged types match_messages paired ({args.go_csv}): {selves}; before grouping "
          + ("with" if args.host else "without") + " the client's host; "
          + (f"in the logged window ({win['end'] - win['start']:.0f}s, from {win['start_pod']}'s first event to "
             f"{win['end_pod']}'s last; {outside:,} matched row(s) outside it left out)" if win else "the whole run")
          + ".\n")
    print(f"- **Before grouping:** {sum(before.values()):,} types ({before['request']:,} request, "
          f"{before['response']:,} response)")
    print(f"- **After grouping:** {sum(after.values()):,} types ({after['request']:,} request, "
          f"{after['response']:,} response)")
    by_pair = Counter((r["message"], r["client"], r["server"]) for r in rows)
    print("- Matched rows by (client, server): " + "; ".join(
        f"{m} {c} -> {s}: {n:,}" for (m, c, s), n in sorted(by_pair.items(), key=lambda kv: (kv[0][0], -kv[1]))))

    if args.output:
        fields = ["message", "status", "client", "server", "client_method", "client_host", "client_path",
                  "server_pattern", "code", "client_api_id", "server_api_id"]
        out = []
        for r in rows:
            client, server = sides(r["message"])
            out.append({"message": r["message"], "status": r["status"], "client": r["client"],
                        "server": r["server"], "client_method": r[f"{client}_method"],
                        "client_host": r[f"{client}_host"], "client_path": r[f"{client}_path"],
                        "server_pattern": r[f"{server}_path"], "code": r["code"],
                        "client_api_id": r[f"{client}_api_id"], "server_api_id": r[f"{server}_api_id"]})
        with open(args.output, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(sorted(out, key=lambda r: (r["message"], r["server"], r["server_pattern"], r["code"],
                                                   r["client"], r["client_path"], r["client_host"])))


if __name__ == "__main__":
    main()
