#!/usr/bin/env python3
"""
Count the logged message types match_messages.py paired, before and after grouping by route pattern.

Each matched row of GO.csv (match_messages.py's output; with --api-ids, its made-up api_ids' pairs too) pairs a
client-side type with a server-side one. A request's client is its sender; a response's, its receiver.
- Before grouping, a type is the client side's: (message, client component(s), server component(s), method,
  concrete path[, code]), without the host: requests for one path to several addresses of a server (e.g.
  10.96.0.1:443 and kubernetes.default.svc:443) are one type. --host keeps it, as match_messages' sent request
  types do.
- After grouping, a type is the server side's: (message, server component(s), method, route pattern[, code]). A
  response's route pattern is its request's.

Which pairs count (--self):
- none (default): pairs between two different components. Leaves out a component's requests to itself, including
  a proxy's forwarded request paired with the request it received (e.g. Caddy's to Grafana: both carry Caddy's
  api_id and route), an artifact of the matching, not a message to itself.
- loopback: also a component's requests to itself whose host is loopback (match_messages.is_loopback), e.g.
  kube-apiserver's own client over [::1]:6443. Not those to its own pod IP (e.g. Prometheus scraping itself):
  GO.csv doesn't say which client IPs are the server's own.
- all: every matched pair.

These are logged types over the whole run, not only what crossed the wire, and a pair can be false (e.g.
Prometheus' /metrics scrapes of other hosts paired with kube-apiserver's /metrics, both client_golang's).
group_wire_types.py counts the wire's types. To compare with it, pass --logged RUN_DIR: only pairs with a
client-side message (GO.messages.jsonl) logged inside the logged window (README.md's "The logged window") count,
the window pcap_message_types.py --logged keeps the wire's messages from.

Run: python3 contexttrack/analysis/group_logged_types.py GO.csv [--self none|loopback|all] [--host] [--logged RUN_DIR]
     [-o groups.csv]
-o writes each counted pair with its type before and after grouping.
"""

import argparse
import csv
import sys
from collections import Counter

from group_wire_types import sides, type_counts, types
from match_messages import client_messages, is_loopback, logged_in_window, logged_window, window_text

FIELDS = ["message", "status", "client", "server", "client_method", "client_host", "client_path", "server_pattern",
          "code", "client_api_id", "server_api_id"]


def counted(r: dict, self_pairs: str) -> bool:
    if not r["status"].startswith("matched"):
        return False
    if r["snd_components"] != r["rcv_components"] or self_pairs == "all":
        return True
    client, _ = sides(r["message"])
    return self_pairs == "loopback" and is_loopback(r[f"{client}_host"])


def logged_types(go_csv, self_pairs: str = "none", host: bool = False,
                 run_dir=None) -> tuple[list[dict], int, dict | None]:
    """The counted pairs of GO.csv, each with FIELDS and its type before and after grouping; how many matched rows
    were left out for being outside the logged window; and the window (with run_dir: --logged), else None"""
    win = messages = None
    if run_dir:
        win, messages = logged_window(run_dir), client_messages(go_csv)
        if not messages:
            sys.exit(f"no messages file beside {go_csv} (match_messages.py -o {go_csv} writes it)")
    rows, outside = [], 0
    for r in csv.DictReader(open(go_csv)):
        if not counted(r, self_pairs):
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
                                          t["client_host"] if host else "", t["client_path"], t["code"]),
                     "after": (r["message"], t["server"], r[f"{server}_method"], t["server_pattern"], t["code"])})
    return rows, outside, win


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

    rows, outside, win = logged_types(args.go_csv, args.self_pairs, args.host, args.logged)
    if not rows:
        sys.exit(f"no matched rows in {args.go_csv}")
    before, after = type_counts(rows)
    selves = {"none": "between two different components", "loopback": "between two different components, and a "
              "component's to itself over loopback", "all": "every matched pair"}[args.self_pairs]
    print(f"Logged types match_messages paired ({args.go_csv}): {selves}; before grouping "
          + ("with" if args.host else "without") + " the client's host; "
          + (f"in the logged window ({window_text(win)}; {outside:,} matched row(s) outside it left out)" if win
             else "the whole run") + ".\n")
    print(f"- **Before grouping:** {types(before)}")
    print(f"- **After grouping:** {types(after)}")
    by_pair = Counter((r["message"], r["client"], r["server"]) for r in rows)
    print("- Matched rows by (client, server): " + "; ".join(
        f"{m} {c} -> {s}: {n:,}" for (m, c, s), n in sorted(by_pair.items(), key=lambda kv: (kv[0][0], -kv[1]))))

    if args.output:
        with open(args.output, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(sorted(rows, key=lambda r: (r["message"], r["server"], r["server_pattern"], r["code"],
                                                    r["client"], r["client_path"], r["client_host"])))


if __name__ == "__main__":
    main()
