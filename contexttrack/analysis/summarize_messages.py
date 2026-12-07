#!/usr/bin/env python3
"""
Evaluate contexttrack's logging and matching on a run with packet captures, end to end: run README.md's "Against
packet captures" pipeline, and print its summary.md.

  1. debug/pcap_messages.py          RUN/truth.jsonl, RUN/truth.conns.jsonl: the wire's messages (slow: skipped if
                                     RUN/truth.jsonl exists, unless --redo-pcap)
  2. debug/pcap_message_types.py     OUT/pcap-types.csv: the wire's types sent in the logged window (--logged)
  3. match_messages.py               OUT/go-types.csv (and .messages.jsonl); with --api-ids, also go-types.fixed.csv
  4. debug/compare_message_types.py  OUT/compare.csv (with --api-ids, also compare.fixed.csv)
  5. debug/compare_summary.py        OUT/summary.md, coverage_misses.csv, unpaired.csv, and (--groups)
                                     logged_groups.csv, wire_groups.csv

Each step's output goes to OUT/summarize_messages.log; summary.md to stdout too. Its numbers:
- Logging ("Grouping"): how many message types the logs saw between two different modules,
  before and after grouping. Includes all logged messages.
    - Before grouping, client labels include concrete path; after grouping, it's
      simplified to the server's method and route pattern.)
    - Excludes loopback / messages a module sent to itself.
    - Two numbers:
        1. All messages logged: use this number for scale of the system.
        2. Those logged in the analysis window: use this for comparing with the pcap.
         (Analysis window = *all* modules up and running, which might miss a few early or
         late messages from modules that come up early/tear down late.)
    - go-types.fixed.csv = with the `--api-ids` fix; go-types.csv = without
- The wire ("Grouping"): how many message types the **packet capture** saw between two different instrumented modules,
  sent inside the analysis window, before and after grouping.
  This is "expected pairs" within the analysis window.
- Matched ("Matched, request and response types"): the share of the wire's types match_messages paired, by type
  and by message; automatically (compare.csv), and with --api-ids (compare.fixed.csv).

Run: python3 contexttrack/analysis/summarize_messages.py RUN_DIR [--api-ids FILE] [--reasons FILE] [-o OUT]
       [--redo-pcap] [-j N]
"""

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEBUG = HERE.parent / "debug"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run_dir", type=Path, help="a run directory with captures (README.md, 'Against packet "
                                                   "captures'; pmtrack_to_cftmr.py makes one from a paramtrack run)")
    parser.add_argument("--api-ids", metavar="FILE", help="match_messages.py --api-ids: made-up api_ids")
    parser.add_argument("--reasons", metavar="FILE", help="compare_summary.py --reasons: api_id mismatch categories")
    parser.add_argument("-o", "--out", type=Path, help="output directory (default: RUN_DIR)")
    parser.add_argument("--redo-pcap", action="store_true", help="rerun pcap_messages.py even if RUN/truth.jsonl "
                                                                 "exists")
    parser.add_argument("-j", "--jobs", help="pcap_messages.py -j: parallel tshark runs")
    args = parser.parse_args()

    run, out = args.run_dir, args.out or args.run_dir
    out.mkdir(parents=True, exist_ok=True)
    pods = sorted(run.glob("*/pods"))
    if not pods:
        sys.exit(f"no events files in {run}/*/pods/")
    truth = run / "truth.jsonl"
    go, compare = out / "go-types.csv", out / "compare.csv"
    fixed, compare_fixed = out / "go-types.fixed.csv", out / "compare.fixed.csv"

    log_path = out / "summarize_messages.log"
    with open(log_path, "w") as log:
        def step(script: Path, *script_args) -> None:
            cmd = [sys.executable, str(script), *map(str, script_args)]
            print(f"running {script.name}", file=sys.stderr)
            print(f"\n$ {' '.join(cmd)}", file=log, flush=True)
            if subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode:
                sys.exit(f"{script.name} failed: see {log_path}")

        if args.redo_pcap or not truth.exists():
            step(DEBUG / "pcap_messages.py", run, *(["-j", args.jobs] if args.jobs else []))
        else:
            print(f"using {truth} (--redo-pcap reruns pcap_messages.py)", file=sys.stderr)
        step(DEBUG / "pcap_message_types.py", truth, "--logged", run, "-o", out / "pcap-types.csv")
        step(HERE / "match_messages.py", *pods, "-o", go)
        step(DEBUG / "compare_message_types.py", go, out / "pcap-types.csv", run, compare)
        if args.api_ids:
            step(HERE / "match_messages.py", *pods, "--api-ids", args.api_ids, "-o", fixed)
            step(DEBUG / "compare_message_types.py", fixed, out / "pcap-types.csv", run, compare_fixed)
        step(DEBUG / "compare_summary.py", run, compare, "-o", out, "--groups", fixed if args.api_ids else go,
             *(["--fixed", compare_fixed] if args.api_ids else []),
             *(["--reasons", args.reasons] if args.reasons else []))
    print((out / "summary.md").read_text(), end="")


if __name__ == "__main__":
    main()
