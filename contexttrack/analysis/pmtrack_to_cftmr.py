"""
Lay out a paramtrack run with packet captures (paramtrack.py --pcap) as the
run directory contexttrack's tools read (README, "Against packet captures").

paramtrack writes a testbed step's captures and each instrumented module's
outputs apart:
  RUN/testbed/STEP/pcap/<node>/pcap/   the node's capture (testbeds.PacketCapture)
  RUN/testbed/STEP/pcap/cluster/       the cluster snapshots
  RUN/<module>/STEP/events.jsonl       the module's events
  RUN/<module>/STEP/tls.keys           its TLS secrets
(testbeds.py --pcap --out OUT: OUT/pcap/ and OUT/<module>/; pass --step "").
This writes OUT_DIR, of symlinks:
  <node>/pcap                                  the node's capture
  cluster                                      the cluster snapshots
  <node>/pods/<ns>_<pod>_<container>_0.jsonl   each instrumented module's events
  keys/<module>.keys                           each module's TLS secrets
The events file is named for the pod that ran the module at the capture
(cluster/pods.json: not being deleted, and the module's static pod name or its
deployment's labels), since match_messages.component() and pod() read the
component and pod from the name. Each module's namespace, pod and container
come from paramtrack's testbeds.COMPONENTS (--paramtrack). A module without
events wasn't instrumented, and is left out. Existing links are kept, so a
rerun adds what's missing.

Run: python3 contexttrack/analysis/pmtrack_to_cftmr.py RUN -o OUT_DIR
       [--step 5-matches] [--paramtrack CHECKOUT]
"""

import argparse
import json
import os
import sys
from pathlib import Path


def default_paramtrack() -> str | None:
    """$PARAMTRACK, else the first paramtrack checkout found at the usual paths."""
    if os.environ.get("PARAMTRACK"):
        return os.environ["PARAMTRACK"]
    for p in ("~/paramtrack", "~/projects/config_tracing/paramtrack"):
        if (Path(p).expanduser() / "testbeds.py").exists():
            return str(Path(p).expanduser())
    return None


def components(checkout: str) -> dict:
    """paramtrack's testbeds.COMPONENTS: module name -> its class (NS, DEPLOY, LABEL, CONTAINER)."""
    sys.path.insert(0, checkout)
    import testbeds
    return testbeds.COMPONENTS


def module_pod(pods: list, c) -> tuple[str, str]:
    """(pod name, node) of the live pod that ran component class c."""
    kind, _, name = c.DEPLOY.partition("/")
    labels = {} if kind == "pod" else dict(kv.split("=", 1) for kv in c.LABEL.split(","))
    found = [(p["metadata"]["name"], p["spec"]["nodeName"]) for p in pods
             if p["metadata"]["namespace"] == c.NS and not p["metadata"].get("deletionTimestamp")
             and (p["metadata"]["name"] == name if kind == "pod"
                  else all(p["metadata"].get("labels", {}).get(k) == v for k, v in labels.items()))]
    if len(found) != 1:
        sys.exit(f"{c.NAME}: {len(found)} live pods of {c.NS}/{c.DEPLOY} in cluster/pods.json: {found}")
    return found[0]


def link(target: Path, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_symlink() and not path.exists():
        path.symlink_to(target.resolve())


def layout(run: Path, out: Path, step: str, comps: dict) -> None:
    cap = run / "testbed" / step / "pcap" if step else run / "pcap"
    if not (cap / "cluster" / "pods.json").exists():
        sys.exit(f"no packet captures in {cap} (paramtrack.py --pcap, or testbeds.py --pcap with --step \"\")")
    link(cap / "cluster", out / "cluster")
    nodes = [d.name for d in sorted(cap.iterdir()) if (d / "pcap").is_dir()]
    for node in nodes:
        link(cap / node / "pcap", out / node / "pcap")
    pods = json.loads((cap / "cluster" / "pods.json").read_text())["items"]
    n = 0
    for name, c in sorted(comps.items()):
        d = run / name / step if step else run / name
        events = d / "events.jsonl"
        if not events.exists() or not events.stat().st_size:
            continue
        pod, node = module_pod(pods, c)
        if node not in nodes:
            print(f"warning: {name}'s node {node} has no capture in {cap}", file=sys.stderr)
        dst = out / node / "pods" / f"{c.NS}_{pod}_{c.CONTAINER}_0.jsonl"
        link(events, dst)
        keys = d / "tls.keys"
        if keys.exists() and keys.stat().st_size:
            link(keys, out / "keys" / f"{name}.keys")
        else:
            print(f"warning: {name}: no TLS secrets ({keys}): only the other end's decrypt its connections",
                  file=sys.stderr)
        print(f"{name}: {dst.relative_to(out)}", file=sys.stderr)
        n += 1
    if not n:
        sys.exit(f"no instrumented module's events in {run}/<module>/{step}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("run", type=Path, help="paramtrack's --out (or testbeds.py's, with --step \"\")")
    parser.add_argument("-o", "--output", type=Path, required=True, help="the run directory to write")
    parser.add_argument("--step", default="5-matches", help="the testbed step captured (default: %(default)s)")
    parser.add_argument("--paramtrack", default=default_paramtrack(),
                        help="paramtrack checkout, for testbeds.COMPONENTS (default: $PARAMTRACK, ~/paramtrack, "
                             "or ~/projects/config_tracing/paramtrack)")
    args = parser.parse_args()
    if not args.paramtrack:
        sys.exit("no paramtrack checkout found: pass --paramtrack")
    layout(args.run, args.output, args.step, components(args.paramtrack))


if __name__ == "__main__":
    main()
