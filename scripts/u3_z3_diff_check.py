#!/usr/bin/env python3
"""Parallel Z3 5.5.0 QF_ABV Differential Oracle Cross-Checker for Verified Metal U3 Fuzz Shards."""
from __future__ import annotations

import argparse
import glob
import json
import multiprocessing as mp
import os
import sys
import time
from typing import Any


def _check_shard(path: str) -> dict[str, Any]:
    import z3  # type: ignore

    total = 0
    agreements = 0
    disagreements_total = 0
    disagreements: list[dict[str, Any]] = []
    unknowns = 0
    by_fam: dict[int, dict[str, int]] = {}
    t0 = time.monotonic()

    s = z3.Solver()
    s.set("timeout", 5000)
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            fam = int(rec["fam"])
            expected = rec["status"]
            smt2 = rec["smt2"]

            # Strict SMT-LIB2 parse: fail closed on any malformed syntax!
            formula_body = smt2.replace("(check-sat)", "")
            assertions = z3.parse_smt2_string(formula_body)
            s.reset()
            s.set("timeout", 5000)
            s.add(assertions)
            res = str(s.check())

            total += 1
            slot = by_fam.setdefault(fam, {"checked": 0, "agreements": 0, "disagreements": 0, "unknowns": 0})
            slot["checked"] += 1
            if res == expected:
                agreements += 1
                slot["agreements"] += 1
            elif res == "unknown":
                unknowns += 1
                slot["unknowns"] += 1
            else:
                disagreements_total += 1
                slot["disagreements"] += 1
                if len(disagreements) < 10:
                    disagreements.append({"id": rec["id"], "fam": fam, "metal_smt": expected, "z3": res})

    return {
        "shard": os.path.basename(path),
        "total": total,
        "agreements": agreements,
        "disagreements_total": disagreements_total,
        "disagreements": disagreements,
        "unknowns": unknowns,
        "by_fam": by_fam,
        "elapsed_s": round(time.monotonic() - t0, 3),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard-dir", required=True)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    import z3  # type: ignore

    shards = sorted(glob.glob(os.path.join(args.shard_dir, "qf_abv_shard_*.jsonl")))
    if not shards:
        print(json.dumps({"ok": False, "error": "no shard files found"}))
        return 1

    t0 = time.monotonic()
    with mp.Pool(processes=min(args.workers, len(shards))) as pool:
        results = pool.map(_check_shard, shards)

    total = sum(r["total"] for r in results)
    agreements = sum(r["agreements"] for r in results)
    disagreements_total = sum(r["disagreements_total"] for r in results)
    unknowns = sum(r["unknowns"] for r in results)
    disagreements = [d for r in results for d in r["disagreements"]]
    by_fam: dict[str, dict[str, int]] = {}
    for r in results:
        for fam, st in r["by_fam"].items():
            key = str(fam)
            dst = by_fam.setdefault(key, {"checked": 0, "agreements": 0, "disagreements": 0, "unknowns": 0})
            for k in dst:
                dst[k] += st[k]

    summary = {
        "ok": disagreements_total == 0 and unknowns == 0 and agreements == total,
        "z3_version": z3.get_version_string(),
        "workers": min(args.workers, len(shards)),
        "total_checked": total,
        "agreements": agreements,
        "disagreements_count": disagreements_total,
        "unknowns": unknowns,
        "disagreements_sample": disagreements,
        "by_fam": by_fam,
        "z3_elapsed_s": round(time.monotonic() - t0, 3),
    }
    text = json.dumps(summary, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0 if summary["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
