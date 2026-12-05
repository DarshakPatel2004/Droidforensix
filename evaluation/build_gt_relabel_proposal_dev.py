"""Propose relabels for catch-all ground-truth rows on the DEV split, and measure the scoring impact.

Writes a reviewable proposal. It never changes ground_truth_all.csv. Holdout rows are never read.

    python evaluation/build_gt_relabel_proposal_dev.py            # VirusTotal lookups (cached)
    python evaluation/build_gt_relabel_proposal_dev.py --offline  # use cache only, no network

Outputs (under evaluation/gt_relabel/, gitignored if you add it; otherwise review before committing):
  dev_relabel_proposal.csv   one row per catch-all dev row that has a proposed specific family
  dev_relabel_impact.txt     scoring impact on dev, aggregate only
"""
import argparse
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import audit_abusech_labels as vt  # noqa: E402  (reuses the VirusTotal lookup and normalisation)

from analysis.labels import is_catch_all, is_correct  # noqa: E402

OUT = ROOT / "evaluation" / "gt_relabel"
OUT.mkdir(parents=True, exist_ok=True)
VT_CACHE_DEV = OUT / "vt_dev_cache.json"
DEV_PREDICTIONS = ROOT / "evaluation" / "validation_359_dev" / "predictions.json"
DEV_RERUN = ROOT / "evaluation" / "validation_359_dev" / "family_rerun.json"
GROUND_TRUTH = ROOT / "ground_truth_all.csv"


def dev_catch_all_rows():
    """Dev rows whose ground truth is a catch-all token. Ground-truth labels only; no pipeline output."""
    gt = {r["sha256"].lower(): r for r in csv.DictReader(open(GROUND_TRUTH, encoding="utf-8-sig"))}
    dev = json.loads(DEV_PREDICTIONS.read_text(encoding="utf-8"))
    rows = []
    for r in dev:
        sha = r["sha256"].lower()
        label = (gt.get(sha, {}).get("family") or r["ground_truth"]).strip()
        if is_catch_all(label):
            rows.append({"sha256": sha, "family": label})
    return rows


def fetch_vt(rows):
    """Look up each row's top specific VirusTotal label and cache it.

    Only successful lookups are cached. The shared helper caches every non-200 response as "",
    so a rate limit would become a permanent "no label"; here a 429 is retried after a pause and
    anything else is left uncached to be retried on the next run.
    """
    import os
    import time

    import requests
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
    key = os.environ.get("VT_KEY", "")
    if not key:
        raise SystemExit("VT_KEY is not set in .env; cannot run the VirusTotal lookup")
    cache = json.loads(VT_CACHE_DEV.read_text(encoding="utf-8")) if VT_CACHE_DEV.exists() else {}
    todo = [r["sha256"] for r in rows if r["sha256"] not in cache]
    print(f"VirusTotal: {len(todo)} to query, {len(rows) - len(todo)} cached")
    for n, sha in enumerate(todo, 1):
        for attempt in range(3):
            resp = requests.get(vt.VT_BASE.format(sha=sha), headers={"x-apikey": key}, timeout=40)
            if resp.status_code == 429:
                time.sleep(65)  # free-tier per-minute quota; wait and retry
                continue
            break
        if resp.status_code == 200:
            cache[sha] = vt.extract_vt_family(resp.json())
        elif resp.status_code == 404:
            cache[sha] = ""  # VirusTotal has no record of this hash: a real, final answer
        else:
            print(f"[vt] {sha[:12]} HTTP {resp.status_code}: not cached, retry next run")
        VT_CACHE_DEV.write_text(json.dumps(cache, indent=1), encoding="utf-8")
        if n % 10 == 0:
            print(f"  {n}/{len(todo)}")
        time.sleep(16)  # about 4 requests per minute, the free-tier limit


def propose(rows):
    cache = json.loads(VT_CACHE_DEV.read_text(encoding="utf-8")) if VT_CACHE_DEV.exists() else {}
    proposals = []
    for row in rows:
        raw = cache.get(row["sha256"], "")
        new_family = vt.normalize_vt_family(raw)
        if new_family and not is_catch_all(new_family):
            proposals.append({"sha256": row["sha256"], "current_label": row["family"],
                              "proposed_family": new_family, "vt_top_specific_label": raw,
                              "source": "virustotal"})
        else:
            proposals.append({"sha256": row["sha256"], "current_label": row["family"],
                              "proposed_family": "", "vt_top_specific_label": raw,
                              "source": "no_specific_vt_label"})
    return proposals


def write_proposal(proposals):
    path = OUT / "dev_relabel_proposal.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(proposals[0].keys()))
        w.writeheader()
        w.writerows(proposals)
    return path


def impact(proposals):
    """Score the current dev matcher on dev rows, before and after the proposed relabels.

    Scoreable = ground truth is a real family. A proposal makes a catch-all row scoreable.
    """
    if not DEV_RERUN.exists():
        return "no family_rerun.json: run evaluation/rerun_family_dev.py first"
    rerun = {r["sha256"].lower(): r for r in json.loads(DEV_RERUN.read_text(encoding="utf-8"))
             if r.get("new_method") != "missing_result"}
    proposed = {p["sha256"]: p["proposed_family"] for p in proposals if p["proposed_family"]}
    lines = []

    def tally(label_of, name):
        scoreable = [s for s in rerun if label_of(s)]
        pred_named = [s for s in scoreable if (rerun[s]["new_prediction"] or "unknown").lower() != "unknown"]
        correct = [s for s in pred_named if is_correct(rerun[s]["new_prediction"], label_of(s))]
        lines.append(f"{name:42s} scoreable={len(scoreable):3d}  named={len(pred_named):3d}  "
                     f"correct={len(correct):3d}  precision={len(correct) / len(pred_named) if pred_named else float('nan'):.3f}  "
                     f"coverage={len(pred_named) / len(scoreable) if scoreable else float('nan'):.3f}")

    original = {s: (None if is_catch_all(rerun[s]["ground_truth"]) else rerun[s]["ground_truth"]) for s in rerun}
    tally(lambda s: original[s], "current ground truth")
    with_relabel = {s: original[s] or proposed.get(s) for s in rerun}
    tally(lambda s: with_relabel[s], "with proposed dev relabels")
    newly = [s for s in rerun if original[s] is None and proposed.get(s)]
    newly_correct = [s for s in newly if is_correct(rerun[s]["new_prediction"] or "", proposed[s])]
    lines.append(f"rows relabelled: {len(newly)}  of which the current matcher names them correctly: {len(newly_correct)}")
    lines.append(f"catch-all rows with no specific VT label (unchanged): {sum(1 for p in proposals if not p['proposed_family'])}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="use the cache only, no network")
    args = parser.parse_args()

    rows = dev_catch_all_rows()
    print(f"dev catch-all rows: {len(rows)}")
    vt.VT_CACHE = VT_CACHE_DEV  # keep this proposal's cache separate from the abusech cache
    if args.offline:
        print("offline: cache only")
    else:
        fetch_vt(rows)
    proposals = propose(rows)
    if not proposals:
        print("no catch-all rows")
        return
    print("proposals with a specific family:", sum(1 for p in proposals if p["proposed_family"]))
    print("proposal written:", write_proposal(proposals))
    text = impact(proposals)
    (OUT / "dev_relabel_impact.txt").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
