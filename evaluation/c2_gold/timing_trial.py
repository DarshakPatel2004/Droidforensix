"""Timing trial: run the full pipeline on a size-spread subset and record wall-clock time."""
import csv
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")

sel = list(csv.DictReader(open(os.path.join(ROOT, "evaluation/c2_gold/draft_sample_selection.csv"), encoding="utf-8")))
gt = {r["sha256"]: r["apk_path"] for r in csv.DictReader(open(os.path.join(ROOT, "ground_truth_all_corrected.csv"), encoding="utf-8"))}
items = sorted(((r["sha256"], gt[r["sha256"]], os.path.getsize(gt[r["sha256"]])) for r in sel), key=lambda x: x[2])
picked = items[::max(1, len(items) // 10)][:10]

out_path = os.path.join(ROOT, "evaluation/c2_gold/timing_trial.csv")
with open(out_path, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["sha256", "apk_bytes", "wall_seconds", "exit_code"])
    for sha, apk, size in picked:
        t0 = time.monotonic()
        proc = subprocess.run([PY, "-m", "analysis.pipeline", apk], cwd=ROOT, capture_output=True, text=True)
        elapsed = round(time.monotonic() - t0, 2)
        w.writerow([sha, size, elapsed, proc.returncode])
        f.flush()
        print(sha[:12], size, elapsed, proc.returncode, flush=True)
