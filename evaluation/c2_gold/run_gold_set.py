"""Run the full pipeline on every gold-set sample that has no pipeline_result.json yet."""
import csv
import os
import subprocess
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")
WORK = os.path.join(ROOT, "analysis", "work")

sel = list(csv.DictReader(open(os.path.join(ROOT, "evaluation/c2_gold/draft_sample_selection.csv"), encoding="utf-8")))
gt = {r["sha256"]: r["apk_path"] for r in csv.DictReader(open(os.path.join(ROOT, "ground_truth_all_corrected.csv"), encoding="utf-8"))}

todo = [r["sha256"] for r in sel if not os.path.exists(os.path.join(WORK, r["sha256"], "pipeline_result.json"))]
print(f"{len(todo)} to run of {len(sel)}", flush=True)

log_path = os.path.join(ROOT, "evaluation/c2_gold/run_gold_set.csv")
with open(log_path, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["sha256", "wall_seconds", "exit_code"])
    for sha in todo:
        t0 = time.monotonic()
        proc = subprocess.run([PY, "-m", "analysis.pipeline", gt[sha]], cwd=ROOT, capture_output=True, text=True)
        w.writerow([sha, round(time.monotonic() - t0, 2), proc.returncode])
        f.flush()
        print(sha[:12], proc.returncode, flush=True)
print("done", flush=True)
