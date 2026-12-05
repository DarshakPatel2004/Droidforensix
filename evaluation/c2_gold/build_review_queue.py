"""Build the short list of gold-set rows a person must check.

Why only these: the model-reviewed `not_c2` rows are vendor, SDK, documentation or text strings, which
are low risk. The rows that decide the C2 numbers are the model `c2` and `unclear` rows.

Output: human_review_queue.csv. The reviewer fills `human_label`, `human_reviewer`, `human_notes`.
Rules for the reviewer are in REVIEW_GUIDE.md. Do not open any endpoint.
"""
import csv
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LABELS = ROOT / "evaluation" / "c2_gold" / "labels_human_review.csv"
QUEUE = ROOT / "evaluation" / "c2_gold" / "human_review_queue.csv"
WORK = ROOT / "analysis" / "work"
QUEUE_LABELS = ("c2", "unclear")  # model labels that need a person
MAX_SCAN_FILES = 20000


def where_to_look(sha256, endpoint):
    """First local file and line that contains the endpoint's host, e.g. smali/com/x/A.smali:42."""
    host = endpoint.split("//")[-1].split("/")[0].split(":")[0]
    base = WORK / sha256 / "apktool"
    if not host or not base.is_dir():
        return "no decompiled tree: check pipeline_result.json strings"
    for count, path in enumerate(base.rglob("*")):
        if count > MAX_SCAN_FILES:
            break
        if not path.is_file() or path.suffix not in (".smali", ".xml", ".txt", ".json"):
            continue
        try:
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if host in line:
                    return f"apktool/{path.relative_to(base).as_posix()}:{number}"
        except OSError:
            continue
    return "host not in decompiled tree: native or dex-only string"


def main():
    rows = list(csv.DictReader(open(LABELS, encoding="utf-8-sig", newline="")))
    queue = [r for r in rows if r["label"] in QUEUE_LABELS and "artefact" not in r["notes"].lower()]
    queue.sort(key=lambda r: (r["label"] != "c2", r["family_gt"], r["endpoint"]))
    fields = ["priority", "sha256", "family_gt", "endpoint", "model_label", "model_reviewer",
              "model_notes", "where_to_look", "human_label", "human_reviewer", "human_notes"]
    with open(QUEUE, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for number, r in enumerate(queue, 1):
            writer.writerow({
                "priority": number, "sha256": r["sha256"], "family_gt": r["family_gt"], "endpoint": r["endpoint"],
                "model_label": r["label"], "model_reviewer": r["reviewer"], "model_notes": r["notes"],
                "where_to_look": where_to_look(r["sha256"], r["endpoint"]),
                "human_label": "", "human_reviewer": "", "human_notes": "",
            })
    print(f"wrote {len(queue)} rows to {QUEUE}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
