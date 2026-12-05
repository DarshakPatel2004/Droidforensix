"""Show local evidence for one endpoint in the C2 labelling sheet.

Usage:
  python evaluation/c2_gold/show_context.py <sha256-prefix> <endpoint-substring>

Prints the draft row, every string in pipeline_result.json that contains the endpoint,
and every match in the decompiled code (apktool/). Never makes a network request.
"""
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.path.join(ROOT, "analysis", "work")
DRAFT = os.path.join(ROOT, "evaluation", "c2_gold", "labels_agent_draft.csv")
MAX_HITS = 15


def walk(node, path, out):
    if isinstance(node, dict):
        for k, v in node.items():
            walk(v, f"{path}.{k}" if path else k, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", out)
    elif isinstance(node, str):
        out.append((path, node))


def grep_tree(root, needle):
    hits = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if not name.endswith((".smali", ".xml", ".json", ".txt", ".java")):
                continue
            full = os.path.join(dirpath, name)
            try:
                with open(full, encoding="utf-8", errors="ignore") as f:
                    for n, line in enumerate(f, 1):
                        if needle in line:
                            rel = os.path.relpath(full, root)
                            hits.append(f"{rel}:{n}: {line.strip()[:160]}")
                            if len(hits) >= MAX_HITS:
                                return hits
            except OSError:
                continue
    return hits


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    prefix, needle = sys.argv[1].lower(), sys.argv[2]
    rows = list(csv.DictReader(open(DRAFT, encoding="utf-8")))
    matches = [r for r in rows if r["sha256"].startswith(prefix) and needle in r["endpoint"]]
    if not matches:
        print("No draft row matches that sample prefix and endpoint.")
        sys.exit(1)
    for r in matches:
        sha = r["sha256"]
        print("=" * 80)
        print(f"sample {sha}  family_gt={r['family_gt']}  group={r['group']}")
        print(f"endpoint: {r['endpoint']}")
        print(f"confidence={r['confidence']} is_fallback={r['is_fallback']} rule={r['corroborated_by_rule']}")
        print(f"draft label: {r['label']}  ({r['notes']})")
        print("-" * 80)
        result_path = os.path.join(WORK, sha, "pipeline_result.json")
        print("pipeline_result.json strings:")
        if os.path.exists(result_path):
            result = json.load(open(result_path, encoding="utf-8"))
            found = []
            walk(result, "", found)
            shown = [(p, v) for p, v in found if needle in v][:MAX_HITS]
            for p, v in shown:
                print(f"  [{p}] {v[:200]}")
            if not shown:
                print("  (none)")
        print("apktool/ matches:")
        hits = grep_tree(os.path.join(WORK, sha, "apktool"), needle)
        for h in hits:
            print("  " + h)
        if not hits:
            print("  (none)")
        print()


if __name__ == "__main__":
    main()
