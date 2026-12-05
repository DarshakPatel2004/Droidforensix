"""Build the endpoint labelling sheet for the gold-set samples that have pipeline output.

For each sample, take the top-scored C2 candidates and attach the string evidence where
each endpoint appears. Labels are left blank for a human reviewer. Nothing here assigns a label.
"""
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from analysis.c2_corroboration import is_corroborated_endpoint  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.path.join(ROOT, "analysis", "work")
TOP_N = 8
EVIDENCE_MAX = 200


def walk_strings(node, out):
    if isinstance(node, dict):
        for v in node.values():
            walk_strings(v, out)
    elif isinstance(node, list):
        for v in node:
            walk_strings(v, out)
    elif isinstance(node, str):
        out.append(node)


def find_evidence(endpoint, strings):
    """Return up to two distinct string values that contain the endpoint text."""
    hits = []
    needle = endpoint.lower()
    for s in strings:
        if needle and needle in s.lower():
            snippet = s.strip()
            if snippet not in hits:
                hits.append(snippet[:EVIDENCE_MAX])
            if len(hits) == 2:
                break
    return " | ".join(hits)


def main():
    sel = list(csv.DictReader(open(os.path.join(ROOT, "evaluation/c2_gold/draft_sample_selection.csv"), encoding="utf-8")))
    rows = []
    for s in sel:
        sha = s["sha256"]
        path = os.path.join(WORK, sha, "pipeline_result.json")
        if not os.path.exists(path):
            continue
        result = json.load(open(path, encoding="utf-8"))
        strings = []
        walk_strings(result.get("strings", {}), strings)
        candidates = sorted(result.get("c2_infrastructure", []) or [],
                            key=lambda c: c.get("confidence") or 0, reverse=True)
        seen = set()
        taken = 0
        for c in candidates:
            endpoint = c.get("raw_url") or c.get("domain") or c.get("ip") or ""
            if not endpoint or endpoint in seen:
                continue
            seen.add(endpoint)
            rows.append({
                "sha256": sha,
                "group": s["group"],
                "family_gt": s["family_gt"],
                "endpoint": endpoint,
                "source_location": c.get("source_location", ""),
                "confidence": c.get("confidence", ""),
                "is_fallback": c.get("is_fallback", ""),
                "corroborated_by_rule": is_corroborated_endpoint(c),
                "evidence": find_evidence(endpoint, strings),
                "label": "",
                "reviewer": "",
                "notes": "",
            })
            taken += 1
            if taken == TOP_N:
                break
    out = os.path.join(ROOT, "evaluation/c2_gold/labelling_sheet.csv")
    fields = list(rows[0].keys()) if rows else []
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    samples = len({r["sha256"] for r in rows})
    print(f"{len(rows)} endpoints across {samples} samples -> {out}")


if __name__ == "__main__":
    main()
