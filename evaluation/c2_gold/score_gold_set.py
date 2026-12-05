"""Score the current C2 corroboration rule against the checked gold-set labels.

Positive class: c2. Rule prediction: corroborated_by_rule == True.
Rows labelled `unclear` are excluded from the denominator, as the review guide requires.

Parsing artefacts (44 rows) are reported separately. They are not real endpoints, so the
primary figure excludes them; including them only measures how often the rule is fooled
by garbled or truncated strings.

The labels in labels_human_review.csv are model reviews (agent-review, claude-sonnet-5-5). A
person's decisions in human_review_queue.csv override them. Every figure printed here is
PROVISIONAL, and must not be quoted as accuracy, until the whole queue is human-confirmed.
"""
import csv
import sys
from pathlib import Path

PATH = r"D:\DroidForensix\evaluation\c2_gold\labels_human_review.csv"
QUEUE_PATH = Path(r"D:\DroidForensix\evaluation\c2_gold\human_review_queue.csv")
POSITIVE = "c2"
NEGATIVE = "not_c2"
UNDECIDED = "unclear"
# Rows reviewed by a model. A person has not confirmed any of them.
MODEL_REVIEWERS = ("agent-review", "claude-sonnet-5-5")


def as_bool(value):
    return str(value).strip().lower() == "true"


def is_artefact(row):
    return "artefact" in row["notes"].lower()


def load_rows():
    with open(PATH, encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    return apply_human_decisions(rows)


def apply_human_decisions(rows):
    """Override model labels with decisions a person filled into human_review_queue.csv.

    A decision needs a valid human_label and a human_reviewer name. Anything else is reported, not skipped.
    """
    if not QUEUE_PATH.exists():
        return rows
    index = {(r["sha256"], r["endpoint"]): r for r in rows}
    with open(QUEUE_PATH, encoding="utf-8-sig", newline="") as handle:
        for entry in csv.DictReader(handle):
            label = entry["human_label"].strip()
            if not label:
                continue
            reviewer = entry["human_reviewer"].strip()
            if reviewer.upper().startswith("MODEL"):
                continue  # a model proposal, not a human decision: never counts as human-confirmed
            if label not in (POSITIVE, NEGATIVE, UNDECIDED) or not reviewer:
                print(f"WARNING: ignoring queue row {entry['priority']}: needs a valid human_label and human_reviewer")
                continue
            row = index.get((entry["sha256"], entry["endpoint"]))
            if row is None:
                print(f"WARNING: queue row {entry['priority']} matches no row in the labels file")
                continue
            row["label"], row["reviewer"] = label, "human:" + reviewer
            row["notes"] = entry["human_notes"].strip() or row["notes"]
    return rows


def score(rows, title):
    decided = [row for row in rows if row["label"] in (POSITIVE, NEGATIVE)]
    if not decided:
        print(f"\n{title}\n  no decided rows")
        return

    tp = sum(1 for row in decided if row["label"] == POSITIVE and as_bool(row["corroborated_by_rule"]))
    fp = sum(1 for row in decided if row["label"] == NEGATIVE and as_bool(row["corroborated_by_rule"]))
    fn = sum(1 for row in decided if row["label"] == POSITIVE and not as_bool(row["corroborated_by_rule"]))
    tn = sum(1 for row in decided if row["label"] == NEGATIVE and not as_bool(row["corroborated_by_rule"]))

    precision = tp / (tp + fp) if tp + fp else float("nan")
    recall = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else float("nan")
    accuracy = (tp + tn) / len(decided)

    print(f"\n{title}")
    print(f"  decided rows: {len(decided)}  (c2={tp + fn}, not_c2={fp + tn})")
    print(f"  TP={tp}  FP={fp}  FN={fn}  TN={tn}")
    print(f"  precision={precision:.3f}  recall={recall:.3f}  f1={f1:.3f}  accuracy={accuracy:.3f}")


def crosstab(rows):
    print("\nConfusion matrix (rows = reviewed label, columns = rule):")
    print(f"  {'label':<10} {'rule=True':>10} {'rule=False':>11} {'total':>7}")
    for label in (POSITIVE, NEGATIVE, UNDECIDED):
        subset = [row for row in rows if row["label"] == label]
        flagged = sum(1 for row in subset if as_bool(row["corroborated_by_rule"]))
        print(f"  {label:<10} {flagged:>10} {len(subset) - flagged:>11} {len(subset):>7}")


def main():
    rows = load_rows()
    human = [row for row in rows if row["reviewer"].startswith("human:")]
    reviewed = [row for row in rows if row["reviewer"] in MODEL_REVIEWERS or row["reviewer"].startswith("human:")]
    artefacts = [row for row in reviewed if is_artefact(row)]
    real = [row for row in reviewed if not is_artefact(row)]

    by_reviewer = {name: sum(1 for row in reviewed if row["reviewer"] == name) for name in MODEL_REVIEWERS}
    print(f"Human-confirmed rows: {len(human)} of {len(rows)} (queue: {QUEUE_PATH.name}). "
          "Figures stay PROVISIONAL until the whole queue is confirmed.")
    print("Labels not confirmed by a person are model-reviewed. Reviewers: "
          + ", ".join(f"{name}={count}" for name, count in by_reviewer.items()))
    print(f"total rows={len(rows)}  reviewed={len(reviewed)}  unchecked={len(rows) - len(reviewed)}")
    print(f"reviewed labels: c2={sum(1 for r in reviewed if r['label'] == POSITIVE)}, "
          f"not_c2={sum(1 for r in reviewed if r['label'] == NEGATIVE)}, "
          f"unclear={sum(1 for r in reviewed if r['label'] == UNDECIDED)}")
    print(f"reviewed parsing artefacts={len(artefacts)}, real endpoints={len(real)}")

    score(real, "PRIMARY: reviewed real endpoints (unclear excluded, artefacts excluded)")
    score(reviewed, "SECONDARY: reviewed rows including parsing artefacts")
    score(rows, "CONTEXT ONLY: all rows with a decided label (includes unchecked draft not_c2)")

    print("\nArtefact-only behaviour (all 44 are not_c2):")
    flagged = sum(1 for row in artefacts if as_bool(row["corroborated_by_rule"]))
    print(f"  rule flagged {flagged}/{len(artefacts)} parsing artefacts as corroborated")

    crosstab(real)

    print("\nInterpretation: precision is the share of rule-flagged endpoints that are c2;")
    print("recall is the share of reviewed c2 endpoints the rule flagged. The rule only")
    print("corroborates an existing candidate, so recall is bounded by candidate generation.")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
