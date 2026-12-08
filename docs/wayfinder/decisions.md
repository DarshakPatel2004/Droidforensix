# Decisions: Simple and Advanced frontend

Detail for each decision on the [map](map.md). Each decision lives here once; the map only gists it.

## Round 1

**Destination.** One frontend with a Simple/Advanced toggle, not a separate app. The existing analyst view stays as Advanced.

**Audience.** The normie is someone who uploads an app file and reads the result. Sharing a result with an analyst is out of scope.

**Labels.** Simple mode uses App file, Risk level, Known malware type, and Suspicious servers and fingerprints. Technical terms appear in Advanced and in `GLOSSARY.md`.

**Confidence and caveat.** Every Simple-mode result shows a confidence level and one caveat line. Source of the confidence level is open: see [0001](0001-simple-mode-confidence.md).

**Detail hidden.** Simple mode shows only the risk level, a short summary and a next-step line. Collapsed detail is not shown.

## Round 2

**Risk level source.** Map the existing `severity` buckets: low to Safe, medium to Suspicious, high or critical to Dangerous. `risk_score` stays in Advanced.

**Summary source.** Fixed sentences per risk level, filled with counts from the result. The LLM summary is not used in Simple mode.

**Toggle scope.** One toggle in the header, saved in browser local storage.

**Default.** Simple for first-time visitors.

**Visuals.** The existing design tokens and components in `frontend/src/DESIGN_SYSTEM.md`, for both modes. Simple mode uses larger type and fewer elements.

**Screens.** Upload, progress and result pages get Simple mode. Sample list and search stay shared, with simplified labels.

## Round 7

**Score 50 on benign-skip results (decided here).** Advanced keeps showing the heuristic's raw risk score (for example "low 50/100") because the analyst view is meant to show the pipeline's numbers. Simple mode never shows it. Reversible: hide the number for `heuristic_benign_skip` in Advanced if the analysts ask.

**Low-rated samples with a strong family match.** Handed to an analyst as a list: `docs/review-low-rated-family-matches.md` (6 samples). The pipeline is not changed on the strength of this list.

**Layout (desktop first, nothing cut).** Tablet and phone widths: fact rows stack up to 899px; the header wraps and the SHA-256 wraps instead of running off the card; the Advanced tab row wraps onto a second line instead of scrolling with a hidden scrollbar. Checked at 1280, 768 and 375 px: no page-level sideways scroll.

## Round 6

**"Safe" renamed "No threats found" (supersedes the Risk-level label in Round 2).** Diagnosis on the 101 local known-malware samples: 37 scored low (20 via `heuristic_benign_skip`, 17 via the LLM) and 35 of those had no static evidence at all, so the static pipeline cannot see them. Simple mode now says "No threats found", with the sentence "That does not prove it is safe" and a next-step line that says it does not clear the app. The internal key stays `safe`. In step 7 the `heuristic_benign_skip` output now carries confidence 0.5 (was 0.9) and says "This is not a clearance" instead of "No action required". Existing local results keep their old stored values; only new runs get the new text. The C2 sanity check was left alone: on the labelled set it only ever raised malware (26 samples), but it also raised an unlabelled Play Store sample from low to medium on static server flags.

## Round 5

**Confidence rule tightened (supersedes the confidence rule in Round 4).** The assessment's own confidence read High on 84 of 114 real results and is uncalibrated, so High now also needs a strong family match (`ground_truth`, `known_bad_cert`, `signature_v3` at 0.8 or more; not the in-sample `knowledge_base`) on a Suspicious or Dangerous result. Otherwise the cap is Medium. A strong family match on a Safe result reads Low (the signature and the verdict conflict). Result on the 114 local samples: 21 High, 92 Medium, 1 Low. The six Safe results that now read Low are worth a look by an analyst: a deterministic signature matched a known malware family while the pipeline rated them low severity.

## Round 4

Made while planning and building.

**Confidence level (ticket 0001).** From `llm_assessment.confidence` and `method`: High at 0.8 or more, Medium at 0.5 or more, else Low. A `heuristic_*` method caps it at Medium; `needs_manual_review` caps it at Low.

**Backend.** Additive fields on `GET /api/sample/{id}/threat-summary` (`scored`, `assessment_method`, `assessment_confidence`, `needs_manual_review`, `payloads_count`, `chains_count`), not a new route and not a frontend-only design. Reason: the full result averages 2.2 MB and reaches 26 MB. The pipeline and verdict logic are untouched.

**Unscored samples.** The API reports `severity: "low"` for a sample that was never scored. Simple mode shows "Couldn't be checked" when `scored` is false, never Safe. Its next-step line is "Try the upload again. If it keeps failing, ask someone who knows security."

**Found in real data, then fixed.** Payload and chain counts are capped upstream (exactly 500), so Simple mode says "more than 100". A Safe result hides the Known malware type, because attribution matched the packer family Secapk on a benign app.

**Metrics audit across all 114 local samples.** Three mismatches fixed: the family now comes from `/family` (13 samples disagreed with Advanced); a Safe result hides the server count (16 samples); the summary says "possible suspicious server addresses" (static flags). Left alone and reported: Confidence is High on 84 of 114 results (the assessment's own figure, not a measured accuracy); 20 low-severity results carry a risk score of 50 from the benign-skip heuristic, which Advanced shows as "low 50/100"; 7 flagged results have no counts and get the generic sentence.

**Upload screen in Simple mode.** "Recent app files", "Find an app file", "Checked", search by file name, and no hash line or family names. "APK files only" stays because users need to know which file to pick.

**Toggle placement.** In the main content header on every screen, including upload.

**Sidebar list in Simple mode.** Hides severity and family per row, since the list route reports "low" for unscored samples.

## Round 3

**Next-step lines.** Fixed text per risk level:
- Safe: "No action needed. Re-check if you installed it from an unknown source."
- Suspicious: "Don't rely on it for sensitive data. Ask someone who knows security to review it."
- Dangerous: "Don't install or open it. If it's already on a device, remove it and tell your IT or security contact."

**Out of scope.** Sharing or exporting results; backend pipeline or verdict changes; LLM summary in Simple mode.

**Map location.** Local markdown under `docs/wayfinder/`, not GitHub issues.
