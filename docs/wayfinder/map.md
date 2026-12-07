# Map: Simple and Advanced frontend

## Destination

One frontend with a Simple/Advanced toggle. Simple (default) lets a non-technical user upload an app file and read a plain result: Risk level, summary, confidence, caveat, and a next-step line. Advanced is the existing analyst view. Both share one codebase and backend.

## Notes

- Domain terms: `GLOSSARY.md` at the repo root. Consult it before naming anything.
- Existing frontend: `frontend/src/` (React/Vite). Visual tokens and components: `frontend/src/DESIGN_SYSTEM.md`.
- The pipeline computes `severity` and `risk_score` (`analysis/step7_llm_assessment.py`); the backend reads them. Simple mode maps `severity`; it does not add new scoring.
- Honest-numbers caveats apply to every Simple-mode result (see `PROJECT_STATUS.md`, "Honest numbers").
- Local tracker: this map and its tickets are files under `docs/wayfinder/`. Tickets are numbered `NNNN-slug.md`. Status is in each ticket's `Status:` line.

## Decisions so far

- [Destination, audience, labels, caveat, Advanced hidden by default](decisions.md#round-1): one app with a toggle; Simple serves uploaders; plain labels; confidence and caveat shown; technical detail behind Advanced.
- [Risk level source, summary source, toggle scope, default mode, visuals, screens](decisions.md#round-2): severity mapped to Safe/Suspicious/Dangerous; fixed summary sentences; toggle in header, saved per browser; Simple is default; existing design tokens; upload, progress and result screens only.
- [Confidence source, backend fields, unscored samples, fixes from real data](decisions.md#round-4): confidence from assessment confidence and method with caps; additive threat-summary fields; unscored shows "Couldn't be checked", never Safe; capped counts and Safe hides malware type.
- [Next-step lines, out of scope, map location](decisions.md#round-3): fixed next-step text per level; sharing, pipeline changes and LLM summary in Simple are out of scope; map lives in this folder.

## Not yet specified

- Whether the Simple-mode copy (summary sentences, next-step lines, caveat) needs review by a non-technical reader. The first layout is built and checked in a browser; wording has not been tested with real normies.
- Whether the Simple result page needs more than one result per page, such as a history of earlier checks.

## Open tickets

None. [0001: Where does the Simple-mode confidence level come from?](0001-simple-mode-confidence.md) is closed.

## Out of scope

- Sharing or exporting results to other people. Deferred; returns only as a new effort.
- Changes to the backend pipeline or its verdict logic.
- LLM summary in Simple mode.
