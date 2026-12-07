# 0001: Where does the Simple-mode confidence level come from?

Type: grilling (HITL). Status: closed.

## Resolution

Option (b), adapted: the level comes from `llm_assessment.confidence` and `method`. High at 0.8 or more, Medium at 0.5 or more, else Low. A `heuristic_*` method caps it at Medium; `needs_manual_review` caps it at Low. Family confidence is shown separately, capped at Medium for the `llm` and `knowledge_base_fallback` layers. Built in `frontend/src/utils/simpleMode.js`. Recorded in [decisions](decisions.md#round-4).

## Question

Every Simple-mode result shows a confidence level (decided in [decisions](decisions.md#round-1)). Its source is not decided. Candidates to choose between:

- (a) Derived from the existing `severity` alone (no new computation).
- (b) Derived from which attribution layer matched, per `backend/family_id.py`: hand-written signatures, the knowledge-base matcher, or the LLM verdict. A hand-written signature match would read as higher confidence than an LLM verdict.
- (c) A fixed label that is always "Estimate" and never varies, if the backend cannot yet support a real measure.

Resolve which of these, or a combination, the confidence level uses, and what its labels are (for example High / Medium / Low, or "Estimate" only).

Evidence to read before grilling: the README's "Honest numbers" (family exact match about 64%, with the in-sample caveat in `PROJECT_STATUS.md`), and what fields `backend/transformers.py` already exposes.
