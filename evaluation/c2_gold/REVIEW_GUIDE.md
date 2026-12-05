# C2 labelling review guide

## Start here: the short queue (about 1 hour)

All 390 rows now carry a model label (`agent-review` or `claude-sonnet-5-5`). You do not need to
re-check them all. Open `evaluation/c2_gold/human_review_queue.csv`: it has the 71 rows that decide
the C2 numbers (28 model `c2`, 43 `unclear`), `c2` first. For each row:

1. Read `model_notes`, then open the file and line in `where_to_look` (under `analysis/work/<sha256>/`).
   A `where_to_look` of "native or dex-only" means there is no decompiled code: use `pipeline_result.json`.
2. Fill `human_label` (`c2`, `not_c2` or `unclear`), `human_reviewer` (your name) and `human_notes` (one line quoting the code).
3. Run `python evaluation/c2_gold/score_gold_set.py`. It shows how many rows are human-confirmed. Rows
   without both a valid label and a reviewer name are ignored with a warning.

The `not_c2` model labels are vendor, SDK, documentation or text strings and are low risk. Spot-check a few if you can.
Regenerate the queue with `python evaluation/c2_gold/build_review_queue.py` (this overwrites your entries, so finish first).

The rest of this guide is the original full-review procedure.

---

This guide is for the person who checks the C2 labels. It covers what to review first, how to decide each label, and how to record the decision. Plan on about 1 to 2 hours for the first pass.

## What you are reviewing

Two files matter:

- `evaluation/c2_gold/labels_agent_draft.csv`: 390 endpoints, each with a draft label from a model reviewer. Every row has `reviewer = subagent-draft`. Treat these as suggestions, not facts.
- `evaluation/c2_gold/labelling_sheet.csv`: the same 390 endpoints with no labels. Use it if you want to label from scratch.

Your job is to confirm or correct the draft labels, and to record the reason for each decision.

## Safety rules

- **Do not open the endpoints.** Do not visit any URL, domain or IP in a browser, `curl`, or any tool that makes a request. These may be live malware infrastructure.
- Work from local files only: the sheet, `analysis/work/<sha256>/pipeline_result.json`, and any decompiled code under the sample's work directory.
- Do not edit `analysis/work/`, the ground-truth CSVs, or the pipeline.

## The three labels

- **`c2`**: the app uses this endpoint to talk to a controller. Examples: a hardcoded gate or bot URL that the app calls with device data, a host that receives exfiltrated data, or a host that serves commands. The evidence must show the app's use of the endpoint, not just its presence in a string.
- **`not_c2`**: the endpoint is benign or third-party. Examples: developer documentation, vendor telemetry or crash logs, map or location SDKs, GitHub gists, ad networks, package names, or text that is not a URL. Ad networks count as `not_c2` for this purpose, but note it.
- **`unclear`**: the local evidence does not decide it. Use this freely. It is better than a guess.

## What to check first (priority order)

### 1. Parsing artefacts labelled `not_c2` (44 rows)

The model labelled these as artefacts because the strings are garbled or truncated. Check each one by looking at the context in `pipeline_result.json`:

- Is the fragment inside a longer string, such as a decoded blob? If so, the decode may be wrong, and the label should be `unclear`.
- Is it a version-like string (for example `2.6.4.8`)? Keep it `not_c2`.
- Is it a truncated prefix of a longer URL (for example a `Client:` suffix)? Keep it `not_c2`, but note the full string if you can see it.

If you can't tell whether the decode is right, mark it `unclear`.

### 2. Bare IPs labelled `c2` on form alone

The model labelled these `c2` based only on the fact that they look like hardcoded endpoints. Examples include `144.76.188.74`, `200.9.154.125` and `107.155.52.31`. For each one, check:

- Is there any call site in the code that uses the IP? Search the sample's work directory for the IP.
- Is the IP reused across several samples in `pipeline_result.json` or in the other samples' results? Shared infrastructure is stronger evidence than a single appearance.

If there is no call site, change the label to `unclear`. Don't keep `c2` on form alone.

### 3. Download and registration hosts labelled `c2`

These are attacker-controlled hosts in FakeInst and Opfake samples (for example `androids-market.ru`, `waply.ru/contacts.php`, and `*.ru/download.php`). For each one, check that the code or strings show:

- the app requests the URL, and
- the request carries device data, or the response is executed or installed.

A host that only appears as a download link in text, with no code path, is `unclear`.

### 4. The Imlog `ysler.com` endpoints

The draft labels these `c2` as an app backend that receives device data. Check whether the code sends device data to them. Endpoints that only serve content should be `unclear`.

### 5. The unclear rows (89)

Most are ambiguous by design. Go through them only if you have time, and decide them only when the local evidence is clear. Typical cases:

- Public IP-lookup services such as `ipinfo.io`, `ip-api.com` and `api.externalip.net`. Malware uses these, but apps use them legitimately too. Keep them `unclear` unless the code shows the result being sent to a controller.
- Private or unusual IPs with no path, such as `192.168.0.108:8080`. Check for call sites before deciding.
- Offer-wall or account paths such as `app.wapx.cn/action/account/*`. These are usually `unclear` without more context.

## How to record a decision

Edit a copy of the draft, not the original. Save it as `evaluation/c2_gold/labels_human_review.csv`.

For each row you check:

- `label`: `c2`, `not_c2` or `unclear`
- `reviewer`: your name or initials
- `notes`: one line of evidence, quoting the actual string or code context

Rows you don't check keep the draft label, but set `reviewer` to `subagent-draft` so it's clear they are unreviewed.

## Quick reference

| Situation | Label |
|---|---|
| App calls the endpoint with device data or receives commands | `c2` |
| Vendor telemetry, docs, SDK, gist, package name, ad network | `not_c2` |
| Garbled fragment that you cannot verify | `unclear` |
| Bare IP with no call site | `unclear` |
| Public IP-lookup service with no evidence of misuse | `unclear` |

## After the review

Tell the assistant when you're done. The next step is to score the current corroboration rule against your checked labels, which gives a precision and recall figure. Until a person has checked the labels, the figure should not be quoted as accuracy.
