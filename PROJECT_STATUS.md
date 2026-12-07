# DroidForensix: project status

Read this first if you are an agent starting work here. It says where the project stands, what is open, and what must not be claimed. It is a snapshot. Verify anything that matters against git and the files it names. Last updated: 2026-12-07.

**Update rule (mandatory):** every change to the repo, its branches, its data, its numbers, or its open items must be recorded here in the same session, as a new entry in the Change log at the bottom. Each entry must let someone revert the change: the commit or branch before, the commit or branch after, and the exact revert step. If you change this file's contents, add a log entry too.

## What the project is

An offline Android APK forensics pipeline. `analysis/` runs 18 steps per APK and writes `pipeline_result.json`. `backend/` (FastAPI) and `frontend/` (React/Vite) only read that output. Family attribution lives in `backend/family_id.py`. Standing rules are in `CLAUDE.md` (commands, architecture) and `AGENTS.md` (coding standards). Follow both.

## Repo state

- **Branch:** `main` at `d3d420a` (PR #30 merged; PR #28 and PR #29 were merged before it), tracking `origin/main`. `evaluation/gt_relabel/` is gitignored and stays local.
- **Feature branch:** `feat/konfety-circl-enrichment-recovered` holds the konfety-circl enrichment WIP (commit `fa96a48`). It has not been merged. Its status against `main` has not been checked.
- **Branch sprawl:** after the 2026-12-07 cleanup, 9 local branches remain. 7 of them are not merged into `main` and are listed in Open work item 5. Check `git branch --merged main` before assuming any branch is merged or abandoned.
- **Python:** the project targets Python 3.15. Local interpreter: `.venv/Scripts/python.exe`. CI runs pytest, ruff and `npm run build`.

## Honest numbers (quote these, not headline counts)

From the README's "Honest numbers" section:

| Measure | Result | Caveat |
|---|---|---|
| Malware vs. benign, 300-APK holdout | 97.3% (292/300) | Static only. The split is confounded. Not evidence of general accuracy. |
| Family identification, exact match | 64.2% (226/352) | In-sample. 198 of 352 come from a knowledge base mined from the same ground truth. Leak-free dev baseline 35.5%. Unseen LAMDA families 0/51. |
| Confirmed genuine C2 | Not measured | The old "2.4%" figure was wrong. Those were heuristic flags, not confirmed C2. |

Ground truth: `ground_truth_all_corrected.csv`.

## Open work

1. **Dev relabel proposal (`evaluation/gt_relabel/`), not applied.** `dev_relabel_impact.txt` shows the proposed dev relabels would move precision from 0.837 to 0.608 (scoreable 119 to 188). Only 1 of 69 relabelled rows is already named correctly by the current matcher. Do not apply these relabels without a decision. The folder is untracked and now gitignored (2026-12-07), so it stays local. Review it before any commit.
2. **C2 gold set (`evaluation/c2_gold/`), human review not done.** The 71-row review queue holds model proposals only, not human-confirmed labels. Labels are provisional. Do not quote C2 accuracy from this set. Details: `evaluation/c2_gold/STATUS.md`.
3. **Packed samples blocked or deferred** (details in `issues.md`):
   - Ijiami (Calculator x3): VMProtect-style native code. The emulator oracle stalls with `UC_ERR_EXCEPTION`. Needs Ghidra devirtualisation or a different approach.
   - Native-keyed (M PARIWAHAN, PNB ONE ACTIVATION): the JNI shim faults on `GetStaticObjectField` (`WRITE_UNMAPPED` at `0xd030910`). Needs heap-backed jclass structs.
   - ZipCrypto containers (MediaPlayer2, Tubi-inin, Google Video): offline password cracking failed. Likely needs a complainant-supplied password.
4. **Konfety-circl enrichment:** the branch `feat/konfety-circl-enrichment-recovered` (commit `fa96a48`) was already merged into `main`, and it was deleted on 2026-12-07 with other merged branches. Its code is on `main`, but its state still needs review before anyone builds on it.
5. **Repo cleanup, still open (needs the owner's decision):**
   - Unmerged local branches, kept on purpose: `backup/dup-malben-fix`, `chore/deps-lock-and-httpx`, `docs/log-pr-27-merge`, `feature/malpedia-malwarebazaar-crosscheck`, `feature/malwarebazaar-crosscheck`, `fix/vercel-results`, `live`. Keep or delete each one.
   - Root ground-truth CSVs (`ground_truth_check_all.csv`, `ground_truth_check_summary.csv`, `ground_truth_v1.5.csv`, `ground_truth_all_corrected_100legit.csv`) are referenced by code and docs. Moving them breaks those paths. Update the references first.
   - `evidence_2026-08-30/` is tracked in git. Moving it is a history-visible change, so it needs a decision.
   - Move root research scripts into `research/` (CLAUDE.md says they are off the product path). Separate PR, because imports may break.

## Do not

- Do not write `ground_truth_all.csv` or `ground_truth_all_corrected.csv` from a script without a review step.
- Do not quote the 97.3% or 64.2% figures without their caveats.
- Do not read holdout rows when working on dev-split tooling.
- Do not copy values from `.env` or `setenv.sh` into code, commits or tests.
- Do not refactor root-level research scripts or `evaluation/` as part of product work.

## Where to look

- Commands and architecture: `CLAUDE.md`
- Coding standards: `AGENTS.md`
- Checks before push: `scripts/check.ps1` (same steps as CI). Dev servers: `scripts/start_dev.ps1` (logs in `logs/`).
- Older change-log entries: `docs/status-log-archive.md`
- Evaluation method: `evaluation/METHODOLOGY.md`, `evaluation/HOLDOUT_SPLIT.md`
- Family attribution findings: `evaluation/FAMILY_ATTRIBUTION_FINDINGS.md`
- Packed-sample blockers: `issues.md`
- Raw review data: `evaluation_results/`

## Keeping this file current

Update the "Last updated" date and the sections above whenever the repo state, a number, or an open item changes. Keep it short. Link to detail files rather than copying them. Then add a Change log entry.

## Change log

Newest first. Each entry records the state before and after, so any change can be backtracked.

### 2026-12-07: PR #30 merged into main (frontend review fixes)

- Before: `main` at `9bd9a11`. PR #30 open from `fix/frontend-review` at `6751877`, all checks passing (test-backend, test-frontend, GitGuardian, Vercel).
- After: `main` at `d3d420a` (merge commit "Merge pull request #30"). PR #30 closed as merged. Branch `fix/frontend-review` kept on origin.
- Revert: `git revert -m 1 d3d420a` on `main`, then push after review.

### 2026-12-07: Frontend review fixes (detail; the work is merged, see the entry above)

- Before: `main` at `9bd9a11`. Frontend: 178 tests passing, lint clean, build ok. `ThreatIntelView` chunk 170 kB, main index 281.6 kB. Backend URL hardcoded in six files. Several errors swallowed silently. Upload progress was random. Map code loaded on every ThreatIntel visit.
- After (uncommitted, on `fix/frontend-review`), by item from the frontend review:
  1. One backend URL: `API_URL` and `WS_URL` exported from `src/api/client.js` (from `VITE_API_URL`). Callers import them. `apiUrl` props kept.
  2. Errors shown, not swallowed: sample-list load toasts; chain explanation shows an error and retries on next expand; ThreatIntel shows the error with Retry; Permissions shows the reason; SmartDissection shows a notice when obfuscation data fails.
  3. "View source" no longer sits inside a `role="button"` row; the class name is the keyboard target.
  4. Investigation and Analysis tabs: arrow-key navigation (`src/components/ui/tabKeys.js`), `aria-controls`, `tabpanel`, roving tabindex.
  5. Caches cleared on `analysis_complete`; SampleHeader attribution goes through the cache.
  6. `DissectionSummaryTab` moved to `src/components/DissectionSummaryTab.jsx`. Investigation no longer loads the Analysis view module.
  7. Leaflet map moved to `src/components/ThreatMap.jsx`, lazy-loaded when geo-IPs exist. ThreatIntel chunk is now 16.6 kB; the map chunk is 154 kB, loaded on demand.
  8. Cancellation: Permissions ignores stale responses; chain explanation aborts on unmount only.
  9. Contrast: error button `#0b6bb3` (5.6:1, was 3.2:1); `--text-dim` `#7d8ea3` (5.5:1, was 3.2:1). Ratios calculated, not checked in a browser.
  10. `LoadingSpinner` has `role="status"` and a label.
  11. Socket logic moved to `src/hooks/useAnalysisSocket.js` (dead `wsRef` removed). Not done: `useUploadRetry` extraction; the file-wide `set-state-in-effect` disable in App.jsx stays (3 real hits without it).
  12. Upload progress is real: `uploadWithProgress` in `client.js` (XHR, returns a `Response`). Reset timer cleared on unmount. Backend URL text in UploadPanel uses `API_URL`.
  13. Toast context value memoized; unused `decodeError` state removed from AnalysisView.
  14. `dev_err.txt` and `dev_out.txt` untracked and gitignored; `@testing-library/user-event` removed (no importers). `setupFiles: []` left as is.
  15. New tests: `riskLevel`, `dissectionClasses` pagination, `tabKeys`, `useAnalysisSocket`, `uploadWithProgress`. SampleShell test mock updated for `apiFetchCached`. Not added: axe accessibility test, `Icon`, `ThreatSynthesisPanel`.
- Checked: `npm run lint` 0 problems; `npx vitest run` 36 files, 200 tests pass; `npm run build` ok. Not checked in a browser: visual contrast, the upload progress bar, the map.
- Revert: `git checkout main` then `git branch -D fix/frontend-review` (drops all of the above, uncommitted). Dev log untracking is staged: `git restore --staged frontend/dev_err.txt frontend/dev_out.txt`.

### 2026-12-07: PR #28 merged into main (repo hygiene)

- Before: `main` at `56a02f1` (PR #27). PR #28 open from `chore/repo-hygiene` at `fa661d9`, all checks passing (test-backend, test-frontend, GitGuardian, Vercel).
- After: `main` at `34c7791` (merge commit "Merge pull request #28"). PR #28 closed as merged. Branch `chore/repo-hygiene` kept on origin.
- Revert: `git revert -m 1 34c7791` on `main`, then push after review.

### 2026-12-07: Repo hygiene: model check, check and start scripts, ignore rules, branch cleanup, log archive

- Before: `main` at `56a02f1`, untracked `evaluation/gt_relabel/`. `main` had no upstream. 29 local branches, 27 remote-tracking. A stale worktree entry `D:/DroidForensix-deps` (branch `chore/deps-lock-and-httpx`, dir missing). Startup did not check that `OLLAMA_MODEL` was installed. No local pre-push script. Dev servers were started by hand. This file held 11 change-log entries.
- Branches (done in the same session, outside the commit): deleted 20 local branches that git reports as merged into `main` (`git branch -d`, so unmerged work was never removed). Their last SHAs are listed here so each can be restored: `C2-rework` and `report-rework` (`be59fdd`), `chore/codeowners-live` (`535bfbb`), `chore/remove-dead-frontend` (`cf6a0e3`), `chore/untrack-family-models` (`7948661`), `docs/project-status` (`7c7ca46`), `docs/readme-refresh` (`8800750`), `feat/family-shape-gate` (`84e4dde`), `feat/frontend-spec-shell` (`873a897`), `feat/konfety-circl-enrichment-recovered` (`fa96a48`), `feat/malben-eval-harness` (`c0a43cd`), `feat/review-issues-1-4` (`414b67e`), `fix/audit-followups` (`86e2522`), `fix/c2-tiers-host-parse` (`6f937ae`), `fix/eval-guard-model-untrack` (`f70fa4a`), `fix/frontend-sample-isolation` (`22d8da0`), `fix/konfety-circl-enrichment` (`6a5bad2`), `fix/results-page-final` (`1846ca8`), `fix/sanity-verdict-overrides` (`d55878a`), `fix/vercel-deploy` (`e9f01d0`), `publish/forensics` (`e6c15cd`). Restore one with `git branch <name> <sha>`.
     Worktree: `git worktree prune` removed the stale `D:/DroidForensix-deps` entry. Its directory was already gone.
     `D:\Ollama\` (open item from 2026-12-06) was already absent when checked, so nothing was deleted there.
- After (branch `chore/repo-hygiene`, committed):
  1. `ollama_model_installed()` in `droidforensix_llm.py` reads `/api/tags`. `backend/main.py` calls it at startup and logs an ERROR if the model is missing or Ollama cannot be queried. It does not stop the backend, so non-LLM pages still work. Tests: `tests/test_ollama_model_check.py`.
  2. `scripts/check.ps1` runs the CI steps (ruff on CI paths, pytest not-slow, vitest, build) and stops at the first failure.
  3. `scripts/start_dev.ps1` starts backend and frontend hidden, with output in `logs/*.log` and PIDs in `logs/pids.txt`.
  4. `.gitignore`: root scratch `/_offload/`, `/chat_*.md`, `/session-*.md`, `/PoC_*.zip`. These rules do not untrack anything already in git.
  5. Older change-log entries moved to `docs/status-log-archive.md`.
  6. `main` now tracks `origin/main`.
- Revert: `git branch --unset-upstream main`; `git checkout main`; `git branch -D chore/repo-hygiene` (drops items 1 to 5 if uncommitted); restore this file and `.gitignore` from `main` if they were committed. Delete `docs/status-log-archive.md` and `scripts/check.ps1`, `scripts/start_dev.ps1`, `tests/test_ollama_model_check.py`.
- Not done, needs the owner's OK: the deletions and moves listed in Open work item 5.

### 2026-12-06: Review issues 1 to 4 (frontend only)

- Before: no way to clear search or recent samples. Checks loading view used a radar graphic and gave no per-step progress. `.card` had no padding, so headings and text sat on the borders. Permissions table existed only in git history (last render: `0e0ea8c`, removed in `8fc314d`).
- After:
  1. Clear buttons on the search box and on Recent Samples. Clearing hides samples in this browser only (localStorage key `droidforensix:cleared-samples`); backend analyses are kept. A new upload of a cleared file shows again.
  2. Checks loading view redone: running-step headline, progress bar with sheen, 18-step tracker driven by `step_started` events (new `STEP_STARTED` reducer case), ETA, KPI cards. Radar removed. Respects reduced motion.
  3. `.card` now has padding (`--space-md` / `--space-lg`); the upload panel zeroes it. Not checked on every box in the app.
  4. Permissions view restored from `0e0ea8c` as a tab in Investigation, with a "Why flagged" column and red-tinted dangerous rows. The flag is the protection level, not a malware verdict.
- Revert: `git checkout -- frontend/src` restores the tracked files. Delete `frontend/src/components/tabs/PermissionsTab.jsx` and `frontend/__tests__/PermissionsTab.test.jsx`. `git show 0e0ea8c:frontend/src/components/tabs/PermissionsTab.jsx` gives the restored version.
- Checked: `npx eslint src` clean; `npx vitest run` 31 files, 178 tests pass. Visually checked upload page, Attribution, Investigation > Permissions. Not checked: the live Checks loading view during a real upload, and the spacing on every box.

### 2026-12-06: Stopped backend and frontend

- Before: backend on 8000 (PID 20908 under reloader 13440), frontend on 5173 (PID 24088).
- After: both stopped; ports 8000 and 5173 free. Ollama left running on 11434. No repo files changed.
- Revert: start them again with `.venv/Scripts/python.exe -m backend.main` and `cd frontend && npm run dev`.

### 2026-12-06: Started backend and frontend; logs in scratch_*.log

- Before: ports 8000 and 5173 free. Ollama running on 11434 (qwen2.5:7b-instruct). Old `scratch_backend*.log` and `scratch_frontend*.log` held earlier run output.
- After: backend (`python -m backend.main`) on 127.0.0.1:8000, frontend (`npm run dev`) on localhost:5173. Logs overwritten: `scratch_backend.log`, `scratch_backend_err.log`, `scratch_frontend.log`, `scratch_frontend_err.log`. Startup showed no errors or tracebacks; `/docs`, the frontend root and Ollama all returned 200. No repo files changed.
- Revert: stop both servers (kill the PIDs on ports 8000 and 5173). The old log contents are not recoverable.

### 2026-12-06: qwen2.5:7b-instruct installed in D:\Models; mistral removed

- Before: mistral (4.4 GB) in `D:\Models`. qwen not installed. `OLLAMA_MODELS` user variable was empty, and the earlier `D:\Ollama\models` value was my change.
- After: qwen2.5:7b-instruct (4.7 GB) installed in `D:\Models` and tested (answers "ok"). mistral removed with `ollama rm`. `OLLAMA_MODELS` user variable set to `D:\Models`. Ollama server running.
- Revert: the qwen model can be removed with `ollama rm qwen2.5:7b-instruct`. Mistral can be restored with `ollama pull mistral:7b-instruct-q4_K_M` (re-download; the blobs were deleted). `OLLAMA_MODELS` can be reset to empty to use the default store.
- Leftover: `D:\Ollama\` staging copy (about 4.5 GB, duplicate of qwen weights). Its removal was blocked by a protected-path guard. Delete it manually once the backend is confirmed working.
- Correction: the "stalled" download reported earlier was not stalled. 4,466 MB is the full model in MiB units.

### 2026-12-06: Started and stopped local servers; Ollama model store moved to D:

- Before: no servers running. `.env` sets `OLLAMA_MODEL=qwen2.5:7b-instruct`, not installed. Installed Ollama model: `mistral:7b-instruct-q4_K_M` (C: store). Backend logged 404 "model not found" on every family-ID call.
- After: all servers stopped; ports 8000, 5173, 11434 free. User-scope env var `OLLAMA_MODELS=D:\Ollama\models` set. Partial qwen download (about 4.4 GB) in `D:\Ollama\models\blobs`, incomplete, stalled. Mistral still in the C: store, but not visible now that the server uses D:. `.env` and the repo are unchanged.
- Revert: remove the `OLLAMA_MODELS` user env var (`[Environment]::SetEnvironmentVariable('OLLAMA_MODELS', $null, 'User')`) to go back to the C: store. Delete `D:\Ollama\` to discard the partial download. Mistral was never removed.
- Not done: qwen not installed; mistral not removed; the user's request to remove the old model is still open.

Entry format:

- **YYYY-MM-DD: short description**
  - Before: branch and commit (e.g. `main` at `ae1bb86`), plus any uncommitted or untracked state.
  - After: branch and commit, or what is uncommitted.
  - Revert: the exact command or step that undoes it (e.g. `git checkout <before-branch>`, `git revert <sha>`, `git restore <file>`).
