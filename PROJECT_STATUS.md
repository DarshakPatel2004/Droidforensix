# DroidForensix: project status

Read this first if you are an agent starting work here. It says where the project stands, what is open, and what must not be claimed. It is a snapshot. Verify anything that matters against git and the files it names. Last updated: 2026-12-06.

**Update rule (mandatory):** every change to the repo, its branches, its data, its numbers, or its open items must be recorded here in the same session, as a new entry in the Change log at the bottom. Each entry must let someone revert the change: the commit or branch before, the commit or branch after, and the exact revert step. If you change this file's contents, add a log entry too.

## What the project is

An offline Android APK forensics pipeline. `analysis/` runs 18 steps per APK and writes `pipeline_result.json`. `backend/` (FastAPI) and `frontend/` (React/Vite) only read that output. Family attribution lives in `backend/family_id.py`. Standing rules are in `CLAUDE.md` (commands, architecture) and `AGENTS.md` (coding standards). Follow both.

## Repo state

- **Branch:** `main`, checked out. Its working tree has one untracked folder, `evaluation/gt_relabel/`. It is not ignored and not committed.
- **Feature branch:** `feat/konfety-circl-enrichment-recovered` holds the konfety-circl enrichment WIP (commit `fa96a48`). It has not been merged. Its status against `main` has not been checked.
- **Branch sprawl:** about 30 local branches exist, including several `fix/*`, `feat/*` and `chore/*` branches. Their merge status has not been audited. Do not assume a branch is abandoned or merged without checking.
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

1. **Dev relabel proposal (`evaluation/gt_relabel/`), not applied.** `dev_relabel_impact.txt` shows the proposed dev relabels would move precision from 0.837 to 0.608 (scoreable 119 to 188). Only 1 of 69 relabelled rows is already named correctly by the current matcher. Do not apply these relabels without a decision. The folder is untracked. The build script says to gitignore it or review it before committing.
2. **C2 gold set (`evaluation/c2_gold/`), human review not done.** The 71-row review queue holds model proposals only, not human-confirmed labels. Labels are provisional. Do not quote C2 accuracy from this set. Details: `evaluation/c2_gold/STATUS.md`.
3. **Packed samples blocked or deferred** (details in `issues.md`):
   - Ijiami (Calculator x3): VMProtect-style native code. The emulator oracle stalls with `UC_ERR_EXCEPTION`. Needs Ghidra devirtualisation or a different approach.
   - Native-keyed (M PARIWAHAN, PNB ONE ACTIVATION): the JNI shim faults on `GetStaticObjectField` (`WRITE_UNMAPPED` at `0xd030910`). Needs heap-backed jclass structs.
   - ZipCrypto containers (MediaPlayer2, Tubi-inin, Google Video): offline password cracking failed. Likely needs a complainant-supplied password.
4. **Konfety-circl enrichment:** WIP on its own branch, not merged. Its state needs review before anyone builds on it.

## Do not

- Do not write `ground_truth_all.csv` or `ground_truth_all_corrected.csv` from a script without a review step.
- Do not quote the 97.3% or 64.2% figures without their caveats.
- Do not read holdout rows when working on dev-split tooling.
- Do not copy values from `.env` or `setenv.sh` into code, commits or tests.
- Do not refactor root-level research scripts or `evaluation/` as part of product work.

## Where to look

- Commands and architecture: `CLAUDE.md`
- Coding standards: `AGENTS.md`
- Evaluation method: `evaluation/METHODOLOGY.md`, `evaluation/HOLDOUT_SPLIT.md`
- Family attribution findings: `evaluation/FAMILY_ATTRIBUTION_FINDINGS.md`
- Packed-sample blockers: `issues.md`
- Raw review data: `evaluation_results/`

## Keeping this file current

Update the "Last updated" date and the sections above whenever the repo state, a number, or an open item changes. Keep it short. Link to detail files rather than copying them. Then add a Change log entry.

## Change log

Newest first. Each entry records the state before and after, so any change can be backtracked.

### 2026-12-06: Merged PR #27 (review issues 1 to 4)

- Before: `main` at `06b7a4b`. PR #27 open from `feat/review-issues-1-4` (head `414b67e`). CI: `test-backend` and `test-frontend` passed, GitGuardian and Vercel passed, CodeSnif skipped.
- After: `main` at `56a02f1` (merge commit "Merge pull request #27"). Branch `feat/review-issues-1-4` kept on origin.
- Revert: `git revert -m 1 56a02f1` on `main` (undoes the merge; the branch commits stay), then push after review.
- Not checked: the Checks loading view during a live upload, and spacing on every box in the app.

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

### 2026-12-06: Merged PR #26 into main

- Before: `main` at `ae1bb86`. PR #26 open, checks passing (test-backend, test-frontend, GitGuardian, Vercel).
- After: `main` at `e866600` (merge commit "Merge pull request #26"). Branch `docs/project-status` kept on origin. `PROJECT_STATUS.md` and the `CLAUDE.md` "Read first" section are now on `main`.
- Revert: `git revert -m 1 e866600` on `main` (undoes the merge; the branch commits stay), then push after review.

### 2026-12-06: Added GitHub CLI folder to the user PATH

- Before: `C:\Program Files\GitHub CLI` not on the user PATH; `gh` only ran by full path.
- After: folder appended to the user-scope PATH (Windows environment variable, not in the repo). Takes effect in newly started terminals. Verified in the registry value only; not yet confirmed in a fresh terminal.
- Revert: remove the `C:\Program Files\GitHub CLI` entry from the user PATH, e.g. via System Properties > Environment Variables, or in PowerShell: `[Environment]::SetEnvironmentVariable('Path', (([Environment]::GetEnvironmentVariable('Path','User') -split ';' | Where-Object { $_ -ne 'C:\Program Files\GitHub CLI' }) -join ';'), 'User')`.

### 2026-12-06: Pushed branch and opened PR #26

- Before: `docs/project-status` local only, at `41c9762`.
- After: pushed to `origin/docs/project-status`. PR #26 open against `main`: https://github.com/DarshakPatel2004/Droidforensix/pull/26. Not merged.
- Revert: close PR #26 without merging, then `git push origin --delete docs/project-status`. To undo locally, `git checkout main && git branch -D docs/project-status`.
- Note: `gh` is at `C:\Program Files\GitHub CLI\gh.exe`. Its folder was added to the user PATH afterwards (see the entry above).

### 2026-12-06: Committed status file and read-first pointer

- Before: `main` at `ae1bb86`. `PROJECT_STATUS.md` and the `CLAUDE.md` edit uncommitted.
- After: branch `docs/project-status` at `d06ba22` (commit "docs: add PROJECT_STATUS.md as the first-read status and change log"). Not pushed. Repo-local git identity set to the user's GitHub noreply address.
- Revert: `git checkout main && git branch -D docs/project-status` to drop the branch. To keep the branch but undo the commit, `git reset --hard ae1bb86` while on that branch.

Entry format:

- **YYYY-MM-DD: short description**
  - Before: branch and commit (e.g. `main` at `ae1bb86`), plus any uncommitted or untracked state.
  - After: branch and commit, or what is uncommitted.
  - Revert: the exact command or step that undoes it (e.g. `git checkout <before-branch>`, `git revert <sha>`, `git restore <file>`).

### 2026-12-06: Status file created

- Before: branch `feat/konfety-circl-enrichment-recovered` at `fa96a48`, with `evaluation/gt_relabel/` untracked.
- After: branch `main` at `ae1bb86`, with `evaluation/gt_relabel/` still untracked. `PROJECT_STATUS.md` created at the repo root, uncommitted.
- Revert: delete `PROJECT_STATUS.md`. To return to the feature branch, run `git checkout feat/konfety-circl-enrichment-recovered`.

### 2026-12-06: Update rule and change log added

- Before: `PROJECT_STATUS.md` had no update rule or change log.
- After: update rule, change log, and "read first" note added. `CLAUDE.md` now points agents here (see the "Read first" section in `CLAUDE.md`), uncommitted.
- Revert: remove the added sections from `PROJECT_STATUS.md`, and remove the "Read first" section from `CLAUDE.md` (`git restore CLAUDE.md` if it is clean, otherwise delete that section by hand).
