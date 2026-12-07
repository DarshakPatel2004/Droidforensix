# DroidForensix status log: archive

Older change-log entries moved out of `PROJECT_STATUS.md` on 2026-12-07 to keep that file short. Entries keep their original before/after/revert text. Newest first.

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

### 2026-12-06: Status file created

- Before: branch `feat/konfety-circl-enrichment-recovered` at `fa96a48`, with `evaluation/gt_relabel/` untracked.
- After: branch `main` at `ae1bb86`, with `evaluation/gt_relabel/` still untracked. `PROJECT_STATUS.md` created at the repo root, uncommitted.
- Revert: delete `PROJECT_STATUS.md`. To return to the feature branch, run `git checkout feat/konfety-circl-enrichment-recovered`.

### 2026-12-06: Update rule and change log added

- Before: `PROJECT_STATUS.md` had no update rule or change log.
- After: update rule, change log, and "read first" note added. `CLAUDE.md` now points agents here (see the "Read first" section in `CLAUDE.md`), uncommitted.
- Revert: remove the added sections from `PROJECT_STATUS.md`, and remove the "Read first" section from `CLAUDE.md` (`git restore CLAUDE.md` if it is clean, otherwise delete that section by hand).
