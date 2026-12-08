# DroidForensix — Architecture

## System overview

```
                         ┌────────────────────────────────────────────────────┐
                         │            OFFLINE RESEARCH PIPELINE              │
                         │  analysis/step1..step18 -> pipeline_result.json  │
                         └──────────────────────────┬────────────────────────┘
                                                    │ load_result / transformers
┌───────────┐  HTTP+WS   ┌──────────────────────────▼────────────────────────┐
│  React    │◄──────────►│          FASTAPI BACKEND (backend/main.py)        │
│ dashboard │            │  upload · analyze · dissection · family · threat  │
└───────────┘            └──────────────────────────────────────────────────┘
```

Every APK ultimately flows through the same core: **AndroGuard extracts structure →
the 18-step pipeline accumulates evidence → a structured report is produced**.
The backend and dashboard are *viewers* over that report; they add no detection logic
of their own beyond attribution/threat aggregation.

---

## Layers

| Layer | Location | Responsibility |
|-------|----------|----------------|
| Analysis engine | `analysis/` | 18-step offline pipeline, ML classifiers, family knowledge mining, campaign clustering |
| Backend service | `backend/` | FastAPI app: uploads, orchestration, attribution, dissection, threat intel, PDF/STIX/YARA export |
| Dashboard | `frontend/` | React/Vite UI over the REST + WebSocket API |
| Research tools | `scripts/`, repo root | Packer reversing (unpack/dissect/emulate/ijiami oracle), dataset + ground-truth tooling, `stage3_replay.py` |
| Data & models | `data/`, `*.pkl` | GeoIP, packer markers, allowlists, trained classifiers |
| Tests | `tests/` | 533 pytest cases + frontend Vitest suite |

---

## Analysis engine (`analysis/`)

`analysis/pipeline.py` exposes the orchestrator:

```python
def run_pipeline(apk_path: str, work_dir: Optional[str] = None, ...)
```

- Default `work_dir` = `analysis/work` (`SETTINGS.WORK_DIR`, `backend/config.py:45`).
- Produces `[work_dir]/<sha256>/pipeline_result.json` — the single artifact the backend reads.
- Each step is a separate module with a timeout (default 300 s) and validates its predecessor's output
  (`_validate_step_input`). Run individually: `python analysis/step1_apk_extraction.py <apk> [work_dir]`, then `step2` … `step18`.

Pipeline steps:

| # | Module | Output / purpose |
|---|--------|------------------|
| 0 | `step0_master_key.py` | Master-key derivation for RTO/master-key protected APKs |
| 1 | `step1_apk_extraction.py` | AndroGuard: manifest, permissions, components, DEX metadata |
| 2 | `step2_string_enumeration.py` | Dalvik bytecode string extraction (smali fallback) |
| 3 | `step3_encoding_detection.py` | Detect base64 / hex / XOR / cipher encodings |
| 4 | `step4_decoding.py` | Decode obfuscated strings |
| 5 | `step5_c2_extraction.py`, `step5_allowlists.py` | C2 indicator extraction (domains, IPs, URLs, APIs) + allowlist filtering |
| 6 | `step6_correlation.py` | Build threat chains across indicators |
| 7 | `step7_llm_assessment.py` | LLM verdict + method/chain explanations (Ollama/NIM/OpenRouter) |
| 8 | `step8_obfuscation_analysis.py` | Packing, reflection, custom encryption signals |
| 9 | `step9_post_process.py` | Dedupe, confidence scoring, report assembly |
| 10–16 | `step10_binary_packing.py` … `step16_certificate_analysis.py` | Binary packing detection, string clustering, reflective tracing, native ELF analysis, network protocols, reflective-permission correlation, cert analysis |
| 17 | `step17_family_clustering.py` | Cross-sample family clustering |
| 18 | `step18_threat_synthesis.py` | Final threat-intel synthesis report |

`step19_container_repair.py`, `step20_payload_kdf_crack.py`, and `step21_string_deobfuscation.py` share the naming scheme but `run_pipeline` does not call them. They are standalone recovery tools (e.g. `python -m analysis.step19_container_repair <apk> [out.apk]`).

Step timeouts run the step in a worker thread and stop waiting after the limit. Python cannot kill that thread, so a timed-out step keeps running in the background until it returns.

Supporting ML / mining modules:
- `ml_classifier.py` — train/predict model (`--train`, `--predict <sha>`); uses `family_ml.pkl` + `family_ml_vectorizer.pkl`.
- `classify_fast.py` — `classify_malware_fast(apk_path, pipeline_timeout)` fast mal/ben entrypoint.
- `mine_family_knowledge.py`, `mine_discriminators.py` — mine the family knowledge base from corrected ground truth.
- `campaign_clustering.py`, `gap_signature_mining.py`, `hardcoded_secrets.py`, `labels.py`, `manifest_analysis.py`, `cert_profiles.py`, `ip_validation.py` — deeper research analyses used by the evaluation suite.

---

## Backend service (`backend/`)

`main.py` (~160 lines) builds the app: CORS, the `/` health check, the `/ws` WebSocket, and the
lifespan hook that auto-starts Ollama through `LLMVerifier` (`droidforensix_llm.py`). The ~45 REST
routes live in `backend/routers/`.

| Module | Responsibility |
|--------|----------------|
| `main.py` | FastAPI app, CORS, `/ws`, lifespan (Ollama start/stop), router registration |
| `routers/jobs.py` | Upload, analyze, status, synchronous `/api/analysis/*`, client error log. Holds the in-memory job registry |
| `routers/samples.py` | Sample list/detail, graph, clusters, timeline, custody, family, obfuscation, attribution, threat summary, community intel |
| `routers/dissection.py` | Lazy dissection tabs, class code, code analysis, string references, explain-method |
| `routers/intel.py` | Threat intel and CSV/STIX/YARA/Suricata exports |
| `routers/reports.py` | PDF report, explain-chain, deobfuscate |
| `routers/analyst.py`, `analyst_store.py` | Analyst status/tags/notes in `analysis/work/analyst_state.sqlite3` |
| `realtime.py` | WebSocket `ConnectionManager` and the thread-safe event emitter the pipeline calls |
| `api_contract.py` | Frozen OpenAPI snapshot (`docs/api/openapi.json`). `tests/test_api_contract.py` fails on any route change; regenerate with `python -m backend.api_contract --write` |
| `core/apk_processor.py` | Full-analysis orchestrator for one APK (wraps `analysis.pipeline.run_pipeline`) |
| `core/androguard_analyzer.py` | AndroGuard-native extraction (manifest, permissions, DEX, strings); `--no-deep` mode |
| `config.py` | Pydantic `Settings`: env file, tool paths, work/reports/uploads dirs, CORS, timeouts |
| `transformers.py` | `load_result(load_all_results, transform_graph/clusters/timeline/samples_list)` — pipeline_result.json → view models |
| `dissection.py` | `APKDissector`, `SampleAPKCache` — cached, lazy tab dissection |
| `family_id.py` | 3-layer family attribution: `signature_v3` (hand-written) → knowledge-base matcher → LLM with candidate guidance |
| `threat_intel.py` | Threat-feed aggregation (VT/OTX/Shodan/Censys), used by `routers/intel.py` |
| `community_intel.py` | Cached community/C2 intel enrichment |
| `censys_enrichment.py`, `circl_client.py` | Censys Platform + CIRCL feed clients |
| `elf_analyzer.py` | Native ELF library analysis |
| `code_analysis.py` | Method-level code analysis / explanations |
| `obfuscation_view.py` | Obfuscation summary view + `deobfuscate_text` |
| `events.py` | WebSocket event types |
| `validators.py` | `validate_sample_id` (rejects path traversal before any `WORK_DIR / sample_id` join) |
| `pdf_report.py` | PDF report generation |

Request → response flow for the dashboard:

1. `POST /api/upload` (multipart `file`) → `upload_id`, `sha256` (the future `sample_id`).
2. `POST /api/analyze/{upload_id}` → runs `run_pipeline` in a worker thread; progress is pushed over `/ws`.
3. Dashboard polls `GET /api/sample/{sample_id}/...`; each `transform_*` in `transformers.py`
   shapes `pipeline_result.json` + dissection caches into the view payloads.

---

## Dashboard (`frontend/`)

React/Vite, a viewer over the REST routes and `/ws`. It has two modes behind one toggle. **Simple** (the default for a first visit) is for non-technical users: upload an app file, then read a Risk level, a one-sentence summary, a confidence level, a caveat and a next-step line. **Advanced** is the analyst view with every tab. The mode is saved in the browser (`droidforensix:ui-mode`).

```
pipeline_result.json            (written by analysis/, read-only here)
  -> GET /api/sample/{id}/threat-summary     ~1 KB; severity, scored, assessment_method,
                                             assessment_confidence, needs_manual_review,
                                             c2/payload/chain counts (family comes from GET /family)
  -> frontend/src/
       state/uiMode.js, UiModeProvider.jsx   mode context + saved choice (works if storage throws)
       utils/simpleMode.js                   pure logic: risk level, confidence, family, copy
       hooks/useSimpleSummary.js             threat-summary -> view model, fetched once done
       components/ModeToggle.jsx             Simple/Advanced switch, shown on every screen
       components/simple/                    SimpleFlow (error | progress | result), SimpleResult,
                                             SimpleProgress
       App.jsx                               Simple: SimpleFlow for a selected sample;
                                             Advanced: the tab tree, unchanged
```

Rules that keep Simple mode honest:

- **Risk level comes from `severity` only** (low, medium, high or critical map to "No threats found", Suspicious, Dangerous, Dangerous; the internal key is `safe`, but the label never says Safe because static analysis cannot clear an app). `threat_level` is a different score-banded scale and is not used.
- **`scored` gates the result.** The API reports `severity: "low"` for a sample that was never scored, which would read as Safe. `scored` is true only when the assessment has a `method`; otherwise Simple shows "Couldn't be checked".
- **Confidence** starts from `assessment_confidence` banded High at 0.8 or more, Medium at 0.5 or more, else Low. That figure is the model's own and uncalibrated (it read High on 84 of 114 real results), so **High also needs a strong family match** (`ground_truth`, `known_bad_cert` or `signature_v3` at 0.8 or more, never `knowledge_base`, which is in-sample) **on a Suspicious or Dangerous result**; otherwise it is capped at Medium. Also: a `heuristic_*` method caps at Medium, `needs_manual_review` caps at Low, and a strong family match on a **Safe** result reads Low, because the signature and the verdict conflict. On the 114 local results this gives 21 High, 92 Medium, 1 Low.
- **Counts** of 100 or more show as "more than 100" because the pipeline caps some lists (real results show exactly 500).
- **The Known malware type comes from `GET /api/sample/{id}/family`**, the source the Advanced header uses. `threat-summary` returns the family stored in the result file, which was stale on 13 of 114 local samples (for example "unknown" where `/family` says Jiagu). A failed `/family` request reads as "Not identified".
- The Known malware type and the suspicious-server count are shown only for Suspicious and Dangerous results. On a Safe result they read as a contradiction: attribution can match a packer family on a benign app, and static server flags appear on 16 of the 39 local Safe results.
- Server counts are static flags, not confirmed command-and-control, so the sentence says "possible suspicious server addresses", not "contacts".
- Simple mode reads the small summary route, not the full result, which averages 2.2 MB and reaches 26 MB.

Design record: `docs/wayfinder/` and `GLOSSARY.md`.

---

## Family attribution (the 64.2% headline result)

Three independent layers vote (see `backend/family_id.py`):

1. **signature_v3** — hand-written family signatures; fires at ~93% precision.
2. **Knowledge-base matcher** — discriminators mined from corrected ground truth
   (`analysis/family_knowledge_base.json`, 38 families) with anchored-token FP control.
3. **LLM with candidate guidance** — multiple-choice verdict over actually-matched signals.

Ground truth lives at `ground_truth_all_corrected.csv` (359 malware + 100 benign, externally
re-verified on VirusTotal/MalwareBazaar). See `README.md` → Evaluation for the honest numbers.

---

## Machine-learning artifacts

| File | Role |
|------|------|
| `analysis/family_ml.pkl` + `analysis/family_ml_vectorizer.pkl` | Trained family classifier + vectorizer |
| `evaluation/family_classifier_clean.pkl` | Cleanly-retrained family model used in validation |
| `evaluation/classifier_data/malben_rf.pkl` | RandomForest mal/ben model (`ml_classifier.py`) |
| `analysis/family_knowledge_base.json`, `discriminators_36.json` | Mined per-family discriminators |

Model files for the mal/ben classifier: `analysis/classify_fast.py` and `analysis/ml_classifier.py`.

---

## Data files (`data/`)

| File | Purpose |
|------|---------|
| `GeoLite2-City.mmdb` | Offline MaxMind geolocation for C2 IPs |
| `packer_markers.json` | Packer-detection marker signatures |
| `known_bad_certificates.json` | Signing-cert blacklist |
| `engine_allowlist.json`, `engine_apps_manifest.csv` | Indicator allowlists (Firebase/Google/CDN etc. FP control) |
| `drebin_sha256_family.csv` | Drebin dataset ground-truth mapping |

---

## Packer handling

DroidForensix reconstructs protected payloads statically — no emulator required:

- **Detection:** entropy + DEX-structure heuristics (`analysis/step10_binary_packing.py`) plus
  brand-marker matching against `data/packer_markers.json` (emits `packer_brands`).
- **Dispatch / recovery:** `scripts/unpack.py` is the packer-agnostic dispatcher with typed
  error codes; `scripts/dissect.py` and `scripts/emulate.py` provide per-artifact reversal.
- **Ijiami:** native-library embedding probed via `scripts/ijiami_oracle.py`.
- **RTO / BeatBanker (thesis case study):** `stage3_replay.py` faithfully ports the Stage-3
  smali bytecode (CZRR/seed pool → LMK/NkWa rotate-multiply digest) to regenerate the
  installer strings from `cjk_pool.txt`. Acceptance: `tests/test_stage3_replay.py`
  (174 exact matches + 6 documented ground-truth artifacts).

Deep-dive write-ups: `thesis/06_unpacking_case_study.md` and `rto_analysis/`.

---

## Directory layout

```
DroidForensix/
├── backend/            FastAPI service (main.py, core/, family_id, dissection, threat_intel, …)
├── frontend/           React/Vite dashboard
├── analysis/           Offline 18-step pipeline + ML + knowledge mining
├── scripts/            Research + tooling (unpack/dissect/emulate, GT/dataset builders)
├── tests/              pytest suite (+ tests/fixtures)
├── evaluation/         Validation harness, retrained models, metrics
├── data/               GeoLite2, packer markers, allowlists, cert feeds
├── docs/               This doc, USAGE.md, dashboard guide, codebase reference
├── tools/              Bundled external binaries (apktool, DIE, jadx.zip, ghidra, node) — gitignored
├── jadx/               Extracted JADX (gitignored; unzip from tools/jadx.zip)
├── rto_analysis/       RTO unpacking case-study artifacts (gitignored)
├── samples/, APK/, data/…   Datasets (gitignored)
├── stage3_replay.py    RTO stage-3 bytecode replay
├── ioc_scanner.py      IOC scanning utility
├── droidforensix/      CLI package (python -m droidforensix <analyze|classify|serve|unpack>)
└── pyproject.toml      Packaging manifest + [project.scripts] entry point
```

Generated analysis artifacts (`analysis/work/`, `uploads/`, `evaluation_results/`, smali/JADX
outputs) are gitignored — they are regenerable from committed code.