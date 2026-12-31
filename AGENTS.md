# AGENTS.md

## Project overview

Militantyx is a thesis research prototype ("Исследование и разработка метода обнаружения ранее неизвестной вредоносной активности на основе графа сетевых взаимодействий") for detecting previously unknown malicious activity from network interaction graphs built strictly from packet headers/metadata (no payload decryption).

The end-to-end thesis pipeline is two file-exchanging offline processes (no DB, no API between them):
1. **C++23 extractor (`sources/core/`)**: PCAP → packet decoding (Ethernet ± one 802.1Q tag / Linux SLL / SLL2 → IPv4/TCP/UDP) → bidirectional flows → 60 s windows → directed host interaction graph + 21 (`host-window-v2`, default) or 18 (`v1`) node features → `graphs.json`, `flows.ndjson`, `quality.json`.
2. **Python ML pipeline (`sources/ml/`)**: ground-truth label join & disjoint split (`labels.py`) → Isolation Forest baselines B0–B3 (`baselines.py`) and Graph Autoencoder N0/N1 (`train.py`, `infer.py`) → unified evaluation & scenario breakdown (`evaluate.py`), PCAP perturbation for E5 (`perturb.py`), session-level bootstrap CIs & comparison tables (`experiments.py`).

A third, auxiliary component — **read-only results dashboard (`sources/dashboard/`)**: Go stdlib server (`server/`) exposing a JSON API over result/extract directories plus a React/TypeScript/Vite SPA. It only reads files produced by the pipeline; it is not part of the method (`DESIGN.md` §3.1).

## Source of truth

Read these before changing architecture, schemas, or experiment methodology:
- [docs/DESIGN.md](docs/DESIGN.md) — **primary source of truth** (scope, architecture, experiments E1–E8, plan, settled decisions). If another doc disagrees with `DESIGN.md`, `DESIGN.md` wins.
- [docs/DEVELOPMENT_SPEC.md](docs/DEVELOPMENT_SPEC.md) — exact formulas, 18 feature definitions (`§10.1`), `flow-slice-v1` (`§10.2`), parsing/flow/window rules, and contracts.
- [docs/ACCEPTANCE_SCENARIOS.md](docs/ACCEPTANCE_SCENARIOS.md) — manual trace `T01` (golden test target for `GraphBuilder`/`FeatureExtractor`) and edge-case scenarios `T02–T21`.
- [docs/RESEARCH_PROTOCOL.md](docs/RESEARCH_PROTOCOL.md) — split rules, metrics, and scientific evaluation constraints.
- [docs/DATA_COLLECTION_PLAN.md](docs/DATA_COLLECTION_PLAN.md) — testbed topology, capture visibility checks, and public dataset caveats.
- [docs/NEURAL_MODEL_AND_TRAINING.md](docs/NEURAL_MODEL_AND_TRAINING.md) — GraphAutoencoder design and training contract.
- [docs/TRAINING_GUIDE.md](docs/TRAINING_GUIDE.md) — step-by-step runbook: data sources, testbed sessions, labeling, training, known pitfalls.
- [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and [README.md](README.md) — build and verification workflow.

## Repository structure

- `sources/core/` — C++23 packet capture (`PcapFileSource`, frozen optional `LivePacketSource`), decoder (`PacketDecoder`), bidirectional flow table (`FlowTable`), logger, CLI (`militantyx`), and Catch2/CLI tests.
- `sources/ml/` — Python package `militantyx_ml` (`data`, `model`, `preflight`, `train`, `infer`, `evaluate`, `labels`, `baselines`, `perturb`, `experiments`, `demo`, `synthetic_pcap`, `dashboard_demo`) and pytest suite.
- `sources/dashboard/` — read-only dashboard: Go API server in `server/`, React SPA in `src/`, Vitest + `go test` suites.
- `docs/` — design, rules, scenarios, protocol, and data collection docs.
- `scripts/` — local formatting, linting, build, and test verification scripts (auto-detect `.venv/bin` and Homebrew LLVM).
- `.github/workflows/quality-gate.yml` — CI quality gate (Ubuntu 24.04).

## Current project status

Implemented and verified by automated tests:
- C++ classic PCAP reader (LE/BE, micro/nano; link types Ethernet, Linux SLL, SLL2), Ethernet (± one 802.1Q tag)/IPv4/TCP/UDP decoder (TCP options cut by snaplen are accepted as `payload_truncated`), `FlowTable` (`O(log n)` deadline queue), `WindowAccumulator` + `GraphBuilder` + `host-window-v1`/`v2` features + `FlowWindowSlice` (`flow-slice-v1`) + SHA-256 + CIDR/inventory `TargetMatcher`, `militantyx extract` streaming `graphs.json` (with per-window `status`/`rejected_packets`, `edge_ip_bytes` and v2 `history_complete`), `flows.ndjson`, `flow-window-slices.ndjson`, `quality.json` (`eligible`, `windows_degraded`, `partial_edge_windows`, v2 `windows_history_warmup`), optional `libpcap` live adapter (`53 CTest tests`, including golden `T01` and `T12`).
- Python ML pipeline: JSON v1 strict validator, `preflight`, `labels` (interval join + disjoint split + held-out scenario guard + degraded-window drop + `--feature-subset v1`), `baselines` (Isolation Forest B0–B3), `train` (GraphAutoencoder N0/N1 with `log1p(bytes)` edge weights, mini-batches, `--context-top-k`, `--scaler standard|robust`, `--score-exclude` + E4 `--contamination-experiment` & `--self-clean-drop-fraction` + `--scaler-scope`; checkpoint `artifact_version=3`), `infer`, `evaluate` (unified metrics + `by_scenario`, degraded windows outside main metrics), `perturb` (E5 PCAP jitter/padding), `experiments` (group-level bootstrap CI & comparison table), `dashboard_demo` (synthetic PCAP → real pipeline → dashboard data), plus full C++ → Python E2E integration test.
- `host-window-v2` (default extraction schema; `--feature-schema v1` for the old one; 21 features: v1 + `new_destination_fraction`, `beacon_regularity`, `beacon_period_log1p`; `DEVELOPMENT_SPEC.md` §10.3) with golden tests.
- `label_sources` (testbed journal / CTU-13 / CIC-IDS2017 → `labels.csv`), `run_experiments` (E1/E2 multi-seed, E4, E5 grids → `comparison.json`; DESIGN §4.4 pairs on the common scored cohort with a paired group-bootstrap CI of the delta; optional `exclude_history_warmup` / `labels --exclude-history-warmup`), `bench_extract` (E8), `scripts/prepare-pcap.sh`.
- Label precedence (DESIGN §5.1): overlap with a malicious interval → 1; else unknown → −1; 0 only with full normal coverage.
- Normal-only splits (train/validation/calibration): every target 0, no host labeled 1, window not `degraded`; unknown (−1) context hosts are allowed (DESIGN §9, decision 8).
- Dashboard: Go read-only API + React SPA (runs, PR curve, score histogram, `by_scenario`, host-window drill-down to flows, window graph, capture quality), tested with `go test` and Vitest.

Not yet complete (critical path):
- Real PCAP datasets (testbed + CTU-13 / CIC-IDS2017) and real experiments E1–E8 (the tooling exists; nothing has been run on real traffic).
- Label converters (`label_sources`) and `prepare-pcap.sh` are coded against dataset/tool documentation only; verify on the first real files.

**Never overstate readiness.** Do not claim real traffic detection quality or completed thesis experiments until real PCAP extraction and held-out evaluations have been run.

## Development rules

1. **Preserve scope**: no DB, ClickHouse, auth, live streaming, or API between C++ and Python. Keep them cleanly decoupled via files. The dashboard stays read-only: it never writes data, trains, or recomputes metrics differently from `evaluate.py`; it binds to loopback by default and shows label `-1` as unknown.
2. **Respect scientific correctness**:
   - Never split correlated windows of the same capture/session across `train`/`validation`/`calibration`/`test`.
   - Keep held-out scenarios strictly inside `test` (leave-one-scenario-out).
   - Never treat unknown (`-1`) or uncovered intervals as verified-normal (`0`). Unknown context hosts may sit next to verified-normal targets in normal-only splits, but are never trained on, scored or counted.
   - Never overwrite existing checkpoints, metrics, or experiment artifacts silently.
   - Keep E4 contamination experiments explicit via `--contamination-experiment`; never silently relabel malicious rows as normal in normal-only runs.
3. **Keep code simple and tested**:
   - C++23 with strict bounds checks, explicit errors (no silent eviction), formatted with `.clang-format`, and covered by Catch2 / CLI tests.
   - C++ functions: prefer trailing return types in new and modified code, including `void` (`auto Reset() -> void;`); do not rewrite untouched code just for this (`docs/CONTRIBUTING.md`).
   - Python 3.11+ formatted and linted with `ruff`, covered by `pytest` in `sources/ml/tests/`.
   - Go: `gofmt`, `go vet`, `go test` in `sources/dashboard/server/`, standard library only.
   - TypeScript strict, covered by Vitest in `sources/dashboard/src/`; no chart/UI libraries beyond React.
4. **Documentation stays in sync**: whenever schemas, CLI flags, feature definitions, or pipeline status change, update `docs/DESIGN.md`, `README.md`, and `sources/ml/README.md` (and `sources/dashboard/README.md` for the dashboard) together. If `metrics.json`/`scores.ndjson`/extract formats change, update the Go server and `sources/dashboard/src/types.ts` too.

## Build and validation

```bash
# C++ build & tests
cmake -S . -B .build/checks -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build .build/checks --parallel
ctest --test-dir .build/checks --output-on-failure

# Python ML venv & tests
python3 -m venv .venv
.venv/bin/python -m pip install -e 'sources/ml[dev]'
.venv/bin/python -m pytest sources/ml/tests -q
.venv/bin/ruff check sources/ml && .venv/bin/ruff format --check sources/ml

# Dashboard
(cd sources/dashboard && npm ci && npm run typecheck && npm test && npm run build)
(cd sources/dashboard/server && gofmt -l . && go vet ./... && go test ./...)
scripts/dashboard-demo.sh   # synthetic demo data in demo-data/, demo-results/

# Full local verification gate (uses .venv automatically if present)
scripts/verify.sh
```
