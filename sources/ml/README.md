# Офлайн-модуль ML

Исследовательский офлайн-конвейер на Python/PyTorch/scikit-learn для подготовленных JSON-графов (`host-window-v2` по умолчанию, `host-window-v1`) и срезов потоков (`flow-slice-v1`), экспортируемых из PCAP через C++ `militantyx extract`.
Сквозная связка C++ → Python проверена на синтетических PCAP; качество на реальном трафике пока не измерено.
Общий план и место модуля в конвейере: [DESIGN](../../docs/DESIGN.md).
Сбор на собственных устройствах: [DATA_COLLECTION_PLAN](../../docs/DATA_COLLECTION_PLAN.md); пошагово от PCAP до таблицы сравнения: [TRAINING_GUIDE](../../docs/TRAINING_GUIDE.md).

## Что реализовано

- **`data.py` & `preflight.py`**: строгая валидация JSON v1 (`schema_version=1`, конечные float32-признаки, уникальные узлы/рёбра, неперекрывающиеся окна одного хоста; необязательные `status` `ok`/`degraded` + `rejected_packets` и `edge_ip_bytes`), проверка попарного непересечения splits, скейлер `fit_scaler(..., scope="all"|"targets", kind="standard"|"robust")`, поддержка флага `--contamination-experiment` для E4. Normal-only splits (train/validation/calibration): все target = 0, ни одного хоста с меткой 1, окно не `degraded`; context с −1 допустим (DESIGN §9, решение 8). `x` при чтении сразу переводится в numpy (меньше памяти на больших графах).
- **`labels.py`**: join разметки `labels.csv` (`capture_id, host_ip, start_ms/start, end_ms/end, scenario, label`) с неразмеченными `graphs.json` + разбиение по `split.yaml` / `split.json` с контролем непересечения `group_id` и защитой от утечки `held_out_scenarios` (E2; составные сценарии `a+b` проверяются по частям). Приоритет: пересечение с вредоносным интервалом → `1`; иначе пересечение с unknown или неполное покрытие нормой → `-1`; `0` — только при полном покрытии окна нормальными интервалами (DESIGN §5.1). `degraded` окна выбрасываются из train/validation/calibration (счётчик `degraded_dropped` в `split_report.json`) и остаются в test. `--feature-subset v1` берёт 18 признаков v1 из v2-графов (абляция v1/v2 без повторного extract). `--exclude-history-warmup` выбрасывает окна прогрева истории v2 (`history_complete: false`) из всех сплитов (`warmup_dropped`); на графах без этого поля (v1, старые выгрузки) — ошибка. Сплиты пишутся компактным JSON.
- **`baselines.py`**: Isolation Forest **B0–B3**:
  - `B0` — по срезам потоков `flow-slice-v1` (симметричная ориентация `d0`/`d1`, дедупликация общих срезов в train, `max`-агрегация до host-window, `not_applicable` для idle-окон, калибровка порога после агрегации);
  - `B1` (признаки 1–12), `B2` (13–18), `B3` (все признаки схемы), с тем же `scores.ndjson`/`metrics.json` и опциональными E4-флагами (`--contamination-experiment`, `--self-clean-drop-fraction`).
- **`model.py` & `train.py`**: GraphAutoencoder **N0** (`--no-edges`) и **N1** (с направленными рёбрами, средние по соседям взвешены `log1p(байт ребра)`; `--edge-weight none` — простое среднее), линейный латентный слой по умолчанию (опция `--latent-relu`), мини-батчи `--batch-graphs` (16), `--context-top-k K` (в графе все target и K самых «тяжёлых» context-хостов), `--scaler standard|robust`, `--score-exclude` (по умолчанию `missing_iat`: остаётся входом, но не входит в loss/score), независимая `--calibration`, E4 `--contamination-experiment` и 1-шаговая самоочистка `--self-clean-drop-fraction`, выбор `--scaler-scope all|targets`. Checkpoint `artifact_version=3`; v2 читается с прежним поведением.
- **`infer.py` & `evaluate.py`**: инференс без обязательных меток/сценариев (`--device cpu|cuda|mps`; те же веса рёбер, обрезка контекста и `score_features`, что при обучении), оценка с проверкой непересечения test, `undefined_metric_reasons`, поддержкой `not_applicable` и разрезом `by_scenario`. Записи несут `window_status`; target в `degraded` окнах не входят в основные метрики и считаются в `degraded_target_observations`.
- **`perturb.py`**: возмущение classic PCAP для эксперимента E5 (задержки `+U(0, d)` и паддинг `+U(0, k)` до MTU с пересчётом IPv4 `total_length`, контрольной суммы и длины UDP, восстановлением монотонности времени и `transformation_manifest.json`).
- **`synthetic_pcap.py` & `dashboard_demo.py`**: генератор синтетических PCAP (общий с E2E-тестом) и демо-прогон всего конвейера для дашборда.
- **`label_sources.py`**: конвертеры разметки в `labels.csv`: журнал стенда (`events` → `labels.csv` + `split.yaml`), CTU-13 `.binetflow` (`ctu13`), CIC-IDS2017 CSV (`cicids2017`). Норма (`0`) пишется только для явно подтверждённых интервалов, всё сомнительное — `-1`.
- **`run_experiments.py`**: прогон E1/E2 по всем вариантам и сидам, E4 (сетка зашумления train) и E5 (сетка возмущений PCAP) по одному YAML-конфигу (`experiment.example.yaml`) с итоговыми `comparison.json`/`comparison.md` и провенансом (`config.resolved.json`). `feature_subset: v1` — абляция v1 на тех же v2-графах; опции автоэнкодера (`batch_graphs`, `edge_weight`, `context_top_k`, `scaler`, `score_exclude`) задаются в секции `autoencoder`.
- **`bench_extract.py`**: замер extractor для E8 (пакеты/с, пиковая RSS).
- **`experiments.py`**: bootstrap доверительные интервалы по независимым `group_id` (сессиям) и генерация сводной таблицы сравнения B0–B3 / N0–N1 в JSON и Markdown (существующие `--output-json`/`--output-md` не перезаписываются).

## Установка и проверки

Из корня репозитория (Python 3.11+):

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e 'sources/ml[dev]'
.venv/bin/python -m pytest sources/ml/tests -q
.venv/bin/ruff check sources/ml
.venv/bin/ruff format --check sources/ml
```

Скрипты `scripts/verify.sh`, `scripts/run-tests.sh`, `scripts/check-format.sh` и `scripts/format.sh` автоматически подхватывают `.venv/bin`, если виртуальное окружение создано в корне репозитория.

## Команды пайплайна

### 1. Синтетическая проверка проводки (`demo` + `preflight`)

```sh
.venv/bin/python -m militantyx_ml.demo --output sources/ml/demo-data
.venv/bin/python -m militantyx_ml.preflight \
  --train sources/ml/demo-data/train.json \
  --validation sources/ml/demo-data/validation.json \
  --calibration sources/ml/demo-data/calibration.json \
  --test sources/ml/demo-data/test.json \
  --output sources/ml/artifacts/preflight.json
```

### 2. Разметка и разбиение (`labels`)

```sh
.venv/bin/python -m militantyx_ml.labels \
  --graphs runs/cap01/graphs.json runs/cap02/graphs.json \
  --labels labels.csv \
  --split split.yaml \
  --out sources/ml/data/
# абляция v1 поверх v2-графов: добавить --feature-subset v1
```

### 3. Baseline Isolation Forest (`B0`–`B3`)

```sh
# B1 / B2 / B3 на host-window-v2 (или v1)
.venv/bin/python -m militantyx_ml.baselines \
  --train sources/ml/data/train.json \
  --validation sources/ml/data/validation.json \
  --calibration sources/ml/data/calibration.json \
  --test sources/ml/data/test.json \
  --variant B1 \
  --output sources/ml/artifacts/b1

# B0 на flow-window-slices
.venv/bin/python -m militantyx_ml.baselines \
  --train sources/ml/data/train.json \
  --calibration sources/ml/data/calibration.json \
  --test sources/ml/data/test.json \
  --variant B0 \
  --slices runs/cap01/flow-window-slices.ndjson \
  --output sources/ml/artifacts/b0
```

### 4. Обучение, инференс и оценка нейросети (`N0` / `N1`)

```sh
.venv/bin/python -m militantyx_ml.train \
  --train sources/ml/data/train.json \
  --validation sources/ml/data/validation.json \
  --calibration sources/ml/data/calibration.json \
  --output sources/ml/artifacts/n1.pt \
  --epochs 100 --hidden 64 --latent 8 --lr 0.001 --mask-rate 0.15 --fpr 0.01 --seed 42

# Абляции: --edge-weight none | --context-top-k 32 | --scaler robust | --score-exclude (пусто = все признаки)
# E4 (зашумление + самоочистка):
# добавить --contamination-experiment --self-clean-drop-fraction 0.1

.venv/bin/python -m militantyx_ml.infer \
  --checkpoint sources/ml/artifacts/n1.pt \
  --input sources/ml/data/unlabeled.json \
  --output sources/ml/artifacts/inference.ndjson

.venv/bin/python -m militantyx_ml.evaluate \
  --checkpoint sources/ml/artifacts/n1.pt \
  --test sources/ml/data/test.json \
  --output sources/ml/artifacts/n1-eval
```

### 5. Возмущение PCAP (E5) и сводная таблица с bootstrap CI

```sh
.venv/bin/python -m militantyx_ml.perturb \
  --input capture.pcap \
  --output capture_e5.pcap \
  --attacker-ips 10.0.0.10 \
  --delay-max-s 0.5 --pad-max-bytes 200 --seed 42 \
  --manifest capture_e5.manifest.json

.venv/bin/python -m militantyx_ml.experiments \
  --run B1=sources/ml/artifacts/b1 \
  --run B3=sources/ml/artifacts/b3 \
  --run N1=sources/ml/artifacts/n1-eval \
  --bootstrap 1000 \
  --output-md sources/ml/artifacts/comparison.md \
  --output-json sources/ml/artifacts/comparison.json
```

### 6. Разметка из внешних источников

```sh
# Журнал стенда: events.csv (capture_id,host_ip,start,end,kind,scenario) + captures.csv (capture_id,group_id,split)
.venv/bin/python -m militantyx_ml.label_sources events \
  --events events.csv --captures captures.csv --timezone +03:00 \
  --out-labels labels.csv --out-split split.yaml

# CTU-13: метки Argus по потокам → интервалы хостов
.venv/bin/python -m militantyx_ml.label_sources ctu13 \
  --binetflow capture20110810.binetflow --capture-id ctu42 --scenario ctu13-42 \
  --infected-ips 147.32.84.165 --normal-ips 147.32.84.170 147.32.84.134 \
  --capture-start ... --capture-end ... --timezone +02:00 --out labels-ctu42.csv

# CIC-IDS2017: CICFlowMeter CSV
.venv/bin/python -m militantyx_ml.label_sources cicids2017 \
  --csv Friday-WorkingHours-Morning.pcap_ISCX.csv --capture-id cic-fri \
  --targets 192.168.10.0/24 --timezone -03:00 --out labels-cic-fri.csv
```

Форматы внешних файлов закодированы по документации датасетов и не проверялись на
реальных выгрузках: при первом запуске сверить сводку `unmatched`/`ambiguous`.
Перед extract: `scripts/prepare-pcap.sh in.pcapng out.pcap` (PCAPNG → classic PCAP,
упорядочивание по времени через `reordercap`; нужны Wireshark CLI-утилиты).

### 7. Прогон экспериментов

```sh
.venv/bin/python -m militantyx_ml.run_experiments --config experiment.yaml --out runs/exp01
```

Каталог `--out` не должен существовать. Результаты: `runs/exp01/{e1,e4,e5}/<RUN>/`
и `comparison.json`/`comparison.md` в каждом; дашборд открывается с
`--results runs/exp01/e1`. Пары сравнения из DESIGN §4.4 (B0/B1, B1/B3, N0/N1, B3/N1)
считаются автоматически на общей когорте (target host-window, оценённые обоими
вариантами: B0 пропускает idle-окна) с парным bootstrap CI разницы по `group_id`
(`delta_ci`, `common_targets` в `comparison.json`); CI строк — bootstrap по `group_id`.
`exclude_history_warmup: true` в конфиге передаёт `--exclude-history-warmup` во все join
(E1, пул E4, E5).

### 8. Производительность extractor (E8)

```sh
scripts/bench-extract.sh            # Release-сборка, 1 млн синтетических пакетов → artifacts/bench-*/bench.json
```

### 9. Синтетические данные для дашборда

```sh
scripts/dashboard-demo.sh            # из корня; --force пересоздаёт demo-data/ и demo-results/
```

`dashboard_demo.py` генерирует синтетические PCAP (`synthetic_pcap.py`), прогоняет
настоящий C++ `militantyx extract`, `labels`, B0/B1/B3 и N0/N1 и пишет
`demo-results/<RUN>/{metrics.json,scores.ndjson}`, `demo-data/<capture>/` и
`dashboard_meta.json` с `"synthetic": true`. Это проверка проводки, а не бенчмарк.
Просмотр — дашборд, см. [sources/dashboard/README.md](../dashboard/README.md).

Выходные файлы/каталоги всегда должны быть новыми: существующие артефакты не перезаписываются.
Реальные эксперименты и замеры ресурсов выполняются после сбора датасетов.
