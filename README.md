# militantyx

Прототип для ВКР «Исследование и разработка метода обнаружения ранее
неизвестной вредоносной активности на основе графа сетевых взаимодействий».

Сенсор читает PCAP и использует только метаданные пакетов, содержимое не
расшифровывается. Трафик режется на окна по 60 с. Для каждого окна строится
граф хостов, для каждой рабочей станции считаются признаки её трафика
и её связей. Детектор обучен только на нормальном трафике и выдаёт оценку
аномальности со ссылками на исходные потоки. C2-beaconing — один из
проверочных сценариев.

**Что делаем, как это работает и в каком порядке: [docs/DESIGN.md](docs/DESIGN.md).**

## Состояние

| Часть | Статус |
|---|---|
| Чтение классического PCAP (LE/BE, микро/нано) | ✅ есть, тесты |
| Разбор Ethernet (± один 802.1Q) / Linux SLL / SLL2 → IPv4/TCP/UDP | ✅ есть, тесты |
| Двунаправленные потоки, тайм-ауты | ✅ есть, тесты |
| Live-захват через libpcap (`-DMILITANTYX_ENABLE_LIVE=ON`) | ✅ есть, для ВКР не развивается |
| Окна, граф хостов, признаки (v2: 21, v1: 18), экспорт `graphs.json` + `flow-window-slices.ndjson`, статус окна `ok`/`degraded` | ✅ есть, тесты (golden T01, детерминированность, E2E с ML) |
| Графовый автоэнкодер (N0/N1): веса рёбер по байтам, мини-батчи, обрезка контекста, обучение, порог, оценка, E4 | ✅ есть, тесты (проверен только на синтетике) |
| Baseline Isolation Forest (B0–B3), `labels.py`, `perturb.py`, bootstrap CI | ✅ есть, тесты (проверены на синтетике) |
| Дашборд результатов: Go API на чтение + React SPA | ✅ есть, тесты; только просмотр файлов |
| Признаки v2 для C2 (схема по умолчанию; v1 — `--feature-schema v1`) | ✅ есть, golden-тесты |
| Конвертеры разметки (стенд, CTU-13, CIC-IDS2017), прогон E1/E2/E4/E5, замер E8 | ✅ есть, тесты на синтетике |
| Эксперименты на реальных данных | ❌ нужны данные (стенд, CTU-13) |

`militantyx extract` экспортирует графы, потоки, срезы для B0 и счётчики качества; по умолчанию без подкоманды (`militantyx --pcap ...`) печатается decode-only сводка.

## Структура

- `sources/core/` — C++23: чтение PCAP, разбор, потоки, окна, граф и признаки, `militantyx extract`;
- `sources/ml/` — Python: разметка, baseline, графовый автоэнкодер, оценка, эксперименты ([README](sources/ml/README.md));
- `sources/dashboard/` — локальный дашборд результатов: Go-сервер и React SPA ([README](sources/dashboard/README.md));
- `docs/` — [DESIGN](docs/DESIGN.md) (главный документ),
  [DEVELOPMENT_SPEC](docs/DEVELOPMENT_SPEC.md) (формулы и правила обработки),
  [ACCEPTANCE_SCENARIOS](docs/ACCEPTANCE_SCENARIOS.md) (ручной пример T01 для golden-теста),
  [RESEARCH_PROTOCOL](docs/RESEARCH_PROTOCOL.md), [DATA_COLLECTION_PLAN](docs/DATA_COLLECTION_PLAN.md),
  [NEURAL_MODEL_AND_TRAINING](docs/NEURAL_MODEL_AND_TRAINING.md),
  [TRAINING_GUIDE](docs/TRAINING_GUIDE.md) (пошагово: данные → разметка → обучение), [CONTRIBUTING](docs/CONTRIBUTING.md);
- `scripts/` — локальные проверки; `.github/workflows/` — CI.

## Сборка и проверки

Нужны CMake 3.25+, компилятор C++23, spdlog, Catch2 3, Python 3.11+; для дашборда —
Go и Node.js; для полного набора проверок — clang-format, clang-tidy, ShellCheck. На Ubuntu 24.04:

```bash
sudo apt-get install build-essential cmake ninja-build libspdlog-dev catch2 python3 \
                     clang-format clang-tidy shellcheck
cmake -S . -B .build/checks -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build .build/checks --parallel
ctest --test-dir .build/checks --output-on-failure
scripts/verify.sh
```

На macOS зависимости ставятся через Homebrew, скрипты учитывают LLVM из Homebrew.
`scripts/install-hooks.sh` включает Git-хуки.

```bash
.build/checks/militantyx extract --pcap capture.pcap --targets 192.168.1.0/24 --window-ms 60000 --out runs/cap01/
.build/checks/militantyx --pcap capture.pcap   # decode-only сводка
```

`extract` не перезаписывает прошлую выгрузку: для повторного запуска нужен новый `--out`.
Адрес сети и broadcast из CIDR в `--targets` рабочими станциями не считаются.

Дашборд на синтетических данных:

```bash
scripts/dashboard-demo.sh
(cd sources/dashboard && npm ci && npm run build)
(cd sources/dashboard/server && go run . --results ../../../demo-results --extracts ../../../demo-data)
```

PCAPNG и перемешанные по времени захваты готовятся `scripts/prepare-pcap.sh in.pcapng out.pcap`
(`editcap` + `reordercap`, нужны CLI-утилиты Wireshark). Признаки v2 — по умолчанию
(`--history-windows 60`); прежняя схема — `--feature-schema v1`, абляция v1 поверх
v2-графов — `labels --feature-subset v1`. Полный прогон
экспериментов — `python -m militantyx_ml.run_experiments` ([ML README](sources/ml/README.md)).

## Источники

Основа метода — [HyperVision](https://github.com/fuchuanpu/HyperVision)
([статья, NDSS'23](https://www.ndss-symposium.org/ndss-paper/detecting-unknown-encrypted-malicious-traffic-in-real-time-via-flow-interaction-graph-analysis/)).
[FlowPrint](https://github.com/Thijsvanede/FlowPrint) — идея отпечатка поведения
по адресам назначения.
[RAPIER](https://www.ndss-symposium.org/ndss-paper/low-quality-training-data-only-a-robust-framework-for-detecting-encrypted-malicious-network-traffic/)
и [NetMasquerade](https://github.com/09nat/NetMasquerade) — основа экспериментов
на устойчивость к шуму в данных и к изменению трафика. Как именно они
используются — в [DESIGN §2](docs/DESIGN.md).

## Лицензия

Apache 2.0, см. [LICENSE](LICENSE).
