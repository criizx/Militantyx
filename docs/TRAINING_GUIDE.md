# Как обучать модели и откуда брать данные (практическое руководство)

Пошаговая инструкция «от PCAP до таблицы сравнения». Правила и обоснования —
в [DESIGN](DESIGN.md) (главный документ), [RESEARCH_PROTOCOL](RESEARCH_PROTOCOL.md),
[DATA_COLLECTION_PLAN](DATA_COLLECTION_PLAN.md) и
[NEURAL_MODEL_AND_TRAINING](NEURAL_MODEL_AND_TRAINING.md). Здесь — порядок действий,
команды, шаблоны файлов и ловушки, которые легко пропустить.
Дата: 2026-12-16. На реальном трафике конвейер ещё не запускался: всё, что ниже
касается внешних датасетов, проверить на первых файлах.

---

## 0. Короткий ответ

1. **Основные данные — свой стенд из виртуальных машин** (DESIGN §9, решение 2).
   Только там есть проверенная норма для train/validation/calibration и точные
   интервалы атак. Публичные наборы почти не дают *проверенной нормы рабочих
   станций*, а без неё модель обучать не на чем.
2. **CTU-13 — только test** (реальные ботнеты, перенос на другой домен).
   В каждом захвате CTU-13 есть заражённый хост, а окно с хостом метки 1 не может
   попасть в normal-only сплиты (§6.1).
3. **CIC-IDS2017 — дополнительный, отдельный эксперимент** со своими
   train/validation/calibration (понедельник и доатаковые часы других дней).
4. Обучение — одной командой `run_experiments` по YAML-конфигу. Она обучает
   B0–B3 и N0/N1 на сидах 42/43/44 и строит `comparison.md`. Отдельные CLI (`train`,
   `baselines`, `evaluate`) нужны для отладки.

```mermaid
flowchart LR
  P[PCAP/PCAPNG] -->|prepare-pcap.sh| C[classic PCAP]
  C -->|militantyx extract| G[graphs.json + slices + quality.json]
  J[events.csv + captures.csv] -->|label_sources events| L[labels.csv + split.yaml]
  G --> R[run_experiments]
  L --> R
  R --> T[comparison.md / metrics.json / dashboard]
```

---

## 1. Где хранить данные

Корневой `.gitignore` исключает `runs/`, `artifacts/`, `*.pcap`, `*.pcapng`, но не
`graphs.json`/`labels.csv` в произвольных каталогах. Сырые данные и выгрузки
надёжнее держать **вне репозитория**:

```
~/militantyx-data/
  raw/<capture_id>.pcapng          # исходник, не изменяется; рядом .sha256
  pcap/<capture_id>.pcap           # после prepare-pcap.sh
  extract/<capture_id>/            # вывод militantyx extract
  journal/events.csv, captures.csv # журнал стенда (его можно хранить в git)
  labels/labels.csv, split.yaml
  experiments/exp01.yaml
  runs/                            # вывод run_experiments (каталог должен быть новым)
```

`labels.csv`, `split.yaml`, `events.csv`, `captures.csv` и YAML-конфиг лучше хранить
в git (DESIGN §6). Скопируйте их в отдельный каталог репозитория, например
`experiments/`, и проверьте `git status` перед коммитом.

---

## 2. Трек A: свой стенд (главный источник)

### 2.1. Топология: всё через шлюз-VM

На физическом Wi-Fi не будет видно чужого unicast (DATA_COLLECTION_PLAN). Проще
и надёжнее собрать стенд из виртуальных машин, где весь трафик рабочих станций
идёт через Linux-шлюз, а захват делается на его LAN-интерфейсе **до NAT**:

```mermaid
flowchart LR
  W1[ws-win: Windows 11] --- LAN[(внутренняя сеть гипервизора<br/>10.10.0.0/24, без DHCP хоста)]
  W2[ws-ubu1: Ubuntu Desktop] --- LAN
  W3[ws-ubu2: Ubuntu Desktop] --- LAN
  LAN --- GW[gw: Ubuntu Server<br/>NAT + dnsmasq + tcpdump на LAN]
  GW --- WAN[(NAT гипервизора → Интернет)]
  GW --- ATK[(lab-attack 10.20.0.0/24<br/>C2-сервер, только тесты)]
```

- Гипервизор: UTM, VMware Fusion или VirtualBox на Mac. Нужна общая для VM
  внутренняя сеть без DHCP гипервизора.
- `gw`: две сетевые карты (WAN — NAT гипервизора, LAN — внутренняя сеть),
  `net.ipv4.ip_forward=1`, `nftables` masquerade, `dnsmasq` с **фиксированными
  DHCP-арендами** (IP хоста = его идентичность для разметки).
- Атакующий C2-сервер ставится в отдельную подсеть за тем же шлюзом. Тогда в графе
  он выглядит как внешний context-хост, а трафик к нему проходит через точку захвата.
- IPv6 на LAN отключить явно и записать в manifest. Extractor видит только IPv4,
  а IPv6-трафик попадёт в `quality.json` как вне scope.
- Часы всех VM синхронизировать по NTP (`chrony`/`w32time`).

Запись сессии на шлюзе:

```sh
sudo tcpdump -i <lan-if> -n -s 256 -w /captures/s2026-12-20-a.pcap
```

`-s 256` хватает на любые заголовки Ethernet+IPv4+TCP с опциями. Decoder
требует только фиксированные 20 байт TCP (обрезанные опции → `payload_truncated`),
но при snaplen < 54 байт (Ethernet + IPv4 + TCP без опций) пакет отбрасывается как
`truncated_header`, окно получает `degraded` и выпадает из train и метрик.

**Пилот видимости (обязателен, 10 минут).** Выполните известные действия:
ws↔ws ping/SMB, ws→интернет HTTPS, ws→lab-attack. Затем проверьте, что в PCAP видны
обе стороны каждого обмена с внутренними адресами 10.10.0.x:

```sh
tshark -r pilot.pcap -q -z conv,ip | head -40
```

### 2.2. Какие сессии записывать

Одна сессия = один PCAP = один `capture_id` = одна независимая группа `group_id`.

**Длина сессии — не меньше 2–3 часов.** Признаки v2 (`new_destination_fraction`,
`beacon_*`) копят историю за `H = 60` окон (1 час) **внутри одного захвата**.
В первый час сессии история неполная: почти любое назначение выглядит «новым»,
а beacon ещё не набрал 4 контакта. В 30–60-минутных сессиях, как в старом
плане DATA_COLLECTION_PLAN, вся сессия оказывается прогревом. Поэтому:

- в test-сессиях сценарий запускать **не раньше чем через 60 минут** нормальной работы;
- не резать один длинный PCAP на куски: у каждого куска история начнётся заново;
- в конфиге ставить `exclude_history_warmup: true`: окна прогрева
  (`history_complete: false` в `graphs.json`) выбрасываются из всех сплитов,
  их число видно в `quality.json` (`windows_history_warmup`) и
  `split_report.json` (`warmup_dropped`).

| Тип сессии | Что делать на VM | Split | Сколько (минимум для пилота) |
|---|---|---|---|
| Обычная норма | браузер (новости, почта, документы), DNS, обновления ОС и пакетов, git clone, видео, облачная синхронизация, простой | train | 8 сессий в разные дни |
| Норма | то же, другие дни/сочетания приложений | validation | 2–3 сессии |
| Норма | то же, другие дни | calibration | 3–4 сессии, суммарно ≥ 1000 target host-window |
| Норма | то же | test | 3+ сессии |
| Легальная новизна (E6) | установка и первый запуск нового ПО (Zoom, Steam, IDE), смена роли машины | test | 2–3 сессии |
| C2 (E2/E3) | 60+ мин нормы → запуск импланта → beacon 1–2 ч → kill | test | ≥ 3 сессии на конфигурацию |
| Скан/brute/exfil | 60+ мин нормы → сценарий внутри стенда | test | ≥ 3 сессии на сценарий |

Почему именно такие объёмы:

- **Calibration ≥ 1000 target host-window.** Порог — 99-й перцентиль
  (`fpr: 0.01`), то есть его задают примерно 1% самых высоких score. При 300 окнах
  это 3 значения, и порог будет прыгать от сессии к сессии. Пример: 3 рабочие
  станции × 4 сессии × 2 ч × 60 окон/ч ≈ 1440.
- **≥ 5 независимых test-групп.** Иначе `run_experiments` пометит
  `small_sample_warning`: bootstrap CI строится по группам, а не по окнам.

**Сценарии атак — только между своими VM в изолированном стенде.**

| scenario | Как воспроизвести | Метка |
|---|---|---|
| `c2-sliver-http-60s-j0`, `c2-sliver-http-300s-j30`, `c2-sliver-dns-…` | [Sliver](https://github.com/BishopFox/sliver) (C2 с открытым кодом): сервер на lab-attack, beacon-имплант на ws-win. Варьировать период (30/60/300/600 с) и jitter (0/10/30 %); точный синтаксис `generate beacon` смотреть в документации Sliver | `malicious` |
| `scan-internal` | `nmap -sS 10.10.0.0/24` с заражённой ws | `malicious` |
| `bruteforce-ssh` | `hydra` по тестовому SSH на другой ws | `malicious` |
| `exfil-https` | выгрузка большого файла на lab-attack | `malicious` |
| `emulated:periodic-poll` | скрипт с `curl` к своему серверу по расписанию | `emulated_anomaly` (метрики отдельно) |

Сценарии стенда в тексте ВКР не называть «настоящим ботнетом»
(DATA_COLLECTION_PLAN). Это реальные пакеты реальных инструментов в лаборатории.

### 2.3. Журнал: `captures.csv` и `events.csv`

`captures.csv` задаёт split каждой сессии:

```csv
capture_id,group_id,split
s01-norm,s01,train
s02-norm,s02,train
s09-norm,s09,validation
s11-norm,s11,calibration
s15-norm,s15,test
s18-c2-60s,s18,test
```

`events.csv`: время — ISO-8601 со смещением (или `--timezone` для наивного времени):

```csv
capture_id,host_ip,start,end,kind,scenario
s01-norm,*,2026-12-20T10:00:00+03:00,2026-12-20T13:00:00+03:00,benign,office-day
s18-c2-60s,*,2026-12-27T10:00:00+03:00,2026-12-27T13:00:00+03:00,benign,office-day
s18-c2-60s,10.10.0.11,2026-12-27T11:05:00+03:00,2026-12-27T12:40:00+03:00,malicious,c2-sliver-http-60s-j0
s18-c2-60s,10.20.0.5,2026-12-27T10:00:00+03:00,2026-12-27T13:00:00+03:00,unknown,c2-server
```

Правила, которые легко нарушить:

- **Интервал `malicious` — от запуска импланта до завершения процесса**, а не только
  время, когда вводились команды. Beacon идёт всё это время. Если интервал короче,
  окна с beacon получат метку 0 по строке `*` и попадут в test как норма.
- Строки конкретного хоста имеют приоритет над `*`. Окно получает `*`-метку только
  тогда, когда его не пересекает ни одна строка этого хоста (`labels.py`,
  `_resolve_node_label`).
- `benign` для `*` пишите, только если ручаетесь за весь трафик сессии: VM чистые,
  сценарии не запускались. Сомнительные интервалы помечайте `unknown`, а не `benign`.
- `malicious` и `emulated_anomaly` допускаются только в capture со split `test`:
  конвертер откажется работать иначе.
- Записывайте лишние минуты как `unknown` (запуск и остановка tcpdump, перезагрузки).

Ведите manifest (DATA_COLLECTION_PLAN, «Разметка и файлы сессии»): SHA-256 PCAP,
VM/ОС, IP↔device, точка захвата, что делалось.

### 2.4. Подготовка и извлечение

```sh
# 1. PCAPNG → classic PCAP, сортировка по времени (нужны editcap/reordercap/capinfos)
scripts/prepare-pcap.sh ~/militantyx-data/raw/s01-norm.pcapng ~/militantyx-data/pcap/s01-norm.pcap

# 2. Сборка extractor (один раз; Release быстрее)
cmake -S . -B .build/release -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build .build/release --parallel

# 3. Извлечение. --capture-id обязательно задавать явно и так же, как в captures.csv:
#    по умолчанию capture_id = SHA-256 файла, и join с labels.csv ничего не найдёт.
for id in s01-norm s02-norm s09-norm s11-norm s15-norm s18-c2-60s; do
  .build/release/militantyx extract \
    --pcap ~/militantyx-data/pcap/$id.pcap \
    --targets 10.10.0.0/24 \
    --capture-id $id \
    --out ~/militantyx-data/extract/$id
done
```

После каждого extract проверьте `quality.json`:

- `eligible: true`;
- `windows_degraded` близко к 0. Если много — смотрите счётчики причин:
  обычно мал snaplen или PCAP с обрезанными пакетами;
- в `outside_scope` нет неожиданно большой доли (IPv6, ARP — нормально).

Повторный запуск в тот же `--out` завершится ошибкой: удалите старую выгрузку сами
или укажите новый каталог.

`--targets 10.10.0.0/24` не включает 10.10.0.0 и broadcast 10.10.0.255, но включает шлюз 10.10.0.1. Если он не рабочая станция,
перечислите только ws: `--targets 10.10.0.11,10.10.0.12,10.10.0.13`.

### 2.5. Разметка, сплиты, preflight

Команды `python -m militantyx_ml…` ниже предполагают активированное окружение
репозитория (`source <repo>/.venv/bin/activate`), а пути в YAML считаются от
текущего каталога.

```sh
cd ~/militantyx-data
python -m militantyx_ml.label_sources events \
  --events journal/events.csv --captures journal/captures.csv \
  --out-labels labels/labels.csv --out-split labels/split.yaml
# held_out_scenarios по умолчанию = все сценарии с меткой 1

# Пробный join (для run_experiments не обязателен: тот делает его сам)
python -m militantyx_ml.labels \
  --graphs extract/*/graphs.json --labels labels/labels.csv \
  --split labels/split.yaml --out /tmp/mx-split-check
cat /tmp/mx-split-check/split_report.json
python -m militantyx_ml.preflight \
  --train /tmp/mx-split-check/train.json --validation /tmp/mx-split-check/validation.json \
  --calibration /tmp/mx-split-check/calibration.json --test /tmp/mx-split-check/test.json
```

В `split_report.json` смотрите:

- `target_unknown` в train/validation/calibration должен быть 0: такие окна
  `labels` не пропустит, и join упадёт с понятной ошибкой;
- `target_normal` в calibration ≥ 1000 (§2.2);
- `target_malicious` в test > 0 по каждому сценарию;
- `degraded_dropped` мал.

### 2.6. Обучение и сравнение одной командой

Конфиг на основе `sources/ml/experiment.example.yaml`:

```yaml
name: testbed-e1
graphs:
  - extract/s01-norm/graphs.json
  - extract/s02-norm/graphs.json
  # … все захваты из captures.csv
slices:
  - extract/s01-norm/flow-window-slices.ndjson
  # … те же захваты (нужно для B0)
labels: labels/labels.csv
split: labels/split.yaml
variants: [B0, B1, B2, B3, N0, N1]
seeds: [42, 43, 44]
fpr: 0.01
bootstrap: 1000
synthetic: false
iforest: {n_estimators: 200}
autoencoder:
  epochs: 100
  patience: 10
  hidden: 64
  latent: 8
  lr: 0.001
  mask_rate: 0.15
  device: cpu
  batch_graphs: 16
  edge_weight: log1p_bytes
  context_top_k: 64        # ограничить интернет-контекст; null = весь
  scaler: standard
  score_exclude: null
exclude_history_warmup: true   # выбросить первые H окон каждого захвата (§2.2)
```

```sh
python -m militantyx_ml.run_experiments --config experiments/testbed-e1.yaml --out runs/testbed-e1
cat runs/testbed-e1/e1/comparison.md
```

Абляции запускаются отдельными конфигами с новым `--out`:
`feature_subset: v1` (v1 против v2, E3), `edge_weight: none`, `scaler: robust`.
E4 и E5 добавляются секциями `e4:`/`e5:` (см. `experiment.example.yaml`).
Для E3 с окном 300 с повторите extract с `--window-ms 300000` в отдельный каталог.

Просмотр результатов — дашборд (`sources/dashboard/README.md`) с
`--results runs/testbed-e1/e1 --extracts ~/militantyx-data/extract`.

Как читать `comparison.md`: главный результат ВКР — строки «Pairwise questions».
Разница `b − a` значима, только если её CI (в квадратных скобках) не содержит 0.
При < 5 независимых test-групп интервалы ненадёжны (в Notes будет предупреждение).

### 2.7. Ручной запуск одного варианта (отладка)

```sh
python -m militantyx_ml.labels --graphs extract/*/graphs.json --labels labels/labels.csv \
  --split labels/split.yaml --out runs/dbg/data
python -m militantyx_ml.train --train runs/dbg/data/train.json \
  --validation runs/dbg/data/validation.json --calibration runs/dbg/data/calibration.json \
  --output runs/dbg/n1.pt --epochs 15 --context-top-k 64      # 15 эпох — проверка механики
cat runs/dbg/n1.training.json        # best_epoch, threshold, empirical_calibration_fpr
python -m militantyx_ml.evaluate --checkpoint runs/dbg/n1.pt \
  --test runs/dbg/data/test.json --output runs/dbg/n1-eval
```

На что смотреть в `*.training.json`:

- `best_epoch` равен `epochs` — модель не сошлась, увеличьте `--epochs`;
- `best_epoch` ≈ 1–3 — validation сильно отличается от train
  (другие приложения/дни); это сигнал о малом разнообразии train;
- `empirical_calibration_fpr` должен быть ≤ `fpr`.

---

## 3. Подбор гиперпараметров: что можно и что нельзя

Validation и calibration содержат только норму. Значит, на них нельзя оценить
качество обнаружения, только ошибку восстановления. Более сложная модель лучше
восстанавливает и норму, и атаки, поэтому подбор «по минимуму validation loss»
не ведёт к лучшему детектору.

- **Можно:** early stopping по validation (уже встроено); проверить, что дефолты
  сходятся; выбрать `context_top_k` по памяти и времени.
- **Нельзя:** смотреть на test при выборе признаков, окна, `hidden`/`latent`, порога.
- **Если нужно что-то подобрать по качеству,** выделите один **dev-сценарий**
  (например `emulated:periodic-poll`) и отдельный dev-прогон со своим split.yaml.
  После фиксации конфигурации dev-сценарий **не входит** в итоговую таблицу
  «неизвестных» сценариев. Запишите это в текст ВКР.
- Без dev-сценария зафиксируйте дефолты из конфига выше до первого взгляда на test.

При normal-only обучении каждый сценарий атаки «не виден» модели по построению.
`held_out_scenarios` гарантирует, что ни одно окно сценария не попало
в train/validation/calibration и в пул E4.

---

## 4. Трек B: CTU-13 (test на реальных ботнетах)

**Откуда.** [Официальная страница CTU-13](https://www.stratosphereips.org/datasets-ctu13).
Сценарии 1–13 лежат в каталогах
`https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/` … `-54/`.
В каждом каталоге есть `README` (IP заражённых и нормальных хостов, время
захвата), усечённый PCAP всего трафика (`capture2011…truncated.pcap`) и
`detailed-bidirectional-flow-labels/*.binetflow`. Скачивайте только PCAP,
binetflow и README: исполняемые образцы ботов не нужны. Имена файлов сверяйте по
листингу каталога.

**Почему только test.** Граф окна содержит все IP окна. Заражённый хост
активен почти весь захват, а окно с хостом метки 1 не проходит в normal-only
сплиты (`data.py`, `normal_graph_issue`). Поэтому все CTU-захваты идут в `test`,
а train/validation/calibration — со стенда в том же `split.yaml`.

```sh
# 1. Часовой пояс binetflow: StartTime — местное время Праги (лето 2011 → +02:00).
#    Проверьте сдвиг: время первого пакета PCAP против минимального StartTime.
capinfos -a -e capture20110810.truncated.pcap
head -2 detailed-bidirectional-flow-labels/capture20110810.binetflow

# 2. Подготовка и extract: targets — только заражённые и нормальные хосты из README
scripts/prepare-pcap.sh capture20110810.truncated.pcap pcap/ctu42.pcap
.build/release/militantyx extract --pcap pcap/ctu42.pcap --capture-id ctu42 \
  --targets 147.32.84.165,147.32.84.170,147.32.84.134 --out extract/ctu42

# 3. Метки
python -m militantyx_ml.label_sources ctu13 \
  --binetflow detailed-bidirectional-flow-labels/capture20110810.binetflow \
  --capture-id ctu42 --scenario ctu13-neris \
  --infected-ips 147.32.84.165 --normal-ips 147.32.84.170 147.32.84.134 \
  --capture-start 2011-08-10T09:46:00 --capture-end 2011-08-10T15:00:00 \
  --timezone +02:00 --out labels/labels-ctu42.csv
# --capture-start/--capture-end — ISO-8601 (или epoch ms) по capinfos;
# время в примере условное. Нормальные хосты получают 0 на этом интервале за вычетом
# их не-Normal потоков.
```

Дальше объедините `labels-ctu42.csv` с `labels.csv` стенда (одна шапка, строки
подряд). В `split.yaml` добавьте в `captures:` запись
`ctu42: {split: test, group_id: ctu42}`, а `ctu13-neris` — в `held_out_scenarios`.

**Проверить сразу:**

- `quality.json` → `windows_degraded`. Обрезанные TCP-опции decoder принимает
  (`payload_truncated`); если `degraded` всё равно много — смотрите причины
  в `issues`/`rejected` (фрагменты, обрезка внутри фиксированных заголовков);
- `unmatched_label_strings`/`ambiguous_label_strings` в выводе конвертера;
- в `split_report.json` у test есть и `target_malicious`, и `target_normal`.

**Как отчитываться.** Модель обучена на стенде, а CTU — университетская сеть
2011 года (сдвиг домена). Порог со стенда может давать на CTU много тревог и на
нормальных хостах. Основная метрика CTU-трека — **AP внутри CTU** (ранжирование
заражённых и нормальных хостов того же захвата) плюс отдельно recall и FPR при
пороге стенда. Не смешивайте CTU и стенд в один общий F1 (NEURAL_MODEL_AND_TRAINING).

---

## 5. Трек C: CIC-IDS2017 (отдельный эксперимент)

**Откуда.** [Страница датасета](https://www.unb.ca/cic/datasets/ids-2017.html),
скачивание через форму на `cicresearch.ca`. Нужны `PCAPs/<День>-WorkingHours.pcap`
и CSV из `GeneratedLabelledFlows` (TrafficLabelling: там есть IP и Timestamp).
Метки оригинала содержат ошибки, поэтому при возможности используйте
исправленную разметку [Engelen et al., WTMC 2021](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html).
Сверьте имена её столбцов с конвертером: он ждёт `Source IP`, `Destination IP`,
`Timestamp`, `Flow Duration`, `Label`.

**Чем полезен.** Это одна сеть с рабочими станциями (`192.168.10.0/24`) за
5 дней, поэтому train и test из одного домена. По смыслу метода (поведение рабочей
станции) подходят Botnet ARES (пятница) и Infiltration (четверг, внутренний скан
с заражённой машины). DoS/Web-атаки нацелены на серверы: если их включать,
показывайте отдельной строкой `by_scenario`.

**Разбиение** (времена в CSV — по часовому поясу Нью-Брансуика, UTC−3; сверить
расписание атак на странице датасета):

| Split | Данные | group_id |
|---|---|---|
| train | Monday (атак нет) | `cic-mon` |
| validation | Tuesday, часы до первой атаки (вырезать `editcap -A … -B …`) | `cic-tue` |
| calibration | Wednesday, часы до первой атаки | `cic-wed` |
| test | Thursday + Friday целиком | `cic-thu`, `cic-fri` |

Атакованные части вторника и среды не используются: группа дня уже занята
validation/calibration. Вырезанные куски теряют историю v2 (§2.2), поэтому
первый час каждого куска — прогрев; это ограничение трека.

```sh
python -m militantyx_ml.label_sources cicids2017 \
  --csv Monday-WorkingHours.pcap_ISCX.csv --capture-id cic-mon \
  --targets 192.168.10.0/24 --timezone -03:00 \
  --benign-span 2017-07-03T08:00:00-03:00 2017-07-03T17:00:00-03:00 \
  --out labels/labels-cic-mon.csv
# Пятница: --benign-span не задавать для атакованных интервалов;
# метка 0 появляется только из --benign-span, BENIGN-строки CSV сами по себе норму не дают.
```

Для этого трека используйте свой `split.yaml`, свой YAML-конфиг и свой каталог `runs/`.
Со стендом не смешивайте.

---

## 6. Ловушки и ограничения (ревью 2026-12-16)

### 6.1. Метки и сплиты

- **Хост с меткой 1 в любом месте графа исключает окно из normal-only сплитов.**
  Context-хосты могут быть unknown (−1), но не 1. Поэтому C2-сервер в
  `events.csv` помечайте `unknown`, а не `malicious` (на метрики target это
  не влияет).
- **`scenario` хранится на уровне окна, а не узла.** В окне с заражённой ws
  нормальные ws того же окна попадают в `by_scenario[<атака>]` с меткой 0.
  Recall по сценарию от этого не меняется, а FP в строке сценария — это тревоги
  на соседях заражённого хоста. При анализе отделяйте их по `host_ip`
  в `scores.ndjson`.
- Составные сценарии (`c2+scan`, когда интервалы пересекаются) проверяются на
  утечку `held_out_scenarios` по частям (исправлено 2026-12-16): раньше
  `c2+scan` в train при `--contamination-experiment` не ловился как утечка `c2`.
- Окна, где хотя бы один target unknown, получают `scenario = "unknown"`, даже
  если остальные target проверенно нормальны. Их нормальные target учитываются
  в общих метриках, но в `by_scenario` попадают в строку `unknown`.

### 6.2. Извлечение

- `capture_id` по умолчанию = SHA-256 файла. Задавайте `--capture-id` явно (§2.4).
- **Усечённые PCAP.** Decoder принимает пакет, если есть фиксированные заголовки
  (для TCP — 20 байт); обрезанные опции и payload дают `payload_truncated`
  (исправлено 2026-12-16, тест T03a). Обрезка внутри фиксированных заголовков
  по-прежнему → `degraded`. Для чужих PCAP всегда проверяйте `windows_degraded`.
- Немонотонное время в PCAP — явная ошибка extractor: всегда прогоняйте
  `prepare-pcap.sh`.

### 6.3. Признаки и порог

- **Прогрев истории v2.** Первые `H = 60` окон захвата имеют неполную историю,
  и `new_destination_fraction` там завышен. Extractor помечает их
  `history_complete: false` (добавлено 2026-12-16); по умолчанию они остаются
  в данных, `exclude_history_warmup: true` выбрасывает их из всех сплитов.
  Атака, начатая в первый час, попадёт в выброшенные окна — отсюда требование
  длинных сессий и запуска атак после первого часа (§2.2).
- **Сравнение пар (B0 vs B1 и т.д.)** считается на общей когорте: B0 не оценивает
  idle-окна, и без этого recall B0 и B1 имел бы разные знаменатели (исправлено
  2026-12-16). CI разницы — парный bootstrap по сессиям, первый seed.
- **Idle-окна в калибровке.** Target без пакетов в окне получает нулевые признаки
  и почти нулевой score. Калибровка идёт по всем target-окнам, включая idle,
  поэтому на *активных* окнах фактический FPR выше 1%, если idle-окон много.
  Сообщайте долю idle-окон в calibration и test; при необходимости показывайте
  FPR только на активных окнах.
- Обучение и оценка N0/N1 работают в одном потоке CPU (`torch.set_num_threads(1)`)
  ради воспроизводимости. На больших графах это медленно: ограничивайте
  контекст через `context_top_k`, время замеряйте на первой сессии.

### 6.4. Память

Весь split загружается в память (≈ 1,5 ГБ на 425 МБ `graphs.json`, DESIGN §7.2).
На стенде с тремя ws это не проблема. CTU-13 и CIC-IDS2017 дают тысячи
context-узлов в окне, поэтому начинайте с одного захвата и смотрите размер
`graphs.json`.

---

## 7. Чек-лист перед «настоящим» прогоном

- [ ] Пилот видимости пройден, обе стороны обмена видны с внутренними IP.
- [ ] Сессии ≥ 2 ч, атаки начинаются после 60 мин нормы.
- [ ] `captures.csv`: каждая сессия — своя группа; разные дни.
- [ ] Calibration ≥ 1000 target host-window; ≥ 5 независимых test-групп.
- [ ] Интервал `malicious` покрывает всю жизнь импланта.
- [ ] Для всех захватов `eligible: true`, `windows_degraded` ≈ 0.
- [ ] `split_report.json` и `preflight` без ошибок.
- [ ] Гиперпараметры зафиксированы **до** первого чтения test-метрик.
- [ ] `runs/<name>` новый; конфиг, `labels.csv`, `split.yaml` закоммичены.
