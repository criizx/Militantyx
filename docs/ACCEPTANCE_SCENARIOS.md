# militantyx: эталонный пример и приёмочные сценарии

Дополнение к [DESIGN](DESIGN.md) и [справочнику правил](DEVELOPMENT_SPEC.md).

**Статус:** T01 и T12 реализованы как golden-тесты C++ (`sources/core/tests/graph/window_graph_test.cpp`). Остальные сценарии — спецификация, часть поведения покрыта тестами парсера, FlowTable и ML. Синтетические события не подтверждают обнаружение реальной вредоносной активности.

## 1. Эталонный trace T01

### 1.1. Условия

Scope `fixture-lan`. Targets A=`10.0.0.10`, B=`10.0.0.20`; context C=`198.51.100.10`. Наблюдение подтверждено журналом с origin O до O+180 s, без потерь. В примере время задаётся смещением от O, кратного 60 s. W=60 s. Все кадры Ethernet/IPv4, заголовки корректны, IP options отсутствуют. TCP-заголовок 20 bytes, UDP 8 bytes. Bytes в таблице — IPv4 total_length, Ethernet заголовок в число не включается.

TCP idle=120 s, UDP idle=30 s, active timeout=300 s. Target inventory существует на всём `[O,O+180s)`. EOF после последней записи PCAP не означает, что capture был остановлен на последнем пакете: интервал до 180 s подтверждён отдельным capture log. Без такого основания последняя полная минута не была бы автоматически eligible.

PCAP record indices начинаются с 0. Tie t=60 s разрешается record index. TCP поток начинается посреди соединения: инициатор unknown, все перечисленные TCP flags=ACK, sequence/payload согласуются с длинами при последующем создании fixture. UDP first observed sender=B — только basis first_observed_udp.

### 1.2. Входные пакеты

| Packet index | t−O, s | Source → destination | Protocol | IP bytes | Окно |
|---|---:|---|---|---:|---|
| 0 | 0 | A:50000 → C:443 | TCP | 60 | 0 |
| 1 | 1 | C:443 → A:50000 | TCP | 100 | 0 |
| 2 | 2 | A:50000 → C:443 | TCP | 80 | 0 |
| 3 | 59 | C:443 → A:50000 | TCP | 60 | 0 |
| 4 | 60 | A:50000 → C:443 | TCP | 120 | 1 |
| 5 | 60 | B:53000 → C:53 | UDP | 70 | 1 |
| 6 | 61 | C:53 → B:53000 | UDP | 90 | 1 |
| 7 | 119 | C:443 → A:50000 | TCP | 40 | 1 |
| 8 | 120 | A:50000 → C:443 | TCP | 60 | 2 |

Итого 9 records, accepted=9, rejected=0, outside_scope=0; сумма IP bytes=680. Одинаковый timestamp у records 4 и 5 допустим и не создаёт negative IAT.

### 1.3. Потоки

F0: TCP tuple A:50000 ↔ C:443, first index=0, last index=8, start=0 s, last=120 s. A→C packets=4, bytes=320; C→A packets=3, bytes=200. duration=120 s; end_reason=capture_end. Ни один межпакетный разрыв F0 не достигает TCP idle=120 s.

F1: UDP B:53000 ↔ C:53, first index=5,last=6,start=60 s,last=61 s. B→C packets=1,bytes=70; C→B packets=1,bytes=90. Idle deadline=91 s. При продвижении event time к 119 s flow закрывается по idle_timeout с last_packet=61 s; 91 s — deadline, а не новый фиктивный пакет.

### 1.4. FlowWindowSlices

| Flow | Window | forward packets / bytes | reverse packets / bytes | First/last в окне, s |
|---|---|---|---|---|
| F0 | 0 | 2 / 140 | 2 / 160 | 0 / 59 |
| F0 | 1 | 1 / 120 | 1 / 40 | 60 / 119 |
| F0 | 2 | 1 / 60 | 0 / 0 | 120 / 120 |
| F1 | 1 | 1 / 70 | 1 / 90 | 60 / 61 |

Здесь forward означает A→C для F0 и B→C для F1, чтобы таблицу было удобно читать. Это counters канонического record, не обещание входной ориентации baseline. Sum F0 slices=7 packets/520 bytes; F1=2/160. Sum всех slices=9/680. Накопительный snapshot F0 после window 0 и после window 1 нельзя суммировать как отдельные flows.

## 2. Графы и target observations

Порядок nodes во всех трёх окнах: A,B,C, индексы 0,1,2; target_mask=[true,true,false]. B сохраняется как isolated idle node в окнах 0 и 2. C присутствует, поскольку в каждом окне есть обмен с A.

| Window | Интервал от O | Directed edges | Edge counters | Target evidence |
|---|---|---|---|---|
| 0 | [0,60) | [0,2], [2,0] | A→C 2/140; C→A 2/160 | A→F0 slice0; B→[] |
| 1 | [60,120) | [0,2], [1,2], [2,0], [2,1] | A→C 1/120; B→C 1/70; C→A 1/40; C→B 1/90 | A→F0 slice1; B→F1 slice1 |
| 2 | [120,180) | [0,2] | A→C 1/60 | A→F0 slice2; B→[] |

Packet 4 не попадает в window 0; packet 8 не попадает в window 1. На window 2 нет обратного ребра только потому, что обратные пакеты были раньше: связь определяется текущим окном.

Всего 3 graph windows, 9 node-window records, **6 target observations**. Если labels всех targets=0 и quality eligible, normal denominator=6×60/3600=0.1 node-hour. Context C не добавляет 0.05 к этому знаменателю.

## 3. Ручной расчёт признаков A, window 0

Размеры пакетов узла: [60,100,80,60] bytes. Среднее 75; population variance=275; std=√275≈16.583123951777. Times=[0,1,2,59] s; IAT=[1000,1000,57000] ms. Mean IAT=19666.666666666668 ms, population std≈26398.65316429777 ms.

Входящий и исходящий сосед один — C. Единственный flow TCP; outgoing bytes распределены целиком в C. Entropy=0, largest destination fraction=1, repeated destination fraction=1, missing_iat=0.

| № | Feature | Ожидаемое значение до scaler |
|---|---|---:|
| 1 | packets_out_log1p | 1.098612289 |
| 2 | packets_in_log1p | 1.098612289 |
| 3 | ip_bytes_out_log1p | 4.948759890 |
| 4 | ip_bytes_in_log1p | 5.081404365 |
| 5 | active_flows_log1p | 0.693147181 |
| 6 | tcp_flow_fraction | 1 |
| 7 | udp_flow_fraction | 0 |
| 8 | packet_ip_size_mean_log1p | 4.330733340 |
| 9 | packet_ip_size_std_log1p | 2.866939576 |
| 10 | packet_iat_mean_ms_log1p | 9.886731280 |
| 11 | packet_iat_std_ms_log1p | 10.181106151 |
| 12 | missing_iat | 0 |
| 13 | out_neighbors_log1p | 0.693147181 |
| 14 | in_neighbors_log1p | 0.693147181 |
| 15 | union_neighbors_log1p | 0.693147181 |
| 16 | outgoing_bytes_entropy | 0 |
| 17 | largest_destination_fraction | 1 |
| 18 | repeated_destination_fraction | 1 |

Таблица округлена до 9 знаков; эталон для вычислительного теста должен использовать формулы/полную точность. Предлагаемая tolerance float64 extractor 1e-8 absolute для этого fixture; float32 ML adapter 1e-5. На разных datasets tolerance согласовать с диапазоном, не ослаблять её автоматически до прохождения любого теста.

B в window 0 и 2: все признаки 0 кроме missing_iat=1. A в window 2: packet mean size=60, std=0, IAT fields=0, missing_iat=1, out_neighbors=1,in_neighbors=0,union=1,largest_fraction=1,repeated_fraction=0. Окно не invalid только потому, что в нём один пакет.

## 4. Parser/flow variants T02–T12

Каждый variant независим от T01; изменяется только указанное условие, исходный fixture не перезаписывается.

| ID | Изменение | Ожидаемый результат |
|---|---|---|
| T02 | Payload packet 1 обрезан, Ethernet/IP/TCP заголовки полны, IP total_length=100 | Accepted, payload_truncated=1, IP bytes остаются 100, признаки T01 не меняются |
| T03 | Фиксированные 20 байт TCP-заголовка packet 1 неполны | Rejected/header_truncated, affected window `status=degraded`, `rejected_packets=1`; не идёт в normal-only splits и в основные метрики |
| T03a | Data offset 8 (32-байтный TCP-заголовок), захвачены только фиксированные 20 байт (опции обрезаны snaplen) | Accepted, payload_truncated=1; порты, флаги и IP bytes как у полного пакета |
| T04 | IPv4 packet 2 с MF=1 | Fragment исключён из flow input, reason fragments, не «полный TCP поток»; окно `degraded` |
| T04a | Тот же фрагмент, но протокол ICMP | `unsupported_transport`, outside scope; статус окна не меняется |
| T05 | Packet 4 timestamp=58 s после packet3=59 s | Strict offline extraction failed non_monotonic_capture, нет complete artifact |
| T06 | Classic PCAP header BE/nano вместо LE/micro при тех же event times | Те же semantic records; capture_id другой из-за bytes, extraction_id другой; значения сравниваются без IDs |
| T07 | Partial record header после packet8 | Source fatal incomplete_input; прежние rows только diagnostic partial |
| T08 | Только global header, records=0, coverage unknown | Reader EOF штатный; extract успешен, но `quality.json`: `eligible=false`, `ineligible_reason=no_records` |
| T09 | FIN от A, затем данные C | Half-closed, обратные пакеты входят в тот же flow |
| T10 | Оба FIN, ACK в пределах grace | ACK учитывается, закрытие после grace; новый SYN после closure — новое поколение |
| T11 | UDP ответ ровно на idle deadline 90 s при последнем пакете 60 s | Старый flow expires до обработки t=90, новый generation |
| T12 | Один и тот же endpoint как src/dst | Нет self edge; размер/IAT packet учитывается один раз у node; out/in counters учитывают обе роли |

T06 не должен требовать одинаковый file hash после смены endian: воспроизводимость сравнивает семантические значения при нормализации capture-dependent IDs. Побитовая идентичность требуется повторным запускам **одних и тех же байтов** с той же effective config.

## 5. Разметка, обучение и метрики T13–T21

| ID | Given / действие | Тогда |
|---|---|---|
| T13 | External malicious label относится только к slice F0 window1 | Label A/window1=1; окна0/2 не автоматически malicious по одному flow_id |
| T14 | Normal label одного slice, остальная активность unknown | Host-window label=-1, не 0 |
| T15 | Target normal, context C unknown | Graph допустим в normal-only train/validation/calibration (context только сосед, без loss и решения). Если C известен как malicious (1) или target unknown (−1) — отказ (DESIGN §9, решение 8) |
| T16 | Две captures одной group в train/test | Builder отказывает split_overlap до scaler fit |
| T17 | Derivative с новым capture hash и подменённым group в test | Lineage check всё равно находит parent train и отказывает |
| T18 | Calibration scores=[0.1,0.2,0.2,0.5], fpr=0.25 | q=.75, index=ceil(.75×3)=3, threshold=.5, empirical FPR=0 |
| T19 | Inference score=.5 и threshold=.5 | Нет alert; строгое сравнение > |
| T20 | Known targets: labels=[0,0,1,1], scores=[.1,.8,.9,.2], threshold=.5; ещё один unknown | TP=1,FP=1,FN=1,TN=1; P=R=F1=.5; unknown вне confusion matrix |
| T21 | Тот же T20, каждый known normal window 60 s | Benign hours=120/3600=1/30, FP/hour=30; context не прибавляется |

T18 намеренно показывает грубость percentile на малом n: requested fraction 0.25 не гарантирует ровно 25% empirical exceedances. Это arithmetic fixture, не калибровочная выборка детектора. T20 scores вымышленные, не результат обучения на T01. Для отсутствующего класса AP/null и undefined метрики проверяются отдельно.

Общее сравнение B0–N1: expected cohort выбран до scoring. Если один вариант не посчитал окно из-за OOM, его failure явно сохраняется; нельзя молча удалить это observation только из его denominator и объявить качество на одинаковой выборке.


Текущий статус (тесты помечены ID сценария):

- T01, T12 — golden-тесты C++ (`sources/core/tests/graph/`, точность `1e-9`).
- T02–T11 — `sources/core/tests/{parsing,flow}/acceptance_*_test.cpp` и
  `sources/ml/tests/test_acceptance.py` (сквозной прогон CLI).
- T13–T16, T18–T21 — `sources/ml/tests/test_acceptance.py`. T18 проверяет выражение
  квантиля, а не путь `train.py`: отдельной функции калибровки порога нет.
- T03 и T08 — `test_acceptance.py` и CLI-тест (`status`/`rejected_packets` окна,
  `eligible`/`ineligible_reason` захвата). Журнала покрытия (доказанного
  интервала наблюдения) по-прежнему нет: `eligible` проверяет только наличие
  пригодных target-окон.
- T17 (проверка lineage производных захватов) не реализован: есть только
  непересечение `group_id`/`capture_id`. Производные копии нужно вручную
  оставлять в группе исходного захвата.
- Части про `extraction_id` (T06) неприменимы: такого идентификатора в коде нет.
