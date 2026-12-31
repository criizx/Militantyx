# militantyx: справочник правил обработки и признаков

Точные правила для реализации: время, PCAP, потоки, окна, граф, 18 признаков v1 и 3 признака v2,
модель, форматы файлов, разметка. Цель работы, архитектура, эксперименты и план —
в [DESIGN.md](DESIGN.md); при расхождении верен DESIGN.md.

Номера разделов сохранены от прежней версии спецификации, чтобы не ломать ссылки
вида «§10.1». Упоминания M2/M3 (сервисы, live, API) относятся к расширениям
за рамками ВКР.

## 6. Идентичность, время и версии

### 6.1. Идентификаторы

| Поле | Предложенное правило |
|---|---|
| capture_id | SHA-256 исходных байтов PCAP, hex lowercase. Источник и лицензия — отдельные metadata; повторная регистрация тех же байтов не создаёт новый capture |
| group_id | Явно назначенная независимая сессия; все производные/модификации наследуют группу оригинала |
| capture_variant_id | Для изменённой записи собственный capture_id, parent_capture_id и transformation manifest |
| host_id | В пределах capture идентификатор из network_scope + IPv4; не обещает идентичность машины через NAT/DHCP/разные captures |
| flow_id | Хеш capture_id + канонический tuple + packet_index первого пакета нового поколения; один tuple может иметь несколько flow_id |
| capture_metadata_id | Хеш immutable metadata revision: capture, targets, coverage, scope, group/lineage; изменение требует новой revision |
| extraction_id | Хеш capture_id + capture_metadata_id + extractor source fingerprint + каноническая effective config + версии форматов |
| contract_fingerprint | Хеш семантики features/flows/graph/window/quality; не включает конкретные capture/IP/absolute origin |
| window_id | Десятичный строковый индекс k; уникален только вместе с extraction_id |
| observation_id | Хеш extraction_id + window_id + host_id |
| model_id | Хеш identity manifest без собственного ID/audit timestamps и hashes весов/преобразований; порог входит в bundle, смена порога создаёт новый model_id |
| analysis_id | Хеш extraction_id + model_id + inference config |
| result_id / alert_id | Хеш analysis_id + observation_id; alert_id существует только при target, пригодном качестве и score > threshold |
| job_id / request_id | Непредсказуемые уникальные ID серверных операций; не используются как числовые ML-признаки |

Каноническая сериализация для hashing: UTF-8, сортированные ключи объекта, заданный порядок массивов, без NaN/Inf. Identity object исключает собственный ID и audit timestamps; дробные identity-параметры — канонические decimal strings, чтобы избежать разных float serialization в C++/Python. Manifest отдельно содержит file_sha256 исходных байтов и semantic config hash: эти понятия нельзя смешивать. Версия алгоритма canonicalization входит в формат. Условия сравнения артефактов проверяются до повторного использования кэша.

### 6.2. Время и числа

- В extractor время — целое количество наносекунд Unix UTC, без локального timezone. Результаты вычислений проверяются на переполнение signed 64-bit.
- В JSON большие временные значения `*_ns` и UInt64-счётчики передаются десятичными строками, чтобы JS не терял точность. Малые размеры/индексы — целые JSON numbers; признаки/score — конечные float.
- В существующем ML JSON v1 window_start_ms/window_end_ms — числовые целые миллисекунды; адаптер M1 требует origin и W, кратные миллисекунде. Пакеты при агрегации не округляются до ms.
- Для пользовательского отображения API также может возвращать ISO UTC timestamps. UI переводит их в выбранный timezone, не меняя фильтрацию и идентичность.
- Счётчики IP_bytes используют IPv4 total_length, не incl_len PCAP, не payload bytes и не Ethernet wire length. Retransmission повторно учитывается как наблюдаемый пакет.

### 6.3. Независимые версии

Различать container schema (нынешняя 1), feature_schema_id (`host-window-v1`), graph_schema_id, extractor version/fingerprint, model format, REST `/api/v1` и WS event version. Совпадение одного `schema_version` недостаточно для совместимости.

Любое изменение единиц, log-преобразования, std, определения потоков, политики alignment/ширины окна или трактовки пропусков меняет contract_fingerprint и требует повторного train/calibration. Добавление необязательного descriptive metadata не меняет значения признаков. Старые модели не «подстраиваются» под новые признаки молча.

## 7. PCAP и разбор пакетов

### 7.1. PacketSource

M1: classic PCAP v2.4, четыре комбинации endian и micro/nano precision; поддерживаемые link types — Ethernet (1), Linux cooked SLL (113) и SLL2 (276); остальные отклоняются при открытии. Первая задача может реализовать только little-endian microsecond, но остальные комбинации до их поддержки возвращают unsupported_format. PCAPNG отклоняется явно.

При открытии проверять полный global header, magic, version, snaplen > 0, допустимый link type. При next проверять полный record header, timestamp fraction в пределах precision, incl_len ≤ orig_len и snaplen, длину доступного payload, суммарные лимиты. Стартовый max_packet_bytes — 16 MiB как защитный предел выделения, не размер типичного кадра.

EOF допустим только до начала очередного record header. Частичный заголовок/payload — fatal source error с packet_index и byte_offset. `orig_len > incl_len` само по себе означает capture truncation, а не испорченный PCAP.

CapturedPacket владеет captured bytes и несёт timestamp_ns, packet_index, original_length, captured_length; SourceMetadata содержит precision, byte order, link type, snaplen. Источник не возвращает указатель на повторно используемый буфер. Полезная нагрузка не экспортируется в ML.

### 7.2. Decoder

Порядок: link header (Ethernet 14 байт, SLL 16, SLL2 20) → EtherType (Ethernet — байты 12–13, SLL — 14–15, SLL2 — 0–1) → IPv4 version/IHL/total_length/fragment fields → protocol → TCP data offset или UDP length → ParsedPacket. Каждое чтение предваряется проверкой границ captured buffer. Нельзя использовать orig_len как гарантию наличия байтов.

Реализовано: ровно один тег 802.1Q (EtherType 0x8100) снимается, VLAN ID не используется — хосты различаются только по IPv4, поэтому захват, где один IP встречается в разных VLAN, требует отдельных `--scope`/захватов. Второй тег (QinQ) и внешний 802.1ad (0x88a8) учитываются как `unsupported_encapsulation`. ARP, IPv6 и прочие EtherType — supported observation counters, но вне feature input.

Протокол проверяется до фрагментации: фрагмент ICMP и другого неподдерживаемого протокола — `unsupported_transport` (outside scope) и окно не портит.

IPv4-фрагменты TCP/UDP: в первом контракте исключаются **все** фрагменты, включая первый при MF=1, из TCP/UDP flow features. Отдельно учитывать количество и bytes; нельзя разобрать первый фрагмент как полный TCP-flow и потерять остальные молча. Reassembly не входит в M1.

Если сетевой и транспортный заголовки доступны, а payload обрезан, пакет допустим для метаданных: `payload_truncated=true`, IP size из total_length. Если заголовки неполны — packet rejected для flow extraction. Для TCP «полный заголовок» — фиксированные 20 байт (порты, флаги, data offset); опции TCP признакам не нужны, поэтому обрезанные snaplen опции дают `payload_truncated=true`, а не отказ. Data offset при этом проверяется на согласованность с IP payload. IPv4 total_length обязан быть не меньше заголовков; TCP offset/UDP length проверяются на согласованность с IP payload. Проверка checksum не используется как критерий normal/malicious; offload и capture artifacts могут влиять на наблюдаемость, полный payload может отсутствовать.

### 7.3. Ошибки и статистика

| Класс | Примеры | Действие |
|---|---|---|
| source fatal | Порванный record, неверный magic, недопустимая длина | Завершить extraction failed; временные записи не публиковать как complete |
| packet rejected | Короткий IPv4/TCP, неверный IHL, фрагменты TCP/UDP | Счётчик причины, packet_index, quality окна; продолжить следующие записи |
| supported metadata truncation | Заголовки полны, payload усечён | Принять пакет с флагом; не занижать IP_bytes до incl_len |
| TCP options truncation | Фиксированные 20 байт TCP есть, опции обрезаны | Принять с `payload_truncated`; признаки не меняются |
| outside scope | ARP, IPv6, QinQ | Учесть отдельно; не называть весь захват полностью обработанным |
| internal/resource | Overflow, память/диск/лимит состояния | Явный failed или ineligible window; без тихого eviction |

Регистрировать ровно один primary parse outcome для каждого PCAP record и дополнительные flags. Инвариант accounting: records_read = accepted + rejected + outside_scope. Флаги truncation могут пересекаться с этими категориями и не суммируются как отдельные пакеты.

## 8. Двунаправленные потоки

### 8.1. Ключ и направление

Для IPv4 TCP/UDP tuple содержит network_scope, protocol, два endpoint `(IPv4, port)`. Endpoint сортируются по числовому IP, затем port, получаются A/B. Это канонический ключ. Поля counters_a_to_b и counters_b_to_a независимы от того, кто инициатор.

Initiator: `a`, `b` или `unknown`; initiator_basis: `tcp_syn`, `first_observed_udp`, `unknown`. TCP SYN без ACK позволяет определить инициатора; начавшийся в середине захват этого не гарантирует. Для UDP first_observed — только предположение о первом наблюдаемом отправителе. Оно не превращается в доказанный клиент/server role.

TCP SYN retransmission в незавершённом handshake не создаёт новое поколение автоматически. Новый SYN после закрытия/тайм-аута создаёт новый flow_id. Смена tuple без завершения и неразрешимая неоднозначность отмечаются quality flag. Для одинакового A/B endpoint пакет учитывается один раз в FlowTable (в `aToB`, без удвоения счётчика потока) и один раз в node packet size/IAT statistics, а в GraphBuilder оба направленных счётчика узла (`packets_out`/`packets_in`) отражают отправку и приём; явного self-edge в графе нет.

### 8.2. Состояния и тайм-ауты

Предложенные состояния: `open`, `half_closed_a`, `half_closed_b`, `closing`, `closed`. Модель пассивного учёта не должна выдавать себя за полную TCP state machine.

- RST: учесть пакет, затем завершить flow с причиной reset.
- FIN одной стороны: half_closed, обратная сторона продолжает учитываться.
- FIN обеих сторон: closing; последующие ACK/retransmits допустимы в коротком grace period.
- Idle/active timeout: завершить поколение, последующий пакет начинает новое.
- EOF: финальный snapshot с причиной capture_end; это не доказательство сетевого закрытия.

Стартовые параметры M1: TCP idle 120 s, UDP idle 30 s, active timeout 300 s, closing grace 2 s. Это параметры извлечения, требующие проверки на данных; они сохраняются в manifest и фиксируются до test. FIN не инициирует немедленное закрытие обоих направлений.

До обработки пакета времени t истекают flows, у которых deadline ≤ t. Затем пакет включается в существующее или новое поколение. Timestamp ties разрешаются packet_index. Порядок timeouts не зависит от порядка итерации hash map.

### 8.3. Счётчики и snapshots

FlowRecord: start_ns, last_packet_ns, end_reason, counters packets/IP_bytes по A/B, tcp_flags_seen по сторонам, initiator, first/last packet index, quality flags. Duration = last_packet − first_packet; для одного пакета 0. При EOF end timestamp остаётся временем последнего пакета, отдельно closed_at_ns процессного завершения при необходимости.

Snapshot: extraction_id, flow_id, revision от 1, cumulative counters, is_final, snapshot_event_ns. Монотонная ревизия и накопительные счётчики. В M1 snapshots предлагаются на границе окна для активных flows и при завершении. Одинаковое состояние не требует дополнительной промежуточной ревизии.

**Запрещено суммировать snapshots.** Для итоговой сводки используется максимальная revision, для окон — packet-based FlowWindowSlice. Повторная доставка `(extraction_id, flow_id, revision)` идемпотентна. Delta counters в slice не вычитаются из разных поколений.

FlowWindowSlice сохраняет packets/IP_bytes A/B, first/last timestamp в этом окне, flow_id и window_id. Он нужен для честного flow-only baseline и evidence. Сумма slice по flow совпадает с финальным FlowRecord для включённых пакетов, даже когда окно исключено из ML.

## 9. Окна, граф и наблюдаемость

### 9.1. Временные правила

Стартовая ширина W = 60 000 ms, окна неперекрывающиеся. Origin O обязателен в manifest; предложенный default — начало UTC-минуты, содержащей первый packet timestamp, затем origin сохраняется явно. Для альтернативного W default — floor(first_timestamp / W) × W.

Номер k = floor((timestamp − O) / W), окно `[O + kW, O + (k+1)W)`. Пакет ровно на правой границе относится к следующему окну. Start/end хранят именно границы, не min/max пакетов. Первый/последний пакет захвата не доказывает непрерывное наблюдение всего окружающего окна.

Предложено для первого M1: вход обязан иметь неубывающие timestamps. При time regression extraction возвращает `non_monotonic_capture`; автоматическая сортировка не выполняется. Отдельный explicit normalization шаг может создать производный PCAP с сохранённым parent/group, hash и provenance; это не незаметное изменение исходных данных.

### 9.2. Coverage и target hosts

CaptureManifest фиксированной metadata revision задаёт конечный target inventory/network scope и, если известны, достоверные интервалы работы захвата. CIDR фильтрует известный inventory, а не создаёт все возможные IP как idle nodes. Адрес сети и broadcast самого CIDR (префикс до /30) target не считаются; адрес, указанный явно (/32), считается всегда. Адрес не входит в features. Для DHCP/NAT разделение периода идентичности фиксируется в provenance, не угадывается моделью.

Предложено: target nodes материализуются в каждом полностью наблюдаемом окне даже без пакетов — с нулевыми traffic features и missing_iat=1. Context nodes добавляются при наблюдаемом поддерживаемом обмене. Пустое target-окно становится отрицательным примером только при подтверждённой normal-разметке и coverage; отсутствие пакетов без подтверждения захвата не считается нормальным.

Если известны только первый/последний timestamps PCAP, границы внутренних окон можно вычислить, но непрерывность мониторинга всё равно не доказана: coverage_basis=`inferred_packet_span`. Для строгого final experiment требуются подтверждение источника/интервала и описание потерь. Неполные крайние окна по default исключаются из основных метрик; извлечённые записи/evidence сохраняются.

Quality задаётся двумя независимыми измерениями:

- temporal coverage: `complete`, `partial`, `unknown`, плюс observed interval и observed_duration_ms;
- extraction quality: `eligible`, `degraded`, `invalid`, reasons и численные counters.

Реализовано (упрощённо): окно, внутри которого был хотя бы один packet rejected (не outside scope), экспортируется с `status: "degraded"` и `rejected_packets: N`, иначе `status: "ok"`. Отклонённая запись относится к окну по своему timestamp; записи до первого и после последнего окна считаются в `quality.json` как `rejected_outside_windows`. `quality.json` также содержит `windows_degraded`, `eligible` и `ineligible_reason` (`no_records`, `no_accepted_packets`, `no_target_windows`). `partial_edge_windows` перечисляет `window_id` первого и последнего выгруженных окон, если интервал между первой и последней записью захвата не покрывает их целиком. Temporal coverage (журнал интервалов захвата) не реализована. `degraded` окна не входят в train/validation/calibration и в основные метрики test.

Labels=0 не отменяют плохой coverage. Источник может давать полные метаданные TCP/UDP при усечённом payload, это не автоматическая причина исключения. Fragments, неполные заголовки и неизвестные дропы требуют явной policy. Для первого строгого прогона eligible означает подтверждённую временную coverage и отсутствие потерь поддерживаемого input, влияющих на target/context. Неразбираемый кадр без IP локализовать по host нельзя: помечается всё окно. Известный outside-scope traffic отражает границу метода и учитывается отдельно; eligibility policy и доли покрытия входят в отчёт.

Стартовая policy консервативна. Если она исключает весь dataset, требуется корректировка данных/обоснованная новая policy до test; нельзя просто объявить исключённые окна normal.

### 9.3. GraphWindow

Вершина — host_id. Направленное ребро u → v существует, если в окне есть хотя бы один принятый TCP/UDP пакет от u к v. Обратные пакеты создают v → u. Разные source ports не создают разные вершины. Повторные рёбра агрегируются по паре host_id; TCP и UDP сохраняются в counters одного ребра.

Ребро хранит packets, IP_bytes, unique flow_ids, first/last timestamp, protocol counts; дополнительные statistics допускаются только при версии схемы. Самопетли не входят в adjacency, но self-traffic не исчезает из raw counters. Edge features сохраняются для анализа, **нынешняя модель их не использует**.

Порядок: nodes сортируются по каноническому host_id, edges по `(src_index,dst_index)`, evidence refs по flow_id. Graph membership не зависит от labels/scenario. target_mask одинаково определяется для normal/malicious, иначе возникает label leakage.

Окно после finalize неизменно в M1. При исправлении захвата/конфигурации создаётся новый extraction_id. Нельзя менять уже опубликованный граф и сохранять старый hash/model results.

## 10. Признаки и baseline

### 10.1. Host-window-v1: ровно 18 координат

Имена и порядок ниже закреплены кодом extractor (`sources/core/src/graph/`) и golden-тестом T01. Порядок таблицы обязателен.

| № | feature_name | Значение до StandardScaler |
|---|---|---|
| 1 | packets_out_log1p | ln(1 + исходящих принятых пакетов) |
| 2 | packets_in_log1p | ln(1 + входящих принятых пакетов) |
| 3 | ip_bytes_out_log1p | ln(1 + сумма IPv4 total_length исходящих) |
| 4 | ip_bytes_in_log1p | ln(1 + сумма IPv4 total_length входящих) |
| 5 | active_flows_log1p | ln(1 + число уникальных flow_id с пакетами узла в окне) |
| 6 | tcp_flow_fraction | Число уникальных TCP flow_id / все active flow_id |
| 7 | udp_flow_fraction | Число уникальных UDP flow_id / все active flow_id |
| 8 | packet_ip_size_mean_log1p | ln(1 + средний total_length пакетов узла), bytes |
| 9 | packet_ip_size_std_log1p | ln(1 + population std размера), bytes, ddof=0 |
| 10 | packet_iat_mean_ms_log1p | ln(1 + средний IAT в ms) |
| 11 | packet_iat_std_ms_log1p | ln(1 + population std IAT в ms), ddof=0 |
| 12 | missing_iat | 1, если пакетов меньше двух; иначе 0 |
| 13 | out_neighbors_log1p | ln(1 + число уникальных исходящих соседей, без самого узла) |
| 14 | in_neighbors_log1p | ln(1 + число уникальных входящих соседей, без самого узла) |
| 15 | union_neighbors_log1p | ln(1 + размер объединения in/out neighbors) |
| 16 | outgoing_bytes_entropy | −Σ p(v) ln p(v), natural log, по исходящим соседям |
| 17 | largest_destination_fraction | max исходящих bytes соседу / все исходящие bytes соседям |
| 18 | repeated_destination_fraction | Число исходящих соседей с ≥2 пакетами / число исходящих соседей |

IAT вычисляется из объединённых входящих/исходящих пакетов узла внутри окна, отсортированных по `(timestamp, packet_index)`. Разности между окнами не используются. Для двух пакетов один IAT и std=0; одинаковые timestamps дают 0. Для 0/1 пакета оба IAT fields=0, missing_iat=1. Средний размер при отсутствии пакетов равен 0; при одном std=0.

Все доли с нулевым знаменателем равны 0. Энтропия при отсутствии исходящих соседей равна 0. Self-traffic исключён из распределения по соседям, как из adjacency. Для packet size/IAT один физический пакет считается один раз для узла, даже при source=destination. Эти редкие случаи обязательно фиксируются fixture.

StandardScaler реализован собственными mean/std в data.py, не классом sklearn: mean и population std по всем train nodes; std < 1e-6 заменяется на 1. В inference не fitting, не clipping. Log1p выполняется extractor/feature adapter ровно один раз, scaler — ML. Raw quantities для evidence хранятся отдельно от x.

### 10.2. Варианты сравнения

| ID | Метод | Input и смысл сравнения |
|---|---|---|
| B0 | Isolation Forest на flow-window slices | Только свойства отдельных flow slices; score узла-окна = max score его slices; без соседства |
| B1 | Isolation Forest, traffic-only host-window | Координаты 1–12; контролирует влияние host aggregation |
| B2 | Isolation Forest, graph-only | Координаты 13–18 |
| B3 | Isolation Forest, combined | Все 18 координат |
| N0 | Autoencoder без рёбер | Все 18, `--no-edges`; вклад message passing отсутствует, graph features остаются |
| N1 | Graph autoencoder | Все 18 + реальные directed edges |

`flow-slice-v1` для B0: log1p packets d0/d1 (2), IP_bytes d0/d1 (2), duration_ms (1), packet IP size mean/std (2), IAT mean/std ms (2), missing_iat (1), is_tcp/is_udp (2): всего 12. Первые девять величин проходят log1p, missing_iat и protocol indicators остаются 0/1. IAT внутри slice, не всего flow. Для входа B0 две стороны slice сортируются по паре (packets, IP_bytes) по убыванию; d0 — большая пара, d1 — меньшая. При равных парах перестановка ничего не меняет. Это сохраняет соответствие packets/bytes одной стороны и не раскрывает порядок числовых IP через A/B. Сам FlowRecord остаётся каноническим A/B. Адреса и значения портов не входят в x; направление относительно host можно исследовать отдельно с новой схемой. Train B0 содержит проверенные normal slices. Повторная принадлежность одного slice двум target hosts не удваивает train-строку.

Для B0 `anomaly_score` ориентирован «больше = более аномально»; точное преобразование native score фиксируется моделью. Target-окно без slices имеет status=`not_applicable`, а не искусственный score 0. Основное парное сравнение с B0 проводится на общем eligible множестве непустых target-окон; дополнительный отчёт B1–N1 показывает полную coverage, включая idle windows. Правило max закрепляется до test; отдельный порог B0 калибруется **после** host-window aggregation.

Стартовая конфигурация IF: 200 деревьев, max_samples=min(256, число train-строк), фиксированный seed; threshold берётся из своей normal calibration, а не из встроенного предсказанного класса. Реализовано в `baselines.py`.

### 10.3. Host-window-v2: признаки истории (E3)

Схема `militantyx extract` по умолчанию (`--feature-schema v1` даёт прежний вывод v1).
Абляция v1 без повторного извлечения: `labels --feature-subset v1` /
`feature_subset: v1` в конфиге экспериментов берёт первые 18 столбцов v2 — они
вычисляются тем же кодом, что и v1. Схема v2 — 18 признаков v1 в том же порядке и ещё три (№ 19–21). Окно
истории `--history-windows H` (по умолчанию 60, т.е. час при W = 60 с). В
`quality.json` пишутся `feature_schema`, `history_windows` и
`windows_history_warmup` (число выгруженных окон прогрева). Каждое окно v2 несёт
`history_complete` = (k − k0 ≥ H): только тогда у признака 19 есть все H
предыдущих окон, а у 20–21 — полные H окон. `labels --exclude-history-warmup`
выбрасывает окна с `false` из всех сплитов (`warmup_dropped` в `split_report.json`);
без флага они остаются, как раньше.

История окна k — окна max(k0, k−H+1)…k одного захвата (k0 — первое окно захвата),
включая пустые; через границу захвата история не переносится. Признаки считаются
для всех узлов по одним правилам; у узла без пакетов в окне они берутся из истории.

| № | feature_name | Определение |
|---|---|---|
| 19 | new_destination_fraction | b(u,v) — IP-байты u→v в окне k. Seen — назначения с b > 0 в окнах k−H…k−1. Значение = Σ b(u,v) по v ∉ Seen / Σ b(u,v). Нет исходящих байт → 0. В окне k0 → 0 (нет истории — нет свидетельства; прогрев не должен давать ложную новизну) |
| 20 | beacon_regularity | Событие контакта u→v — пакет u→v, если предыдущий пакет u→v был больше 1 с назад или его не было. Для каждого v с ≥ 4 событиями в истории (H окон, включая k): интервалы Δ в мс, CV_v = population std(Δ)/mean(Δ). Значение = 1/(1 + min_v CV_v); нет подходящих v → 0. Диапазон (0, 1], 1 — строго периодично |
| 21 | beacon_period_log1p | Для v* = argmin CV_v (при равенстве — меньший IPv4): ln(1 + median(Δ) в секундах); нет подходящих v → 0 |

Порог в 1 с склеивает пакеты одного обмена в одно событие, поэтому период beacon
не зависит от того, переиспользует ли клиент 5-tuple (UDP) или открывает новые
потоки. Значение 0 у №20–21 означает «нет свидетельства», а не «нерегулярно».
Для B-вариантов v2: B1 — признаки 1–12, B2 — 13–18, B3 — все 21.

## 11. Модель и обучение

### 11.1. Существующая архитектура

Для каждого узла DirectionalMean конкатенирует собственный вектор, среднее incoming neighbors, среднее outgoing neighbors, затем применяет Linear. GraphAutoencoder: F → 64 → 8 с ReLU после первого graph layer и линейным латентным слоем по умолчанию (флаг `--latent-relu` опционально включает ReLU на выходе энкодера); decoder 8 → 64 → F, ReLU между decoder layers. При F=18 получается 6810 параметров; demo F=4 использует другую конфигурацию.

Средние по соседям взвешиваются `w = log1p(edge_ip_bytes)` ребра (`--edge-weight log1p_bytes`, по умолчанию; `none` — простое среднее, как в artifact v2). `graphs.json` несёт `edge_ip_bytes` — сумму IP-байт по ребру за окно, параллельно `edges`. Изолированные узлы получают нулевые neighbor means. Два слоя охватывают до двух шагов контекста. `--context-top-k K` оставляет в графе все target и K context-хостов с наибольшим суммарным объёмом байт к/от target (ничьи — по node id); признаки target не меняются, меняется только соседство. Нет attention, temporal memory, neighborhood sampling, adjacency reconstruction. Восстановление признаков может не заметить структурную аномалию или повысить score доброкачественных соседей заражённого узла — оба эффекта проверяются экспериментом.

### 11.2. Текущий train-контракт

Train seed Python/NumPy/Torch, torch threads=1; scaler fit по train (`--scaler standard`: mean/std; `robust`: медиана и IQR/1.349, при IQR≈0 — std). Шаг — мини-батч из `--batch-graphs` (16) непересекающихся графов целиком, порядок графов перемешивается. С вероятностью mask_rate=0.15 масштабированная координата заменяется 0. Loss — MSE target nodes по `score_features`: все признаки кроме `--score-exclude` (по умолчанию `missing_iat`, он остаётся входом). Score узла — тот же средний квадрат по `score_features`. Checkpoint `artifact_version=3` хранит `edge_weight`, `context_top_k`, `scaler_kind`, `score_features`, `batch_graphs`; artifact v2 читается с прежним поведением (без весов, все признаки). AdamW lr=0.001, weight_decay=1e-4, clip_grad_norm=5. До 100 эпох, patience=10; checkpoint по минимальному normal validation loss. Noise отключён при validation/scoring.

Текущий threshold — quantile(normal calibration target scores, 1 − FPR, method=higher), по умолчанию FPR = 0.01; alert при **строгом** `score > threshold`. Это эмпирическая калибровка, не гарантия FPR=1% на новых данных. Малое число независимых сессий особенно ограничивает оценку хвоста.

### 11.3. Целевой train/calibrate/infer M1

1. Валидировать DatasetManifest и отсутствие пересечений train/validation/calibration/test по capture, group, parent lineage и отложенным семействам.
2. Fit только train. В N0/N1 train, validation и normal calibration все target-узлы normal, ни одного узла с меткой 1, окно не `degraded`; context может быть unknown (DESIGN §9, решение 8); иначе отказ. Unknown target не устраняется исключением его из target_mask.
3. Выбрать checkpoint по validation; сохранить историю, best_epoch, эффективные параметры и fingerprint.
4. Отдельной операцией calibrate вычислить threshold на normal calibration для зафиксированного checkpoint. Validation не заменяет calibration в итоговом протоколе.
5. Сохранить checkpoint с весами, scaler, feature/window contracts, threshold и provenance (sha кода, splits). ModelBundle и registry не делаются (DESIGN §9).
6. Infer принимает граф **без обязательных labels/scenario**; возвращает scores и error statuses. Исследовательские метки не поступают в модель.
7. Evaluate выполняет label join/metrics поверх сохранённых infer results; проверяет test exclusion. Runtime infer может оценивать уже виденные объекты, но это не выдаётся за независимую оценку качества.

Score = среднее квадратов residual в standardized space. В result сохранять threshold, threshold source, score_definition, model_id, top residual fields с residual/raw/normalized/reconstructed values. Top residual — диагностический вклад ошибки реконструкции; не SHAP, не каузальное объяснение.

## 12. Контракты файлов и сущностей

### 12.1. Типы и обязательность

В таблицах все перечисленные поля обязательны, кроме помеченных `?`. `string-id` — непустая UTF-8 строка, `sha256` — 64 hex-символа, `u64str` — неотрицательное целое десятичной строкой, `nsstr` — signed timestamp строкой, `finite` — конечное число. Отсутствие и null не взаимозаменяемы: optional без значения либо отсутствует, либо явно null, если так определено в конкретном DTO. Массив evidence может быть пустым, но не null.

### 12.2. Основные записи M1

| Запись | Поля и типы | Инварианты |
|---|---|---|
| CaptureManifest | schema_version:int; capture_id:sha256; source:string; source_uri?:string; license_notes:string; group_id:string-id; parent_capture_id?:sha256; file_size:u64str; target_hosts:array; network_scope:string; coverage_intervals:array; coverage_basis:enum; label_source_refs:array; acquisition_notes:string | Неизвестные источник/покрытие описываются явно; необязательный URI не скачивается автоматически |
| ExtractionManifest | schema_version; extraction_id; capture_id; capture_metadata_id; extractor_fingerprint; contract_fingerprint; effective_config; feature_schema_id; graph_schema_id; started_at/finished_at; status; files[{path,sha256,record_count}]; quality_summary | Публикуется завершённым только после checksums всех файлов |
| ParsedPacket | packet_index:u64str; timestamp_ns:nsstr; scope; src/dst_ipv4; src/dst_port:uint16; protocol:6/17; ip_total_length:uint16; tcp_flags?:uint8; flags:array | Только внутренний transient DTO; payload не нужен дальше decoder |
| FlowRecord | schema_version; extraction_id; flow_id; endpoint_a/b; protocol; initiator; initiator_basis; start_ns; last_packet_ns; packets_a/b; ip_bytes_a/b; end_reason; quality_flags; first/last_packet_index | Counters u64str; один финальный record на flow generation |
| FlowSnapshot | extraction_id; flow_id; revision:int; snapshot_event_ns; cumulative_counters; is_final:bool | Идемпотентный ключ flow+revision |
| FlowWindowSlice | extraction_id; window_id; flow_id; first/last_ns; packets_a/b; ip_bytes_a/b; raw_stats; quality_flags | Delta только текущего окна |
| GraphWindow | schema_version; extraction_id; capture_id; window_id; start_ns/end_ns; nodes; edges; quality; origin_ns; window_ms | Nodes unique; edges unique; индексы в границах; end-start=W |
| GraphNode | host_id; is_target:bool; flow_refs:array; raw_counters; quality | Label не влияет на наличие узла |
| GraphEdge | src_index/dst_index:int; packets/ip_bytes:u64str; protocol_counts; flow_refs; first/last_ns | Без self edge; refs существуют в bundle |
| FeatureRecord | observation_id; extraction_id; window_id; host_id; feature_schema_id; feature_names:array; values:finite[]; missing_flags:object; raw_values:object; quality | Размер/order строго по schema; нет NaN/Inf |
| LabelRecord | observation_id; label:-1/0/1; basis:enum; source_refs:array; join_status:enum; overlap_details; label_version | Отдельно от x; conflicting/unknown не normal |
| AnalysisResult | result_id; analysis_id; observation_id; model_id; target:bool; status; score:finite/null; threshold:finite; is_anomalous:bool/null; alert_id?:id; evidence_refs; residuals; quality | При failed/skipped score=null и is_anomalous=null |
| ExperimentManifest | experiment_id; source_revision; dirty_tree_fingerprint; dataset/split/model hashes; configs; seeds; environment; hardware; commands; outputs; deviations | Достаточен для повторного запуска и аудита разделения |

`AnalysisResult.status`: scored, skipped_quality, not_applicable, failed. Контекст может иметь score/is_anomalous для диагностики, но alert_id только у target и status=scored при quality eligible. Degraded диагностика, если отдельно разрешена, маркируется и не попадает в основную выборку/операторские alert без явно иной версии policy.

### 12.3. Существующий ML JSON v1 — сохранить совместимость

| Уровень | Фактические поля |
|---|---|
| Dataset | schema_version=1; window_ms:int>0; feature_names:unique array; graphs:nonempty array |
| Graph identity | capture_id, group_id, scenario, window_id — непустые строки |
| Time | window_start_ms, window_end_ms; duration ровно window_ms |
| Features | node_ids:unique strings; x:N×F finite; labels:N из -1/0/1 |
| Structure | edges:список [src,dst] целых индексов, без повторов/self loops |
| Scope/evidence | target_mask:N bool, хотя бы один true; evidence_refs:N списков |

Не все желательные типовые проверки уже реализованы: например, детальная схема содержимого evidence_refs, происхождение labels и полнота time types нуждаются в ужесточении. Валидность JSON v1 не доказывает пригодность для исследования.

Предложенный первый мост: exporter создаёт JSON v1 для текущего ML плюс обязательный dataset.manifest.json с extraction_id, features/quality/window policy и lineage. Обёртка M1 проверяет оба файла до вызова ML. Существующий loader сам sidecar не проверяет; запуск старого CLI напрямую не считается полной валидацией нового контракта.

В следующей версии dataset v2 включает contract refs и отделяет labels от inference payload. Миграция: явный converter v1 → v2 с обязательными недостающими metadata; не выдумывать coverage старых demo-файлов. Два loader маршрута и golden fixtures нужны до отключения v1.

### 12.4. Файловая раскладка и публикация

Предложенная структура run: `manifest.json`, `flows.ndjson`, `flow-snapshots.ndjson`, `flow-window-slices.ndjson`, `graphs.ndjson`, `features.ndjson`, `quality.ndjson`; labels и split manifests отдельны. Dataset adapter собирает ограниченные по размеру v1 JSON splits. Позже chunked v2, без изменения семантики.

Scores и metrics хранятся в analysis/experiment bundle, не перезаписывают extraction. Для больших графов нельзя обрезать nodes до лимита без изменения контракта: отказ resource_limit и статус окна. Реализовано: `extract` отказывает, если в `--out` уже есть любой из четырёх файлов; данные пишутся в `*.tmp`, проверяются и переименовываются, `quality.json` — последним; при ошибке уже переименованные файлы удаляются. Целевое правило: все output сначала во временном run-каталоге на том же filesystem; после закрытия файлов, hashes и manifest — atomic rename/commit marker. Читатели не видят incomplete bundle как успешный.

Проверять referential integrity: каждый result → observation → node/window → flow_refs → flow/slices → исходный capture и packet indices. Поле evidence_refs не должно ссылаться на временный путь или запись другой extraction. В API пользователь получает resource ID, а не произвольный filesystem path.

## 13. Разметка и эксперимент

### 13.1. Реальные данные и происхождение

Текущие кандидаты из `NEURAL_MODEL_AND_TRAINING.md`: собственные benign-сессии рабочих станций, CTU-13-Extended для ботнет-сценариев, CIC-IDS2017 как возможный дополнительный источник, IoT-23 как отдельная проверка переноса. Доступность скачивания, лицензии и конкретные PCAP в этой работе повторно не проверялись. Документ не обещает рабочие внешние download URLs.

Собственный normal трафик должен включать браузер, обновления, видеосвязь, синхронизацию, мониторинг и удалённое администрирование; несколько дней/машин/сессий. Сессии длятся ≥ 2–3 ч: история v2 (H = 60 окон) прогревается внутри захвата, сценарии запускаются не раньше чем через H окон нормы. Ориентир пилота: 8 train, 2–3 validation, 3–4 calibration (≥ 1000 target host-window), ≥ 5 независимых test-групп ([TRAINING_GUIDE](TRAINING_GUIDE.md) §2.2); это старт, не доказательство низкого FPR.

Для каждого PCAP до извлечения фиксируются acquisition/source, законные условия использования, SHA-256, полный временной диапазон, target hosts, visibility, группа и сценарий. Сценарий/семейство доступны evaluator, но не extractor и модели. Не нужно скачивать образцы вредоносных программ для анализа уже имеющихся PCAP.

### 13.2. Join flow labels

Сопоставление внешних Argus/Zeek/CSV labels с собственными flows: нормализованный двунаправленный tuple, protocol, scope и пересечение временных интервалов в UTC. Внешние timestamps могут иметь меньшую точность; tolerance задаётся конфигурацией, не подбирается по test. Пограничный packet/point interval сопоставляется по явному правилу включения, чтобы zero-duration flow не потерял метку.

Связь может быть many-to-many из-за разных тайм-аутов: хранить matching edges, source interval, overlap и basis. Один внешний flow не обязан соответствовать одному нашему. Tuple + пересечение недостаточны при повторном использовании tuple или грубой точности: такие совпадения помечаются ambiguous, если нельзя однозначно подтвердить активность.

Правило target host-window:

- label=1, если подтверждённый malicious interval/flow относится к target и пересекает его **пакеты/slices этого окна**, а не просто любой участок длинного flow;
- label=0, если всё целевое наблюдение подтверждено normal, покрытие достаточно, отсутствуют unknown/conflicting участки;
- иначе label=-1. Background автоматически остаётся unknown;
- противоречащие друг другу authoritative метки дают conflict/unknown до разрешения, а не выбор удобной метки;
- normal-only splits (train/validation/calibration) требуют: все target = 0, ни одного хоста с меткой 1 (в том числе context), окно не degraded. Context с −1 допустим: на нём нет loss, score и решения, он только сосед при message passing (DESIGN §9, решение 8; T15).

Quality и label независимы: известный malicious, но неполный window сохраняется с label=1 и quality degraded, исключается из основной сопоставимой оценки и показывается в coverage report.

### 13.3. Разделение и предотвращение утечки

SplitManifest содержит списки capture/group/family IDs для train, validation, calibration, test; hashes, дату фиксации и причину выбора. Parent/child варианты наследуют split. Связанные сессии, близкие повторные captures и derivatives не распределяются случайно по окнам.

Откладываются целые выбранные сценарии/семейства, включая все их доступные captures. Preprocessing, ширина окна, feature subsets, IF parameters, эпохи, порог и quality policy выбираются без test. После просмотра test для изменения метода требуется новый отчёт об exploratory run и независимый будущий confirmatory test.

Source confounding: нельзя получить общий F1 из «свой benign против чужого malicious» и трактовать его как доказательство детекции. По возможности нужны normal и malicious в одном источнике. Если их нет, отдельно false alarms на benign и recall на другом источнике; limitation явно в отчёте.

### 13.4. Метрики

| Метрика | Единица / правило |
|---|---|
| Precision/Recall/F1 | Только eligible target host-windows с label 0/1; полный confusion matrix и denominators |
| AP | Average Precision по непрерывному anomaly_score; null + reason, если не хватает классов |
| PR-AUC | Только отдельное явно реализованное интегрирование PR curve; не alias AP |
| False alerts / benign node-hour | FP / сумма подтверждённых normal eligible target durations в часах |
| Coverage | Все target windows, scored, excluded quality, failed, unknown, not_applicable, по причинам |
| Detection delay | От подтверждённого начала сценария до первого eligible alert; отдельно event-time и wall-clock pipeline delay |
| Resource metrics | Wall time стадий, peak RSS, packets/s, graphs/s, объём артефактов, hardware/software |
| Robustness | Разницы метрик исходного и изменённого трафика попарно, без смешивания с основным test |

Если нет положительных/отрицательных примеров или нет предсказанных positive, знаменатель соответствующей метрики указывать явно; `evaluate.py` возвращает `null` с `undefined_metric_reasons` для неопределённых показателей (включая разрез `by_scenario`). При недостатке данных на node-hours также `null`, не 0.

Для missed scenarios detection delay не ставится 0: `detected=false`, время наблюдения и причина; для частичной видимости отдельно censored/not_evaluable. Задержка включает накопление окна W. Alert count в основной метрике — число host-window alerts, а не число объединённых UI incidents.

Повторить seeds 42, 43, 44; для каждого заново обучить/калибровать. Доверительные интервалы bootstrap по независимым session/group, не отдельным соседним окнам; параметры bootstrap записать. При малом числе групп прямо показать ненадёжность интервала.

### 13.5. Шум и модификации

Эксперимент с шумом labels выполняется отдельно от строгого normal-only: существующий train отвергает nonzero labels и не должен обходиться простым молчаливым переименованием. Нужен отдельный dataset variant с original labels, effective training selection, contamination fraction, seed и протоколом; validation/calibration/test остаются проверенными.

Изменения времени/размеров записываются TransformationManifest, проверяются на допустимость протоколов. Простая правка timestamp доказывает чувствительность к наблюдаемым данным, но не сохранение функционирования вредоносного сценария. NetMasquerade, RAPIER, FlowPrint и HyperVision — внешние исследовательские направления, не действующие API или библиотеки militantyx. Их воспроизведение — отдельные задачи после совместимости данных/лицензий/метрик.
