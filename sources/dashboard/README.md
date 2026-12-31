# Дашборд результатов

Локальный просмотрщик готовых артефактов конвейера. В метод ВКР не входит
(см. [DESIGN §3.1](../../docs/DESIGN.md)): ничего не пишет, не обучает и не
пересчитывает метрики — только читает файлы.

- `server/` — Go (только stdlib): JSON API на чтение и раздача собранного SPA.
- `src/` — React + TypeScript + Vite.

## Что показывает

- **Runs** — сравнение прогонов (`metrics.json`): порог, AP, P/R/F1, ложные
  тревоги на host-час, TP/FP/FN/TN, число unknown (−1) и неоценённых окон.
- **Comparison** — `<results>/comparison.json` (`militantyx-comparison-v1`, пишет
  `run_experiments`): по строке на вариант, mean ± std по seeds и bootstrap-CI, вопросы
  из DESIGN §4.4 (Δrecall, ΔAP на общей когорте, парный bootstrap CI разницы, число общих
  target), recall по сценариям; ссылка на каждый прогон. Вкладка
  появляется, только если файл есть.
- **Run** — PR-кривая с рабочей точкой (без target из `degraded` окон, как AP в
  `metrics.json`), распределение score с порогом
  (normal / malicious / unknown отдельно, тоже без `degraded`; число исключённых подписано), разрез `by_scenario`, таблица
  host-window с фильтрами; у выбранного окна — top residual features и исходные
  потоки из `flows.ndjson`.
- **Captures** — `quality.json` (причины отброшенных пакетов, монотонность
  времени) и список окон; граф окна: рабочие станции, контекстные хосты,
  направленные рёбра (`ip_bytes`, если есть `edge_ip_bytes`), признаки узла и его
  потоки; `degraded` окно (отброшенные некорректные пакеты) помечается.

Нечитаемый `metrics.json` или `quality.json` показывается строкой с ошибкой и не мешает
открывать остальные прогоны и захваты. Разобранные файлы кэшируются, пока их исходный
размер в сумме не больше 256 МБ; давно не использованные вытесняются.

Метка −1 всегда показывается как unknown, не как норма. Если в
`<results>/dashboard_meta.json` стоит `"synthetic": true`, сверху висит баннер.

## Запуск

```bash
scripts/dashboard-demo.sh                      # синтетика в demo-data/, demo-results/
cd sources/dashboard
npm ci && npm run build                        # SPA → dist/
cd server && go run . --results ../../../demo-results --extracts ../../../demo-data
# → http://127.0.0.1:8765/
```

`--results` — каталог с подкаталогами прогонов (`metrics.json`, `scores.ndjson`),
`--extracts` — каталог с выводом `militantyx extract` (`graphs.json`,
`flows.ndjson`, `quality.json`). Достаточно одного из них. Собранный SPA ищется в
`../dist`, `sources/dashboard/dist` или `dist` относительно текущего каталога
(или явно через `--static`); если его нет, сервер отдаёт страницу «frontend is not built». Сервер слушает
`127.0.0.1`, аутентификации нет; при `--host` не на loopback печатается
предупреждение.

Разработка фронтенда с hot reload: запустить сервер как выше и
`npm run dev` (Vite проксирует `/api` на `127.0.0.1:8765`, адрес меняется
переменной `MILITANTYX_API`).

## Проверки

```bash
npm run typecheck && npm test                  # TypeScript + Vitest
cd server && gofmt -l . && go vet ./... && go test ./...
```
