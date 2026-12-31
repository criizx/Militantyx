# Порядок разработки

Основная ветка — `main`. Изменения идут через отдельные ветки и pull request.
Перед объединением должен пройти `Quality Gate / Format, build and test`.

Что и зачем делается — [DESIGN](DESIGN.md). Формулы признаков и правила
обработки — [DEVELOPMENT_SPEC](DEVELOPMENT_SPEC.md). Если меняется формат
файлов (graphs.json, flows.ndjson, metrics.json, scores.ndjson), обновляются все
читатели — Python, Go-сервер дашборда и `sources/dashboard/src/types.ts` — и тесты.

## Локальная настройка

```bash
scripts/install-hooks.sh
```

Хук `pre-commit` проверяет форматирование и пробельные символы. Хук `pre-push`
выполняет статический анализ, сборку и тесты.

## Команды

```bash
scripts/format.sh       # привести файлы к принятому стилю
scripts/check-format.sh # проверить форматирование без изменения файлов
scripts/run-tests.sh    # собрать проект и выполнить тесты
scripts/verify.sh       # выполнить все обязательные проверки
```

## Стиль C++

В новом и изменяемом коде функции желательно объявлять с завершающим типом
возврата (trailing return type), в том числе `void`:

```cpp
auto Reset() -> void;
[[nodiscard]] auto Size() const noexcept -> std::size_t;
auto ParseIpv4(std::string_view text) -> std::uint32_t;
```

Это рекомендация, а не обязательная проверка: старый код ради неё отдельно не
переписывается. Конструкторов и деструкторов она не касается, `main` остаётся `int main(...)`.

Имена проверяет clang-tidy (`.clang-tidy`): типы, функции и значения enum — `CamelCase`,
переменные, параметры и публичные поля — `camelBack`, приватные поля — `name_`,
пространства имён — строчными буквами. В заголовках используется `#pragma once`.

## Форматирование и проверки

C++ форматируется clang-format по стилю Microsoft, Python — ruff, Go — gofmt.
Дашборд проверяется `npm run typecheck`, `npm test` и `go vet`/`go test`. Некоторые инструменты
(ruff, clang-tidy) запускаются только если установлены: успешный локальный
запуск без них не означает, что эти проверки пройдены.
