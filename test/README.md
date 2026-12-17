# Тесты инструмента rdp-audit.

Самодостаточный тестовый набор без Pester (без сети и прав администратора).

## Запуск

```powershell
pwsh -File test/run-tests.ps1            # все тесты
pwsh -File test/run-tests.ps1 -Filter '*Gateway*'   # по маске имени теста
```

Код возврата: 0 — все тесты прошли, 1 — есть упавшие.

## Структура

- `run-tests.ps1` — раннер: подключает модули `src/`, фикстуры
  `RdpAuditFixtures.ps1`, все файлы `*.tests.ps1`, запускает функции
  `Test-RdpAudit*`, печатает сводку «пройдено/упало» и завершается ненулевым
  кодом при падении.
- `RdpAuditFixtures.ps1` — фикстуры событий Security (4624/4625/4778/4779)
  и Gateway (300/302/200/301) с интерфейсом `EventLogRecord`
  (свойства `Id`, `TimeCreated`, `RecordId`, метод `ToXml()`).
- `EventLogReader.Tests.ps1` — тесты чтения журналов (задачи группы 2.1–2.5,
  2.7, 2.8): извлечение полей, опция 4778/4779, позиция, недоступность журналов.
- `EventNormalizer.Tests.ps1` — тесты нормализации (2.6): единая модель,
  дефолты отсутствующих полей, различение источников по полю `Source`.

## Добавление тестов следующими группами

Создать файл `test/<Область>.Tests.ps1` с функциями `Test-RdpAudit*`.
Раннер подхватит их автоматически — правка `run-tests.ps1` не требуется.
Ассерты: `Assert-True`, `Assert-False`, `Assert-Equal`, `Assert-NotEqual`,
`Assert-Match`, `Assert-NotMatch`, `Assert-NotNull`, `Assert-Null`,
`Assert-Throws`, `Assert-NotThrows` (бросают исключение при провале).