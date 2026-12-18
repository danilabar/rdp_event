#requires -Version 7.0
<#
.SYNOPSIS
    rdp-audit — инструмент аудита RDP-подключений Windows.

.DESCRIPTION
    Точка входа (entry point) инструмента. Диспетчер команд:
      run-once      — однократный анализ с уведомлениями
      dry-run       — пробный прогон: уведомления в консоль/файл, без SMTP
      loop          — непрерывный мониторинг по расписанию
      print-config  — вывод конфигурации (без секретов)
      test-mail     — проверка отправки SMTP-уведомления
      install       — установка запланированной задачи
      uninstall     — удаление запланированной задачи

    Коды возврата:
      0 — успех
      1 — ошибка выполнения
      2 — ошибка использования CLI

    Конфигурация загружается диспетчером ДО выполнения команды; ошибка
    конфигурации печатается в stderr и завершает процесс кодом 1.

.EXAMPLE
    pwsh -File .\rdp-audit.ps1 print-config -config .\config.json

.EXAMPLE
    pwsh -File .\rdp-audit.ps1 run-once -config .\config.json

.EXAMPLE
    pwsh -File .\rdp-audit.ps1 dry-run -config .\config.json -mailOutFile mail.html

.EXAMPLE
    pwsh -File .\rdp-audit.ps1 loop -config .\config.json -maxCycles 2
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # Команда (позиционный параметр)
    [Parameter(Position = 0)]
    [string]$Command,

    # Путь к файлу конфигурации JSON
    [Alias('c')]
    [string]$Config,

    # Не отправлять письма по SMTP: анализ + dry-run уведомления
    # (в консоль или в файл -mailOutFile)
    [switch]$DryRun,

    # Для dry-run: путь к файлу для записи письма
    # (переопределяет scheduling.mailOutFile из конфига)
    [string]$MailOutFile,

    # loop: диагностический режим — выполнить не более N циклов и выйти (0 = бесконечно)
    [int]$MaxCycles = 0,

    # inspect: какой журнал разбирать (Gateway | Security)
    [string]$Source = 'Gateway',

    # inspect: сколько последних событий показать
    [int]$Limit = 5,

    # inspect: дополнительно печатать исходный XML события
    [switch]$Raw
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Принудительно UTF-8 для вывода (кириллица в сообщениях и JSON)
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

# Загрузка модулей из src/
. (Join-Path $PSScriptRoot 'src\Config.ps1')
. (Join-Path $PSScriptRoot 'src\EventNormalizer.ps1')
. (Join-Path $PSScriptRoot 'src\EventLogReader.ps1')
. (Join-Path $PSScriptRoot 'src\Policies.ps1')
. (Join-Path $PSScriptRoot 'src\State.ps1')
. (Join-Path $PSScriptRoot 'src\Notify.ps1')
. (Join-Path $PSScriptRoot 'src\Logger.ps1')
. (Join-Path $PSScriptRoot 'src\ScheduledTask.ps1')

function Show-RdpAuditUsage {
    <# Печатает подсказку по использованию CLI #>
    $usage = @'
rdp-audit — аудит RDP-подключений Windows

Использование:
    rdp-audit.ps1 <команда> [-config <путь>] [параметры]

Команды:
    run-once      Выполнить однократный анализ событий RDP и отправить уведомления
    dry-run       Пробный прогон: уведомления пишутся в консоль/файл, без SMTP
    loop          Непрерывный мониторинг с интервалом scheduling.loopIntervalMinutes
    print-config  Показать текущую конфигурацию (секреты скрыты)
    inspect       Диагностика: показать разобранные поля последних событий журнала
    test-mail     Проверить отправку SMTP-уведомления
    install       Установить задачу мониторинга (Scheduled Task)
    uninstall     Удалить задачу мониторинга (Scheduled Task)

Параметры:
    -config <путь>      Путь к файлу конфигурации JSON
                        (по умолчанию config.json рядом со скриптом)
    -dryRun             Не отправлять письма по SMTP: анализ + dry-run уведомления
                        (в консоль или в файл -mailOutFile)
    -mailOutFile <путь> Для dry-run: путь к файлу для записи письма
                        (переопределяет scheduling.mailOutFile из конфига)
    -maxCycles <N>      loop: ДИАГНОСТИЧЕСКИЙ режим — выполнить N циклов и выйти
                        с кодом 0 (интервал между циклами не выдерживается)
    -source <имя>       inspect: журнал для разбора — Gateway (по умолчанию) или Security
    -limit <N>          inspect: сколько последних событий показать (по умолчанию 5)
    -raw                inspect: печатать исходный XML события
    -whatIf             install/uninstall: показать, что будет сделано, НЕ изменяя
                        Планировщик задач (никакой регистрации/удаления)

install/uninstall (см. README, «Установка расписания»):
    Параметры задачи — секция scheduling.install конфига: at (время ЧЧ:ММ),
    privileges (HighestAvailable | LeastPrivilege), taskName, description, user.
    Повторный install ОБНОВЛЯЕТ существующую задачу (новое расписание);
    uninstall удаляет задачу (если её нет — успех, exit 0).

Коды возврата:
    0 — успех
    1 — ошибка выполнения (конфиг, журнал Security, SMTP, фатальная ошибка loop,
        ошибка регистрации/удаления задачи install/uninstall)
    2 — ошибка использования CLI
'@
    Write-Output $usage
}

function Resolve-RdpAuditConfigPath {
    <# Путь к конфигу: параметр -config или config.json рядом со скриптом #>
    param([string]$Path)
    if (-not [string]::IsNullOrWhiteSpace($Path)) { return $Path }
    return (Join-Path $PSScriptRoot 'config.json')
}

function Get-RdpAuditCliValue {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
        Локальная копия хелпера Config.ps1 (диспетчер не зависит от внутренностей
        модулей).
    #>
    param(
        [AllowNull()]
        [System.Collections.IDictionary]$Dict,
        [string]$Name
    )
    if ($null -eq $Dict) { return $null }
    foreach ($k in $Dict.Keys) {
        if ($null -ne $k -and ([string]$k) -ieq $Name) { return ,$Dict[$k] }
    }
    return $null
}

function Test-RdpAuditNotifyOnError {
    <#
    .SYNOPSIS
        Включена ли опция smtp.notifyOnError (письма о сбоях работы инструмента).
    #>
    param([System.Collections.IDictionary]$Config)
    $smtp = Get-RdpAuditCliValue -Dict $Config -Name 'smtp'
    if ($null -eq $smtp -or $smtp -isnot [System.Collections.IDictionary]) { return $false }
    $v = Get-RdpAuditCliValue -Dict $smtp -Name 'notifyOnError'
    return ($null -ne $v -and $v -is [bool] -and $v)
}

function Send-RdpAuditErrorMailSafe {
    <#
    .SYNOPSIS
        Отправляет письмо об ошибке работы инструмента при smtp.notifyOnError.

    .DESCRIPTION
        В dry-run-режиме письмо пишется в scheduling.mailOutFile / консоль
        (без сети). Сбой отправки письма об ошибке НЕ меняет код возврата
        основной команды: ошибка только логируется (консоль + лог).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)]
        [string]$ErrorText,
        [switch]$DryRun
    )
    if (-not (Test-RdpAuditNotifyOnError -Config $Config)) { return }
    try {
        # dry-run-письмо (консоль) выводим через Console.Out: success-вывод функции
        # иначе был бы проглочен захватом вызова в вызывающем коде
        $errMailOutput = @(Send-RdpAuditErrorMail -Config $Config -ErrorText $ErrorText -DryRun:$DryRun)
        foreach ($line in $errMailOutput) { [Console]::Out.WriteLine("$line") }
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Письмо об ошибке отправлено (smtp.notifyOnError)'
    }
    catch {
        Write-RdpAuditLog -Config $Config -Level 'Error' -Message "Не удалось отправить письмо об ошибке: $($_.Exception.Message)"
    }
}

function Invoke-RdpAuditAnalysisCycle {
    <#
    .SYNOPSIS
        Выполняет ОДИН прогон анализа по каноническому конвейеру State.ps1.

    .DESCRIPTION
        Последовательность: чтение state -> сброс истёкших BF-счётчиков ->
        чтение журналов Security/Gateway с сохранённой позицией -> обновление
        baseline -> применение политик -> сохранение BF-счётчиков и позиций ->
        атомарная запись state -> уведомление (только при подозрительных
        событиях; в dry-run режиме — без сети).

        Фатальные ошибки (недоступность Security, сбой записи state, сбой
        отправки уведомления) — бросаются исключением; вызывающий превращает
        их в exit 1. Недоступность журнала Gateway — нефатальное
        предупреждение (лог/консоль + error-mail при smtp.notifyOnError).

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig).

    .PARAMETER DryRun
        Уведомления в режиме dry-run (файл/консоль, без сетевых вызовов).

    .PARAMETER MailOutFile
        Путь файла для dry-run-письма (переопределяет scheduling.mailOutFile).

    .OUTPUTS
        Число подозрительных событий (int).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [switch]$DryRun,
        [string]$MailOutFile = ''
    )

    $stateSection = Get-RdpAuditCliValue -Dict $Config -Name 'state'
    $statePath = [string](Get-RdpAuditCliValue -Dict $stateSection -Name 'path')
    if ([string]::IsNullOrWhiteSpace($statePath)) {
        throw 'В конфигурации не задан путь к файлу состояния (state.path).'
    }

    Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Прогон анализа: начало'

    # 1. Чтение состояния (файла нет / битый JSON — новое состояние, с Warning)
    $state = Read-RdpAuditState -Path $statePath
    # 2. Сброс истёкших счётчиков brute-force (окно из policies.bruteForce.windowMinutes)
    $state = Reset-RdpAuditExpiredBruteForce -State $state -Config $Config -Now (Get-Date)
    # 3. Чтение журналов с сохранённой позицией
    $sec = Get-RdpAuditSecurityEvents -Config $Config `
        -Position (Get-RdpAuditStatePosition -State $state -Source 'Security')
    $gw = Get-RdpAuditGatewayEvents -Config $Config `
        -Position (Get-RdpAuditStatePosition -State $state -Source 'Gateway')

    $secEvents = @($sec.Events)
    $gwEvents = @($gw.Events)
    $allEvents = @($secEvents) + @($gwEvents)
    Write-RdpAuditLog -Config $Config -Level 'Info' `
        -Message "Событий получено: Security=$($secEvents.Count), Gateway=$($gwEvents.Count)"

    # Журнал Gateway недоступен — предупреждение в лог/консоль, при опции
    # smtp.notifyOnError — письмо-ошибка (не фатально, код возврата 0)
    if ($null -ne $gw.Warning -and "$($gw.Warning)" -ne '') {
        Write-RdpAuditLog -Config $Config -Level 'Warn' -Message "$($gw.Warning)"
        Send-RdpAuditErrorMailSafe -Config $Config -ErrorText "$($gw.Warning)" -DryRun:$DryRun
    }

    # 4. Baseline (автонакопление известных IP) + политики
    $state = Update-RdpAuditStateBaseline -State $state -Config $Config -Events $allEvents
    $pol = Invoke-RdpAuditPolicies -Config $Config -Events $allEvents `
        -Baseline @($state['baseline']) `
        -BruteForce (Get-RdpAuditStateBruteForce -State $state)

    $suspicious = @($pol.Events | Where-Object { $null -ne $_.Severity })
    Write-RdpAuditLog -Config $Config -Level 'Info' -Message "Подозрительных событий: $($suspicious.Count)"
    Write-RdpAuditLog -Config $Config -Level 'Debug' -Message "Срабатываний brute-force за прогон: $(@($pol.BruteForceHits).Count)"

    # 5. Сохранение state (BF-счётчики, позиции источников) — в конце прогона
    $state = Set-RdpAuditStateBruteForce -State $state -BruteForce $pol.BruteForce
    $state = Set-RdpAuditStatePosition -State $state -Source 'Security' -Position $sec.Position
    $state = Set-RdpAuditStatePosition -State $state -Source 'Gateway' -Position $gw.Position
    Write-RdpAuditState -Path $statePath -State $state
    Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Состояние сохранено'

    # 6. Уведомление ТОЛЬКО при наличии подозрительных событий (if ($mail))
    $mail = New-RdpAuditMail -Config $Config -Events $pol.Events
    if ($mail) {
        try {
            # dry-run-письмо (консоль) выводим через Console.Out: success-вывод
            # Send-RdpAuditMail (-DryRun без пути — Write-Output тела) иначе был бы
            # проглочен захватом вызова Invoke-RdpAuditAnalysisCycle в run-once/loop
            $mailOutput = @(Send-RdpAuditMail -Config $Config -Subject $mail.Subject -Body $mail.Body `
                    -DryRun:$DryRun -MailOutFile $MailOutFile)
            foreach ($line in $mailOutput) { [Console]::Out.WriteLine("$line") }
            if ($DryRun) {
                Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Уведомление записано (dry-run, без отправки по SMTP)'
            }
            else {
                Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Уведомление отправлено по SMTP'
            }
        }
        catch {
            # Сбой отправки основного письма — фатально; вызывающий делает exit 1
            # и при smtp.notifyOnError отправляет письмо об ошибке
            throw "Не удалось отправить уведомление: $($_.Exception.Message)"
        }
    }
    else {
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Подозрительных событий нет — уведомление не требуется'
    }

    Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Прогон анализа: завершён'
    return $suspicious.Count
}

function Invoke-RdpAuditRunOnce {
    <#
    .SYNOPSIS
        Команды run-once / dry-run: один прогон анализа и уведомления.

    .DESCRIPTION
        run-once: полный конвейер (чтение -> политики -> state -> уведомления),
        state обновляется в конце прогона. dry-run (команда dry-run или
        run-once -dryRun): уведомления записываются в файл/консоль БЕЗ сетевых
        вызовов. Ошибки конфига ловятся диспетчером; исключение чтения Security
        и сбой отправки основного письма — здесь: понятное сообщение (консоль +
        лог), error-mail при smtp.notifyOnError, exit 1.

    .OUTPUTS
        Код возврата: 0 — успех, 1 — ошибка выполнения.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [switch]$DryRun,
        [string]$MailOutFile = ''
    )
    $cmdName = if ($DryRun) { 'dry-run' } else { 'run-once' }
    Initialize-RdpAuditLogger -Config $Config -Command $cmdName | Out-Null
    try {
        $suspicious = Invoke-RdpAuditAnalysisCycle -Config $Config -DryRun:$DryRun -MailOutFile $MailOutFile
        if ($DryRun) {
            [Console]::Out.WriteLine("Анализ завершён: подозрительных событий — $suspicious (dry-run, письмо без SMTP).")
        }
        else {
            [Console]::Out.WriteLine("Анализ завершён: подозрительных событий — $suspicious.")
        }
        return 0
    }
    catch {
        $msg = $_.Exception.Message
        Write-RdpAuditLog -Config $Config -Level 'Error' -Message "Ошибка выполнения: $msg"
        Send-RdpAuditErrorMailSafe -Config $Config -ErrorText $msg -DryRun:$DryRun
        return 1
    }
}

function Invoke-RdpAuditLoop {
    <#
    .SYNOPSIS
        Команда loop: непрерывный мониторинг с интервалом из конфига.

    .DESCRIPTION
        Каждый цикл — полный прогон анализа (как run-once), затем пауза
        scheduling.loopIntervalMinutes (минуты; интерпретация задокументирована).
        Остановка: Ctrl+C ([Console]::CancelKeyPress -> флаг, корректный выход
        с кодом 0) или фатальная ошибка цикла (конфиг/чтение Security/SMTP) —
        выход с кодом 1. State обновляется в конце каждого цикла; циклы
        логируются.

        Диагностический параметр -maxCycles <N>: после N циклов выход с кодом 0;
        ИНТЕРВАЛ МЕЖДУ ЦИКЛАМИ В ЭТОМ РЕЖИМЕ НЕ ВЫДЕРЖИВАЕТСЯ (циклы идут
        подряд) — режим предназначен для проверки работы loop, а не для
        эксплуатации.

    .OUTPUTS
        Код возврата: 0 — успех (в т.ч. остановка по Ctrl+C / -maxCycles),
        1 — фатальная ошибка, 2 — невалидный -maxCycles.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [switch]$DryRun,
        [string]$MailOutFile = '',
        [int]$MaxCycles = 0
    )
    if ($MaxCycles -lt 0) {
        [Console]::Error.WriteLine('Ошибка: параметр -maxCycles должен быть неотрицательным целым числом.')
        return 2
    }
    Initialize-RdpAuditLogger -Config $Config -Command 'loop' | Out-Null

    $intervalMin = 60
    $scheduling = Get-RdpAuditCliValue -Dict $Config -Name 'scheduling'
    if ($null -ne $scheduling -and $scheduling -is [System.Collections.IDictionary]) {
        $iv = Get-RdpAuditCliValue -Dict $scheduling -Name 'loopIntervalMinutes'
        if ($null -ne $iv -and [int]$iv -ge 1) { $intervalMin = [int]$iv }
    }

    $script:RdpAuditLoopCancelRequested = $false
    $handler = [System.ConsoleCancelEventHandler]{
        param($sender, $e)
        # Флаг остановки; e.Cancel = $true подавляет немедленное завершение
        # процесса — выход произойдёт штатно (код 0) после текущей операции
        $script:RdpAuditLoopCancelRequested = $true
        $e.Cancel = $true
    }
    # Статические события консоли в PS 7 подключаются через add_/remove_-методы
    [Console]::add_CancelKeyPress($handler)
    try {
        $cycle = 0
        while ($true) {
            $cycle++
            Write-RdpAuditLog -Config $Config -Level 'Info' -Message "Цикл ${cycle}: начало анализа"
            try {
                Invoke-RdpAuditAnalysisCycle -Config $Config -DryRun:$DryRun -MailOutFile $MailOutFile
                Write-RdpAuditLog -Config $Config -Level 'Info' -Message "Цикл ${cycle}: завершён, состояние обновлено"
            }
            catch {
                $msg = $_.Exception.Message
                Write-RdpAuditLog -Config $Config -Level 'Error' -Message "Ошибка выполнения: $msg"
                Send-RdpAuditErrorMailSafe -Config $Config -ErrorText $msg -DryRun:$DryRun
                Write-RdpAuditLog -Config $Config -Level 'Error' -Message "Цикл ${cycle}: фатальная ошибка, режим loop остановлен"
                return 1
            }

            if ($MaxCycles -gt 0 -and $cycle -ge $MaxCycles) {
                Write-RdpAuditLog -Config $Config -Level 'Info' `
                    -Message "loop: лимит циклов -maxCycles ($MaxCycles) достигнут, завершение"
                return 0
            }

            # Интервал между циклами (минуты из конфига; пауза чанками по 1 с —
            # быстрая реакция на Ctrl+C). В диагностическом режиме -maxCycles
            # пауза не выдерживается (задокументировано в usage).
            if ($MaxCycles -eq 0) {
                Write-RdpAuditLog -Config $Config -Level 'Info' -Message "Следующий цикл через $intervalMin мин (Ctrl+C — остановка)"
                $remaining = $intervalMin * 60
                while ($remaining -gt 0 -and -not $script:RdpAuditLoopCancelRequested) {
                    Start-Sleep -Seconds 1
                    $remaining--
                }
            }

            if ($script:RdpAuditLoopCancelRequested) {
                Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'loop: остановлен по Ctrl+C'
                break
            }
        }
        return 0
    }
    finally {
        [Console]::remove_CancelKeyPress($handler)
    }
}

function Invoke-RdpAuditTestMail {
    <#
    .SYNOPSIS
        Команда test-mail: отправка тестового письма по SMTP-конфигу.

    .DESCRIPTION
        Тестовое письмо (Subject «rdp-audit: тестовое письмо», короткое HTML-тело
        с датой). Реальная отправка по SMTP-конфигу; при недоступности сервера —
        понятное сообщение (консоль + лог) и код 1. Опция -dryRun — вывод
        письма в консоль/файл (-mailOutFile), без сети.

    .OUTPUTS
        Код возврата: 0 — успех, 1 — ошибка.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [switch]$DryRun,
        [string]$MailOutFile = ''
    )
    Initialize-RdpAuditLogger -Config $Config -Command 'test-mail' | Out-Null

    $subject = 'rdp-audit: тестовое письмо'
    $runDate = (Get-Date).ToString('dd.MM.yyyy HH:mm:ss')
    $body = @"
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>rdp-audit: тестовое письмо</title>
</head>
<body>
<h1>rdp-audit: тестовое письмо</h1>
<p>Дата и время: $runDate</p>
<p>Письмо сформировано для проверки SMTP-конфигурации rdp-audit.</p>
</body>
</html>
"@

    try {
        Send-RdpAuditMail -Config $Config -Subject $subject -Body $body -DryRun:$DryRun -MailOutFile $MailOutFile
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message 'Тестовое письмо отправлено успешно'
        [Console]::Out.WriteLine('Тестовое письмо отправлено успешно.')
        return 0
    }
    catch {
        $msg = "Не удалось отправить тестовое письмо: $($_.Exception.Message)"
        Write-RdpAuditLog -Config $Config -Level 'Error' -Message $msg
        return 1
    }
}

function Invoke-RdpAuditInspect {
    <#
    .SYNOPSIS
        Диагностика разбора журналов: печатает последние события и результат их
        нормализации. Только чтение — позиции, состояние и письма не меняются.

    .DESCRIPTION
        Нужна для проверки на реальном хосте: видно, какие поля удалось прочитать
        из XML (именованные Data, позиционные Data, UserData/EventInfo) и что из них
        получилось в Account/IpSource/Details. Код возврата: 0 — успех,
        1 — журнал недоступен, 2 — неверные параметры.

    .PARAMETER Config
        Словарь конфигурации (events.gatewayLogName, events.processEventIds).

    .PARAMETER Source
        'Gateway' (по умолчанию) или 'Security'.

    .PARAMETER Limit
        Сколько последних событий показать (1..100).

    .PARAMETER Raw
        Печатать исходный XML события целиком.
    #>
    param(
        [AllowNull()]$Config,
        [string]$Source = 'Gateway',
        [int]$Limit = 5,
        [switch]$Raw
    )

    $sourceName = "$Source".Trim()
    if ($sourceName -notin @('Gateway', 'Security')) {
        [Console]::Error.WriteLine("Неверный источник: $sourceName (ожидается Gateway или Security)")
        return 2
    }
    if ($Limit -lt 1 -or $Limit -gt 100) {
        [Console]::Error.WriteLine("Неверное значение -limit: $Limit (допустимо 1..100)")
        return 2
    }

    if ($sourceName -eq 'Gateway') {
        $logName = Get-RdpAuditGatewayLogName -Config $Config
        $ids = @(300, 302, 200, 301)
    }
    else {
        $logName = 'Security'
        $ids = @(Get-RdpAuditSecurityEventIds -Config $Config)
    }

    try {
        $records = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = $ids } -MaxEvents $Limit -ErrorAction Stop)
    }
    catch {
        [Console]::Error.WriteLine("Не удалось прочитать журнал '$logName': $($_.Exception.Message)")
        return 1
    }

    if ($records.Count -eq 0) {
        [Console]::Out.WriteLine("В журнале '$logName' нет событий с ID $($ids -join ', ').")
        return 0
    }

    [Console]::Out.WriteLine("Журнал: $logName")
    [Console]::Out.WriteLine("ID событий: $($ids -join ', '); показано $($records.Count) последних")
    $index = 0
    foreach ($record in $records) {
        $index++
        [Console]::Out.WriteLine('')
        [Console]::Out.WriteLine(("--- [{0}] EventID {1}, {2:yyyy-MM-dd HH:mm:ss}, запись #{3} ---" -f $index, $record.Id, $record.TimeCreated, $record.RecordId))

        $data = Get-RdpAuditXmlEventData -XmlText $record.ToXml()
        if ($data.Count -gt 0) {
            [Console]::Out.WriteLine('  Поля события:')
            foreach ($key in $data.Keys) {
                [Console]::Out.WriteLine(("    {0} = [{1}]" -f $key, $data[$key]))
            }
        }
        else {
            [Console]::Out.WriteLine('  Поля события: (не распознаны)')
        }

        if ($sourceName -eq 'Gateway') {
            $normalized = ConvertFrom-RdpAuditGatewayEvent -Record $record
        }
        else {
            $normalized = ConvertFrom-RdpAuditSecurityEvent -Record $record
        }

        if ($null -eq $normalized) {
            [Console]::Out.WriteLine('  Результат нормализации: событие не участвует в аудите (не RDP-вход)')
        }
        else {
            [Console]::Out.WriteLine(("  Результат нормализации: Account='{0}' Domain='{1}' IpSource='{2}' LogonType={3}" -f $normalized.Account, $normalized.Domain, $normalized.IpSource, $normalized.LogonType))
            [Console]::Out.WriteLine(("  Details: {0}" -f $normalized.Details))
        }

        if ($Raw) {
            [Console]::Out.WriteLine('  XML:')
            [Console]::Out.WriteLine($record.ToXml())
        }
    }

    return 0
}

# --- Диспетчер команд ---
$Command = "$Command".Trim()
if ([string]::IsNullOrWhiteSpace($Command)) {
    Show-RdpAuditUsage
    exit 2
}

$knownCommands = @('run-once', 'dry-run', 'loop', 'print-config', 'inspect', 'test-mail', 'install', 'uninstall')
if ($Command.ToLower() -notin $knownCommands) {
    [Console]::Error.WriteLine("Неизвестная команда: $Command")
    Show-RdpAuditUsage
    exit 2
}

# Конфигурация загружается диспетчером ДО выполнения команды:
# ошибка конфигурации (файл не найден, невалидный JSON, невалидные поля) —
# понятное сообщение в stderr и код возврата 1
try {
    $cfgPath = Resolve-RdpAuditConfigPath -Path $Config
    $cfg = Get-RdpAuditConfig -Path $cfgPath
}
catch {
    [Console]::Error.WriteLine("Ошибка конфигурации: $($_.Exception.Message)")
    exit 1
}

switch ($Command.ToLower()) {
    'print-config' {
        try {
            $display = Get-RdpAuditDisplayConfig -Config $cfg
            $display | ConvertTo-Json -Depth 10
            exit 0
        }
        catch {
            [Console]::Error.WriteLine("Ошибка: $($_.Exception.Message)")
            exit 1
        }
    }
    'run-once' {
        $exitCode = Invoke-RdpAuditRunOnce -Config $cfg -DryRun:$DryRun -MailOutFile $MailOutFile
        exit $exitCode
    }
    'dry-run' {
        $exitCode = Invoke-RdpAuditRunOnce -Config $cfg -DryRun -MailOutFile $MailOutFile
        exit $exitCode
    }
    'loop' {
        $exitCode = Invoke-RdpAuditLoop -Config $cfg -DryRun:$DryRun -MailOutFile $MailOutFile -MaxCycles $MaxCycles
        exit $exitCode
    }
    'inspect' {
        $exitCode = Invoke-RdpAuditInspect -Config $cfg -Source $Source -Limit $Limit -Raw:$Raw
        exit $exitCode
    }
    'test-mail' {
        $exitCode = Invoke-RdpAuditTestMail -Config $cfg -DryRun:$DryRun -MailOutFile $MailOutFile
        exit $exitCode
    }
    'install' {
        try {
            Install-RdpAuditScheduledTask -Config $cfg -ConfigPath $cfgPath
            exit 0
        }
        catch {
            # Write-RdpAuditLog с уровнем Error сам дублирует сообщение в stderr
            Write-RdpAuditLog -Config $cfg -Level 'Error' -Message "Ошибка установки задачи: $($_.Exception.Message)"
            exit 1
        }
    }
    'uninstall' {
        try {
            Uninstall-RdpAuditScheduledTask -Config $cfg
            exit 0
        }
        catch {
            Write-RdpAuditLog -Config $cfg -Level 'Error' -Message "Ошибка удаления задачи: $($_.Exception.Message)"
            exit 1
        }
    }
}