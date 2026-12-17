#requires -Version 7.0
<#
.SYNOPSIS
    Тесты состояния и идемпотентности (группа 4, src/State.ps1):
    4.1 структура/чтение/атомарная запись/битый JSON,
    4.2 идемпотентность прогонов (композиция Read->Get->Set->Write),
    4.3 автонакопление baseline (успешные подключения, whitelist),
    4.4 хранение и сброс счётчиков brute-force.
#>

# Раннер подключает Config, EventNormalizer, EventLogReader и фикстуры.
# Модули политик и состояния подключаем здесь (правка раннера не требуется).
. (Join-Path $PSScriptRoot '..\src\Policies.ps1')
. (Join-Path $PSScriptRoot '..\src\State.ps1')

#region Хелперы тестов

function New-StateTestEvent {
    <# Конструктор нормализованного события для тестов state (обёртка New-RdpAuditEvent) #>
    param(
        [datetime]$Time = [datetime]'2026-12-15T10:00:00',
        [string]$Source = 'Security',
        [int]$EventId = 4624,
        [string]$IpSource = '',
        [int]$LogonType = 0,
        [string]$Details = 'Тестовое событие'
    )
    New-RdpAuditEvent -Time $Time -Source $Source -EventId $EventId -Account '' -Domain '' `
        -IpSource $IpSource -LogonType $LogonType -Details $Details
}

function Get-StateTestTempDir {
    <#
    Возвращает уникальную временную папку под $env:TEMP\opencode\rdp-g4-test\
    (создаёт её). Тест обязан удалить папку в finally.
    #>
    $root = Join-Path $env:TEMP 'opencode\rdp-g4-test'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $dir = Join-Path $root ('g4-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

#endregion

#region 4.1 Структура, чтение, атомарная запись

function Test-RdpAuditStateNewEmpty {
    <#
    Проверка 4.1: New-RdpAuditState — пустое состояние: version 1, позиции Security/Gateway
    равны $null, baseline — пустой массив, bruteForce — пустой словарь.
    #>
    $state = New-RdpAuditState
    Assert-NotNull $state -Message 'New-RdpAuditState должен возвращать состояние'
    Assert-True ($state -is [System.Collections.IDictionary]) -Message 'Состояние — словарь'
    Assert-Equal 1 ([int]$state['version']) -Message 'version = 1'
    Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Security') -Message 'Позиция Security = $null'
    Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Gateway') -Message 'Позиция Gateway = $null'
    Assert-Equal 0 @($state['baseline']).Count -Message 'baseline пуст'
    Assert-Equal 0 @($state['bruteForce'].Keys).Count -Message 'bruteForce пуст'
}

function Test-RdpAuditStateReadNoFile {
    <#
    Проверка 4.1: Read-RdpAuditState для несуществующего файла — новое состояние,
    без исключения (информационное сообщение — verbose, не проверяем).
    #>
    $dir = Get-StateTestTempDir
    try {
        $missing = Join-Path $dir ('no-' + [guid]::NewGuid().ToString('N') + '.json')
        $state = Read-RdpAuditState -Path $missing
        Assert-NotNull $state
        Assert-Equal 1 ([int]$state['version'])
        Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Security')
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateWriteReadRoundtrip {
    <#
    Проверка 4.1: запись -> чтение сохраняет version, positions (recordId/lastTime),
    baseline и bruteForce-счётчики; незаданный источник возвращает $null.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $state = New-RdpAuditState
        $state = Set-RdpAuditStatePosition -State $state -Source 'Security' `
            -Position @{ recordId = [long]105; lastTime = [datetime]'2026-12-15T10:05:00' }
        $state['baseline'] = @('10.0.0.5', '10.0.0.6')
        $state['bruteForce'] = @{
            '10.0.0.9' = @{ count = 2; windowStart = [datetime]'2026-12-15T10:00:00'; lastSeen = [datetime]'2026-12-15T10:01:00' }
        }
        Write-RdpAuditState -Path $path -State $state

        $read = Read-RdpAuditState -Path $path
        Assert-NotNull $read
        Assert-Equal 1 ([int]$read['version'])

        $pos = Get-RdpAuditStatePosition -State $read -Source 'Security'
        Assert-NotNull $pos -Message 'Позиция Security сохранена'
        Assert-True ($pos -is [System.Collections.IDictionary]) -Message 'Позиция — хеш-таблица'
        Assert-Equal 105 ([long]$pos['recordId']) -Message 'recordId сохранён'
        Assert-Equal ([datetime]'2026-12-15T10:05:00') ([datetime]$pos['lastTime']) -Message 'lastTime сохранён'
        Assert-Null (Get-RdpAuditStatePosition -State $read -Source 'Gateway') -Message 'Gateway не задан -> $null'

        $bl = @($read['baseline'])
        Assert-Equal 2 $bl.Count
        Assert-True ($bl -contains '10.0.0.5')
        Assert-True ($bl -contains '10.0.0.6')

        $bf = Get-RdpAuditStateBruteForce -State $read
        Assert-Equal 2 $bf['10.0.0.9']['count'] -Message 'count счётчика сохранён'
        Assert-Equal ([datetime]'2026-12-15T10:00:00') ([datetime]$bf['10.0.0.9']['windowStart']) -Message 'windowStart сохранён'
        Assert-Equal ([datetime]'2026-12-15T10:01:00') ([datetime]$bf['10.0.0.9']['lastSeen']) -Message 'lastSeen сохранён'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateWriteAtomic {
    <#
    Проверка 4.1: атомарность записи — после записи файл валиден (парсится как JSON),
    в каталоге ровно один файл (временный .tmp-файл не остаётся).
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $state = New-RdpAuditState
        $state['baseline'] = @('10.0.0.5')
        Write-RdpAuditState -Path $path -State $state

        Assert-True (Test-Path -LiteralPath $path -PathType Leaf) -Message 'Файл состояния создан'
        $files = @(Get-ChildItem -LiteralPath $dir -File)
        Assert-Equal 1 $files.Count -Message 'После записи в каталоге ровно один файл (временный не остаётся)'
        Assert-True ($files[0].Name -eq 'state.json') -Message 'Единственный файл — целевой state.json'

        $parsed = Get-Content -LiteralPath $path -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
        Assert-Equal 1 ([int]$parsed['version']) -Message 'Записанный JSON валиден, version = 1'
        Assert-Equal 1 @($parsed['baseline']).Count -Message 'Записанный JSON содержит baseline'

        # повторная запись поверх существующего файла тоже атомарна
        $state['baseline'] = @('10.0.0.5', '10.0.0.7')
        Write-RdpAuditState -Path $path -State $state
        Assert-Equal 1 @(Get-ChildItem -LiteralPath $dir -File).Count -Message 'Замена не оставляет временных файлов'
        $parsed2 = Get-Content -LiteralPath $path -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
        Assert-Equal 2 @($parsed2['baseline']).Count -Message 'Замена записала новые данные'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateWriteCreatesDirectory {
    <#
    Проверка 4.1: Write-RdpAuditState создаёт каталог при необходимости.
    #>
    $root = Join-Path $env:TEMP 'opencode\rdp-g4-test'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $dir = Join-Path $root ('g4-' + [guid]::NewGuid().ToString('N'))
    try {
        $path = Join-Path $dir ('sub\deep\state.json')   # каталоги не существуют
        Write-RdpAuditState -Path $path -State (New-RdpAuditState)
        Assert-True (Test-Path -LiteralPath $path -PathType Leaf) -Message 'Файл создан в созданном каталоге'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        if (Test-Path -LiteralPath $root -PathType Container) {
            # подкаталоги g4-* после тестов не остаются
            $left = @(Get-ChildItem -LiteralPath $root -Directory)
            if ($left.Count -eq 0) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Test-RdpAuditStateReadInvalidJson {
    <#
    Проверка 4.1: невалидный JSON -> предупреждение (warning) и НОВОЕ состояние,
    анализ не роняется (исключения нет).
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        [System.IO.File]::WriteAllText($path, '{это не json', [System.Text.UTF8Encoding]::new($false))
        $out = & { Read-RdpAuditState -Path $path } 3>&1
        $text = ($out | Out-String)
        Assert-Match $text 'состояни' -Message 'Должно быть предупреждение о чтении state'
        $state = Read-RdpAuditState -Path $path
        Assert-NotNull $state -Message 'Битый JSON: возвращается новое состояние'
        Assert-Equal 1 ([int]$state['version'])
        Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Security')
        Assert-Equal 0 @($state['baseline']).Count
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateReadEmptyFile {
    <#
    Проверка 4.1: пустой файл -> предупреждение + новое состояние, исключения нет.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        [System.IO.File]::WriteAllText($path, '', [System.Text.UTF8Encoding]::new($false))
        $out = & { Read-RdpAuditState -Path $path } 3>&1
        Assert-Match ($out | Out-String) 'состояни' -Message 'Пустой файл -> предупреждение'
        $state = Read-RdpAuditState -Path $path
        Assert-Equal 1 ([int]$state['version'])
        Assert-Equal 0 @($state['baseline']).Count
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateReadUnknownVersion {
    <#
    Проверка 4.1: неизвестная version -> предупреждение, данные трактуются как
    текущая версия (1), содержимое позиций/baseline сохраняется.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $raw = '{"version": 99, "positions": { "Security": { "recordId": 42, "lastTime": "2026-12-15T10:00:00" } }, "baseline": ["10.0.0.5"]}'
        [System.IO.File]::WriteAllText($path, $raw, [System.Text.UTF8Encoding]::new($false))
        $out = & { Read-RdpAuditState -Path $path } 3>&1
        Assert-Match ($out | Out-String) 'верси' -Message 'Неизвестная версия -> предупреждение'
        $state = Read-RdpAuditState -Path $path
        Assert-Equal 1 ([int]$state['version']) -Message 'version трактуется как текущая (1)'
        Assert-Equal 42 ([long](Get-RdpAuditStatePosition -State $state -Source 'Security')['recordId']) -Message 'Позиция сохранена'
        Assert-True (@($state['baseline']) -contains '10.0.0.5') -Message 'baseline сохранён'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateReadPartialJson {
    <#
    Проверка 4.1: файл с неполной структурой (только baseline) дополняется дефолтами —
    отсутствующие секции не роняют чтение.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        [System.IO.File]::WriteAllText($path, '{"baseline": ["10.0.0.5"]}', [System.Text.UTF8Encoding]::new($false))
        $state = Read-RdpAuditState -Path $path
        Assert-Equal 1 ([int]$state['version'])
        Assert-True (@($state['baseline']) -contains '10.0.0.5') -Message 'baseline из файла'
        Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Security') -Message 'Позиции нет -> $null'
        Assert-Equal 0 @($state['bruteForce'].Keys).Count
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateWriteError {
    <#
    Проверка 4.1: ошибка записи -> исключение с понятным сообщением.
    Имитация: путь, чей «каталог» на самом деле файл (запись невозможна).
    #>
    $dir = Get-StateTestTempDir
    try {
        $blocker = Join-Path $dir 'blocker'
        [System.IO.File]::WriteAllText($blocker, 'file', [System.Text.UTF8Encoding]::new($false))
        $badPath = Join-Path $blocker 'state.json'
        $ex = Assert-Throws -ScriptBlock { Write-RdpAuditState -Path $badPath -State (New-RdpAuditState) } `
            -Message 'Запись state в невозможное место должна бросать исключение'
        Assert-NotNull $ex
        Assert-Match $ex.Message 'Не удалось записать файл состояния' -Message 'Сообщение об ошибке записи понятное'
        # временный файл не остался
        Assert-Equal 1 @(Get-ChildItem -LiteralPath $dir -File).Count -Message 'Побочных файлов не осталось'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStatePositionSetVariants {
    <#
    Проверка 4.1: Set/Get позиции — принимает IDictionary и PSCustomObject (форматы
    читателя), регистр ключей не важен; сброс через $null.
    #>
    $state = New-RdpAuditState

    # IDictionary (как результат .Position читателя)
    $state = Set-RdpAuditStatePosition -State $state -Source 'Security' `
        -Position @{ recordId = [long]100; lastTime = [datetime]'2026-12-15T10:00:00' }
    $pos = Get-RdpAuditStatePosition -State $state -Source 'Security'
    Assert-Equal 100 ([long]$pos['recordId'])
    Assert-Equal ([datetime]'2026-12-15T10:00:00') ([datetime]$pos['lastTime'])

    # PSCustomObject (как после ConvertFrom-Json без -AsHashtable)
    $state = Set-RdpAuditStatePosition -State $state -Source 'Gateway' `
        -Position ([pscustomobject]@{ recordId = [long]7; lastTime = $null })
    $posGw = Get-RdpAuditStatePosition -State $state -Source 'Gateway'
    Assert-Equal 7 ([long]$posGw['recordId'])
    Assert-Null $posGw['lastTime']

    # Сброс к «первый запуск»
    $state = Set-RdpAuditStatePosition -State $state -Source 'Security' -Position $null
    Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Security') -Message 'Position $null -> первый запуск'
}

#endregion

#region 4.2 Идемпотентность прогонов (композиция Read->Get->Set->Write)

function Test-RdpAuditStateIdempotentRunOnce {
    <#
    Проверка 4.2(а): два прогона через композицию Read_RdpAuditState ->
    Get-RdpAuditSecurityEvents (с позицией) -> Set-RdpAuditStatePosition -> Write:
    второй прогон с сохранённой позицией даёт 0 новых событий (уведомление не
    формируется); новое событие обрабатывается только оно.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $cfg = @{
            events = @{
                processEventIds  = @(4778, 4779)
                gatewayLogName   = 'Microsoft-Windows-TerminalServices-Gateway/Operational'
                readEventLogs    = $true
            }
        }
        $fixtures = Get-RdpAuditSecurityFixtures

        # Прогон 1: пустой state -> вся история (5 событий)
        $state = New-RdpAuditState
        Assert-Null (Get-RdpAuditStatePosition -State $state -Source 'Security') -Message 'Прогон 1: позиция = $null'
        $sec1 = Get-RdpAuditSecurityEvents -Config $cfg -Position (Get-RdpAuditStatePosition -State $state -Source 'Security') -Records $fixtures
        Assert-Equal 5 @($sec1.Events).Count -Message 'Прогон 1: обработаны все события'
        $state = Set-RdpAuditStatePosition -State $state -Source 'Security' -Position $sec1.Position
        Write-RdpAuditState -Path $path -State $state

        # Прогон 2: state прочитан, та же выборка журнала -> 0 новых событий
        $state2 = Read-RdpAuditState -Path $path
        $pos2 = Get-RdpAuditStatePosition -State $state2 -Source 'Security'
        Assert-NotNull $pos2 -Message 'Прогон 2: позиция сохранена в state'
        Assert-Equal 105 ([long]$pos2['recordId'])
        $sec2 = Get-RdpAuditSecurityEvents -Config $cfg -Position $pos2 -Records $fixtures
        Assert-Equal 0 @($sec2.Events).Count -Message 'Прогон 2 без новых событий: 0 событий'
        Assert-Equal 0 @($sec2.Events | Where-Object { $null -ne $_.Severity }).Count `
            -Message 'Прогон 2: подозрительных событий нет — уведомление не формируется'

        # Новое событие в журнале -> обрабатывается только оно, позиция продвигается
        $newRec = New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:06:00') -RecordId 106 `
            -EventData @{ TargetUserName = 'hacker'; TargetDomainName = 'WORKGROUP'; LogonType = '10'; IpAddress = '10.0.0.99' }
        $sec3 = Get-RdpAuditSecurityEvents -Config $cfg -Position $pos2 -Records @($fixtures + $newRec)
        Assert-Equal 1 @($sec3.Events).Count -Message 'Новое событие: обрабатывается только оно'
        Assert-Equal 106 ([long]$sec3.Position['recordId']) -Message 'Позиция продвинута до 106'

        # и повторный прогон после продвижения — снова 0
        $state3 = Set-RdpAuditStatePosition -State $state2 -Source 'Security' -Position $sec3.Position
        Write-RdpAuditState -Path $path -State $state3
        $state4 = Read-RdpAuditState -Path $path
        $sec4 = Get-RdpAuditSecurityEvents -Config $cfg -Position (Get-RdpAuditStatePosition -State $state4 -Source 'Security') -Records @($fixtures + $newRec)
        Assert-Equal 0 @($sec4.Events).Count -Message 'Прогон после продвижения: снова 0 новых'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateIdempotentGateway {
    <#
    Проверка 4.2: то же для Gateway-источника: повторный прогон с сохранённой
    позицией не возвращает старые события.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $cfg = @{ events = @{ processEventIds = @(4778, 4779); gatewayLogName = 'Microsoft-Windows-TerminalServices-Gateway/Operational'; readEventLogs = $true } }
        $gw = Get-RdpAuditGatewayFixtures

        $state = New-RdpAuditState
        $res1 = Get-RdpAuditGatewayEvents -Config $cfg -Position (Get-RdpAuditStatePosition -State $state -Source 'Gateway') -Records $gw
        Assert-Equal 5 @($res1.Events).Count
        $state = Set-RdpAuditStatePosition -State $state -Source 'Gateway' -Position $res1.Position
        Write-RdpAuditState -Path $path -State $state

        $state2 = Read-RdpAuditState -Path $path
        $res2 = Get-RdpAuditGatewayEvents -Config $cfg -Position (Get-RdpAuditStatePosition -State $state2 -Source 'Gateway') -Records $gw
        Assert-Equal 0 @($res2.Events).Count -Message 'Повторный прогон Gateway: 0 новых событий'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region 4.3 Автонакопление baseline

function Test-RdpAuditStateBaselineLearnSuccessful {
    <#
    Проверка 4.3 («IP успешного подключения добавляется в baseline»):
    Security 4624 (LogonType 10) и Gateway 300 с непустым IpSource — добавляются;
    4625 (неудача), 302 (разрыв) и события без IP — не добавляются; дублей нет.
    #>
    $cfg = Get-RdpAuditConfigDefaults # autoLearnBaseline = true, whitelist пуст
    $events = @(
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:00:00') -Source 'Security' -EventId 4624 -LogonType 10 -IpSource '10.0.0.5' -Details 'Успешный вход по RDP (тип входа 10)'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:01:00') -Source 'Gateway' -EventId 300 -IpSource '10.0.0.6'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:02:00') -Source 'Security' -EventId 4625 -IpSource '10.0.0.7'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:03:00') -Source 'Security' -EventId 4624 -LogonType 10 -IpSource ''),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:04:00') -Source 'Gateway' -EventId 302 -IpSource '10.0.0.8'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:05:00') -Source 'Security' -EventId 4624 -LogonType 10 -IpSource '10.0.0.5'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:06:00') -Source 'Security' -EventId 4778 -IpSource '10.0.0.9')
    )
    $state = New-RdpAuditState
    $state = Update-RdpAuditStateBaseline -State $state -Config $cfg -Events $events
    Assert-True ($state -is [System.Collections.IDictionary]) -Message 'Функция возвращает state'
    $bl = @($state['baseline'])
    Assert-True ($bl -contains '10.0.0.5') -Message '4624 LogonType 10 (успешный вход) добавлен в baseline'
    Assert-True ($bl -contains '10.0.0.6') -Message 'Gateway 300 (успешное подключение) добавлен в baseline'
    Assert-False ($bl -contains '10.0.0.7') -Message '4625 (неудачная попытка) не попадает в baseline'
    Assert-False ($bl -contains '10.0.0.8') -Message '302 (разрыв) не попадает в baseline'
    Assert-False ($bl -contains '10.0.0.9') -Message '4778 (переподключение сеанса) не попадает в baseline'
    Assert-Equal 2 $bl.Count -Message 'Дублей в baseline нет (10.0.0.5 не повторён)'
}

function Test-RdpAuditStateBaselineWhitelistSkipped {
    <#
    Проверка 4.3 («IP из whitelist не дублируется в baseline» / не добавляется):
    IP успешных подключений из policies.whitelist в baseline не попадают,
    остальные — попадают.
    #>
    $cfg = Get-RdpAuditConfigDefaults
    $cfg['policies']['whitelist'] = @('10.0.0.7', '10.0.0.90')
    $events = @(
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:00:00') -Source 'Security' -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:01:00') -Source 'Gateway' -EventId 300 -IpSource '10.0.0.6')
    )
    $state = New-RdpAuditState
    $state = Update-RdpAuditStateBaseline -State $state -Config $cfg -Events $events
    $bl = @($state['baseline'])
    Assert-False ($bl -contains '10.0.0.7') -Message 'Whitelisted IP успешного подключения не добавляется'
    Assert-True ($bl -contains '10.0.0.6') -Message 'Не-whitelisted IP добавляется'
    Assert-Equal 1 $bl.Count
}

function Test-RdpAuditStateBaselineNoDuplicates {
    <#
    Проверка 4.3: IP, уже присутствующий в baseline (в т.ч. из-за повторного
    подключения), не дублируется — количество вхождений остаётся 1.
    #>
    $cfg = Get-RdpAuditConfigDefaults
    $state = New-RdpAuditState
    $state['baseline'] = @('10.1.1.5')
    $events = @(
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:00:00') -Source 'Security' -EventId 4624 -LogonType 10 -IpSource '10.1.1.5'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:01:00') -Source 'Gateway' -EventId 300 -IpSource '10.1.1.5'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:02:00') -Source 'Gateway' -EventId 300 -IpSource '10.0.0.6'),
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:03:00') -Source 'Gateway' -EventId 300 -IpSource '10.0.0.6')
    )
    $state = Update-RdpAuditStateBaseline -State $state -Config $cfg -Events $events
    $bl = @($state['baseline'])
    Assert-Equal 1 (@($bl | Where-Object { $_ -eq '10.1.1.5' }).Count) -Message 'Существующий IP не дублируется'
    Assert-Equal 1 (@($bl | Where-Object { $_ -eq '10.0.0.6' }).Count) -Message 'Новый IP не дублируется при повторном событии'
    Assert-Equal 2 $bl.Count
}

function Test-RdpAuditStateBaselineDisabled {
    <#
    Проверка 4.3: при выключенной опции state.autoLearnBaseline успешные
    подключения не накапливаются.
    #>
    $cfg = Get-RdpAuditConfigDefaults
    $cfg['state']['autoLearnBaseline'] = $false
    $events = @(
        (New-StateTestEvent -Time ([datetime]'2026-12-15T10:00:00') -Source 'Security' -EventId 4624 -LogonType 10 -IpSource '10.0.0.5')
    )
    $state = New-RdpAuditState
    $state = Update-RdpAuditStateBaseline -State $state -Config $cfg -Events $events
    Assert-Equal 0 @($state['baseline']).Count -Message 'Выключенная опция: baseline не пополняется'
}

#endregion

#region 4.4 Счётчики brute-force

function Test-RdpAuditStateBruteForcePersistAcrossRuns {
    <#
    Проверка 4.4 (сохранение между прогонами): счётчики пишутся в state, читаются
    из JSON, повторная подача уже учтённых событий не начисляется (lastSeen сохранён
    как есть), новое событие в окне начисляется поверх.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $cfg = Get-RdpAuditConfigDefaults # bruteForce enabled, maxFailures 5, windowMinutes 10
        $ip = '192.0.2.10'

        # Прогон 1: два события ниже порога -> счётчик 2
        $state = New-RdpAuditState
        $bf = Get-RdpAuditStateBruteForce -State $state
        Assert-Equal 0 @($bf.Keys).Count -Message 'Начальный словарь счётчиков пуст'
        $evs1 = @(
            (New-StateTestEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
            (New-StateTestEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip)
        )
        $pol1 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs1 -Baseline $null -BruteForce $bf
        Assert-Equal 2 $pol1.BruteForce[$ip]['count'] -Message 'Прогон 1: 2 попытки учтены'
        $state = Set-RdpAuditStateBruteForce -State $state -BruteForce $pol1.BruteForce
        Write-RdpAuditState -Path $path -State $state

        # Прогон 2: запись -> чтение -> тот же словарь счётчиков
        $state2 = Read-RdpAuditState -Path $path
        $bf2 = Get-RdpAuditStateBruteForce -State $state2
        Assert-Equal 2 $bf2[$ip]['count'] -Message 'Счётчик сохранён между прогонами (запись -> чтение)'
        Assert-Equal ([datetime]'2026-12-15T10:00:00') ([datetime]$bf2[$ip]['windowStart']) -Message 'windowStart сохранён'
        Assert-Equal ([datetime]'2026-12-15T10:01:00') ([datetime]$bf2[$ip]['lastSeen']) -Message 'lastSeen сохранён как есть'

        # повторная подача учтённых событий — не начисляется (lastSeen из state работает)
        $pol2 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs1 -Baseline $null -BruteForce $bf2
        Assert-Equal 2 $pol2.BruteForce[$ip]['count'] -Message 'Повторная подача учтённых событий не начисляется'
        Assert-Equal 0 @($pol2.BruteForceHits).Count -Message 'Ложного алерта нет'

        # новое событие в том же окне: 2 + 1 = 3 (порога 5 ещё нет, счётчик растёт)
        $pol3 = Invoke-RdpAuditPolicies -Config $cfg -Baseline $null -Events @(
            (New-StateTestEvent -Time ([datetime]'2026-12-15T10:02:00') -EventId 4625 -IpSource $ip)
        ) -BruteForce $bf2
        Assert-Equal 3 $pol3.BruteForce[$ip]['count'] -Message 'Новое событие начисляется поверх сохранённых'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateResetExpiredBruteForce {
    <#
    Проверка 4.4 (сброс при истечении окна): счётчик с windowStart + windowMinutes < Now
    удаляется; свежий — остаётся; на границе окна (ровно Now) — остаётся (строгое <).
    #>
    $cfg = Get-RdpAuditConfigDefaults # bruteForce.windowMinutes = 10
    $now = [datetime]'2026-12-15T10:00:00'
    $state = New-RdpAuditState
    $state['bruteForce'] = @{
        '10.0.0.1' = @{ count = 3; windowStart = [datetime]'2026-12-15T09:30:00'; lastSeen = [datetime]'2026-12-15T09:35:00' } # истёк
        '10.0.0.2' = @{ count = 2; windowStart = [datetime]'2026-12-15T09:55:00'; lastSeen = [datetime]'2026-12-15T09:56:00' } # свежий
        '10.0.0.3' = @{ count = 1; windowStart = [datetime]'2026-12-15T09:50:00'; lastSeen = [datetime]'2026-12-15T09:51:00' } # граница (09:50+10=10:00)
    }
    $state = Reset-RdpAuditExpiredBruteForce -State $state -Config $cfg -Now $now
    Assert-True ($state -is [System.Collections.IDictionary]) -Message 'Reset возвращает state'
    $bf = Get-RdpAuditStateBruteForce -State $state
    Assert-False $bf.ContainsKey('10.0.0.1') -Message 'Истёкший счётчик удалён'
    Assert-True $bf.ContainsKey('10.0.0.2') -Message 'Свежий счётчик остаётся'
    Assert-True $bf.ContainsKey('10.0.0.3') -Message 'Счётчик на границе окна (ровно Now) остаётся (строгое <)'
    Assert-Equal 2 @($bf.Keys).Count
}

function Test-RdpAuditStateResetExpiredFromJsonStrings {
    <#
    Проверка 4.4: windowStart/lastSeen как ISO-строки (после чтения JSON) корректно
    трактуются при сбросе; windowMinutes берётся из конфига.
    #>
    $dir = Get-StateTestTempDir
    try {
        $path = Join-Path $dir 'state.json'
        $cfg = Get-RdpAuditConfigDefaults
        $cfg['policies']['bruteForce']['windowMinutes'] = 5

        $state = New-RdpAuditState
        $state['bruteForce'] = @{
            '10.0.0.9' = @{ count = 4; windowStart = '2026-12-15T09:50:00'; lastSeen = '2026-12-15T09:55:00' } # окно 5м: истёк к 10:00
            '10.0.0.10' = @{ count = 1; windowStart = '2026-12-15T09:57:00'; lastSeen = '2026-12-15T09:58:00' } # окно 5м: свежий
        }
        Write-RdpAuditState -Path $path -State $state

        # округление чтения из JSON (строковые даты) — сброс работает
        $state2 = Read-RdpAuditState -Path $path
        $state2 = Reset-RdpAuditExpiredBruteForce -State $state2 -Config $cfg -Now ([datetime]'2026-12-15T10:00:00')
        $bf = Get-RdpAuditStateBruteForce -State $state2
        Assert-False $bf.ContainsKey('10.0.0.9') -Message 'ISO-строка windowStart: истёкший удалён'
        Assert-True $bf.ContainsKey('10.0.0.10') -Message 'Свежий счётчик остаётся'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditStateResetEmptyAndMissing {
    <#
    Проверка 4.4: сброс при пустом/отсутствующем словаре счётчиков не падает.
    #>
    $cfg = Get-RdpAuditConfigDefaults
    $state = New-RdpAuditState
    $state = Reset-RdpAuditExpiredBruteForce -State $state -Config $cfg -Now ([datetime]'2026-12-15T10:00:00')
    $bfEmpty = Get-RdpAuditStateBruteForce -State $state
    Assert-Equal 0 @($bfEmpty.Keys).Count -Message 'Пустой словарь: сброс без ошибок'
}

#endregion

#region Конфигурация: autoLearnBaseline

function Test-RdpAuditStateConfigAutoLearnValidation {
    <#
    Проверка: state.autoLearnBaseline — bool; не-bool значение — ошибка валидации
    конфига; дефолт состояния — $true (после слияния с дефолтами).
    #>
    $cfg = Get-RdpAuditConfigDefaults
    $cfg['state']['path'] = 'state.json'
    $stateErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'state.*' })
    Assert-Equal 0 $stateErrors.Count -Message 'Корректная секция state ошибок не даёт'
    Assert-Equal $true $cfg['state']['autoLearnBaseline'] -Message 'Дефолт autoLearnBaseline = true'

    $cfg['state']['autoLearnBaseline'] = 'yes'
    $stateErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'state.*' })
    Assert-True ($stateErrors -contains 'state.autoLearnBaseline: должно быть boolean') -Message 'Не-bool autoLearnBaseline — ошибка'
}

function Test-RdpAuditStateConfigExampleValid {
    <#
    Проверка: config.example.json проходит валидацию (exit 0 через CLI print-config) и
    содержит state.autoLearnBaseline = true.
    #>
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $example = Join-Path $repoRoot 'config.example.json'

    Assert-NotThrows -ScriptBlock { Get-RdpAuditConfig -Path $example } -Message 'config.example.json должен проходить валидацию'
    $cfg = Get-RdpAuditConfig -Path $example
    Assert-Equal $true $cfg['state']['autoLearnBaseline'] -Message 'config.example.json: autoLearnBaseline = true'

    & pwsh -NoProfile -NonInteractive -File (Join-Path $repoRoot 'rdp-audit.ps1') print-config -config $example | Out-Null
    Assert-Equal 0 $LASTEXITCODE -Message 'config.example.json проходит валидацию (exit 0)'
}

#endregion