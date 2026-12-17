#requires -Version 7.0
<#
.SYNOPSIS
    Чтение журналов событий rdp-audit: Security и RDP Gateway.

.DESCRIPTION
    Dot-source модуль (src/EventLogReader.ps1). Работает через Get-WinEvent
    (только встроенные средства PowerShell 7, прав администратора не требуется).

    Контракт чтения (для группы 4 "State" и группы 6 "run-once/dry-run"):

      События:  массив нормализованных событий (модель D2, см. EventNormalizer.ps1)
      Позиция:  хеш-таблица @{ recordId = <long>; lastTime = <DateTime|null> }
                — последний обработанный RecordId и время события.
      Результат чтения: PSCustomObject
                Events   — массив нормализованных событий (может быть пустым)
                Position — новая позиция для сохранения в state
                Warning  — предупреждение по источнику (string) или $null

    Сигнатуры:
      Get-RdpAuditSecurityEvents -Config <dict> [-Position <pos>] [-Records <array>]
          -> @{ Events; Position; Warning }
          Чтение Security-журнала. Недоступность журнала/прав — ФАТАЛЬНАЯ ошибка:
          бросает исключение с понятным русским сообщением (см. 2.7/2.8).

      Get-RdpAuditGatewayEvents -Config <dict> [-Position <pos>] [-Records <array>]
          -> @{ Events; Position; Warning }
          Чтение журнала RDP Gateway. Если журнал не найден/недоступен —
          НЕ прерывает обработку: возвращает пустой Events и Warning с описанием
          (предупреждение по источнику), остальной анализ продолжается.

    Позиция:
      - Формат: IDictionary или PSCustomObject вида @{ recordId = <long>; lastTime = <DateTime|null> }
        (принимаются ОБА типа — и хеш-таблица, и результат ConvertFrom-Json без -AsHashtable;
        ключи ищутся без учёта регистра).
      - Основной ключ выборки — RecordId: обрабатываются события с RecordId > lastRecordId.
      - Для журналов/фикстур, где RecordId недоступны (всегда 0), выборка идёт по
        lastTime (события с TimeCreated > lastTime).
      - Первый запуск: позиция $null (или позиция с recordId = 0 и lastTime = $null) —
        обрабатываются ВСЕ доступные события журнала (вся история); далее выборка
        инкрементальна от сохранённой позиции.
      - Для защиты от дублей при выборке по lastTime событие идентифицируется
        уникальным ключом Source|EventId|Time|Account|IpSource (контракт готов
        для группы 4; в текущей реализации дубли по RecordId исключены самим фильтром).
      - Недоступность журнала Gateway НЕ продвигает и НЕ сбрасывает позицию:
        возвращается входная позиция без изменений, чтобы после восстановления
        журнала не было повторной обработки старых событий.

    Параметр -Records (только для тестов): массив объектов, имитирующих интерфейс
    EventLogRecord (свойства Id, TimeCreated, RecordId и метод ToXml()).
    Если задан — журнал не читается, обрабатываются переданные записи.
#>

# Коррекция кодировки вывода (как в rdp-audit.ps1): кириллица в консоли и файлах
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Set-StrictMode -Version Latest

#region Внутренние хелперы

function Get-RdpAuditConfigValueEx {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
        Локальная копия хелпера Config.ps1 — чтобы читатель не зависел от порядка dot-source.
    #>
    param(
        [AllowNull()]
        [System.Collections.IDictionary]$Dict,
        [string]$Name
    )
    if ($null -eq $Dict) { return $null }
    foreach ($k in $Dict.Keys) {
        if ($null -ne $k -and ([string]$k) -ieq $Name) { return $Dict[$k] }
    }
    return $null
}

function Get-RdpAuditSecurityEventIds {
    <#
    .SYNOPSIS
        Возвращает список ID событий Security для чтения: всегда 4624/4625,
        плюс 4778/4779, если опция конфига включена (в processEventIds есть ОБА).
    #>
    param([AllowNull()]$Config)
    $ids = @(4624, 4625)
    $events = Get-RdpAuditConfigValueEx -Dict $Config -Name 'events'
    $processIds = Get-RdpAuditConfigValueEx -Dict $events -Name 'processEventIds'
    if ($null -ne $processIds) {
        $list = @($processIds)
        $has4778 = $false
        $has4779 = $false
        foreach ($id in $list) {
            if ([string]$id -eq '4778') { $has4778 = $true }
            elseif ([string]$id -eq '4779') { $has4779 = $true }
        }
        if ($has4778 -and $has4779) {
            $ids += 4778
            $ids += 4779
        }
    }
    return $ids
}

function Get-RdpAuditGatewayLogName {
    <#
    .SYNOPSIS
        Имя журнала Gateway из конфига (или дефолт).
    #>
    param([AllowNull()]$Config)
    $events = Get-RdpAuditConfigValueEx -Dict $Config -Name 'events'
    $name = Get-RdpAuditConfigValueEx -Dict $events -Name 'gatewayLogName'
    if ([string]::IsNullOrWhiteSpace([string]$name)) {
        return 'Microsoft-Windows-TerminalServices-Gateway/Operational'
    }
    return ([string]$name).Trim()
}

function Get-RdpAuditWinEvent {
    <#
    .SYNOPSIS
        Обёртка над Get-WinEvent (единая точка чтения журнала).
        -FilterHashtable без дополнительных ключей; ошибки пробрасываются наверх.
    #>
    param(
        [hashtable]$Filter,
        [AllowNull()]
        $StartTime   # нетипизированный: $null должен остаться $null (иначе конвертация в datetime падает)
    )
    $f = @{} + $Filter
    if ($null -ne $StartTime) { $f['StartTime'] = $StartTime }
    return @(Get-WinEvent -FilterHashtable $f -ErrorAction Stop)
}

function New-RdpAuditReadResult {
    <#
    .SYNOPSIS
        Собирает результат чтения: события, новая позиция, предупреждение.

    .DESCRIPTION
        Position — входная/новая позиция: IDictionary или PSCustomObject
        (@{ recordId; lastTime }), либо $null (ничего не обработано).
    #>
    param(
        [object[]]$Events,
        [AllowNull()]
        $Position,   # IDictionary | PSCustomObject | $null — возвращается как получено
        [AllowNull()]
        $Warning     # без типа: $null должен остаться $null (string-биндинг превращает null в '')
    )
    [pscustomobject]@{
        Events   = @($Events)
        Position = $Position
        Warning  = $Warning
    }
}

function ConvertTo-RdpAuditLong {
    <#
    .SYNOPSIS
        Безопасное приведение к [long] (RecordId).
    #>
    param([AllowNull()]$Value, [long]$Default = 0L)
    if ($null -eq $Value) { return $Default }
    $v = "$Value".Trim()
    if ($v -eq '') { return $Default }
    $n = 0L
    if ([long]::TryParse($v, [ref]$n)) { return $n }
    return $Default
}

function ConvertTo-RdpAuditDateTime {
    <#
    .SYNOPSIS
        Безопасное приведение к [datetime] (lastTime). $null остаётся $null.
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [ref]$d)) { return $d }
    return $null
}

function Merge-RdpAuditPositionProgress {
    <#
    .SYNOPSIS
        Продвигает позицию: берёт максимум recordId и максимум lastTime
        из обработанных записей относительно входной позиции.
    #>
    param(
        [AllowNull()]$Position,
        [object[]]$ProcessedRecords
    )
    $recordId = [long]0
    $lastTime = $null
    if ($null -ne $Position) {
        $recordId = ConvertTo-RdpAuditLong -Value (Get-RdpAuditPositionEntry -Position $Position -Name 'recordId')
        $lastTime = ConvertTo-RdpAuditDateTime -Value (Get-RdpAuditPositionEntry -Position $Position -Name 'lastTime')
    }
    foreach ($r in $ProcessedRecords) {
        $rid = ConvertTo-RdpAuditLong -Value $r.RecordId
        if ($rid -gt $recordId) { $recordId = $rid }
        $t = $r.TimeCreated
        if ($null -ne $t -and $null -eq $lastTime) { $lastTime = $t }
        elseif ($null -ne $t -and $null -ne $lastTime -and $t -gt $lastTime) { $lastTime = $t }
    }
    return @{ recordId = $recordId; lastTime = $lastTime }
}

function Get-RdpAuditPositionEntry {
    <#
    .SYNOPSIS
        Достаёт значение из позиции по имени ключа (без учёта регистра).
        Поддерживает IDictionary (хеш-таблица/ordered) и PSCustomObject
        (например, после ConvertFrom-Json БЕЗ -AsHashtable) — это убирает
        ловушку десериализации state-позиции.
    #>
    param(
        [AllowNull()]$Position,
        [string]$Name
    )
    if ($null -eq $Position) { return $null }
    if ($Position -is [System.Collections.IDictionary]) {
        return Get-RdpAuditConfigValueEx -Dict $Position -Name $Name
    }
    foreach ($p in @($Position.PSObject.Properties)) {
        if ($p.Name -ieq $Name) { return $p.Value }
    }
    return $null
}

function Get-RdpAuditPositionFrom {
    <#
    .SYNOPSIS
        Разбирает входную позицию: возвращает кортеж (recordId, lastTime).
        Позиция принимается в двух формах:
          - IDictionary:  @{ recordId = <long>; lastTime = <DateTime|null> }
          - PSCustomObject: [pscustomobject]@{ recordId = ...; lastTime = ... }
            (например, результат ConvertFrom-Json без -AsHashtable)
        Позиция $null или отсутствующие ключи трактуются как «первый запуск».
        Обращение к свойствам позиции только через хелпер (безопасно для $null).
    #>
    param([AllowNull()]$Position)
    $recordId = [long]0
    $lastTime = $null
    if ($null -ne $Position) {
        $recordId = ConvertTo-RdpAuditLong -Value (Get-RdpAuditPositionEntry -Position $Position -Name 'recordId')
        $lastTime = ConvertTo-RdpAuditDateTime -Value (Get-RdpAuditPositionEntry -Position $Position -Name 'lastTime')
    }
    return @($recordId, $lastTime)
}

function Get-RdpAuditLiveStartTime {
    <#
    .SYNOPSIS
        Стартовая граница чтения живого журнала: lastTime минус небольшой запас.
        RecordId-фильтр остаётся основным; запас страхует от задержек записи.
    #>
    param([AllowNull()]$LastTime)
    if ($null -eq $LastTime) { return $null }
    return $LastTime.AddSeconds(-60)
}

#endregion

#region Чтение Security-журнала

function Get-RdpAuditSecurityEvents {
    <#
    .SYNOPSIS
        Читает Security-журнал: события 4624 (LogonType 10), 4625 и при включённой
        опции конфига 4778/4779, начиная с позиции.

    .PARAMETER Config
        Словарь конфигурации (из Get-RdpAuditConfig). Используется секция events:
        processEventIds (опция 4778/4779).

    .PARAMETER Position
        Позиция выборки: IDictionary или PSCustomObject вида
        @{ recordId = <long>; lastTime = <DateTime|null> }, либо $null (первый запуск —
        обрабатывается вся история журнала). Ключи ищутся без учёта регистра.

    .PARAMETER Records
        Тестовый параметр: массив записей-фикстур вместо живого журнала.

    .OUTPUTS
        PSCustomObject { Events; Position; Warning }.
        При недоступности журнала/прав — бросает исключение (фатальная ошибка).
    #>
    param(
        [AllowNull()]$Config,
        [AllowNull()]$Position = $null,
        [AllowNull()]$Records = $null
    )

    $ids = Get-RdpAuditSecurityEventIds -Config $Config

    if ($null -ne $Records) {
        $all = @($Records)
    }
    else {
        # Фатальная ошибка: Security-журнал должен быть доступен.
        try {
            $filter = @{ LogName = 'Security'; Id = $ids }
            $start = Get-RdpAuditLiveStartTime -LastTime (Get-RdpAuditPositionFrom -Position $Position)[1]
            $all = Get-RdpAuditWinEvent -Filter $filter -StartTime $start
        }
        catch {
            throw "Не удалось прочитать журнал Security (ошибка доступа к журналу событий): $($_.Exception.Message). Проверьте права на чтение журнала событий Windows."
        }
    }

    # Фильтр по ID (для -Records; живой журнал уже отфильтрован на уровне запроса)
    $selected = @($all | Where-Object { $ids -contains [int]$_.Id })

    # Выборка от последней обработанной позиции
    $from = Get-RdpAuditPositionFrom -Position $Position
    $fromRecordId = $from[0]
    $fromTime = $from[1]
    if ($fromRecordId -gt 0L) {
        $selected = @($selected | Where-Object { (ConvertTo-RdpAuditLong -Value $_.RecordId) -gt $fromRecordId })
    }
    elseif ($null -ne $fromTime) {
        $selected = @($selected | Where-Object { $null -ne $_.TimeCreated -and $_.TimeCreated -gt $fromTime })
    }

    # Детерминированный порядок обработки
    $selected = @($selected | Sort-Object @{ Expression = { (ConvertTo-RdpAuditLong -Value $_.RecordId) } })

    $events = [System.Collections.Generic.List[object]]::new()
    $processed = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in $selected) {
        $e = ConvertFrom-RdpAuditSecurityEvent -Record $rec
        if ($null -ne $e) {
            $events.Add($e)
            $processed.Add($rec)
        }
    }

    $pos = Merge-RdpAuditPositionProgress -Position $Position -ProcessedRecords $processed.ToArray()
    return New-RdpAuditReadResult -Events $events.ToArray() -Position $pos -Warning $null
}

#endregion

#region Чтение журнала RDP Gateway

function Get-RdpAuditGatewayEvents {
    <#
    .SYNOPSIS
        Читает журнал RDP Gateway: события 300/302/200/301.

    .DESCRIPTION
        Если журнал не найден/недоступен — НЕ бросает исключение: возвращает
        пустой Events, Warning с описанием проблемы (предупреждение по источнику)
        и ВХОДНУЮ позицию без изменений (не продвигает и не сбрасывает её),
        чтобы анализ Security-журнала продолжился, а после восстановления журнала
        не возникло дублей обработки.

    .PARAMETER Config
        Словарь конфигурации. Используется events.gatewayLogName.

    .PARAMETER Position
        Позиция выборки: IDictionary или PSCustomObject вида
        @{ recordId = <long>; lastTime = <DateTime|null> }, либо $null (первый запуск —
        обрабатывается вся история журнала). Ключи ищутся без учёта регистра.
        При недоступности журнала возвращается без изменений.

    .PARAMETER Records
        Тестовый параметр: массив записей-фикстур вместо живого журнала.

    .OUTPUTS
        PSCustomObject { Events; Position; Warning }.
    #>
    param(
        [AllowNull()]$Config,
        [AllowNull()]$Position = $null,
        [AllowNull()]$Records = $null
    )

    $logName = Get-RdpAuditGatewayLogName -Config $Config
    $gatewayIds = @(300, 302, 200, 301)

    if ($null -ne $Records) {
        $all = @($Records)
        $warning = $null
    }
    else {
        # Предупреждение по источнику: недоступность Gateway не блокирует Security-анализ.
        # Позиция НЕ продвигается и НЕ сбрасывается: возвращается входная ($Position)
        # без изменений, чтобы при восстановлении журнала не было дублей обработки
        # (для первого запуска $Position = $null остаётся $null — «первый запуск»).
        try {
            $filter = @{ LogName = $logName; Id = $gatewayIds }
            $start = Get-RdpAuditLiveStartTime -LastTime (Get-RdpAuditPositionFrom -Position $Position)[1]
            $all = Get-RdpAuditWinEvent -Filter $filter -StartTime $start
            $warning = $null
        }
        catch {
            return New-RdpAuditReadResult `
                -Events @() `
                -Position $Position `
                -Warning "Журнал RDP Gateway '$logName' не найден или недоступен: $($_.Exception.Message). Анализ журнала Security продолжается."
        }
    }

    $selected = @($all | Where-Object { $gatewayIds -contains [int]$_.Id })

    $from = Get-RdpAuditPositionFrom -Position $Position
    $fromRecordId = $from[0]
    $fromTime = $from[1]
    if ($fromRecordId -gt 0L) {
        $selected = @($selected | Where-Object { (ConvertTo-RdpAuditLong -Value $_.RecordId) -gt $fromRecordId })
    }
    elseif ($null -ne $fromTime) {
        $selected = @($selected | Where-Object { $null -ne $_.TimeCreated -and $_.TimeCreated -gt $fromTime })
    }

    $selected = @($selected | Sort-Object @{ Expression = { (ConvertTo-RdpAuditLong -Value $_.RecordId) } })

    $events = [System.Collections.Generic.List[object]]::new()
    $processed = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in $selected) {
        $e = ConvertFrom-RdpAuditGatewayEvent -Record $rec
        if ($null -ne $e) {
            $events.Add($e)
            $processed.Add($rec)
        }
    }

    $pos = Merge-RdpAuditPositionProgress -Position $Position -ProcessedRecords $processed.ToArray()
    return New-RdpAuditReadResult -Events $events.ToArray() -Position $pos -Warning $warning
}

#endregion