#requires -Version 7.0
<#
.SYNOPSIS
    Применение политик rdp-audit к нормализованным событиям (детекция нелегитимных подключений).

.DESCRIPTION
    Dot-source модуль (src/Policies.ps1). Никаких внешних зависимостей — только
    встроенные командлеты PowerShell 7.

    Контракт (для группы 4 "State" и группы 6 "run-once/dry-run"):

      Invoke-RdpAuditPolicies -Config <IDictionary> -Events <object[]>
                              [-Baseline <string[]>] [-BruteForce <IDictionary>]
          -> PSCustomObject @{
                 Events        = <object[]> аннотированные события
                 BruteForce    = <IDictionary> обновлённые счётчики brute-force
                 BruteForceHits= <object[]> описания срабатываний brute-force
             }

    Параметры:
      -Config     — словарь конфигурации (результат Get-RdpAuditConfig).
                    Читается секция policies; применяются ТОЛЬКО политики с
                    enabled = true. Порядок применения фиксирован в коде:
                    unknownIp (whitelist-проверки) -> blacklist -> bruteForce
                    -> workHours -> localAccounts -> gatewaySuspicious,
                    чтобы результат не зависел от порядка ключей JSON.
      -Events     — массив нормализованных событий (модель D2, см. EventNormalizer.ps1).
                    Каждому событию добавляются вычисляемые свойства:
                      HitPolicies — массив имён сработавших политик (пустой, если нет)
                      Severity    — 'info'|'warn'|'critical' или $null, если политики
                                    не сработали (событие в уведомление не попадает).
                    Итоговая Severity = максимум уровней сработавших политик
                    (critical > warn > info).
      -Baseline   — массив известных IP из state (группа 4/6 передаст; $null = пусто).
      -BruteForce — персистентный словарь счётчиков между прогонами (принимается
                    любая IDictionary, напр. hashtable; $null — первый запуск):
                        { "<ip>": {
                            count      = <int>      — число учтённых попыток в окне
                            windowStart= <datetime|ISO-строка> — начало окна
                            lastSeen   = <datetime|ISO-строка> — время последней
                                         УЧТЁННОЙ попытки (идемпотентность:
                                         повторная подача событий с Time <= lastSeen
                                         не начисляется)
                        } }
                    Функция принимает его из state, обновляет и возвращает;

    Политики и их семантика:
      unknownIp (3.2)     — события с непустым IpSource любого типа (включая 4625,
                            4778/4779 и события Gateway). IP из policies.whitelist
                            НИКОГДА не помечается; иначе IP вне Baseline -> уровня
                            policies.unknownIp.severity ('warning' нормализуется в 'warn').
      blacklist (3.3)     — события с IP из policies.blacklist.ips -> critical
                            (фиксированный уровень).
      bruteForce (3.4)    — неудачные попытки: Security 4625 и Gateway 200/301
                            (только с непустым IpSource). Порог maxFailures и окно
                            windowMinutes из конфига; окно валидируется по времени
                            события (счётчик IP с истёкшим окном сбрасывается).
                            Событие, пересекшее порог, помечается critical, в Details
                            дописывается число попыток (идемпотентно: текст добавляется
                            один раз); срабатывание фиксируется ОДИН РАЗ за прогон на
                            IP (dedup: одна запись в BruteForceHits на пару IP/окно за
                            прогон), после чего окно сдвигается на время триггерного
                            события и счётчик сбрасывается в 0. Учёт идемпотентен:
                            повторная подача уже обработанных событий (Time <=
                            counter.lastSeen) не начисляется и не даёт новых алертов.
      workHours (3.5)     — только успешные RDP-входы Security 4624 (LogonType 10);
                            время события вне окна [start, end] -> warn. Окно,
                            переходящее через полночь (end < start),
                            обрабатывается (внутри = >= start ИЛИ <= end).
      localAccounts (3.6) — только успешные входы Security 4624 (LogonType 10).
                            Локальная учётка = Domain пустой ИЛИ Domain равен
                            $env:COMPUTERNAME -> warn; доменная — не помечается.
      gatewaySuspicious(3.7)— события Gateway: 300 с IP вне whitelist и Baseline ->
                            warn; 200/301 -> warn (всегда; учитываются также
                            политикой brute-force для critical — уровень = max);
                            302 (разрыв соединения) этой политикой НЕ помечается
                            (может попасть под unknownIp).

    Числовые уровни: critical=3 > warn=2 > info=1; без срабатываний Severity=$null.
#>

Set-StrictMode -Version Latest

#region Внутренние хелперы

function Get-RdpAuditPolicyValue {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
        Локальная копия хелпера Config.ps1 — чтобы не зависеть от порядка dot-source.
        Запятая предотвращает разворачивание массива из одного элемента.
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

function Get-RdpAuditPolicyEnabled {
    <#
    .SYNOPSIS
        Признак включённой политики: policies.<имя>.enabled == true.
        Отсутствующий объект политики считается ВЫКЛЮЧЕННОЙ (не применяется).
    #>
    param(
        [AllowNull()]
        [System.Collections.IDictionary]$Policy
    )
    if ($null -eq $Policy) { return $false }
    $enabled = Get-RdpAuditPolicyValue -Dict $Policy -Name 'enabled'
    return ($null -ne $enabled -and $enabled -is [bool] -and $enabled)
}

function ConvertTo-RdpAuditSeverity {
    <#
    .SYNOPSIS
        Нормализует уровень severity к каноническому виду 'info'|'warn'|'critical':
        допустимое в конфиге 'warning' приводится к 'warn' (язык писем/логов —
        «warn», как в спеках). Недопустимое значение конфиг-валидация отсекает;
        fallback — 'warn'.
    #>
    param([AllowNull()]$Value)
    $s = "$Value".Trim().ToLowerInvariant()
    if ($s -eq 'warning') { return 'warn' }
    if ($s -in @('info', 'warn', 'critical')) { return $s }
    return 'warn'
}

function Get-RdpAuditSeverityRank {
    <#
    .SYNOPSIS
        Числовой ранг уровня severity: critical=3, warn=2, info=1, $null/прочее=0.
    #>
    param([AllowNull()]$Severity)
    switch ("$Severity") {
        'critical' { return 3 }
        'warn'     { return 2 }
        'info'     { return 1 }
        default    { return 0 }
    }
}

function Add-RdpAuditPolicyHit {
    <#
    .SYNOPSIS
        Помечает событие сработавшей политикой: добавляет имя в HitPolicies
        (без дублей) и поднимает Severity до максимума из уровней политик.
    #>
    param(
        [object]$Event,
        [string]$PolicyName,
        [string]$Severity
    )
    if ($null -ne $Event -and $Event.HitPolicies -notcontains $PolicyName) {
        $Event.HitPolicies = @($Event.HitPolicies) + $PolicyName
    }
    if ($null -ne $Event -and $null -ne $Severity -and
        (Get-RdpAuditSeverityRank -Severity $Severity) -gt (Get-RdpAuditSeverityRank -Severity $Event.Severity)) {
        $Event.Severity = $Severity
    }
}

function New-RdpAuditPolicyHitTable {
    <#
    .SYNOPSIS
        Возвращает хеш-таблицу счётчиков brute-force (пустую, если входная $null).
    #>
    param([AllowNull()]$State)
    if ($null -ne $State -and $State -is [System.Collections.IDictionary]) { return $State }
    return @{}
}

function ConvertTo-RdpAuditDateTimeEx {
    <#
    .SYNOPSIS
        Приводит значение к [datetime]. Значение из state может прийти строкой
        ISO (после ConvertFrom-Json) — строка парсится, $null остаётся $null.
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [ref]$d)) { return $d }
    return $null
}

function Get-RdpAuditSafeIp {
    <#
    .SYNOPSIS
        Возвращает IP события или '' — если IP пустой/не задан ('' | '-' | маска
        <...> уже нормализованы нормализатором в ''). Пустой IP в политиках IP
        не участвует.
    #>
    param([AllowNull()]$Event)
    if ($null -eq $Event) { return '' }
    $ip = [string]$Event.IpSource
    if ([string]::IsNullOrWhiteSpace($ip)) { return '' }
    return $ip.Trim()
}

function Test-RdpAuditSuccessfulRdpLogon {
    <#
    .SYNOPSIS
        Успешный RDP-вход: Security 4624 c LogonType 10.
        (Группа 3.5/3.6 применяется только к таким событиям; Gateway 300 не входит.)
    #>
    param([AllowNull()]$Event)
    if ($null -eq $Event) { return $false }
    return ([string]$Event.Source -ieq 'Security' -and
            [int]$Event.EventId -eq 4624 -and
            [int]$Event.LogonType -eq 10)
}

function Test-RdpAuditFailedAttempt {
    <#
    .SYNOPSIS
        Неудачная попытка для политики brute-force: Security 4625 или
        Gateway 200/301, всегда с непустым IpSource (счётчики ведутся по IP).
    #>
    param([AllowNull()]$Event)
    if ($null -eq $Event) { return $false }
    if (([string]$Event.IpSource) -eq '') { return $false }
    if ([string]$Event.Source -ieq 'Security') { return ([int]$Event.EventId -eq 4625) }
    if ([string]$Event.Source -ieq 'Gateway') { return ([int]$Event.EventId -eq 200 -or [int]$Event.EventId -eq 301) }
    return $false
}

function New-RdpAuditBruteForceCounter {
    <#
    .SYNOPSIS
        Новый счётчик brute-force: count=0, окно и lastSeen начинаются со времени
        события. lastSeen — максимальное время уже учтённой попытки (основа
        идемпотентности: повторная подача учтённых событий не начисляется).
    #>
    param([datetime]$WindowStart)
    @{ count = 0; windowStart = $WindowStart; lastSeen = $WindowStart }
}

function Get-RdpAuditCounterValue {
    <#
    .SYNOPSIS
        Читает поле счётчика brute-force: по ключу (hashtable) или по свойству
        (PSCustomObject — после ConvertFrom-Json вложенные объекты НЕ становятся
        хеш-таблицами). Имя ищется без учёта регистра.
    #>
    param(
        [AllowNull()]
        $Counter,
        [string]$Name
    )
    if ($null -eq $Counter) { return $null }
    if ($Counter -is [System.Collections.IDictionary]) {
        return (Get-RdpAuditPolicyValue -Dict $Counter -Name $Name)
    }
    foreach ($p in @($Counter.PSObject.Properties)) {
        if ($p.Name -ieq $Name) { return $p.Value }
    }
    return $null
}

function ConvertTo-RdpAuditBruteForceCounterTable {
    <#
    .SYNOPSIS
        Нормализует счётчик brute-force в hashtable { count, windowStart, lastSeen }.
        Хеш-таблица возвращается как есть; PSCustomObject из JSON-десериализации
        (ConvertFrom-Json без рекурсивных hashtable) конвертируется, чтобы
        дальнейшие мутации и начисления работали.
    #>
    param([AllowNull()]$Counter)
    if ($null -eq $Counter) { return $null }
    if ($Counter -is [System.Collections.IDictionary]) { return $Counter }
    $c = @{
        count       = [int](Get-RdpAuditCounterValue -Counter $Counter -Name 'count')
        windowStart = Get-RdpAuditCounterValue -Counter $Counter -Name 'windowStart'
        lastSeen    = Get-RdpAuditCounterValue -Counter $Counter -Name 'lastSeen'
    }
    if ($null -eq $c['windowStart']) { $c['windowStart'] = $c['lastSeen'] }
    if ($null -eq $c['lastSeen']) { $c['lastSeen'] = $c['windowStart'] }
    return $c
}

function Get-RdpAuditBruteForceCounter {
    <#
    .SYNOPSIS
        Достаёт счётчик IP из state и приводит его в актуальное состояние для
        события с временем $EventTime. Окно валидируется ПО ВРЕМЕНИ СОБЫТИЯ по
        windowStart: истёкший счётчик (последняя попытка старше окна) сбрасывается,
        новая попытка открывает новое окно. Счётчик нормализуется в hashtable
        (принимаются PSCustomObject из JSON-десериализации); для счётчиков старого
        формата (без lastSeen) lastSeen инициализируется значением windowStart.
        Возвращает @{ Counter = <актуальный счётчик>; AlreadySeen = <bool> }:
        AlreadySeen = $true, если событие уже учтено (time <= lastSeen) —
        вызывающий должен ПРОПУСТИТЬ начисление (идемпотентность повторной подачи).
    #>
    param(
        [System.Collections.IDictionary]$State,
        [string]$Ip,
        [datetime]$EventTime,
        [TimeSpan]$Window
    )
    # normalize: hashtable | PSCustomObject (JSON) -> hashtable
    $counter = ConvertTo-RdpAuditBruteForceCounterTable -Counter $State[$Ip]
    if ($null -eq $counter) {
        # Новый счётчик: окно и отсчёт начинаются с этой попытки (она ещё не учтена)
        $counter = New-RdpAuditBruteForceCounter -WindowStart $EventTime
        $State[$Ip] = $counter
        return @{ Counter = $counter; AlreadySeen = $false }
    }
    $State[$Ip] = $counter # закрепляем нормализованную (hashtable) форму в state
    $ws = ConvertTo-RdpAuditDateTimeEx -Value (Get-RdpAuditPolicyValue -Dict $counter -Name 'windowStart')
    if ($null -eq $ws -or ($EventTime - $ws) -ge $Window) {
        # Окно истекло (или счётчик битый): новая попытка открывает новое окно
        $counter = New-RdpAuditBruteForceCounter -WindowStart $EventTime
        $State[$Ip] = $counter
        return @{ Counter = $counter; AlreadySeen = $false }
    }
    $ls = ConvertTo-RdpAuditDateTimeEx -Value (Get-RdpAuditPolicyValue -Dict $counter -Name 'lastSeen')
    if ($null -eq $ls) { $ls = $ws } # совместимость со старым форматом счётчика
    if ($ls -ge $EventTime) {
        # Событие уже учтено ранее (time <= lastSeen): повторная подача — пропуск
        return @{ Counter = $counter; AlreadySeen = $true }
    }
    return @{ Counter = $counter; AlreadySeen = $false }
}

#endregion

#region Публичная функция

function Invoke-RdpAuditPolicies {
    <#
    .SYNOPSIS
        Применяет включённые политики конфига к событиям, возвращает аннотированные
        события и обновлённое состояние brute-force (см. контракт в шапке файла).

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig). Читается секция policies.

    .PARAMETER Events
        Массив нормализованных событий (модель D2). События аннотируются
        свойствами HitPolicies и Severity.

    .PARAMETER Baseline
        Массив известных IP из state ($null = пусто). Используется политиками
        unknownIp и gatewaySuspicious (300).

    .PARAMETER BruteForce
        Персистентный словарь счётчиков { "<ip>": { count; windowStart } }
        ($null = первый запуск, пустой словарь). Обновляется и возвращается.

    .OUTPUTS
        PSCustomObject { Events; BruteForce; BruteForceHits }.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [AllowNull()]
        [object[]]$Events = $null,
        [AllowNull()]
        [string[]]$Baseline = $null,
        [AllowNull()]
        [System.Collections.IDictionary]$BruteForce = $null
    )

    # --- Подготовка: политики, списки IP, аннотации событий ---
    $policies = Get-RdpAuditPolicyValue -Dict $Config -Name 'policies'
    if ($null -eq $policies -or $policies -isnot [System.Collections.IDictionary]) {
        $policies = @{}
    }

    $whitelist = @()
    $wl = Get-RdpAuditPolicyValue -Dict $policies -Name 'whitelist'
    if ($null -ne $wl) {
        $whitelist = @($wl | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' })
    }

    $baselineList = @()
    if ($null -ne $Baseline) {
        $baselineList = @($Baseline | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' })
    }

    $annotated = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @($Events)) {
        if ($null -eq $e) { continue }
        if ($null -eq $e.PSObject.Properties['HitPolicies']) {
            $e | Add-Member -MemberType NoteProperty -Name 'HitPolicies' -Value @() -Force
        }
        else { $e.HitPolicies = @() }
        if ($null -eq $e.PSObject.Properties['Severity']) {
            $e | Add-Member -MemberType NoteProperty -Name 'Severity' -Value $null -Force
        }
        else { $e.Severity = $null }
        $annotated.Add($e)
    }

    $bforceState = New-RdpAuditPolicyHitTable -State $BruteForce
    $bforceHits = [System.Collections.Generic.List[object]]::new()

    # --- 1. unknownIp (whitelist-проверки): IP ∈ whitelist — никогда;
    #        IP ∉ whitelist И ∉ baseline → severity из конфига (нормализованный) ---
    $unknownIp = Get-RdpAuditPolicyValue -Dict $policies -Name 'unknownIp'
    if (Get-RdpAuditPolicyEnabled -Policy $unknownIp) {
        $unknownSev = ConvertTo-RdpAuditSeverity -Value (Get-RdpAuditPolicyValue -Dict $unknownIp -Name 'severity')
        foreach ($e in $annotated) {
            $ip = Get-RdpAuditSafeIp -Event $e
            if ($ip -eq '') { continue }
            if ($ip -notin $whitelist -and $ip -notin $baselineList) {
                Add-RdpAuditPolicyHit -Event $e -PolicyName 'unknownIp' -Severity $unknownSev
            }
        }
    }

    # --- 2. blacklist: IP ∈ policies.blacklist.ips → critical (фиксированный уровень) ---
    $blacklist = Get-RdpAuditPolicyValue -Dict $policies -Name 'blacklist'
    if (Get-RdpAuditPolicyEnabled -Policy $blacklist) {
        $blackIps = @()
        $bl = Get-RdpAuditPolicyValue -Dict $blacklist -Name 'ips'
        if ($null -ne $bl) {
            $blackIps = @($bl | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' })
        }
        foreach ($e in $annotated) {
            $ip = Get-RdpAuditSafeIp -Event $e
            if ($ip -eq '') { continue }
            if ($ip -in $blackIps) {
                Add-RdpAuditPolicyHit -Event $e -PolicyName 'blacklist' -Severity 'critical'
            }
        }
    }

    # --- 3. bruteForce: порог maxFailures неудачных попыток с одного IP за окно
    #        windowMinutes; счётчики из state, срабатывание — один раз за прогон ---
    $bruteForceCfg = Get-RdpAuditPolicyValue -Dict $policies -Name 'bruteForce'
    if (Get-RdpAuditPolicyEnabled -Policy $bruteForceCfg) {
        $maxFailures = 5
        $bfMax = Get-RdpAuditPolicyValue -Dict $bruteForceCfg -Name 'maxFailures'
        if ($null -ne $bfMax -and [int]$bfMax -ge 1) { $maxFailures = [int]$bfMax }
        $windowMinutes = 10
        $bfWin = Get-RdpAuditPolicyValue -Dict $bruteForceCfg -Name 'windowMinutes'
        if ($null -ne $bfWin -and [int]$bfWin -ge 1) { $windowMinutes = [int]$bfWin }
        $window = [TimeSpan]::FromMinutes($windowMinutes)

        $firedThisRun = @{} # dedup: пара IP/окно — один раз за прогон (ключ: IP)
        foreach ($e in $annotated) {
            if (-not (Test-RdpAuditFailedAttempt -Event $e)) { continue }
            $ip = Get-RdpAuditSafeIp -Event $e
            $t = $e.Time
            $got = Get-RdpAuditBruteForceCounter -State $bforceState -Ip $ip -EventTime $t -Window $window
            if ($got.AlreadySeen) { continue } # попытка уже учтена — повторная подача не начисляется
            $counter = $got.Counter
            $counter['count'] = [int]$counter['count'] + 1
            $counter['lastSeen'] = $t # максимальное время учтённой попытки
            if ([int]$counter['count'] -ge $maxFailures) {
                if (-not $firedThisRun.ContainsKey($ip)) {
                    $firedThisRun[$ip] = $true
                    Add-RdpAuditPolicyHit -Event $e -PolicyName 'bruteForce' -Severity 'critical'
                    if ($e.Details -notmatch 'Обнаружен перебор') {
                        $e.Details = "$($e.Details). Обнаружен перебор: $($counter['count']) неудачных попыток с IP $ip"
                    }
                    $bforceHits.Add([pscustomobject]@{
                        ip          = $ip
                        count       = [int]$counter['count']
                        windowStart = $counter['windowStart']
                        eventTime   = $t
                    })
                }
                # Окно сдвигается на время триггерного события, счётчик (и lastSeen) сбрасывается
                $counter['count'] = 0
                $counter['windowStart'] = $t
                $counter['lastSeen'] = $t
            }
        }
    }

    # --- 4. workHours: успешный RDP-вход (Security 4624 LT10) вне окна [start, end] → warn ---
    $workHours = Get-RdpAuditPolicyValue -Dict $policies -Name 'workHours'
    if (Get-RdpAuditPolicyEnabled -Policy $workHours) {
        $start = [TimeSpan]::Parse([string](Get-RdpAuditPolicyValue -Dict $workHours -Name 'start'))
        $end = [TimeSpan]::Parse([string](Get-RdpAuditPolicyValue -Dict $workHours -Name 'end'))
        foreach ($e in $annotated) {
            if (-not (Test-RdpAuditSuccessfulRdpLogon -Event $e)) { continue }
            $tod = $e.Time.TimeOfDay
            if ($start -le $end) {
                $inside = ($tod -ge $start -and $tod -le $end)
            }
            else {
                # окно через полночь (end < start): внутри = >= start ИЛИ <= end
                $inside = ($tod -ge $start -or $tod -le $end)
            }
            if (-not $inside) {
                Add-RdpAuditPolicyHit -Event $e -PolicyName 'workHours' -Severity 'warn'
            }
        }
    }

    # --- 5. localAccounts: вход под локальной учёткой (Domain '' или имя машины) → warn ---
    $localAccounts = Get-RdpAuditPolicyValue -Dict $policies -Name 'localAccounts'
    if (Get-RdpAuditPolicyEnabled -Policy $localAccounts) {
        $machine = [string]$env:COMPUTERNAME
        foreach ($e in $annotated) {
            if (-not (Test-RdpAuditSuccessfulRdpLogon -Event $e)) { continue }
            $dom = [string]$e.Domain
            if ([string]::IsNullOrWhiteSpace($dom) -or $dom.Trim() -ieq $machine) {
                Add-RdpAuditPolicyHit -Event $e -PolicyName 'localAccounts' -Severity 'warn'
            }
        }
    }

    # --- 6. gatewaySuspicious: 300 с IP вне whitelist/baseline → warn;
    #        200/301 → warn; 302 — не помечается (разрыв, задокументировано) ---
    $gatewaySuspicious = Get-RdpAuditPolicyValue -Dict $policies -Name 'gatewaySuspicious'
    if (Get-RdpAuditPolicyEnabled -Policy $gatewaySuspicious) {
        foreach ($e in $annotated) {
            if ([string]$e.Source -ine 'Gateway') { continue }
            switch ([int]$e.EventId) {
                300 {
                    $ip = Get-RdpAuditSafeIp -Event $e
                    if ($ip -ne '' -and $ip -notin $whitelist -and $ip -notin $baselineList) {
                        Add-RdpAuditPolicyHit -Event $e -PolicyName 'gatewaySuspicious' -Severity 'warn'
                    }
                }
                200 { Add-RdpAuditPolicyHit -Event $e -PolicyName 'gatewaySuspicious' -Severity 'warn' }
                301 { Add-RdpAuditPolicyHit -Event $e -PolicyName 'gatewaySuspicious' -Severity 'warn' }
                302 { } # разрыв соединения — этой политикой не помечается
            }
        }
    }

    return [pscustomobject]@{
        Events         = @($annotated)
        BruteForce     = $bforceState
        BruteForceHits = @($bforceHits)
    }
}

#endregion