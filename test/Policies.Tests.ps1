#requires -Version 7.0
<#
.SYNOPSIS
    Тесты детекции нелегитимных подключений (группа 3, src/Policies.ps1):
    каркас применения политик (3.1), unknownIp (3.2), blacklist (3.3),
    brute-force (3.4), рабочее окно (3.5), локальные учётки (3.6),
    gatewaySuspicious (3.7), а также валидация новых полей конфига.
#>

# Раннер подключает src/Config.ps1, EventNormalizer.ps1, EventLogReader.ps1 и
# фикстуры; модуль политик подключаем здесь (правка раннера не требуется).
. (Join-Path $PSScriptRoot '..\src\Policies.ps1')

#region Хелперы тестов

function New-TestRdpAuditEvent {
    <# Конструктор нормализованного события для тестов политик #>
    param(
        [datetime]$Time = [datetime]'2026-12-15T10:00:00',
        [string]$Source = 'Security',
        [int]$EventId = 4625,
        [string]$Account = 'admin',
        [string]$Domain = 'SALOVSKY-AI',
        [string]$IpSource = '192.0.2.10',
        [int]$LogonType = 0,
        [string]$Details = 'Тестовое событие'
    )
    New-RdpAuditEvent -Time $Time -Source $Source -EventId $EventId -Account $Account `
        -Domain $Domain -IpSource $IpSource -LogonType $LogonType -Details $Details
}

function Disable-RdpAuditTestPolicies {
    <#
    Возвращает словарь переопределений политик, в котором ВСЕ политики выключены.
    Ключи из $Overrides заменяют соответствующие политики (для изоляции одной).
    #>
    param([hashtable]$Overrides = @{})
    $base = @{
        unknownIp         = @{ enabled = $false }
        blacklist         = @{ enabled = $false }
        bruteForce        = @{ enabled = $false }
        workHours         = @{ enabled = $false }
        localAccounts     = @{ enabled = $false }
        gatewaySuspicious = @{ enabled = $false }
    }
    foreach ($k in $Overrides.Keys) { $base[$k] = $Overrides[$k] }
    return $base
}

function New-TestRdpAuditConfig {
    <# Конфигурация на базе дефолтов; $Overrides: ключ политики -> значение #>
    param([hashtable]$Overrides = @{})
    $cfg = Get-RdpAuditConfigDefaults
    foreach ($k in $Overrides.Keys) {
        $cfg['policies'][$k] = $Overrides[$k]
    }
    return $cfg
}

#endregion

#region 3.1 Каркас применения политик

function Test-RdpAuditPoliciesContract {
    <#
    Проверка контракта Invoke-RdpAuditPolicies: структура результата, аннотации
    событий (HitPolicies/Severity), счётчики из state, пустые BruteForceHits.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies)
    $e = New-TestRdpAuditEvent -EventId 4625 -IpSource '192.0.2.10'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e) -Baseline $null -BruteForce $null
    Assert-NotNull $res -Message 'Результат Invoke-RdpAuditPolicies не должен быть $null'
    Assert-True ($null -ne $res.PSObject.Properties['Events']) -Message 'В результате должно быть поле Events'
    Assert-True ($null -ne $res.PSObject.Properties['BruteForce']) -Message 'В результате должно быть поле BruteForce'
    Assert-True ($null -ne $res.PSObject.Properties['BruteForceHits']) -Message 'В результате должно быть поле BruteForceHits'
    Assert-True ($res.BruteForce -is [System.Collections.IDictionary]) -Message 'BruteForce должен быть словарём'
    Assert-Equal 0 @($res.BruteForceHits).Count -Message 'BruteForceHits — пустой массив без срабатываний'
    $a = @($res.Events)
    Assert-Equal 1 $a.Count -Message 'Обработано одно событие'
    Assert-True ($null -ne $a[0].PSObject.Properties['HitPolicies']) -Message 'Событие должно иметь свойство HitPolicies'
    Assert-True ($null -ne $a[0].PSObject.Properties['Severity']) -Message 'Событие должно иметь свойство Severity'
    Assert-Equal 0 @($a[0].HitPolicies).Count -Message 'Без срабатываний HitPolicies пуст'
    Assert-Null $a[0].Severity -Message 'Без срабатываний Severity = $null'
}

function Test-RdpAuditPoliciesDisabledNotApplied {
    <#
    Проверка: выключенные политики не применяются — события, которые при включённых
    политиках были бы помечены, остаются без Severity и с пустым HitPolicies.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies)
    $evs = @(
        (New-TestRdpAuditEvent -EventId 4625 -IpSource '192.0.2.10'), # триггер unknownIp/blacklist/bruteForce
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T08:00:00') -EventId 4624 -LogonType 10 -IpSource '192.0.2.10' -Domain ''), # триггер workHours/localAccounts
        (New-TestRdpAuditEvent -Source 'Gateway' -EventId 300 -IpSource '203.0.113.9'), # триггер gatewaySuspicious
        (New-TestRdpAuditEvent -Source 'Gateway' -EventId 200 -IpSource '203.0.113.9')  # триггер gatewaySuspicious/bruteForce
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    foreach ($a in @($res.Events)) {
        Assert-Equal 0 @($a.HitPolicies).Count -Message 'Выключенные политики не должны срабатывать'
        Assert-Null $a.Severity -Message 'Severity без срабатываний = $null'
    }
    # Счётчики brute-force при выключенной политике не меняются
    $state = @{ '192.0.2.10' = @{ count = 5; windowStart = [datetime]'2026-12-15T09:00:00' } }
    $res2 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs -BruteForce $state
    Assert-Equal 5 $res2.BruteForce['192.0.2.10']['count'] -Message 'Выключенный bruteForce не трогает state'
    Assert-Equal 0 @($res2.BruteForceHits).Count
}

function Test-RdpAuditPoliciesSeverityMax {
    <#
    Проверка: итоговая Severity = максимум уровней сработавших политик
    (critical > warn > info), HitPolicies содержит все сработавшие.
    #>
    # Дефолтный конфиг: unknownIp (warn), blacklist, bruteForce, localAccounts, gatewaySuspicious вкл.
    $cfg = New-TestRdpAuditConfig
    # 1 событие 200 с неизвестного IP: gatewaySuspicious (warn) + unknownIp (warn) -> warn
    $e200 = New-TestRdpAuditEvent -Source 'Gateway' -EventId 200 -IpSource '198.51.100.42'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e200)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -contains 'unknownIp') -Message '200 с неизвестного IP: сработал unknownIp'
    Assert-True ($a.HitPolicies -contains 'gatewaySuspicious') -Message '200: сработал gatewaySuspicious'
    Assert-Equal 'warn' $a.Severity -Message 'max(warn, warn) = warn'
    # 3 события 200 с неизвестного IP: + brute-force (critical, порог 3) -> critical
    $cfg2 = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp         = @{ enabled = $true }
        bruteForce        = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
        gatewaySuspicious = @{ enabled = $true }
    })
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:00:00') -Source 'Gateway' -EventId 200 -IpSource '198.51.100.42'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:01:00') -Source 'Gateway' -EventId 200 -IpSource '198.51.100.42'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:02:00') -Source 'Gateway' -EventId 200 -IpSource '198.51.100.42')
    )
    $res2 = Invoke-RdpAuditPolicies -Config $cfg2 -Events $evs
    $a2 = @($res2.Events)
    Assert-Equal 'critical' $a2[2].Severity -Message 'max(warn, warn, critical) = critical'
    Assert-True ($a2[2].HitPolicies -contains 'bruteForce') -Message 'HitPolicies содержит bruteForce'
}

function Test-RdpAuditPoliciesNoHitNotMarked {
    <#
    Проверка: событие без срабатываний не помечается (Severity $null) даже при
    включённых политиках: известный/whitelisted IP, рабочее время, доменная учётка.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp     = @{ enabled = $true }
        workHours     = @{ enabled = $true; start = '09:00'; end = '18:00' }
        localAccounts = @{ enabled = $true }
        whitelist     = @('10.0.0.7')
    })
    $e = New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T12:00:00') -EventId 4624 -LogonType 10 `
        -IpSource '10.0.0.7' -Domain 'CORP' -Details 'Успешный вход по RDP (тип входа 10)'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
    $a = @($res.Events)[0]
    Assert-Equal 0 @($a.HitPolicies).Count -Message 'Известный IP + рабочее время + домен — без срабатываний'
    Assert-Null $a.Severity
}

#endregion

#region 3.2 Политика неизвестного IP

function Test-RdpAuditPoliciesUnknownIpWarn {
    <#
    Проверка: 4625 с IP вне whitelist и вне baseline — warn, HitPolicies содержит
    unknownIp. Дефолтный severity 'warning' нормализуется в 'warn'.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp = @{ enabled = $true }
    })
    $e = New-TestRdpAuditEvent -EventId 4625 -IpSource '192.0.2.10'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -contains 'unknownIp') -Message 'Неизвестный IP: должен сработать unknownIp'
    Assert-Equal 'warn' $a.Severity -Message "Северити по умолчанию 'warning' нормализуется в 'warn'"
    # 4778 тоже участвует (любое событие с непустым IpSource)
    $e2 = New-TestRdpAuditEvent -EventId 4778 -IpSource '192.0.2.11'
    $res2 = Invoke-RdpAuditPolicies -Config $cfg -Events @($e2)
    Assert-True (@($res2.Events)[0].HitPolicies -contains 'unknownIp') -Message '4778 с IP — тоже unknownIp'
    # события без IP не участвуют
    $e3 = New-TestRdpAuditEvent -EventId 4625 -IpSource ''
    $res3 = Invoke-RdpAuditPolicies -Config $cfg -Events @($e3)
    Assert-Equal 0 @(@($res3.Events)[0].HitPolicies).Count -Message 'Событие без IP не участвует в unknownIp'
}

function Test-RdpAuditPoliciesUnknownIpWhitelistNever {
    <#
    Проверка: IP из whitelist НИКОГДА не помечается политикой unknownIp.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp = @{ enabled = $true }
        whitelist = @('10.0.0.7')
    })
    $e = New-TestRdpAuditEvent -EventId 4625 -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -notcontains 'unknownIp') -Message 'Whitelisted IP не должен помечаться'
    Assert-Null $a.Severity
    # whitelist не защищает от blacklist: whitelisted И blacklisted -> critical
    $cfg2 = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp = @{ enabled = $true }
        whitelist = @('10.0.0.7')
        blacklist = @{ enabled = $true; ips = @('10.0.0.7') }
    })
    $res2 = Invoke-RdpAuditPolicies -Config $cfg2 -Events @($e)
    Assert-Equal 'critical' (@($res2.Events)[0]).Severity -Message 'Blacklist срабатывает даже для whitelisted IP'
}

function Test-RdpAuditPoliciesUnknownIpBaseline {
    <#
    Проверка: IP из baseline (state) не помечается unknownIp; IP вне baseline — помечается.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp = @{ enabled = $true }
    })
    $known = New-TestRdpAuditEvent -EventId 4625 -IpSource '10.1.1.5'
    $unknown = New-TestRdpAuditEvent -EventId 4625 -IpSource '203.0.113.77'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($known, $unknown) -Baseline @('10.1.1.5')
    $a = @($res.Events)
    Assert-True ($a[0].HitPolicies -notcontains 'unknownIp') -Message 'IP из baseline не помечается'
    Assert-Null $a[0].Severity
    Assert-True ($a[1].HitPolicies -contains 'unknownIp') -Message 'IP вне baseline помечается'
    Assert-Equal 'warn' $a[1].Severity
}

function Test-RdpAuditPoliciesUnknownIpSeverityFromConfig {
    <#
    Проверка: уровень из конфига (info/warning/critical) и нормализация warning -> warn.
    #>
    foreach ($case in @(
            @{ Sev = 'info'; Expect = 'info' },
            @{ Sev = 'warning'; Expect = 'warn' },
            @{ Sev = 'warn'; Expect = 'warn' },
            @{ Sev = 'critical'; Expect = 'critical' }
        )) {
        $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
            unknownIp = @{ enabled = $true; severity = $case.Sev }
        })
        $e = New-TestRdpAuditEvent -EventId 4625 -IpSource '192.0.2.10'
        $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
        Assert-Equal $case.Expect (@($res.Events)[0]).Severity -Message "unknownIp severity '$($case.Sev)' -> '$($case.Expect)'"
    }
}

#endregion

#region 3.3 Политика blacklist

function Test-RdpAuditPoliciesBlacklistCritical {
    <#
    Проверка: IP из policies.blacklist.ips -> critical (фиксированный уровень),
    HitPolicies содержит blacklist; IP вне списка не помечается этой политикой.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        blacklist = @{ enabled = $true; ips = @('203.0.113.66') }
    })
    $bad = New-TestRdpAuditEvent -EventId 4625 -IpSource '203.0.113.66'
    $good = New-TestRdpAuditEvent -EventId 4625 -IpSource '198.51.100.42'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($bad, $good)
    $a = @($res.Events)
    Assert-True ($a[0].HitPolicies -contains 'blacklist') -Message 'IP из blacklist: должен сработать blacklist'
    Assert-Equal 'critical' $a[0].Severity -Message 'Blacklist -> critical'
    Assert-True ($a[1].HitPolicies -notcontains 'blacklist') -Message 'IP вне blacklist не помечается'
    Assert-Null $a[1].Severity
}

#endregion

#region 3.4 Политика brute-force

function Test-RdpAuditPoliciesBruteForceThreshold {
    <#
    Проверка: N неудачных попыток с одного IP за окно -> событие, пересекшее порог,
    помечается critical + bruteForce, в Details дописано число попыток, в
    BruteForceHits — одна запись; счётчик после срабатывания сброшен в 0,
    окно сдвинуто на время триггерного события.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip -Details 'Неудачная попытка входа'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip -Details 'Неудачная попытка входа'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:02:00') -EventId 4625 -IpSource $ip -Details 'Неудачная попытка входа')
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs -BruteForce $null
    $a = @($res.Events)
    Assert-Null $a[0].Severity -Message 'Попытка 1: порог не достигнут'
    Assert-Null $a[1].Severity -Message 'Попытка 2: порог не достигнут'
    Assert-Equal 'critical' $a[2].Severity -Message 'Попытка, пересекшая порог, — critical'
    Assert-True ($a[2].HitPolicies -contains 'bruteForce') -Message 'HitPolicies содержит bruteForce'
    Assert-Match $a[2].Details '3 неудачных попыток' -Message 'В Details дописано число попыток'
    $hits = @($res.BruteForceHits)
    Assert-Equal 1 $hits.Count -Message 'Одно срабатывание в BruteForceHits'
    Assert-Equal $ip $hits[0].ip -Message 'ip в описании срабатывания'
    Assert-Equal 3 $hits[0].count -Message 'count в описании срабатывания'
    Assert-Equal ([datetime]'2026-12-15T10:00:00') $hits[0].windowStart -Message 'windowStart — начало окна'
    Assert-Equal ([datetime]'2026-12-15T10:02:00') $hits[0].eventTime -Message 'eventTime — время триггерного события'
    Assert-Equal 0 $res.BruteForce[$ip]['count'] -Message 'Счётчик после срабатывания сброшен в 0'
    Assert-Equal ([datetime]'2026-12-15T10:02:00') $res.BruteForce[$ip]['windowStart'] -Message 'Окно сдвинуто на время триггерного события'
}

function Test-RdpAuditPoliciesBruteForceBelowThreshold {
    <#
    Проверка: порог не достигнут — политика не помечает, счётчики накапливаются в state.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 5; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip)
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    foreach ($a in @($res.Events)) {
        Assert-Null $a.Severity -Message 'Порог не достигнут — срабатываний нет'
    }
    Assert-Equal 0 @($res.BruteForceHits).Count
    Assert-Equal 2 $res.BruteForce[$ip]['count'] -Message 'Счётчик накоплен (2 попытки)'
    Assert-Equal ([datetime]'2026-12-15T10:00:00') $res.BruteForce[$ip]['windowStart'] -Message 'Окно от первой попытки'
}

function Test-RdpAuditPoliciesBruteForceAcrossRuns {
    <#
    Проверка: счётчик персистентен между прогонами — в первом прогоне порог не
    достигнут, во втором (с переданным state) достигается и срабатывает.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $run1 = Invoke-RdpAuditPolicies -Config $cfg -Events @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip)
    )
    Assert-Equal 0 @($run1.BruteForceHits).Count -Message 'Первый прогон: порог не достигнут'
    Assert-Equal 2 $run1.BruteForce[$ip]['count'] -Message 'Счётчик сохранён после первого прогона'

    $run2 = Invoke-RdpAuditPolicies -Config $cfg -Events @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:05:00') -EventId 4625 -IpSource $ip)
    ) -BruteForce $run1.BruteForce
    $a2 = @($run2.Events)
    Assert-Equal 'critical' $a2[0].Severity -Message 'Второй прогон: счётчик из state доведён до порога'
    Assert-True ($a2[0].HitPolicies -contains 'bruteForce')
    $hits2 = @($run2.BruteForceHits)
    Assert-Equal 1 $hits2.Count
    Assert-Equal 3 $hits2[0].count -Message 'В описании срабатывания — полное число попыток за окно'
}

function Test-RdpAuditPoliciesBruteForceWindowExpiry {
    <#
    Проверка: окно валидируется по времени события — истёкший счётчик сбрасывается,
    новая попытка начинает новое окно и не даёт срабатывания.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip),
        # через 20 минут от первой попытки: окно (10 мин) истекло
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:21:00') -EventId 4625 -IpSource $ip)
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    foreach ($a in @($res.Events)) {
        Assert-Null $a.Severity -Message 'Истёкшее окно не даёт срабатывания'
    }
    Assert-Equal 0 @($res.BruteForceHits).Count
    Assert-Equal 1 $res.BruteForce[$ip]['count'] -Message 'Истёкший счётчик сброшен, новая попытка — count=1'
    Assert-Equal ([datetime]'2026-12-15T10:21:00') $res.BruteForce[$ip]['windowStart'] -Message 'Новое окно от новой попытки'
}

function Test-RdpAuditPoliciesBruteForceDedup {
    <#
    Проверка (dedup): при многократном пересечении порога в одном прогоне
    срабатывание фиксируется один раз — одно событие critical и одна запись в
    BruteForceHits.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:02:00') -EventId 4625 -IpSource $ip), # пересекает порог
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:03:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:04:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:05:00') -EventId 4625 -IpSource $ip)  # снова порог
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    $critical = @(@($res.Events) | Where-Object { $_.Severity -eq 'critical' })
    Assert-Equal 1 $critical.Count -Message 'За прогон — ровно одно событие critical (dedup)'
    Assert-Equal 1 @($res.BruteForceHits).Count -Message 'В BruteForceHits — одна запись на пару IP/окно'
}

function Test-RdpAuditPoliciesBruteForceGatewayFailures {
    <#
    Проверка: отказы Gateway (200/301) тоже считаются неудачными попытками.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '198.51.100.42'
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:00:00') -Source 'Gateway' -EventId 200 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:01:00') -Source 'Gateway' -EventId 301 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:02:00') -Source 'Gateway' -EventId 200 -IpSource $ip)
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    $a = @($res.Events)
    Assert-Equal 'critical' $a[2].Severity -Message 'Отказы Gateway считаются попытками brute-force'
    Assert-True ($a[2].HitPolicies -contains 'bruteForce')
    Assert-Equal 3 @($res.BruteForceHits)[0].count
    # успешные входы (4624, 300) и разрывы (302) попытками НЕ считаются
    $evsOk = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:03:00') -EventId 4624 -LogonType 10 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:04:00') -Source 'Gateway' -EventId 300 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T11:05:00') -Source 'Gateway' -EventId 302 -IpSource $ip)
    )
    $resOk = Invoke-RdpAuditPolicies -Config $cfg -Events $evsOk -BruteForce $res.BruteForce
    Assert-Equal 0 @($resOk.BruteForceHits).Count -Message 'Успешные входы и 302 не считаются попытками'
}

function Test-RdpAuditPoliciesBruteForceRerunIdempotent {
    <#
    Проверка (идемпотентность, замечание ревьюера): повторный вызов
    Invoke-RdpAuditPolicies с теми же -Events и возвращённым -BruteForce
    не даёт нового алерта (BruteForceHits пуст), не меняет счётчик и не
    дублирует текст в Details.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip -Details 'Неудачная попытка входа'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip -Details 'Неудачная попытка входа'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:02:00') -EventId 4625 -IpSource $ip -Details 'Неудачная попытка входа')
    )
    $res1 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    Assert-Equal 1 @($res1.BruteForceHits).Count -Message 'Первый прогон: алерт зафиксирован'
    $detailsAfterFirst = @($res1.Events)[2].Details

    # Повторный прогон тех же событий с тем же state
    $res2 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs -BruteForce $res1.BruteForce
    Assert-Equal 0 @($res2.BruteForceHits).Count -Message 'Повторный прогон тех же событий: новых алертов нет'
    Assert-Equal 0 $res2.BruteForce[$ip]['count'] -Message 'Счётчик не изменился после повторного прогона'
    Assert-Equal ([datetime]'2026-12-15T10:02:00') $res2.BruteForce[$ip]['windowStart'] -Message 'Окно не сдвинуто повторно'
    Assert-Equal ([datetime]'2026-12-15T10:02:00') $res2.BruteForce[$ip]['lastSeen'] -Message 'lastSeen не изменён повторным прогоном'
    $a2 = @($res2.Events)
    foreach ($a in $a2) {
        Assert-Null $a.Severity -Message 'Повторно поданные события не помечаются'
    }
    Assert-Equal $detailsAfterFirst $a2[2].Details -Message 'Details не дописан повторно'
    Assert-Equal 1 ([regex]::Matches($a2[2].Details, 'Обнаружен перебор')).Count -Message 'Текст срабатывания в Details один'
}

function Test-RdpAuditPoliciesBruteForceRerunBelowThreshold {
    <#
    Проверка (идемпотентность, замечание ревьюера): повторная подача событий
    ниже порога не удваивает счётчик и не даёт ложного алерта; новое событие
    в том же окне начисляется поверх уже учтённых (а не поверх удвоенных).
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $evs2 = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip)
    )
    $r1 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs2
    Assert-Equal 2 $r1.BruteForce[$ip]['count'] -Message 'Первый прогон: 2 попытки учтены'
    Assert-Equal 0 @($r1.BruteForceHits).Count

    # Повторная подача тех же двух событий — счётчик не должен удвоиться до 4
    $r2 = Invoke-RdpAuditPolicies -Config $cfg -Events $evs2 -BruteForce $r1.BruteForce
    Assert-Equal 2 $r2.BruteForce[$ip]['count'] -Message 'Счётчик не удваивается при повторной подаче'
    Assert-Equal 0 @($r2.BruteForceHits).Count -Message 'Ложного алерта нет'
    Assert-Null (@($r2.Events)[1]).Severity -Message 'Повторно поданные события не помечаются'

    # Новое событие в том же окне: 2 учтённых + 1 новое = 3 (алерт), а не 5
    $r3 = Invoke-RdpAuditPolicies -Config $cfg -Events @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:02:00') -EventId 4625 -IpSource $ip)
    ) -BruteForce $r2.BruteForce
    Assert-Equal 'critical' (@($r3.Events)[0]).Severity -Message 'Порог достигнут новым событием'
    $hits3 = @($r3.BruteForceHits)
    Assert-Equal 1 $hits3.Count -Message 'Новое событие вызвало ровно один алерт'
    Assert-Equal 3 $hits3[0].count -Message 'В алерте полное число попыток за окно (2 учтённых + 1 новое), а не удвоенное'
    Assert-Equal 0 $r3.BruteForce[$ip]['count'] -Message 'Счётчик сброшен после срабатывания'
}

function Test-RdpAuditPoliciesBruteForceJsonStateRoundtrip {
    <#
    Проверка (контракт state для группы 4): счётчики, загруженные из JSON
    (count и windowStart/lastSeen строками ISO — как после ConvertFrom-Json),
    корректно продолжают начисление: повторная подача уже учтённых событий
    не начисляется, новое событие начисляется поверх (2+1=3, алерт).
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        bruteForce = @{ enabled = $true; maxFailures = 3; windowMinutes = 10 }
    })
    $ip = '192.0.2.10'
    $raw = '{"192.0.2.10": { "count": 2, "windowStart": "2026-12-15T10:00:00", "lastSeen": "2026-12-15T10:01:00" }}'
    $stateJson = ConvertFrom-Json -AsHashtable $raw

    # Повторная подача уже учтённых событий — не начисляется
    $r1 = Invoke-RdpAuditPolicies -Config $cfg -Events @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -EventId 4625 -IpSource $ip),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:01:00') -EventId 4625 -IpSource $ip)
    ) -BruteForce $stateJson
    Assert-Equal 2 $r1.BruteForce[$ip]['count'] -Message 'JSON-state: уже учтённые события не начисляются повторно'
    Assert-Equal 0 @($r1.BruteForceHits).Count -Message 'JSON-state: ложного алерта нет'

    # Новое событие начисляется поверх (2+1 = 3 -> алерт)
    $r2 = Invoke-RdpAuditPolicies -Config $cfg -Events @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T10:02:00') -EventId 4625 -IpSource $ip)
    ) -BruteForce $r1.BruteForce
    $hits2 = @($r2.BruteForceHits)
    Assert-Equal 1 $hits2.Count -Message 'JSON-state: новое событие даёт алерт'
    Assert-Equal 3 $hits2[0].count -Message 'JSON-state: в алерте полное число попыток (2+1)'
    Assert-Equal 'critical' (@($r2.Events)[0]).Severity -Message 'JSON-state: событие помечено critical'
}

#endregion

#region 3.5 Политика рабочего окна

function Test-RdpAuditPoliciesWorkHoursOutsideWindow {
    <#
    Проверка: успешный вход вне окна start/end — warn, HitPolicies содержит workHours.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        workHours = @{ enabled = $true; start = '09:00'; end = '18:00' }
    })
    $e = New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T07:59:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -contains 'workHours') -Message 'Вход вне окна: должен сработать workHours'
    Assert-Equal 'warn' $a.Severity
}

function Test-RdpAuditPoliciesWorkHoursInsideWindow {
    <#
    Проверка: вход внутри окна не помечается. Граница [start, end] включительно.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        workHours = @{ enabled = $true; start = '09:00'; end = '18:00' }
    })
    $evs = @(
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T09:00:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T12:00:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'),
        (New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T18:00:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7')
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    foreach ($a in @($res.Events)) {
        Assert-True ($a.HitPolicies -notcontains 'workHours') -Message "Вход в окне (включая границы) не помечается: $($a.Time)"
        Assert-Null $a.Severity
    }
}

function Test-RdpAuditPoliciesWorkHoursOvernightWindow {
    <#
    Проверка: окно, переходящее через полночь (end < start): внутри = >= start ИЛИ <= end.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        workHours = @{ enabled = $true; start = '22:00'; end = '06:00' }
    })
    $inside1 = New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T23:00:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'
    $inside2 = New-TestRdpAuditEvent -Time ([datetime]'2026-12-16T05:00:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'
    $outside = New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T12:00:00') -EventId 4624 -LogonType 10 -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($inside1, $inside2, $outside)
    $a = @($res.Events)
    Assert-Null $a[0].Severity -Message '23:00 внутри ночного окна'
    Assert-Null $a[1].Severity -Message '05:00 внутри ночного окна'
    Assert-Equal 'warn' $a[2].Severity -Message '12:00 вне ночного окна — warn'
    Assert-True ($a[2].HitPolicies -contains 'workHours')
}

function Test-RdpAuditPoliciesWorkHoursNotAppliedToGateway {
    <#
    Проверка: workHours применяется только к Security 4624 (LogonType 10);
    успешное подключение через Gateway (300) этой политикой не помечается.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        workHours = @{ enabled = $true; start = '09:00'; end = '18:00' }
    })
    $e = New-TestRdpAuditEvent -Time ([datetime]'2026-12-15T02:00:00') -Source 'Gateway' -EventId 300 -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e) -Baseline @('10.0.0.7')
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -notcontains 'workHours') -Message 'Gateway 300 не входит в workHours'
    Assert-Null $a.Severity
}

#endregion

#region 3.6 Политика локальных аккаунтов

function Test-RdpAuditPoliciesLocalAccountWarn {
    <#
    Проверка: успешный вход под локальной учёткой (пустой домен или домен =
    имя машины на WORKGROUP) — warn + localAccounts.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        localAccounts = @{ enabled = $true }
    })
    $localEmpty = New-TestRdpAuditEvent -EventId 4624 -LogonType 10 -Domain '' -IpSource '10.0.0.7'
    $localMachine = New-TestRdpAuditEvent -EventId 4624 -LogonType 10 -Domain $env:COMPUTERNAME -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($localEmpty, $localMachine)
    $a = @($res.Events)
    Assert-True ($a[0].HitPolicies -contains 'localAccounts') -Message 'Пустой домен — локальная учётка'
    Assert-Equal 'warn' $a[0].Severity
    Assert-True ($a[1].HitPolicies -contains 'localAccounts') -Message 'Домен = имя машины — локальная учётка (WORKGROUP)'
    Assert-Equal 'warn' $a[1].Severity
}

function Test-RdpAuditPoliciesDomainAccountSkip {
    <#
    Проверка: доменная учётка (непустой домен, отличный от имени машины)
    не помечается политикой localAccounts.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        localAccounts = @{ enabled = $true }
    })
    $e = New-TestRdpAuditEvent -EventId 4624 -LogonType 10 -Domain 'CORP' -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -notcontains 'localAccounts') -Message 'Доменная учётка не помечается'
    Assert-Null $a.Severity
}

function Test-RdpAuditPoliciesLocalAccountsNotAppliedToGateway {
    <#
    Проверка: для событий Gateway политика localAccounts не применяется
    (у них Domain всегда ''), но успешный Security-вход помечается.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        localAccounts = @{ enabled = $true }
    })
    $gw = New-TestRdpAuditEvent -Source 'Gateway' -EventId 300 -IpSource '10.0.0.7'
    $sec = New-TestRdpAuditEvent -EventId 4624 -LogonType 10 -Domain '' -IpSource '10.0.0.7'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($gw, $sec)
    $a = @($res.Events)
    Assert-True ($a[0].HitPolicies -notcontains 'localAccounts') -Message 'Gateway не входит в localAccounts'
    Assert-Equal 'warn' $a[1].Severity -Message 'Security 4624 с пустым доменом — помечается'
}

#endregion

#region 3.7 Политика подозрительных подключений через Gateway

function Test-RdpAuditPoliciesGateway300UnknownWarn {
    <#
    Проверка: 300 с IP вне whitelist и baseline — warn + gatewaySuspicious.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        gatewaySuspicious = @{ enabled = $true }
    })
    $e = New-TestRdpAuditEvent -Source 'Gateway' -EventId 300 -IpSource '203.0.113.9'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($e)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -contains 'gatewaySuspicious') -Message '300 с неизвестного IP — gatewaySuspicious'
    Assert-Equal 'warn' $a.Severity
}

function Test-RdpAuditPoliciesGateway300WhitelistedBaseline {
    <#
    Проверка: 300 с IP из whitelist ИЛИ из baseline не помечается gatewaySuspicious.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        gatewaySuspicious = @{ enabled = $true }
        whitelist         = @('10.0.0.7')
    })
    $wl = New-TestRdpAuditEvent -Source 'Gateway' -EventId 300 -IpSource '10.0.0.7'
    $baseline = New-TestRdpAuditEvent -Source 'Gateway' -EventId 300 -IpSource '10.1.1.5'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($wl, $baseline) -Baseline @('10.1.1.5')
    $a = @($res.Events)
    Assert-Null $a[0].Severity -Message '300 с whitelisted IP не помечается'
    Assert-Null $a[1].Severity -Message '300 с IP из baseline не помечается'
}

function Test-RdpAuditPoliciesGateway200_301Warn {
    <#
    Проверка: Gateway 200/301 — warn (отказ подключения), независимо от IP.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        gatewaySuspicious = @{ enabled = $true }
    })
    $evs = @(
        (New-TestRdpAuditEvent -Source 'Gateway' -EventId 200 -IpSource '198.51.100.42'),
        (New-TestRdpAuditEvent -Source 'Gateway' -EventId 301 -IpSource '198.51.100.42'),
        (New-TestRdpAuditEvent -Source 'Gateway' -EventId 200 -IpSource '')
    )
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events $evs
    foreach ($a in @($res.Events)) {
        Assert-True ($a.HitPolicies -contains 'gatewaySuspicious') -Message "200/301 (EventId=$($a.EventId)) — gatewaySuspicious"
        Assert-Equal 'warn' $a.Severity
    }
}

function Test-RdpAuditPoliciesGateway302NotSuspicious {
    <#
    Проверка: 302 (разрыв соединения) не помечается политикой gatewaySuspicious
    (задокументированное решение), но может попасть под unknownIp.
    #>
    $cfg = New-TestRdpAuditConfig -Overrides (Disable-RdpAuditTestPolicies -Overrides @{
        unknownIp         = @{ enabled = $true }
        gatewaySuspicious = @{ enabled = $true }
    })
    $unknownIp302 = New-TestRdpAuditEvent -Source 'Gateway' -EventId 302 -IpSource '203.0.113.9'
    $res = Invoke-RdpAuditPolicies -Config $cfg -Events @($unknownIp302)
    $a = @($res.Events)[0]
    Assert-True ($a.HitPolicies -notcontains 'gatewaySuspicious') -Message '302 не помечается gatewaySuspicious'
    Assert-True ($a.HitPolicies -contains 'unknownIp') -Message '302 с неизвестного IP попадает под unknownIp'
    Assert-Equal 'warn' $a.Severity
    # 302 с известного IP — ничего не срабатывает
    $wl302 = New-TestRdpAuditEvent -Source 'Gateway' -EventId 302 -IpSource '10.0.0.7'
    $res2 = Invoke-RdpAuditPolicies -Config $cfg -Events @($wl302) -Baseline @('10.0.0.7')
    Assert-Null (@($res2.Events)[0]).Severity -Message '302 с известного IP не помечается'
}

#endregion

#region Валидация конфигурации (whitelist/blacklist.ips/severity)

function Test-RdpAuditPoliciesConfigExampleValid {
    <#
    Проверка: config.example.json проходит валидацию (эталон), новые списки
    whitelist/blacklist.ips подхватываются.
    #>
    $path = Join-Path $PSScriptRoot '..\config.example.json'
    Assert-NotThrows -ScriptBlock { Get-RdpAuditConfig -Path $path } -Message 'config.example.json должен проходить валидацию'
    $cfg = Get-RdpAuditConfig -Path $path
    Assert-Equal 2 @($cfg['policies']['whitelist']).Count -Message 'whitelist из примера: 2 адреса'
    Assert-Equal 2 @($cfg['policies']['blacklist']['ips']).Count -Message 'blacklist.ips из примера: 2 адреса'
    Assert-Equal 'warning' $cfg['policies']['unknownIp']['severity'] -Message 'severity warning из примера допустим'
}

function Test-RdpAuditPoliciesConfigListsValidation {
    <#
    Проверка: whitelist/blacklist.ips должны быть массивом непустых строк;
    строка-скаляр, нестроковые или пустые элементы — ошибка валидации.
    Ошибки считаем только по секции policies (дефолты без state/smtp дают
    «фоновые» ошибки обязательных полей).
    #>
    $cfg = Get-RdpAuditConfigDefaults
    $cfg['policies']['whitelist'] = '10.0.0.1' # строка вместо массива
    $polErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'policies.*' })
    Assert-True ($polErrors.Count -gt 0) -Message 'whitelist-строка — ошибка валидации'

    $cfg = Get-RdpAuditConfigDefaults
    $cfg['policies']['blacklist']['ips'] = @('10.0.0.1', 5)
    $polErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'policies.*' })
    Assert-True ($polErrors.Count -gt 0) -Message 'blacklist.ips с не-строкой — ошибка валидации'

    $cfg = Get-RdpAuditConfigDefaults
    $cfg['policies']['whitelist'] = @('10.0.0.1', '')
    $polErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'policies.*' })
    Assert-True ($polErrors.Count -gt 0) -Message 'whitelist с пустой строкой — ошибка валидации'

    # корректные списки ошибок секции policies не дают
    $cfg = Get-RdpAuditConfigDefaults
    $cfg['policies']['whitelist'] = @()
    $cfg['policies']['blacklist']['ips'] = @('203.0.113.66')
    $polErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'policies.*' })
    Assert-Equal 0 $polErrors.Count -Message 'Корректные списки проходят валидацию'
}

function Test-RdpAuditPoliciesConfigSeverityValidation {
    <#
    Проверка: severity принимает info|warning|warn|critical; прочее — ошибка.
    #>
    foreach ($ok in @('info', 'warning', 'warn', 'critical')) {
        $cfg = Get-RdpAuditConfigDefaults
        $cfg['policies']['unknownIp']['severity'] = $ok
        $polErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'policies.unknownIp.severity*' })
        Assert-Equal 0 $polErrors.Count -Message "severity '$ok' допустим"
    }
    $cfg = Get-RdpAuditConfigDefaults
    $cfg['policies']['unknownIp']['severity'] = 'bogus'
    $polErrors = @(Test-RdpAuditConfigFormat -Config $cfg | Where-Object { $_ -like 'policies.unknownIp.severity*' })
    Assert-True ($polErrors.Count -gt 0) -Message "severity 'bogus' — ошибка валидации"
}

#endregion