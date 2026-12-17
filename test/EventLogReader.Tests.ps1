#requires -Version 7.0
<#
.SYNOPSIS
    Тесты чтения журналов (задачи 2.1-2.5, 2.7, 2.8):
    чтение Security (4624/4625/4778/4779 по опции), чтение Gateway (300/302/200/301),
    позиция выборки, обработка недоступности журналов.
#>

function New-RdpAuditTestConfig {
    <#
    .SYNOPSIS
        Тестовый конфиг с секцией events (дефолтные значения как в Config.ps1).
    #>
    param(
        [AllowNull()]
        [object[]]$ProcessEventIds = $null, # $null — как в дефолте Config.ps1
        [string]$GatewayLogName = 'Microsoft-Windows-TerminalServices-Gateway/Operational'
    )
    $ids = if ($null -eq $ProcessEventIds) { @(4778, 4779) } else { $ProcessEventIds }
    @{
        events = @{
            processEventIds = $ids
            gatewayLogName  = $GatewayLogName
            readEventLogs   = $true
        }
    }
}

function Test-RdpAuditSecurityRead4624 {
    <#
    Проверка 2.1: чтение Security — 4624 LogonType 10 извлекается с полями,
    4624 LogonType != 10 отбрасывается.
    #>
    $cfg = New-RdpAuditTestConfig
    $fixtures = Get-RdpAuditSecurityFixtures

    $res = Get-RdpAuditSecurityEvents -Config $cfg -Position $null -Records $fixtures
    Assert-NotNull $res
    Assert-Null $res.Warning -Message 'Для Security через фикстуры предупреждений быть не должно'

    $events = @($res.Events)
    # Ожидаем: 4624(LT10), 4625x2, 4778, 4779 => 5 событий (4624 LT2 отброшен)
    Assert-Equal 5 $events.Count -Message 'Должно быть 5 событий: 4624 LT10, две 4625, 4778, 4779'

    $e4624 = $events | Where-Object { $_.EventId -eq 4624 } | Select-Object -First 1
    Assert-NotNull $e4624 -Message 'Событие 4624 LogonType 10 должно быть извлечено'
    Assert-Equal 'Security' $e4624.Source
    Assert-Equal 4624 $e4624.EventId
    Assert-Equal 'devbox' $e4624.Account
    Assert-Equal 'SALOVSKY-AI' $e4624.Domain
    Assert-Equal '192.168.1.50' $e4624.IpSource
    Assert-Equal 10 $e4624.LogonType
    Assert-Match $e4624.Details 'Успешный вход' -Message 'Details 4624 — про успешный вход'

    Assert-True (@($events | Where-Object { $_.EventId -eq 4624 -and $_.LogonType -eq 2 }).Count -eq 0) `
        -Message '4624 с LogonType 2 (не RDP) не должен попадать в результат'
}

function Test-RdpAuditSecurityRead4625 {
    <#
    Проверка 2.2: 4625 извлекается как неудачная попытка входа с IP и учётной записью.
    #>
    $cfg = New-RdpAuditTestConfig
    $fixtures = Get-RdpAuditSecurityFixtures
    $res = Get-RdpAuditSecurityEvents -Config $cfg -Position $null -Records $fixtures
    $events = @($res.Events)

    $fails = @($events | Where-Object { $_.EventId -eq 4625 })
    Assert-Equal 2 $fails.Count -Message 'Должно быть 2 события 4625'

    $f1 = $fails | Where-Object { $_.Account -eq 'admin' } | Select-Object -First 1
    Assert-NotNull $f1 -Message '4625 с учётной записью admin должна быть извлечена'
    Assert-Equal 'SALOVSKY-AI' $f1.Domain
    Assert-Equal '10.0.0.77' $f1.IpSource -Message '4625: IP-источник'
    Assert-Match $f1.Details 'Неудачная попытка' -Message '4625: Details про неудачную попытку'

    # 4625 без IP: событие есть, IP пустой
    $f2 = $fails | Where-Object { $_.Account -eq 'guest' } | Select-Object -First 1
    Assert-NotNull $f2
    Assert-Equal '' $f2.IpSource -Message '4625 без IP: пустая строка'
}

function Test-RdpAuditProcessEventIdsOption {
    <#
    Проверка 2.3: 4778/4779 читаются только при включённой опции конфига
    (оба ID в processEventIds); при выключенной — не читаются.
    #>
    $fixtures = Get-RdpAuditSecurityFixtures

    # Опция включена: processEventIds содержит 4778 и 4779
    $cfgOn = New-RdpAuditTestConfig -ProcessEventIds @(4778, 4779)
    $resOn = Get-RdpAuditSecurityEvents -Config $cfgOn -Position $null -Records $fixtures
    Assert-Equal 2 (@($resOn.Events | Where-Object { $_.EventId -eq 4778 -or $_.EventId -eq 4779 }).Count) `
        -Message 'При включённой опции должны читаться 4778 и 4779'

    $e4778 = @($resOn.Events | Where-Object { $_.EventId -eq 4778 })[0]
    Assert-Equal 'devbox' $e4778.Account
    Assert-Equal '192.168.1.90' $e4778.IpSource -Message '4778: IP из ClientAddress'
    Assert-Equal 0 $e4778.LogonType

    $e4779 = @($resOn.Events | Where-Object { $_.EventId -eq 4779 })[0]
    Assert-Equal 'devbox' $e4779.Account
    Assert-Equal 0 $e4779.LogonType

    # Опция выключена: processEventIds не содержит пару 4778/4779
    $cfgOff = New-RdpAuditTestConfig -ProcessEventIds @(4624, 4625)
    $resOff = Get-RdpAuditSecurityEvents -Config $cfgOff -Position $null -Records $fixtures
    Assert-Equal 0 (@($resOff.Events | Where-Object { $_.EventId -eq 4778 -or $_.EventId -eq 4779 }).Count) `
        -Message 'При выключенной опции 4778/4779 читаться не должны'
    # 4624/4625 при этом читаются
    Assert-True (@($resOff.Events | Where-Object { $_.EventId -in @(4624, 4625) }).Count -gt 0) `
        -Message '4624/4625 читаются независимо от опции 4778/4779'
}

function Test-RdpAuditSecurityPositionIncrement {
    <#
    Проверка 2.1 (позиция D4): повторный прогон с позицией возвращает только новые
    события (RecordId > lastRecordId); состояние позиции продвигается.
    #>
    $cfg = New-RdpAuditTestConfig
    $fixtures = Get-RdpAuditSecurityFixtures # уже массив записей (return , $list)

    # Первый прогон — всё
    $res1 = Get-RdpAuditSecurityEvents -Config $cfg -Position $null -Records $fixtures
    Assert-Equal 5 @($res1.Events).Count
    $pos1 = $res1.Position
    Assert-NotNull $pos1
    Assert-True ([long]$pos1['recordId'] -gt 0) -Message 'Позиция должна содержать recordId'
    Assert-NotNull $pos1['lastTime'] -Message 'Позиция должна содержать lastTime'
    Assert-Equal 105 ([long]$pos1['recordId']) -Message 'recordId должен стать 105 (максимальный из обработанных)'

    # Второй прогон с этой же позицией — новых событий нет
    $res2 = Get-RdpAuditSecurityEvents -Config $cfg -Position $pos1 -Records $fixtures
    Assert-Equal 0 @($res2.Events).Count -Message 'Повторный прогон не должен возвращать старые события'
    Assert-Equal ([long]$pos1['recordId']) ([long]$res2.Position['recordId']) -Message 'Позиция не должна откатываться'

    # Добавляем новое событие с большим RecordId — возвращается только оно
    $newRec = New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:06:00') -RecordId 106 `
        -EventData @{ TargetUserName = 'hacker'; TargetDomainName = 'WORKGROUP'; LogonType = '10'; IpAddress = '10.0.0.99' }
    $res3 = Get-RdpAuditSecurityEvents -Config $cfg -Position $pos1 -Records @($fixtures + $newRec)
    Assert-Equal 1 @($res3.Events).Count -Message 'Должно вернуться только новое событие'
    Assert-Equal '10.0.0.99' @($res3.Events)[0].IpSource
    Assert-Equal 106 ([long]$res3.Position['recordId']) -Message 'Позиция должна продвинуться до 106'
}

function Test-RdpAuditGatewayRead {
    <#
    Проверка 2.4: чтение журнала Gateway — 300 (с IP клиента и без), 302, 200, 301;
    работоспособность на синтетических фикстурах.
    #>
    $cfg = New-RdpAuditTestConfig
    $gw = Get-RdpAuditGatewayFixtures
    $res = Get-RdpAuditGatewayEvents -Config $cfg -Position $null -Records $gw
    Assert-NotNull $res
    Assert-Null $res.Warning -Message 'Для Gateway через фикстуры предупреждений быть не должно'

    $events = @($res.Events)
    Assert-Equal 5 $events.Count -Message 'Должно быть 5 событий Gateway: два 300, 302, 200, 301'

    $e300 = $events | Where-Object { $_.EventId -eq 300 -and $_.IpSource -eq '203.0.113.9' } | Select-Object -First 1
    Assert-NotNull $e300 -Message '300 с IP клиента должен быть извлечён'
    Assert-Equal 'Gateway' $e300.Source
    Assert-Equal '' $e300.Domain
    Assert-Equal 0 $e300.LogonType
    Assert-Equal 'corp\ivanov' $e300.Account

    $e300NoIp = $events | Where-Object { $_.EventId -eq 300 -and $_.Account -eq 'corp\petrov' } | Select-Object -First 1
    Assert-NotNull $e300NoIp -Message '300 без IP не должен отбрасываться'
    Assert-Equal '' $e300NoIp.IpSource -Message '300 без IP: пустая строка (не участвует в IP-политиках)'

    Assert-True (@($events | Where-Object { $_.EventId -eq 302 }).Count -ge 1) -Message '302 должен быть извлечён'
    Assert-True (@($events | Where-Object { $_.EventId -eq 200 }).Count -ge 1) -Message '200 должен быть извлечён'
    Assert-True (@($events | Where-Object { $_.EventId -eq 301 }).Count -ge 1) -Message '301 должен быть извлечён'
}

function Test-RdpAuditGatewayFailuresRecognized {
    <#
    Проверка 2.5: 200/301 распознаются как отказы подключения (Details — 'Отказ').
    #>
    $cfg = New-RdpAuditTestConfig
    $res = Get-RdpAuditGatewayEvents -Config $cfg -Position $null -Records (Get-RdpAuditGatewayFixtures)

    $failures = @($res.Events | Where-Object { $_.EventId -in @(200, 301) })
    Assert-Equal 2 $failures.Count -Message 'Должно быть 2 отказа: 200 и 301'
    foreach ($f in $failures) {
        Assert-Match $f.Details 'Отказ' -Message "Событие $($f.EventId) должно быть отказом подключения"
    }
}

function Test-RdpAuditGatewayPosition {
    <#
    Проверка: позиция по RecordId работает и для Gateway.
    #>
    $cfg = New-RdpAuditTestConfig
    $gw = Get-RdpAuditGatewayFixtures # уже массив записей (return , $list)
    $res1 = Get-RdpAuditGatewayEvents -Config $cfg -Position $null -Records $gw
    Assert-Equal 5 @($res1.Events).Count
    Assert-Equal 204 ([long]$res1.Position['recordId'])

    $res2 = Get-RdpAuditGatewayEvents -Config $cfg -Position $res1.Position -Records $gw
    Assert-Equal 0 @($res2.Events).Count -Message 'Повторный прогон Gateway не должен давать старых событий'
}

function Test-RdpAuditGatewayUnavailable {
    <#
    Проверка 2.7: журнал Gateway недоступен/не найден -> предупреждение по источнику,
    Security-анализ продолжается (вызов Security возвращает события).
    Позиция при недоступности НЕ сбрасывается и НЕ продвигается: возвращается входная
    без изменений (для $null на первом запуске — остаётся $null).
    Имитация отсутствия журнала заменой внутренней функции чтения Get-RdpAuditWinEvent.
    #>
    $cfg = New-RdpAuditTestConfig
    $secFixtures = Get-RdpAuditSecurityFixtures

    # Мок: чтение журнала всегда падает как «журнал не найден» (NoMatchingLogsFound)
    function Get-RdpAuditWinEvent {
        param([hashtable]$Filter, [AllowNull()]$StartTime)
        $logName = if ($null -ne $Filter) { $Filter['LogName'] } else { '' }
        throw "NoMatchingLogsFound: There is not an event log on the localhost computer that matches `"$logName`""
    }

    # 1) Чтение Gateway: не бросает, возвращает Warning и пустые события
    $gwRes = $null
    $thrown = $null
    try { $gwRes = Get-RdpAuditGatewayEvents -Config $cfg -Position $null } catch { $thrown = $_ }
    Assert-Null $thrown -Message 'Недоступный Gateway не должен бросать исключение'
    Assert-NotNull $gwRes
    Assert-Equal 0 @($gwRes.Events).Count -Message 'Событий Gateway нет'
    Assert-NotNull $gwRes.Warning -Message 'Должно быть предупреждение по источнику Gateway'
    Assert-Match $gwRes.Warning 'Gateway' -Message 'Предупреждение должно упоминать журнал Gateway'
    Assert-Null $gwRes.Position -Message 'Позиция $null на первом запуске должна остаться $null'

    # 2) Недоступный Gateway с НЕпустой входной позицией возвращает её без изменений
    $inputPos = @{ recordId = [long]999; lastTime = [datetime]'2026-12-15T12:00:00' }
    $gwRes2 = Get-RdpAuditGatewayEvents -Config $cfg -Position $inputPos
    Assert-Equal 0 @($gwRes2.Events).Count
    Assert-Equal 999 ([long]$gwRes2.Position['recordId']) -Message 'recordId позиции не должен сбрасываться'
    Assert-Equal ([datetime]'2026-12-15T12:00:00') ([datetime]$gwRes2.Position['lastTime']) `
        -Message 'lastTime позиции не должен сбрасываться'

    # 3) Security продолжает работать (чтение через -Records, без живого журнала)
    $secRes = Get-RdpAuditSecurityEvents -Config $cfg -Position $null -Records $secFixtures
    Assert-NotNull $secRes
    Assert-True @($secRes.Events).Count -gt 0 -Message 'Security-анализ не должен прерываться из-за недоступности Gateway'
}

function Test-RdpAuditSecurityPositionPSCustomObject {
    <#
    Проверка: позиция, переданная как PSCustomObject (например, после
    ConvertFrom-Json без -AsHashtable), корректно учитывается — не игнорируется.
    #>
    $cfg = New-RdpAuditTestConfig
    $fixtures = Get-RdpAuditSecurityFixtures # уже массив записей (return , $list)

    $res1 = Get-RdpAuditSecurityEvents -Config $cfg -Position $null -Records $fixtures
    Assert-Equal 5 @($res1.Events).Count

    # Позиция как PSCustomObject с теми же полями
    $posObj = [pscustomobject]@{
        recordId = [long]$res1.Position['recordId']
        lastTime = $res1.Position['lastTime']
    }
    $res2 = Get-RdpAuditSecurityEvents -Config $cfg -Position $posObj -Records $fixtures
    Assert-Equal 0 @($res2.Events).Count -Message 'PSCustomObject-позиция должна учитываться (повторный прогон без новых событий)'

    # Новое событие с большим RecordId — возвращается только оно
    $newRec = New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:07:00') -RecordId 107 `
        -EventData @{ TargetUserName = 'attacker'; TargetDomainName = 'WORKGROUP'; LogonType = '10'; IpAddress = '10.0.0.66' }
    $res3 = Get-RdpAuditSecurityEvents -Config $cfg -Position $posObj -Records @($fixtures + $newRec)
    Assert-Equal 1 @($res3.Events).Count -Message 'С PSCustomObject-позицией должно вернуться только новое событие'
    Assert-Equal '10.0.0.66' @($res3.Events)[0].IpSource
    Assert-Equal 107 ([long]$res3.Position['recordId'])

    # Позиция с именами ключей в другом регистре тоже учитывается
    $posObjUpper = [pscustomobject]@{
        RecordId = [long]$res1.Position['recordId']
        LastTime = $res1.Position['lastTime']
    }
    $res4 = Get-RdpAuditSecurityEvents -Config $cfg -Position $posObjUpper -Records $fixtures
    Assert-Equal 0 @($res4.Events).Count -Message 'Регистр ключей позиции не должен влиять'
}

function Test-RdpAuditGatewayPositionPSCustomObject {
    <#
    Проверка: позиция PSCustomObject корректно учитывается и для Gateway.
    #>
    $cfg = New-RdpAuditTestConfig
    $gw = Get-RdpAuditGatewayFixtures # уже массив записей (return , $list)

    $res1 = Get-RdpAuditGatewayEvents -Config $cfg -Position $null -Records $gw
    Assert-Equal 5 @($res1.Events).Count
    Assert-Equal 204 ([long]$res1.Position['recordId'])

    $posObj = [pscustomobject]@{
        recordId = [long]$res1.Position['recordId']
        lastTime = $res1.Position['lastTime']
    }
    $res2 = Get-RdpAuditGatewayEvents -Config $cfg -Position $posObj -Records $gw
    Assert-Equal 0 @($res2.Events).Count -Message 'Gateway: PSCustomObject-позиция должна учитываться'
    Assert-Equal 204 ([long]$res2.Position['recordId']) -Message 'Gateway: позиция не должна откатываться'
}

function Test-RdpAuditSecurityAccessFatal {
    <#
    Проверка 2.8: недоступность Security-журнала (ошибка доступа) -> фатальная ошибка
    с понятным русским сообщением про права доступа.
    Имитация отказа доступа заменой Get-RdpAuditWinEvent (без реального отъёма прав).
    #>
    $cfg = New-RdpAuditTestConfig

    function Get-RdpAuditWinEvent {
        param([hashtable]$Filter, [AllowNull()]$StartTime)
        throw 'Access is denied. (Exception from HRESULT: 0x80070005)'
    }

    $ex = Assert-Throws { Get-RdpAuditSecurityEvents -Config $cfg -Position $null } `
        -Message 'Недоступный Security должен привести к фатальной ошибке'
    Assert-NotNull $ex
    Assert-Match $ex.Message 'Security' -Message 'Сообщение должно упоминать журнал Security'
    Assert-Match $ex.Message 'доступ|прав' -Message 'Сообщение должно говорить об ошибке доступа'
}

function Test-RdpAuditSecurityAccessExitCode {
    <#
    Проверка 2.8: обработка фатальной ошибки доступа к Security приводит к
    ненулевому коду возврата процесса (имитация CLI: читатель -> catch -> exit 1).
    Имитация отказа доступа в дочернем pwsh без реального отъёма прав.
    #>
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $code = @"
`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path '$repoRoot' 'src\Config.ps1')
. (Join-Path '$repoRoot' 'src\EventNormalizer.ps1')
. (Join-Path '$repoRoot' 'src\EventLogReader.ps1')
function Get-RdpAuditWinEvent { param(`$Filter, `$StartTime) throw 'Access is denied (mock)' }
try {
    Get-RdpAuditSecurityEvents -Config @{ events = @{ processEventIds = @(4778, 4779) } } -Position `$null | Out-Null
    exit 0
}
catch {
    [Console]::Error.WriteLine("FATAL: `$(`$_.Exception.Message)")
    exit 1
}
"@
    $tempScript = Join-Path ([System.IO.Path]::GetTempPath()) ('rdp-audit-access-test-' + [guid]::NewGuid().ToString('N') + '.ps1')
    try {
        [System.IO.File]::WriteAllText($tempScript, $code, [System.Text.UTF8Encoding]::new($false))
        & pwsh -NoProfile -NonInteractive -File $tempScript | Out-Null
        Assert-Equal 1 $LASTEXITCODE -Message 'Фатальная ошибка доступа к Security должна давать ненулевой код возврата'
    }
    finally {
        if (Test-Path -LiteralPath $tempScript) { Remove-Item -LiteralPath $tempScript -Force }
    }
}