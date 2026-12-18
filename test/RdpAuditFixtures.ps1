#requires -Version 7.0
<#
.SYNOPSIS
    Фикстуры событий для тестов rdp-audit (Security и RDP Gateway).

.DESCRIPTION
    Dot-source файл. Определяет:
      New-RdpAuditFixtureRecord   — универсальный конструктор записи, имитирующей
                                    EventLogRecord (свойства Id, TimeCreated, RecordId
                                    и метод ToXml()) — общий интерфейс живых событий
                                    Get-WinEvent и синтетических фикстур.
      Get-RdpAuditSecurityFixtures — массив фикстур Security: 4624 (LogonType 10),
                                    4624 (LogonType 2 — НЕ RDP), 4625, 4778, 4779.
      Get-RdpAuditGatewayFixtures  — массив фикстур Gateway: 300 (с IP клиента и без),
                                    302, 200, 301.
#>

function New-RdpAuditFixtureRecord {
    <#
    .SYNOPSIS
        Создаёт запись-фикстуру события с интерфейсом EventLogRecord.

    .PARAMETER Id
        Идентификатор события (4624, 4625, 4778, 4779, 300, 302, 200, 301...).

    .PARAMETER TimeCreated
        Дата/время события ([datetime], локальное).

    .PARAMETER RecordId
        Номер записи в журнале (long). 0 — если позиция по RecordId неприменима.

    .PARAMETER Channel
        Имя журнала ('Security', 'Microsoft-Windows-TerminalServices-Gateway/Operational'...).

    .PARAMETER EventData
        Хеш-таблица {имя поля -> значение} — содержимое секции EventData XML.

    .PARAMETER UserData
        Хеш-таблица {имя поля -> значение} — содержимое <UserData><EventInfo>
        (реальный формат событий RDP Gateway: Username, IpAddress, Resource,
        AuthType, ConnectionProtocol, ErrorCode).

    .PARAMETER PositionalData
        Массив значений для <EventData><Data>...</Data> БЕЗ атрибута Name
        (позиционные поля, формат части событий Gateway).
    #>
    param(
        [int]$Id,
        [datetime]$TimeCreated,
        [long]$RecordId,
        [string]$Channel = 'Security',
        [hashtable]$EventData,
        [hashtable]$UserData,
        [string[]]$PositionalData
    )
    $sb = [System.Text.StringBuilder]::new()
    if ($null -ne $EventData) {
        foreach ($key in $EventData.Keys) {
            $escaped = [System.Security.SecurityElement]::Escape("$($EventData[$key])")
            [void]$sb.Append("<Data Name='$key'>$escaped</Data>")
        }
    }
    if ($null -ne $PositionalData) {
        foreach ($value in $PositionalData) {
            $escaped = [System.Security.SecurityElement]::Escape("$value")
            [void]$sb.Append("<Data>$escaped</Data>")
        }
    }
    $eventDataXml = ''
    if ($sb.Length -gt 0) { $eventDataXml = "<EventData>$($sb.ToString())</EventData>" }

    $userDataXml = ''
    if ($null -ne $UserData) {
        $ub = [System.Text.StringBuilder]::new()
        foreach ($key in $UserData.Keys) {
            $escaped = [System.Security.SecurityElement]::Escape("$($UserData[$key])")
            [void]$ub.Append("<$key>$escaped</$key>")
        }
        # xmlns='aag' — как в реальных событиях Gateway
        $userDataXml = "<UserData><EventInfo xmlns='aag'>$($ub.ToString())</EventInfo></UserData>"
    }

    $systemTime = $TimeCreated.ToUniversalTime().ToString('o')
    $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>" +
        "<System><EventID>$Id</EventID><TimeCreated SystemTime='$systemTime'/>" +
        "<EventRecordID>$RecordId</EventRecordID><Channel>$Channel</Channel></System>" +
        "$eventDataXml$userDataXml</Event>"
    $record = [pscustomobject]@{
        Id          = $Id
        TimeCreated = $TimeCreated
        RecordId    = $RecordId
        Channel     = $Channel
        Xml         = $xml
    }
    $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { return $this.Xml } -Force
    return $record
}

function Get-RdpAuditSecurityFixtures {
    <#
    .SYNOPSIS
        Возвращает массив фикстур Security-журнала:
        4624 LogonType 10 (RDP, с IP), 4624 LogonType 2 (не RDP — отбрасывается),
        4625 (с IP), 4778 (вход), 4779 (выход), 4625 без IP.
    #>
    $list = @(
        (New-RdpAuditFixtureRecord -Id 4624 -TimeCreated ([datetime]'2026-12-15T10:00:00') -RecordId 100 `
            -EventData @{ TargetUserName = 'devbox'; TargetDomainName = 'SALOVSKY-AI'; LogonType = '10'; IpAddress = '192.168.1.50'; IpPort = '54321' }),
        (New-RdpAuditFixtureRecord -Id 4624 -TimeCreated ([datetime]'2026-12-15T10:01:00') -RecordId 101 `
            -EventData @{ TargetUserName = 'svc'; TargetDomainName = 'WORKGROUP'; LogonType = '2'; IpAddress = '-' }),
        (New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:02:00') -RecordId 102 `
            -EventData @{ TargetUserName = 'admin'; TargetDomainName = 'SALOVSKY-AI'; LogonType = '10'; IpAddress = '10.0.0.77'; IpPort = '50000' }),
        (New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:03:00') -RecordId 103 `
            -EventData @{ TargetUserName = 'guest'; TargetDomainName = 'SALOVSKY-AI'; LogonType = '3'; IpAddress = '-' }),
        (New-RdpAuditFixtureRecord -Id 4778 -TimeCreated ([datetime]'2026-12-15T10:04:00') -RecordId 104 `
            -EventData @{ AccountName = 'devbox'; AccountDomain = 'SALOVSKY-AI'; ClientName = 'CLIENT-PC'; ClientAddress = '192.168.1.90' }),
        (New-RdpAuditFixtureRecord -Id 4779 -TimeCreated ([datetime]'2026-12-15T10:05:00') -RecordId 105 `
            -EventData @{ AccountName = 'devbox'; AccountDomain = 'SALOVSKY-AI'; ClientName = 'CLIENT-PC'; ClientAddress = '192.168.1.90' })
    )
    return , $list
}

function Get-RdpAuditGatewayFixtures {
    <#
    .SYNOPSIS
        Возвращает массив фикстур журнала RDP Gateway:
        300 с IP клиента, 300 без IP, 302, 200, 301.
    #>
    $gwChannel = 'Microsoft-Windows-TerminalServices-Gateway/Operational'
    $list = @(
        (New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T11:00:00') -RecordId 200 -Channel $gwChannel `
            -EventData @{ username = 'corp\ivanov'; resource = 'server1:3389'; IPAddress = '203.0.113.9' }),
        (New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T11:01:00') -RecordId 201 -Channel $gwChannel `
            -EventData @{ username = 'corp\petrov' }), # без IP — событие обрабатывается, IP ''
        (New-RdpAuditFixtureRecord -Id 302 -TimeCreated ([datetime]'2026-12-15T11:02:00') -RecordId 202 -Channel $gwChannel `
            -EventData @{ username = 'corp\ivanov'; RemoteIP = '203.0.113.9' }),
        (New-RdpAuditFixtureRecord -Id 200 -TimeCreated ([datetime]'2026-12-15T11:03:00') -RecordId 203 -Channel $gwChannel `
            -EventData @{ username = 'corp\sidorov'; IPAddress = '198.51.100.42'; resource = 'server2:3389' }),
        (New-RdpAuditFixtureRecord -Id 301 -TimeCreated ([datetime]'2026-12-15T11:04:00') -RecordId 204 -Channel $gwChannel `
            -EventData @{ username = 'corp\sidorov'; IPAddress = '198.51.100.42' })
    )
    return , $list
}

function Get-RdpAuditGatewayUserDataFixture {
    <#
    .SYNOPSIS
        Фикстуры Gateway в РЕАЛЬНОЙ форме события: <UserData><EventInfo xmlns='aag'>
        (Username, IpAddress, Resource, AuthType, ConnectionProtocol, ErrorCode).

    .DESCRIPTION
        Именно так выглядят события 200/300/302/303/312 в журнале
        Microsoft-Windows-TerminalServices-Gateway/Operational. Форма EventData
        из Get-RdpAuditGatewayFixtures — синтетическая, она эту ветку не проверяет.

        Порядок: [0]=300, [1]=302, [2]=200, [3]=301 (позиционные Data без Name),
        [4]=300 с портом в IpAddress, [5]=300 с пустым IpAddress.
        IP — из документационных диапазонов (RFC 5737).
    #>
    $gwChannel = 'Microsoft-Windows-TerminalServices-Gateway/Operational'
    $list = @(
        (New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T12:00:00') -RecordId 300 -Channel $gwChannel `
            -UserData @{ Username = 'CORP\ivanov'; IpAddress = '203.0.113.10'; AuthType = ''; Resource = 'srv-1.corp.local'; ConnectionProtocol = ''; ErrorCode = '0' }),
        (New-RdpAuditFixtureRecord -Id 302 -TimeCreated ([datetime]'2026-12-15T12:01:00') -RecordId 301 -Channel $gwChannel `
            -UserData @{ Username = 'CORP\ivanov'; IpAddress = '203.0.113.10'; AuthType = ''; Resource = 'srv-1.corp.local'; ConnectionProtocol = 'HTTP'; ErrorCode = '0' }),
        (New-RdpAuditFixtureRecord -Id 200 -TimeCreated ([datetime]'2026-12-15T12:02:00') -RecordId 302 -Channel $gwChannel `
            -UserData @{ Username = 'CORP\petrov'; IpAddress = '198.51.100.7'; AuthType = 'NTLM'; Resource = ''; ConnectionProtocol = 'HTTP'; ErrorCode = '0' }),
        # 301 в форме позиционных Data без атрибута Name (шаблон сообщения %1..%6)
        (New-RdpAuditFixtureRecord -Id 301 -TimeCreated ([datetime]'2026-12-15T12:03:00') -RecordId 303 -Channel $gwChannel `
            -PositionalData @('CORP\sidorov', '192.0.2.55', 'NTLM', 'srv-2.corp.local', 'HTTP', '5')),
        # порт в IpAddress (как в событии 312) — должен быть снят
        (New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T12:04:00') -RecordId 304 -Channel $gwChannel `
            -UserData @{ Username = 'CORP\ivanov'; IpAddress = '203.0.113.10:63920'; AuthType = ''; Resource = ''; ConnectionProtocol = ''; ErrorCode = '0' }),
        # пустой IpAddress — событие не отбрасывается, IP ''
        (New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T12:05:00') -RecordId 305 -Channel $gwChannel `
            -UserData @{ Username = 'CORP\empty'; IpAddress = ''; AuthType = ''; Resource = ''; ConnectionProtocol = ''; ErrorCode = '0' })
    )
    return , $list
}