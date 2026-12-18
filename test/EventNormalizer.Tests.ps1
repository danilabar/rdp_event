#requires -Version 7.0
<#
.SYNOPSIS
    Тесты нормализации событий (задача 2.6):
    единая модель события для Security и Gateway, дефолты отсутствующих полей,
    различение событий по полю Source.
#>

function Test-RdpAuditNormalizerEventModel {
    <#
    Проверка: модель события (D2) — единый набор свойств, значения по умолчанию.
    #>
    $e = New-RdpAuditEvent
    Assert-NotNull $e -Message 'New-RdpAuditEvent должен возвращать объект'
    # Свойства модели
    $expected = @('Time', 'Source', 'EventId', 'Account', 'Domain', 'IpSource', 'LogonType', 'Details')
    $actual = @($e.PSObject.Properties.Name)
    foreach ($p in $expected) {
        Assert-True ($actual -contains $p) -Message "Свойство '$p' должно быть в модели события"
    }
    # Дефолты
    Assert-Equal '' $e.Account -Message 'Account по умолчанию — пустая строка'
    Assert-Equal '' $e.Domain -Message 'Domain по умолчанию — пустая строка'
    Assert-Equal '' $e.IpSource -Message 'IpSource по умолчанию — пустая строка'
    Assert-Equal 0 $e.LogonType -Message 'LogonType по умолчанию — 0'
    Assert-Equal 0 $e.EventId -Message 'EventId по умолчанию — 0'
}

function Test-RdpAuditNormalizerSecurity4624Rdp {
    <#
    Проверка: 4624 LogonType 10 -> успешный RDP-вход с полями,
    4624 LogonType 2 -> $null (не RDP).
    #>
    $recRdp = New-RdpAuditFixtureRecord -Id 4624 -TimeCreated ([datetime]'2026-12-15T10:00:00') -RecordId 1 `
        -EventData @{
            TargetUserName   = 'devbox'
            TargetDomainName = 'SALOVSKY-AI'
            LogonType        = '10'
            IpAddress        = '192.168.1.50'
            IpPort           = '54321'
        }
    $e = ConvertFrom-RdpAuditSecurityEvent -Record $recRdp
    Assert-NotNull $e -Message '4624 LogonType 10 должен нормализоваться в событие'
    Assert-Equal 'Security' $e.Source
    Assert-Equal 4624 $e.EventId
    Assert-Equal 'devbox' $e.Account
    Assert-Equal 'SALOVSKY-AI' $e.Domain
    Assert-Equal '192.168.1.50' $e.IpSource
    Assert-Equal 10 $e.LogonType
    Assert-Match $e.Details 'Успешный вход' -Message 'Details должен описывать успешный вход'
    Assert-True ($e.Time -is [datetime]) -Message 'Time должен быть datetime'

    $recOther = New-RdpAuditFixtureRecord -Id 4624 -TimeCreated ([datetime]'2026-12-15T10:01:00') -RecordId 2 `
        -EventData @{ TargetUserName = 'svc'; TargetDomainName = 'WORKGROUP'; LogonType = '2'; IpAddress = '-' }
    $e2 = ConvertFrom-RdpAuditSecurityEvent -Record $recOther
    Assert-Null $e2 -Message '4624 с LogonType != 10 не должен нормализоваться (не RDP-вход)'
}

function Test-RdpAuditNormalizerSecurity4625Failed {
    <#
    Проверка: 4625 -> неудачная попытка входа с учётной записью и IP-источником.
    #>
    $rec = New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:02:00') -RecordId 3 `
        -EventData @{
            TargetUserName   = 'admin'
            TargetDomainName = 'SALOVSKY-AI'
            LogonType        = '10'
            IpAddress        = '10.0.0.77'
            IpPort           = '50000'
        }
    $e = ConvertFrom-RdpAuditSecurityEvent -Record $rec
    Assert-NotNull $e
    Assert-Equal 'Security' $e.Source
    Assert-Equal 4625 $e.EventId
    Assert-Equal 'admin' $e.Account
    Assert-Equal 'SALOVSKY-AI' $e.Domain
    Assert-Equal '10.0.0.77' $e.IpSource
    Assert-Equal 10 $e.LogonType
    Assert-Match $e.Details 'Неудачная попытка' -Message 'Details должен описывать неудачную попытку'
}

function Test-RdpAuditNormalizerMissingFieldsDefaults {
    <#
    Проверка: отсутствующие поля -> значения по умолчанию, событие не отбрасывается.
    #>
    # 4625 без IP и без домена
    $recNoIp = New-RdpAuditFixtureRecord -Id 4625 -TimeCreated ([datetime]'2026-12-15T10:03:00') -RecordId 4 `
        -EventData @{ TargetUserName = 'guest' }
    $e = ConvertFrom-RdpAuditSecurityEvent -Record $recNoIp
    Assert-NotNull $e -Message '4625 без IP не должен отбрасываться'
    Assert-Equal 'guest' $e.Account
    Assert-Equal '' $e.Domain -Message 'Отсутствующий домен -> пустая строка'
    Assert-Equal '' $e.IpSource -Message 'Отсутствующий IP -> пустая строка'
    Assert-Equal 0 $e.LogonType -Message 'Отсутствующий LogonType -> 0'
    # Маска Windows <IP_ADDRESS> (локальный сеанс) -> пустой IP
    $recMask = New-RdpAuditFixtureRecord -Id 4624 -TimeCreated ([datetime]'2026-12-15T10:00:30') -RecordId 5 `
        -EventData @{ TargetUserName = 'devbox'; TargetDomainName = 'X'; LogonType = '10'; IpAddress = '<IP_ADDRESS>' }
    $e2 = ConvertFrom-RdpAuditSecurityEvent -Record $recMask
    Assert-NotNull $e2
    Assert-Equal '' $e2.IpSource -Message 'Маска <IP_ADDRESS> -> пустой IP'
}

function Test-RdpAuditNormalizerSessionEvents {
    <#
    Проверка: 4778/4779 — учётка и ClientAddress (IP/домен могут отсутствовать).
    #>
    $rec4778 = New-RdpAuditFixtureRecord -Id 4778 -TimeCreated ([datetime]'2026-12-15T10:04:00') -RecordId 6 `
        -EventData @{ AccountName = 'devbox'; AccountDomain = 'SALOVSKY-AI'; ClientAddress = '192.168.1.90' }
    $e = ConvertFrom-RdpAuditSecurityEvent -Record $rec4778
    Assert-NotNull $e
    Assert-Equal 4778 $e.EventId
    Assert-Equal 'devbox' $e.Account
    Assert-Equal 'SALOVSKY-AI' $e.Domain
    Assert-Equal '192.168.1.90' $e.IpSource
    Assert-Equal 0 $e.LogonType -Message 'Для 4778 LogonType — 0'
    Assert-Match $e.Details 'вход|переподключ' -Message 'Details 4778 — про вход'

    # 4779 без ClientAddress
    $rec4779 = New-RdpAuditFixtureRecord -Id 4779 -TimeCreated ([datetime]'2026-12-15T10:05:00') -RecordId 7 `
        -EventData @{ AccountName = 'devbox' }
    $e2 = ConvertFrom-RdpAuditSecurityEvent -Record $rec4779
    Assert-NotNull $e2
    Assert-Equal 4779 $e2.EventId
    Assert-Equal '' $e2.IpSource
    Assert-Match $e2.Details 'выход|отключ' -Message 'Details 4779 — про выход'
}

function Test-RdpAuditNormalizerGatewayEvents {
    <#
    Проверка: Gateway 300/302/200/301 — домен '', LogonType 0, IP клиента для 300,
    200/301 как отказ подключения.
    #>
    $gw = Get-RdpAuditGatewayFixtures # уже массив записей (return , $list)
    # Порядок фикстур: [0]=300 с IP, [1]=300 без IP, [2]=302, [3]=200, [4]=301
    $rec300 = $gw[0]
    $rec300NoIp = $gw[1]
    $rec302 = $gw[2]
    $rec200 = $gw[3]
    $rec301 = $gw[4]

    # 300 с IP клиента
    $e300 = ConvertFrom-RdpAuditGatewayEvent -Record $rec300
    Assert-NotNull $e300
    Assert-Equal 'Gateway' $e300.Source
    Assert-Equal 300 $e300.EventId
    Assert-Equal '203.0.113.9' $e300.IpSource -Message '300: IP клиента из свойства IPAddress'
    Assert-Equal '' $e300.Domain -Message 'Для Gateway Domain всегда пустой'
    Assert-Equal 0 $e300.LogonType -Message 'Для Gateway LogonType всегда 0'
    Assert-Equal 'corp\ivanov' $e300.Account -Message '300: учётная запись из поля username'
    Assert-Match $e300.Details 'установлено|подключ' -Message '300 — успешное подключение'

    # 300 без IP — событие обрабатывается, IP пустой
    $e300noIp = ConvertFrom-RdpAuditGatewayEvent -Record $rec300NoIp
    Assert-NotNull $e300noIp -Message '300 без IP не должен отбрасываться'
    Assert-Equal '' $e300noIp.IpSource

    # 302 — разрыв
    $e302 = ConvertFrom-RdpAuditGatewayEvent -Record $rec302
    Assert-NotNull $e302
    Assert-Equal '203.0.113.9' $e302.IpSource -Message '302: IP из свойства RemoteIP'
    Assert-Match $e302.Details 'завершён|разрыв' -Message '302 — разрыв сеанса'

    # 200/301 — отказ подключения
    $e200 = ConvertFrom-RdpAuditGatewayEvent -Record $rec200
    Assert-NotNull $e200
    Assert-Equal '198.51.100.42' $e200.IpSource
    Assert-Match $e200.Details 'Отказ' -Message '200 должен распознаваться как отказ подключения'

    $e301 = ConvertFrom-RdpAuditGatewayEvent -Record $rec301
    Assert-NotNull $e301
    Assert-Match $e301.Details 'Отказ' -Message '301 должен распознаваться как отказ подключения'
}

function Test-RdpAuditNormalizerGatewayUserDataRealShape {
    <#
    Проверка: события Gateway в реальной форме <UserData><EventInfo> (namespace
    'aag') — IP клиента и учётная запись извлекаются, контекст попадает в Details.
    #>
    $gw = Get-RdpAuditGatewayUserDataFixture # уже массив записей (return , $list)
    # Порядок: [0]=300, [1]=302, [2]=200, [3]=301 позиционный, [4]=300 с портом, [5]=300 без IP

    $e300 = ConvertFrom-RdpAuditGatewayEvent -Record $gw[0]
    Assert-NotNull $e300 -Message '300 с UserData должен нормализоваться'
    Assert-Equal 'Gateway' $e300.Source
    Assert-Equal 300 $e300.EventId
    Assert-Equal '203.0.113.10' $e300.IpSource -Message '300: IP из UserData/EventInfo/IpAddress'
    Assert-Equal 'CORP\ivanov' $e300.Account -Message '300: учётная запись из UserData/EventInfo/Username'
    Assert-Match $e300.Details 'srv-1\.corp\.local' -Message '300: ресурс должен попасть в Details'

    $e302 = ConvertFrom-RdpAuditGatewayEvent -Record $gw[1]
    Assert-NotNull $e302
    Assert-Equal 302 $e302.EventId
    Assert-Equal '203.0.113.10' $e302.IpSource -Message '302: IP из UserData'
    Assert-Match $e302.Details 'HTTP' -Message '302: протокол должен попасть в Details'

    $e200 = ConvertFrom-RdpAuditGatewayEvent -Record $gw[2]
    Assert-NotNull $e200
    Assert-Equal 200 $e200.EventId
    Assert-Equal '198.51.100.7' $e200.IpSource -Message '200: IP из UserData'
    Assert-Equal 'CORP\petrov' $e200.Account -Message '200: учётная запись из UserData'
    Assert-Match $e200.Details 'NTLM' -Message '200: метод аутентификации должен попасть в Details'
    Assert-Match $e200.Details 'Отказ' -Message '200 — отказ подключения'
}

function Test-RdpAuditNormalizerGatewayPositionalData {
    <#
    Проверка: события Gateway с позиционными <Data> без атрибута Name —
    IP и учётная запись извлекаются без знания точного порядка полей.
    #>
    $gw = Get-RdpAuditGatewayUserDataFixture
    $e301 = ConvertFrom-RdpAuditGatewayEvent -Record $gw[3]
    Assert-NotNull $e301 -Message '301 с позиционными Data должен нормализоваться'
    Assert-Equal 301 $e301.EventId
    Assert-Equal '192.0.2.55' $e301.IpSource -Message '301: IP найден среди позиционных значений'
    Assert-Equal 'CORP\sidorov' $e301.Account -Message '301: учётная запись найдена среди позиционных значений'
    Assert-Match $e301.Details 'Отказ' -Message '301 — отказ подключения'
}

function Test-RdpAuditNormalizerGatewayIpWithPort {
    <#
    Проверка: IP с портом ('203.0.113.10:63920', как в событии 312) сохраняется
    без порта — иначе не совпадут whitelist/baseline и счётчики brute-force.
    #>
    $gw = Get-RdpAuditGatewayUserDataFixture
    $e = ConvertFrom-RdpAuditGatewayEvent -Record $gw[4]
    Assert-NotNull $e
    Assert-Equal '203.0.113.10' $e.IpSource -Message 'Порт должен быть снят с IP'
    Assert-NotMatch $e.IpSource ':' -Message 'В IpSource не должно остаться двоеточия/порта'
}

function Test-RdpAuditNormalizerGatewayEmptyIpInUserData {
    <#
    Проверка: пустой IpAddress в UserData — событие не отбрасывается,
    IP пустой, учётная запись сохраняется; строка вида 'host:port' не считается IP.
    #>
    $gw = Get-RdpAuditGatewayUserDataFixture
    $e = ConvertFrom-RdpAuditGatewayEvent -Record $gw[5]
    Assert-NotNull $e -Message '300 без IP не должен отбрасываться'
    Assert-Equal '' $e.IpSource -Message 'Пустой IpAddress -> пустой IP'
    Assert-Equal 'CORP\empty' $e.Account

    # 'server1:3389' — это ресурс, а не IP: не должен попасть в IpSource
    $rec = New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T12:06:00') -RecordId 306 `
        -Channel 'Microsoft-Windows-TerminalServices-Gateway/Operational' `
        -EventData @{ username = 'corp\ivanov'; resource = 'server1:3389' }
    $e2 = ConvertFrom-RdpAuditGatewayEvent -Record $rec
    Assert-NotNull $e2
    Assert-Equal '' $e2.IpSource -Message 'Ресурс host:port не должен приниматься за IP'
}

function Test-RdpAuditNormalizerSourceDistinguishes {
    <#
    Проверка (2.6): события Security и Gateway сопоставимы по структуре,
    поле Source различает их.
    #>
    $secRec = New-RdpAuditFixtureRecord -Id 4624 -TimeCreated ([datetime]'2026-12-15T10:00:00') -RecordId 1 `
        -EventData @{ TargetUserName = 'devbox'; TargetDomainName = 'SALOVSKY-AI'; LogonType = '10'; IpAddress = '192.168.1.50' }
    $gwRec = New-RdpAuditFixtureRecord -Id 300 -TimeCreated ([datetime]'2026-12-15T11:00:00') -RecordId 2 `
        -Channel 'Microsoft-Windows-TerminalServices-Gateway/Operational' `
        -EventData @{ username = 'corp\ivanov'; IPAddress = '203.0.113.9' }

    $eSec = ConvertFrom-RdpAuditSecurityEvent -Record $secRec
    $eGw = ConvertFrom-RdpAuditGatewayEvent -Record $gwRec
    Assert-NotNull $eSec
    Assert-NotNull $eGw

    # Набор свойств идентичен
    $propsSec = @($eSec.PSObject.Properties.Name | Sort-Object)
    $propsGw = @($eGw.PSObject.Properties.Name | Sort-Object)
    Assert-Equal ($propsSec -join ',') ($propsGw -join ',') -Message 'Структура событий Security и Gateway должна совпадать'

    # Поле Source различает источники
    Assert-Equal 'Security' $eSec.Source
    Assert-Equal 'Gateway' $eGw.Source
    Assert-NotEqual $eSec.Source $eGw.Source -Message 'Source должен различать Security и Gateway'
}