#requires -Version 7.0
<#
.SYNOPSIS
    Нормализация событий rdp-audit: единая модель события для Security и Gateway.

.DESCRIPTION
    Dot-source модуль (src/EventNormalizer.ps1). Никаких внешних зависимостей.

    Модель события (D2): PSCustomObject со свойствами
      Time      — дата/время события ([datetime], локальное)
      Source    — 'Security' | 'Gateway'
      EventId   — идентификатор события (int)
      Account   — учётная запись (для Gateway — из try username; '' если нет)
      Domain    — домен ('' для Gateway)
      IpSource  — IP-источник (IPv4/IPv6; '' если отсутствует/замаскирован)
      LogonType — тип входа (int; 0 для Gateway и 4778/4779)
      Details   — строка-описание события на русском

    Отсутствующие поля подставляются значениями по умолчанию ('' / 0),
    событие при этом НЕ отбрасывается (кроме 4624 с LogonType != 10 —
    это не RDP-вход, такое событие не участвует в аудите).

    Форматы событий: Security использует <EventData><Data Name='...'>, а
    события RDP Gateway (200/300/302/303/312) — <UserData><EventInfo><Username>
    <IpAddress>... (namespace 'aag'). Оба формата поддерживаются; позиционные
    <Data> без атрибута Name также читаются (по индексу).

    Экспортируемые функции:
      New-RdpAuditEvent                    — конструктор события с дефолтами
      ConvertFrom-RdpAuditSecurityEvent    — EventLogRecord/фикстура -> событие Security
      ConvertFrom-RdpAuditGatewayEvent     — EventLogRecord/фикстура -> событие Gateway
#>

# Коррекция кодировки вывода (как в rdp-audit.ps1): кириллица в консоли и файлах
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Set-StrictMode -Version Latest

#region Внутренние хелперы

function ConvertTo-RdpAuditInt {
    <#
    .SYNOPSIS
        Безопасное приведение значения к целому числу (fallback — дефолт).
    #>
    param([AllowNull()]$Value, [int]$Default = 0)
    if ($null -eq $Value) { return $Default }
    $v = "$Value".Trim()
    if ($v -eq '') { return $Default }
    $n = 0
    if ([int]::TryParse($v, [ref]$n)) { return $n }
    return $Default
}

function Test-RdpAuditIpString {
    <#
    .SYNOPSIS
        Проверяет, что строка — IP-адрес (IPv4 или IPv6), без порта.

    .DESCRIPTION
        IPv4 — строго четыре октета (0..255). IPv6 — проверяется
        [System.Net.IPAddress]::TryParse с предварительным снятием зоны
        ('%12'), при этом результат обязан быть InterNetworkV6.
        Строки вида 'server1:3389' и '203.0.113.9:51820' IP-адресами НЕ считаются:
        порт отбрасывает ConvertTo-RdpAuditIpOrEmpty.
    #>
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $v = $Value.Trim()
    if ($v -eq '-') { return $false }
    if ($v -match '^<.*>$') { return $false } # маска Windows <IP_ADDRESS>

    if ($v -match '^\d{1,3}(\.\d{1,3}){3}$') {
        foreach ($part in $v.Split('.')) {
            if ([int]$part -gt 255) { return $false }
        }
        return $true
    }

    if ($v -match ':' -and $v -notmatch '\s') {
        $candidate = $v -replace '%[^%]*$', '' # зона link-local (fe80::1%12)
        $addr = $null
        if ([System.Net.IPAddress]::TryParse($candidate, [ref]$addr) -and
            $addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            return $true
        }
    }

    return $false
}

function ConvertTo-RdpAuditIpOrEmpty {
    <#
    .SYNOPSIS
        Нормализует IP-значение из события: пусто/'-'/'<IP_ADDRESS>'/не-IP -> ''.
        Снимает порт: '203.0.113.9:51820' -> '203.0.113.9',
        '[2001:db8::1]:443' -> '2001:db8::1'.
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    $v = "$Value".Trim().Trim('"', "'")
    if ($v -eq '' -or $v -eq '-') { return '' }
    if ($v -match '^<.*>$') { return '' } # маска Windows <IP_ADDRESS> (локальный сеанс)

    # '[IPv6]:port' или '[IPv6]'
    if ($v -match '^\[(?<host>[^\]]+)\](?::\d{1,5})?$') {
        $v = $Matches['host'].Trim()
    }

    if (Test-RdpAuditIpString -Value $v) { return $v }

    # 'IPv4:port'
    if ($v -match '^(?<host>\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$') {
        $hostPart = $Matches['host']
        if (Test-RdpAuditIpString -Value $hostPart) { return $hostPart }
    }

    return '' # 'LOCAL', имя хоста и т.п. — это не IP-источник
}

function Get-RdpAuditXmlChildElement {
    <#
    .SYNOPSIS
        Возвращает первый дочерний элемент с указанным локальным именем
        (без учёта регистра и namespace).

    .DESCRIPTION
        Обход по ChildNodes, а не по свойству вида $doc.Event.EventData:
        при Set-StrictMode -Version Latest обращение к отсутствующему свойству
        XML-объекта бросает исключение, из-за чего события Gateway (без
        EventData) раньше давали пустую карту полей.
    #>
    param(
        [AllowNull()][System.Xml.XmlNode]$Parent,
        [string]$LocalName
    )
    if ($null -eq $Parent) { return $null }
    foreach ($child in @($Parent.ChildNodes)) {
        if ($child -is [System.Xml.XmlElement] -and $child.LocalName -ieq $LocalName) { return $child }
    }
    return $null
}

function Get-RdpAuditXmlEventData {
    <#
    .SYNOPSIS
        Разбирает XML события и возвращает карту {имя поля -> значение}.

    .DESCRIPTION
        Поддерживаются три источника полей:
          1) <EventData><Data Name='Поле'>значение</Data> — Security-журнал;
          2) <UserData><EventInfo><Поле>значение</Поле></EventInfo></UserData> —
             события RDP Gateway (200/300/302/303/312), namespace 'aag';
          3) <EventData><Data>значение</Data> без атрибута Name — позиционные
             значения, доступны по служебным ключам '#1', '#2', ... (с 1).

        При совпадении имён выигрывает поле из EventData (формат Security),
        затем из UserData. Имена полей в XML стабильны и не зависят от локали;
        поиск по имени — без учёта регистра (см. Get-RdpAuditDataValue).
        Битый XML не роняет прогон: возвращается то, что удалось прочитать.
    #>
    param([string]$XmlText)
    $map = [ordered]@{}
    if ([string]::IsNullOrWhiteSpace($XmlText)) { return $map }

    $positional = [System.Collections.Generic.List[string]]::new()

    try {
        [xml]$doc = $XmlText
        $root = $doc.DocumentElement

        # 1) EventData/Data: именованные -> карта, безымянные -> позиционный список
        $eventData = Get-RdpAuditXmlChildElement -Parent $root -LocalName 'EventData'
        if ($null -ne $eventData) {
            foreach ($d in @($eventData.ChildNodes)) {
                if ($d -isnot [System.Xml.XmlElement]) { continue }
                $name = $d.GetAttribute('Name') # '' если атрибута нет
                $value = "$($d.InnerText)".Trim()
                if (-not [string]::IsNullOrEmpty($name)) {
                    if (-not $map.Contains($name)) { $map[$name] = $value }
                }
                else {
                    $positional.Add($value)
                }
            }
        }

        # 2) UserData/<секция>/<поле> — реальный формат событий RDP Gateway
        $userData = Get-RdpAuditXmlChildElement -Parent $root -LocalName 'UserData'
        if ($null -ne $userData) {
            foreach ($section in @($userData.ChildNodes)) {
                if ($section -isnot [System.Xml.XmlElement]) { continue }
                foreach ($field in @($section.ChildNodes)) {
                    if ($field -isnot [System.Xml.XmlElement]) { continue }
                    $name = [string]$field.LocalName
                    if ([string]::IsNullOrEmpty($name)) { continue }
                    if (-not $map.Contains($name)) {
                        $map[$name] = "$($field.InnerText)".Trim()
                    }
                }
            }
        }
    }
    catch {
        # Битый XML не должен ронять весь прогон: вернуть прочитанное
    }

    # 3) Позиционные значения — по служебным ключам '#1', '#2', ...
    for ($i = 0; $i -lt $positional.Count; $i++) {
        $map['#' + ($i + 1)] = $positional[$i]
    }

    return $map
}

function Get-RdpAuditDataValue {
    <#
    .SYNOPSIS
        Достаёт значение из карты EventData по имени поля (без учёта регистра).
    #>
    param(
        [System.Collections.IDictionary]$Data,
        [string]$Name,
        [AllowNull()]$Default
    )
    foreach ($key in $Data.Keys) {
        if ($key -ieq $Name) {
            $v = "$($Data[$key])".Trim()
            if ($v -eq '') { return $Default }
            return $v
        }
    }
    return $Default
}

#endregion

#region Публичные функции

function New-RdpAuditEvent {
    <#
    .SYNOPSIS
        Конструктор нормализованного события rdp-audit (модель D2).
    #>
    param(
        [datetime]$Time = [datetime]::MinValue,
        [ValidateSet('Security', 'Gateway', '')]
        [string]$Source = '',
        [int]$EventId = 0,
        [string]$Account = '',
        [string]$Domain = '',
        [string]$IpSource = '',
        [int]$LogonType = 0,
        [string]$Details = ''
    )
    [pscustomobject]@{
        Time      = $Time
        Source    = $Source
        EventId   = $EventId
        Account   = $Account
        Domain    = $Domain
        IpSource  = $IpSource
        LogonType = $LogonType
        Details   = $Details
    }
}

function ConvertFrom-RdpAuditSecurityEvent {
    <#
    .SYNOPSIS
        Преобразует запись Security-журнала (объект с .Id, .TimeCreated, .ToXml())
        в нормализованное событие. Для 4624 берутся только входы LogonType 10 (RDP),
        остальные 4624 возвращают $null (не RDP-вход). Для 4625 — все попытки.
    #>
    param($Record)
    if ($null -eq $Record) { return $null }

    $data = Get-RdpAuditXmlEventData -XmlText $Record.ToXml()
    $time = $Record.TimeCreated

    switch ([int]$Record.Id) {
        4624 {
            $logonType = ConvertTo-RdpAuditInt -Value (Get-RdpAuditDataValue -Data $data -Name 'LogonType') -Default 0
            if ($logonType -ne 10) { return $null } # 4624 не по RDP — не участвует в аудите
            return New-RdpAuditEvent `
                -Time $time `
                -Source 'Security' `
                -EventId 4624 `
                -Account (Get-RdpAuditDataValue -Data $data -Name 'TargetUserName' -Default '') `
                -Domain (Get-RdpAuditDataValue -Data $data -Name 'TargetDomainName' -Default '') `
                -IpSource (ConvertTo-RdpAuditIpOrEmpty (Get-RdpAuditDataValue -Data $data -Name 'IpAddress' -Default '')) `
                -LogonType 10 `
                -Details 'Успешный вход по RDP (тип входа 10)'
        }
        4625 {
            return New-RdpAuditEvent `
                -Time $time `
                -Source 'Security' `
                -EventId 4625 `
                -Account (Get-RdpAuditDataValue -Data $data -Name 'TargetUserName' -Default '') `
                -Domain (Get-RdpAuditDataValue -Data $data -Name 'TargetDomainName' -Default '') `
                -IpSource (ConvertTo-RdpAuditIpOrEmpty (Get-RdpAuditDataValue -Data $data -Name 'IpAddress' -Default '')) `
                -LogonType (ConvertTo-RdpAuditInt -Value (Get-RdpAuditDataValue -Data $data -Name 'LogonType') -Default 0) `
                -Details 'Неудачная попытка входа'
        }
        4778 {
            return New-RdpAuditEvent `
                -Time $time `
                -Source 'Security' `
                -EventId 4778 `
                -Account (Get-RdpAuditDataValue -Data $data -Name 'AccountName' -Default '') `
                -Domain (Get-RdpAuditDataValue -Data $data -Name 'AccountDomain' -Default '') `
                -IpSource (ConvertTo-RdpAuditIpOrEmpty (Get-RdpAuditDataValue -Data $data -Name 'ClientAddress' -Default '')) `
                -LogonType 0 `
                -Details 'Сеанс RDP переподключён (вход)'
        }
        4779 {
            return New-RdpAuditEvent `
                -Time $time `
                -Source 'Security' `
                -EventId 4779 `
                -Account (Get-RdpAuditDataValue -Data $data -Name 'AccountName' -Default '') `
                -Domain (Get-RdpAuditDataValue -Data $data -Name 'AccountDomain' -Default '') `
                -IpSource (ConvertTo-RdpAuditIpOrEmpty (Get-RdpAuditDataValue -Data $data -Name 'ClientAddress' -Default '')) `
                -LogonType 0 `
                -Details 'Сеанс RDP отключён (выход)'
        }
        default { return $null }
    }
}

function ConvertFrom-RdpAuditGatewayEvent {
    <#
    .SYNOPSIS
        Преобразует запись журнала RDP Gateway (объект с .Id, .TimeCreated, .ToXml())
        в нормализованное событие. 300 — успешное подключение (IP клиента),
        302 — разрыв, 200/301 — отказ подключения.
    #>
    param($Record)
    if ($null -eq $Record) { return $null }

    $data = Get-RdpAuditXmlEventData -XmlText $Record.ToXml()
    $time = $Record.TimeCreated
    $id = [int]$Record.Id

    # IP клиента: сначала именованные поля (реальный формат Gateway —
    # UserData/EventInfo/IpAddress), затем любое значение, которое является
    # IP-адресом (позиционные Data без Name, новые имена полей). Порт снимается.
    $ip = ''
    foreach ($name in @('IpAddress', 'RemoteIP', 'ClientIP', 'ClientAddress', 'SourceAddress')) {
        $candidate = ConvertTo-RdpAuditIpOrEmpty -Value (Get-RdpAuditDataValue -Data $data -Name $name -Default '')
        if ($candidate -ne '') { $ip = $candidate; break }
    }
    if ($ip -eq '') {
        foreach ($key in $data.Keys) {
            $candidate = ConvertTo-RdpAuditIpOrEmpty -Value $data[$key]
            if ($candidate -ne '') { $ip = $candidate; break }
        }
    }

    # Учётная запись: по имени поля (Username/user/accountName/account), иначе
    # значение вида DOMAIN\user или user@domain (позиционные Data без Name)
    $account = ''
    foreach ($name in @('Username', 'user', 'accountname', 'account')) {
        $v = Get-RdpAuditDataValue -Data $data -Name $name -Default ''
        if ($v -ne '') { $account = $v; break }
    }
    if ($account -eq '') {
        foreach ($key in $data.Keys) {
            $v = "$($data[$key])".Trim()
            if ($v -match '^[^\\\s]+\\[^\\\s]+$' -or $v -match '^[^\s@]+@[^\s@]+$') { $account = $v; break }
        }
    }

    switch ($id) {
        300 { $details = 'Подключение через RDP Gateway установлено' }
        302 { $details = 'Сеанс RDP Gateway завершён (разрыв)' }
        200 { $details = 'Отказ подключения через RDP Gateway' }
        301 { $details = 'Отказ подключения через RDP Gateway (ресурс недоступен)' }
        default { return $null }
    }

    # Дополнительный контекст (есть в событиях Gateway) — дописывается в Details
    $extra = [System.Collections.Generic.List[string]]::new()
    $resource = Get-RdpAuditDataValue -Data $data -Name 'Resource' -Default ''
    if ($resource -ne '') { $extra.Add("ресурс: $resource") }
    $protocol = Get-RdpAuditDataValue -Data $data -Name 'ConnectionProtocol' -Default ''
    if ($protocol -ne '') { $extra.Add("протокол: $protocol") }
    $authType = Get-RdpAuditDataValue -Data $data -Name 'AuthType' -Default ''
    if ($authType -ne '') { $extra.Add("аутентификация: $authType") }
    $errorCode = Get-RdpAuditDataValue -Data $data -Name 'ErrorCode' -Default ''
    if ($errorCode -ne '' -and $errorCode -ne '0') { $extra.Add("код ошибки: $errorCode") }
    if ($extra.Count -gt 0) { $details = "$details ($($extra -join ', '))" }

    return New-RdpAuditEvent `
        -Time $time `
        -Source 'Gateway' `
        -EventId $id `
        -Account $account `
        -Domain '' `
        -IpSource $ip `
        -LogonType 0 `
        -Details $details
}

#endregion