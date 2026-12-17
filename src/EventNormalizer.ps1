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
        Проверяет, что строка похожа на IP-адрес (IPv4 или IPv6).
        IPv6 принимается по наличию ':' и только hex-символов (с опциональными
        разделителями ':' '.' и зоной '%'), чтобы 'server1:3389' не считался IP.
    #>
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $v = $Value.Trim()
    if ($v -match '^\d{1,3}(\.\d{1,3}){3}$') { return $true }
    if ($v -match '^[0-9a-fA-F:.%]+$' -and $v -match ':') { return $true } # IPv6
    return $false
}

function ConvertTo-RdpAuditIpOrEmpty {
    <#
    .SYNOPSIS
        Нормализует IP-значение из события: пусто/'-'/'<IP_ADDRESS>'/не-IP -> ''.
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    $v = "$Value".Trim()
    if ($v -eq '' -or $v -eq '-') { return '' }
    if ($v -match '^<.*>$') { return '' } # маска Windows <IP_ADDRESS> (локальный сеанс)
    if (Test-RdpAuditIpString -Value $v) { return $v }
    return '' # 'LOCAL', имя хоста и т.п. — это не IP-источник
}

function Get-RdpAuditXmlEventData {
    <#
    .SYNOPSIS
        Разбирает XML события и возвращает хеш-таблицу {имя Data -> значение}.
        Имена полей в XML события (ToXml) стабильны и не зависят от локали.
    #>
    param([string]$XmlText)
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($XmlText)) { return $map }
    try {
        [xml]$doc = $XmlText
        $eventData = $doc.Event.EventData
        if ($null -ne $eventData -and $null -ne $eventData.Data) {
            foreach ($d in @($eventData.Data)) {
                # Имя поля — атрибут Name элемента Data (у XmlElement .Name — это имя тега)
                $name = $null
                if ($null -ne $d.Attributes) {
                    foreach ($attr in $d.Attributes) {
                        if ($attr.Name -ieq 'Name') { $name = [string]$attr.Value; break }
                    }
                }
                if ($null -ne $name) {
                    $value = "$($d.InnerText)".Trim()
                    if (-not $map.ContainsKey($name)) { $map[$name] = $value }
                }
            }
        }
    }
    catch {
        # Битый XML не должен ронять весь прогон: вернуть пустую карту
    }
    return $map
}

function Get-RdpAuditDataValue {
    <#
    .SYNOPSIS
        Достаёт значение из карты EventData по имени поля (без учёта регистра).
    #>
    param(
        [hashtable]$Data,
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

    # IP клиента: устойчивое извлечение по имени поля (IpAddress/RemoteIP/ClientIP)
    # с fallback: первое значение в EventData, похожее на IP.
    $ip = ''
    foreach ($name in @('IPAddress', 'RemoteIP', 'ClientIP', 'ClientAddress')) {
        $v = Get-RdpAuditDataValue -Data $data -Name $name -Default ''
        if (Test-RdpAuditIpString -Value $v) { $ip = $v; break }
    }
    if ($ip -eq '') {
        foreach ($key in $data.Keys) {
            if (Test-RdpAuditIpString -Value $data[$key]) { $ip = "$($data[$key])".Trim(); break }
        }
    }

    # Учётная запись: по имени поля (username/user/accountName/account), иначе первое не-IP значение
    $account = ''
    foreach ($name in @('username', 'user', 'accountname', 'account', 'AccountName')) {
        $v = Get-RdpAuditDataValue -Data $data -Name $name -Default ''
        if ($v -ne '' -and -not (Test-RdpAuditIpString -Value $v)) { $account = $v; break }
    }
    if ($account -eq '') {
        foreach ($key in $data.Keys) {
            $v = "$($data[$key])".Trim()
            if ($v -ne '' -and -not (Test-RdpAuditIpString -Value $v)) { $account = $v; break }
        }
    }

    switch ($id) {
        300 { $details = 'Подключение через RDP Gateway установлено' }
        302 { $details = 'Сеанс RDP Gateway завершён (разрыв)' }
        200 { $details = 'Отказ подключения через RDP Gateway' }
        301 { $details = 'Отказ подключения через RDP Gateway (ресурс недоступен)' }
        default { return $null }
    }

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