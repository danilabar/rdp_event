#requires -Version 7.0
<#
.SYNOPSIS
    Конфигурация rdp-audit: загрузка из JSON, валидация и дефолты.

.DESCRIPTION
    Dot-source модуль (src/Config.ps1). Никаких внешних зависимостей — только
    встроенные командлеты PowerShell 7.

    Экспортируемые функции:
      Get-RdpAuditConfig [-Path] <string>    — загрузить и провалидировать конфиг
      Get-RdpAuditDisplayConfig <IDictionary> — конфиг для print-config (без секретов)
#>

Set-StrictMode -Version Latest

#region Служебные функции работы со словарями

function Get-RdpAuditKey {
    <#
    .SYNOPSIS
        Возвращает фактический ключ словаря, совпадающий с именем без учёта регистра.
    #>
    param(
        [AllowNull()]
        [System.Collections.IEnumerable]$Keys,
        [string]$Name
    )
    if ($null -eq $Keys) { return $null }
    foreach ($k in $Keys) {
        if ($null -ne $k -and ([string]$k) -ieq $Name) { return [string]$k }
    }
    return $null
}

function Get-RdpAuditValue {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
    #>
    param(
        [AllowNull()]
        [System.Collections.IDictionary]$Dict,
        [string]$Name
    )
    if ($null -eq $Dict) { return $null }
    $key = Get-RdpAuditKey -Keys $Dict.Keys -Name $Name
    if ($null -eq $key) { return $null }
    # запятая предотвращает разворачивание коллекций из одного элемента
    # (иначе массив ["a@b.c"] стал бы строкой и сломал бы валидацию)
    return ,$Dict[$key]
}

function Merge-RdpAuditDict {
    <#
    .SYNOPSIS
        Глубокое слияние словарей: значения пользователя перекрывают дефолты,
        вложенные словари сливаются рекурсивно, массивы и скаляры заменяются целиком.
    #>
    param(
        [System.Collections.IDictionary]$Defaults,
        [System.Collections.IDictionary]$User
    )
    $out = [ordered]@{}
    foreach ($dKey in $Defaults.Keys) {
        $name = [string]$dKey
        $uKey = Get-RdpAuditKey -Keys $User.Keys -Name $name
        if ($null -ne $uKey) {
            $uVal = $User[$uKey]
            $dVal = $Defaults[$dKey]
            if ($uVal -is [System.Collections.IDictionary] -and $dVal -is [System.Collections.IDictionary]) {
                $out[$name] = Merge-RdpAuditDict -Defaults $dVal -User $uVal
            }
            else {
                $out[$name] = $uVal
            }
        }
        else {
            $out[$name] = $Defaults[$dKey]
        }
    }
    # доп. ключи пользователя, которых нет в дефолтах, — сохраняем как есть
    foreach ($uKey in $User.Keys) {
        $name = [string]$uKey
        if ($null -eq (Get-RdpAuditKey -Keys $Defaults.Keys -Name $name)) {
            $out[$name] = $User[$uKey]
        }
    }
    return $out
}

#endregion

#region Дефолты конфигурации

function Get-RdpAuditConfigDefaults {
    <#
    .SYNOPSIS
        Возвращает новый экземпляр дефолтов конфигурации.
    #>
    [ordered]@{
        events = [ordered]@{
            processEventIds = @(4778, 4779)
            gatewayLogName  = 'Microsoft-Windows-TerminalServices-Gateway/Operational'
            readEventLogs   = $true
        }
        policies = [ordered]@{
            unknownIp         = [ordered]@{ enabled = $true;  severity = 'warning' }
            whitelist         = @() # общий список доверенных IP (unknownIp, gatewaySuspicious)
            blacklist         = [ordered]@{ enabled = $true; ips = @() }
            bruteForce        = [ordered]@{ enabled = $true;  maxFailures = 5; windowMinutes = 10 }
            workHours         = [ordered]@{ enabled = $false; start = '09:00'; end = '18:00' }
            localAccounts     = [ordered]@{ enabled = $true }
            gatewaySuspicious = [ordered]@{ enabled = $true }
        }
        state = [ordered]@{ path = ''; autoLearnBaseline = $true } # обязательное поле path, дефолта нет
        smtp = [ordered]@{
            host           = ''
            port           = 0
            tls            = $true
            from           = ''
            to             = @()
            user           = ''
            passwordFrom   = $null # { env: 'VAR' } | { file: 'путь' }
            notifyOnError  = $false # уведомлять об ошибках работы инструмента (critical-письмо)
        }
        scheduling = [ordered]@{
            loopIntervalMinutes = 60
            install             = [ordered]@{
                at          = '09:00'
                privileges  = 'HighestAvailable' # HighestAvailable | LeastPrivilege
                taskName    = 'rdp-audit'        # имя задачи в Планировщике
                description = 'rdp-audit: ежедневный аудит RDP-подключений Windows' # описание задачи (необязательно)
                user        = ''                 # учётная запись задачи; пусто = текущий пользователь
            }
            mailOutFile         = ''
        }
        logging = [ordered]@{
            path    = 'rdp-audit.log'
            level   = 'info'
            maxSize = '10MB'
        }
    }
}

#endregion

#region Валидация

function Test-RdpAuditInteger {
    <# Проверка, что значение — целое число (int/long или целочисленный double) #>
    param($Value)
    if ($Value -is [int] -or $Value -is [long]) { return $true }
    if ($Value -is [double]) {
        return $Value -eq [math]::Floor($Value) -and $Value -eq $Value
    }
    return $false
}

function Test-RdpAuditTimeString {
    <# Проверка формата времени ЧЧ:ММ (00..23, 00..59) #>
    param($Value)
    if ($Value -isnot [string]) { return $false }
    return $Value -match '^([01]\d|2[0-3]):[0-5]\d$'
}

function Test-RdpAuditStringList {
    <#
    .SYNOPSIS
        Проверка списка непустых строк (например, списков IP whitelist/blacklist).
        Пустой список допустим; строка-скаляр или элемент-не-строка — ошибка.
    #>
    param($Value)
    if ($null -eq $Value) { return $true }
    if ($Value -is [string] -or $Value -isnot [System.Collections.IEnumerable]) { return $false }
    foreach ($v in @($Value)) {
        if ($v -isnot [string] -or [string]::IsNullOrWhiteSpace($v)) { return $false }
    }
    return $true
}

function Test-RdpAuditPolicy {
    <#
    .SYNOPSIS
        Проверяет одну политику: объект с необязательным булевым полем enabled
        и необязательными полями по списку. Возвращает список ошибок.
    #>
    param(
        [AllowNull()]
        $Policy,
        [string]$Name,
        [string[]]$BoolFields,
        [string[]]$IntFields,
        [string[]]$TimeFields,
        [AllowNull()]
        [string[]]$EnumField    # имя поля + допустимые значения задаются через $EnumAllowed
        ,
        [AllowNull()]
        [string[]]$EnumAllowed
    )
    $errors = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Policy) { return $errors }
    if ($Policy -isnot [System.Collections.IDictionary]) {
        $errors.Add("${Name}: должен быть объектом")
        return $errors
    }
    foreach ($f in $BoolFields) {
        $v = Get-RdpAuditValue -Dict $Policy -Name $f
        if ($null -ne $v -and $v -isnot [bool]) { $errors.Add("${Name}.${f}: должно быть boolean") }
    }
    foreach ($f in $IntFields) {
        $v = Get-RdpAuditValue -Dict $Policy -Name $f
        if ($null -ne $v -and (-not (Test-RdpAuditInteger -Value $v) -or [double]$v -lt 1)) {
            $errors.Add("${Name}.${f}: должно быть целым числом >= 1")
        }
    }
    foreach ($f in $TimeFields) {
        $v = Get-RdpAuditValue -Dict $Policy -Name $f
        if ($null -ne $v -and -not (Test-RdpAuditTimeString -Value $v)) {
            $errors.Add("${Name}.${f}: формат времени ЧЧ:ММ")
        }
    }
    if ($null -ne $EnumField -and $EnumField.Count -eq 1) {
        $v = Get-RdpAuditValue -Dict $Policy -Name $EnumField[0]
        if ($null -ne $v -and ($v -isnot [string] -or $v -notin $EnumAllowed)) {
            $errors.Add("$Name.$($EnumField[0]): одно из: $($EnumAllowed -join ', ')")
        }
    }
    return $errors
}

function Test-RdpAuditConfigFormat {
    <#
    .SYNOPSIS
        Проверяет конфигурацию и возвращает список строк-ошибок (пустой — всё ок).
    #>
    param([System.Collections.IDictionary]$Config)
    $errors = [System.Collections.Generic.List[string]]::new()

    # --- events ---
    $events = Get-RdpAuditValue -Dict $Config -Name 'events'
    if ($null -ne $events) {
        if ($events -isnot [System.Collections.IDictionary]) {
            $errors.Add('events: должен быть объектом')
        }
        else {
            $ids = Get-RdpAuditValue -Dict $events -Name 'processEventIds'
            if ($null -eq $ids -or $ids -isnot [System.Collections.IEnumerable] -or @($ids).Count -eq 0) {
                $errors.Add('events.processEventIds: должен быть непустым массивом идентификаторов событий')
            }
            else {
                foreach ($id in @($ids)) {
                    if (-not (Test-RdpAuditInteger -Value $id) -or [double]$id -le 0) {
                        $errors.Add("events.processEventIds: элемент '$id' не является положительным целым числом")
                    }
                }
            }
            $gw = Get-RdpAuditValue -Dict $events -Name 'gatewayLogName'
            if ($null -eq $gw -or $gw -isnot [string] -or [string]::IsNullOrWhiteSpace($gw)) {
                $errors.Add('events.gatewayLogName: должно быть непустой строкой')
            }
            $r = Get-RdpAuditValue -Dict $events -Name 'readEventLogs'
            if ($null -ne $r -and $r -isnot [bool]) { $errors.Add('events.readEventLogs: должно быть boolean') }
        }
    }

    # --- policies ---
    $policies = Get-RdpAuditValue -Dict $Config -Name 'policies'
    if ($null -ne $policies) {
        if ($policies -isnot [System.Collections.IDictionary]) {
            $errors.Add('policies: должен быть объектом')
        }
        else {
            $unknownIp = Get-RdpAuditValue -Dict $policies -Name 'unknownIp'
            if ($null -ne $unknownIp) {
                foreach ($e in (Test-RdpAuditPolicy -Policy $unknownIp -Name 'policies.unknownIp' `
                    -BoolFields @('enabled') -EnumField @('severity') -EnumAllowed @('info', 'warning', 'warn', 'critical'))) { [void]$errors.Add($e) }
            }
            $whitelist = Get-RdpAuditValue -Dict $policies -Name 'whitelist'
            if ($null -ne $whitelist -and -not (Test-RdpAuditStringList -Value $whitelist)) {
                $errors.Add('policies.whitelist: должен быть массивом непустых строк (IP-адреса)')
            }
            $blacklist = Get-RdpAuditValue -Dict $policies -Name 'blacklist'
            if ($null -ne $blacklist) {
                foreach ($e in (Test-RdpAuditPolicy -Policy $blacklist -Name 'policies.blacklist' -BoolFields @('enabled'))) { [void]$errors.Add($e) }
                $blackIps = Get-RdpAuditValue -Dict $blacklist -Name 'ips'
                if ($null -ne $blackIps -and -not (Test-RdpAuditStringList -Value $blackIps)) {
                    $errors.Add('policies.blacklist.ips: должен быть массивом непустых строк (IP-адреса)')
                }
            }
            $bruteForce = Get-RdpAuditValue -Dict $policies -Name 'bruteForce'
            if ($null -ne $bruteForce) {
                foreach ($e in (Test-RdpAuditPolicy -Policy $bruteForce -Name 'policies.bruteForce' `
                    -BoolFields @('enabled') -IntFields @('maxFailures', 'windowMinutes'))) { [void]$errors.Add($e) }
            }
            $workHours = Get-RdpAuditValue -Dict $policies -Name 'workHours'
            if ($null -ne $workHours) {
                foreach ($e in (Test-RdpAuditPolicy -Policy $workHours -Name 'policies.workHours' `
                    -BoolFields @('enabled') -TimeFields @('start', 'end'))) { [void]$errors.Add($e) }
            }
            $localAccounts = Get-RdpAuditValue -Dict $policies -Name 'localAccounts'
            if ($null -ne $localAccounts) {
                foreach ($e in (Test-RdpAuditPolicy -Policy $localAccounts -Name 'policies.localAccounts' -BoolFields @('enabled'))) { [void]$errors.Add($e) }
            }
            $gatewaySuspicious = Get-RdpAuditValue -Dict $policies -Name 'gatewaySuspicious'
            if ($null -ne $gatewaySuspicious) {
                foreach ($e in (Test-RdpAuditPolicy -Policy $gatewaySuspicious -Name 'policies.gatewaySuspicious' -BoolFields @('enabled'))) { [void]$errors.Add($e) }
            }
        }
    }

    # --- state (обязательное поле) ---
    $state = Get-RdpAuditValue -Dict $Config -Name 'state'
    if ($null -ne $state -and $state -isnot [System.Collections.IDictionary]) {
        $errors.Add('state: должен быть объектом')
    }
    else {
        $statePath = Get-RdpAuditValue -Dict $state -Name 'path'
        if ([string]::IsNullOrWhiteSpace([string]$statePath)) {
            $errors.Add('state.path: обязательное поле (путь к файлу состояния)')
        }
        $autoLearn = Get-RdpAuditValue -Dict $state -Name 'autoLearnBaseline'
        if ($null -ne $autoLearn -and $autoLearn -isnot [bool]) {
            $errors.Add('state.autoLearnBaseline: должно быть boolean')
        }
    }

    # --- smtp (обязательная секция) ---
    $smtp = Get-RdpAuditValue -Dict $Config -Name 'smtp'
    if ($null -eq $smtp -or $smtp -isnot [System.Collections.IDictionary]) {
        $errors.Add('smtp: обязательная секция { host, port, from, to }')
    }
    else {
        $hostVal = Get-RdpAuditValue -Dict $smtp -Name 'host'
        if ([string]::IsNullOrWhiteSpace([string]$hostVal)) {
            $errors.Add('smtp.host: обязательное поле (адрес SMTP-сервера)')
        }
        $portVal = Get-RdpAuditValue -Dict $smtp -Name 'port'
        if (-not (Test-RdpAuditInteger -Value $portVal) -or [double]$portVal -lt 1 -or [double]$portVal -gt 65535) {
            $errors.Add('smtp.port: обязательное целое число в диапазоне 1..65535')
        }
        $fromVal = Get-RdpAuditValue -Dict $smtp -Name 'from'
        if ([string]::IsNullOrWhiteSpace([string]$fromVal)) {
            $errors.Add('smtp.from: обязательное поле (адрес отправителя)')
        }
        $toVal = Get-RdpAuditValue -Dict $smtp -Name 'to'
        if ($null -eq $toVal -or $toVal -is [string] -or $toVal -isnot [System.Collections.IEnumerable] -or @($toVal).Count -eq 0) {
            $errors.Add('smtp.to: обязательный непустой список адресов получателей')
        }
        else {
            foreach ($addr in @($toVal)) {
                if ($addr -isnot [string] -or [string]::IsNullOrWhiteSpace($addr)) {
                    $errors.Add('smtp.to: все адреса должны быть непустыми строками')
                    break
                }
            }
        }
        $tls = Get-RdpAuditValue -Dict $smtp -Name 'tls'
        if ($null -ne $tls -and $tls -isnot [bool]) { $errors.Add('smtp.tls: должно быть boolean') }
        $user = Get-RdpAuditValue -Dict $smtp -Name 'user'
        if ($null -ne $user -and $user -isnot [string]) { $errors.Add('smtp.user: должно быть строкой') }
        $notifyOnError = Get-RdpAuditValue -Dict $smtp -Name 'notifyOnError'
        if ($null -ne $notifyOnError -and $notifyOnError -isnot [bool]) { $errors.Add('smtp.notifyOnError: должно быть boolean') }

        # --- passwordFrom: { env: 'VAR' } | { file: 'путь' }, ровно один ключ ---
        $pf = Get-RdpAuditValue -Dict $smtp -Name 'passwordFrom'
        if ($null -ne $pf) {
            if ($pf -isnot [System.Collections.IDictionary]) {
                $errors.Add('smtp.passwordFrom: должен быть объектом { env: ... } или { file: ... }')
            }
            else {
                $envKey = Get-RdpAuditKey -Keys $pf.Keys -Name 'env'
                $fileKey = Get-RdpAuditKey -Keys $pf.Keys -Name 'file'
                if ($null -eq $envKey -and $null -eq $fileKey) {
                    $errors.Add('smtp.passwordFrom: должен содержать ключ env или file')
                }
                if ($null -ne $envKey -and $null -ne $fileKey) {
                    $errors.Add('smtp.passwordFrom: нельзя задавать одновременно env и file')
                }
                if ($null -ne $envKey -and [string]::IsNullOrWhiteSpace([string]$pf[$envKey])) {
                    $errors.Add('smtp.passwordFrom.env: имя переменной окружения не может быть пустым')
                }
                if ($null -ne $fileKey -and [string]::IsNullOrWhiteSpace([string]$pf[$fileKey])) {
                    $errors.Add('smtp.passwordFrom.file: путь к файлу не может быть пустым')
                }
            }
        }
    }

    # --- scheduling ---
    $scheduling = Get-RdpAuditValue -Dict $Config -Name 'scheduling'
    if ($null -ne $scheduling) {
        if ($scheduling -isnot [System.Collections.IDictionary]) {
            $errors.Add('scheduling: должен быть объектом')
        }
        else {
            $interval = Get-RdpAuditValue -Dict $scheduling -Name 'loopIntervalMinutes'
            if ($null -ne $interval -and (-not (Test-RdpAuditInteger -Value $interval) -or [double]$interval -lt 1)) {
                $errors.Add('scheduling.loopIntervalMinutes: должно быть целым числом >= 1')
            }
            $install = Get-RdpAuditValue -Dict $scheduling -Name 'install'
            if ($null -ne $install) {
                if ($install -isnot [System.Collections.IDictionary]) {
                    $errors.Add('scheduling.install: должен быть объектом { at, privileges, taskName, ... }')
                }
                else {
                    $at = Get-RdpAuditValue -Dict $install -Name 'at'
                    if ($null -ne $at -and -not (Test-RdpAuditTimeString -Value $at)) {
                        $errors.Add('scheduling.install.at: формат времени ЧЧ:ММ')
                    }
                    $priv = Get-RdpAuditValue -Dict $install -Name 'privileges'
                    if ($null -ne $priv -and ($priv -isnot [string] -or $priv -notin @('HighestAvailable', 'LeastPrivilege'))) {
                        $errors.Add("scheduling.install.privileges: одно из: 'HighestAvailable', 'LeastPrivilege'")
                    }
                    $taskName = Get-RdpAuditValue -Dict $install -Name 'taskName'
                    if ($null -ne $taskName -and ($taskName -isnot [string] -or [string]::IsNullOrWhiteSpace($taskName))) {
                        $errors.Add('scheduling.install.taskName: должно быть непустой строкой (имя задачи в Планировщике)')
                    }
                    $desc = Get-RdpAuditValue -Dict $install -Name 'description'
                    if ($null -ne $desc -and $desc -isnot [string]) {
                        $errors.Add('scheduling.install.description: должно быть строкой')
                    }
                    $user = Get-RdpAuditValue -Dict $install -Name 'user'
                    if ($null -ne $user -and $user -isnot [string]) {
                        $errors.Add('scheduling.install.user: должно быть строкой (учётная запись задачи; пусто = текущий пользователь)')
                    }
                }
            }
            $mof = Get-RdpAuditValue -Dict $scheduling -Name 'mailOutFile'
            if ($null -ne $mof -and $mof -isnot [string]) {
                $errors.Add('scheduling.mailOutFile: должно быть строкой (путь к файлу)')
            }
        }
    }

    # --- logging ---
    $logging = Get-RdpAuditValue -Dict $Config -Name 'logging'
    if ($null -ne $logging) {
        if ($logging -isnot [System.Collections.IDictionary]) {
            $errors.Add('logging: должен быть объектом')
        }
        else {
            $lp = Get-RdpAuditValue -Dict $logging -Name 'path'
            if ([string]::IsNullOrWhiteSpace([string]$lp)) { $errors.Add('logging.path: должно быть непустой строкой') }
            $lv = Get-RdpAuditValue -Dict $logging -Name 'level'
            if ($null -ne $lv -and ($lv -isnot [string] -or $lv -notin @('debug', 'info', 'warning', 'error'))) {
                $errors.Add('logging.level: одно из: debug, info, warning, error')
            }
            $ms = Get-RdpAuditValue -Dict $logging -Name 'maxSize'
            if ($null -ne $ms -and ($ms -isnot [string] -or $ms -notmatch '^\d+(KB|MB|GB)$')) {
                $errors.Add('logging.maxSize: формат размера, например 10MB')
            }
        }
    }

    return $errors
}

#endregion

#region Публичные функции

function Get-RdpAuditConfig {
    <#
    .SYNOPSIS
        Загружает конфигурацию из JSON-файла, сливает с дефолтами и валидирует.

    .DESCRIPTION
        Возвращает упорядоченный словарь конфигурации (дефолты + переопределения).
        При любой ошибке (файл не найден, невалидный JSON, невалидные поля)
        бросает исключение с понятным сообщением на русском.

    .PARAMETER Path
        Путь к JSON-файлу конфигурации.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'Не указан путь к файлу конфигурации.'
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Файл конфигурации не найден: $Path"
    }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding utf8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Файл конфигурации пуст: $Path"
    }
    try {
        $user = $raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    }
    catch {
        throw "Не удалось разобрать JSON-конфигурацию из файла '$Path': $($_.Exception.Message)"
    }
    if ($null -eq $user -or $user -isnot [System.Collections.IDictionary]) {
        throw "Конфигурация '$Path' должна быть JSON-объектом (не массивом и не скаляром)."
    }
    $config = Merge-RdpAuditDict -Defaults (Get-RdpAuditConfigDefaults) -User $user
    $errors = @(Test-RdpAuditConfigFormat -Config $config)
    if ($errors.Count -gt 0) {
        throw "Некорректная конфигурация '$Path':`n- " + ($errors -join "`n- ")
    }
    return $config
}

function Get-RdpAuditPasswordMarker {
    <#
    .SYNOPSIS
        Возвращает маркер секрета для вывода: '<set via env>' | '<set via file>' | '<not set>'.
    #>
    param([System.Collections.IDictionary]$Config)
    $smtp = Get-RdpAuditValue -Dict $Config -Name 'smtp'
    $pf = Get-RdpAuditValue -Dict $smtp -Name 'passwordFrom'
    if ($null -eq $pf) { return '<not set>' }
    if ($pf -is [System.Collections.IDictionary]) {
        if ($null -ne (Get-RdpAuditKey -Keys $pf.Keys -Name 'env')) { return '<set via env>' }
        if ($null -ne (Get-RdpAuditKey -Keys $pf.Keys -Name 'file')) { return '<set via file>' }
    }
    return '<not set>'
}

function Get-RdpAuditDisplayConfig {
    <#
    .SYNOPSIS
        Возвращает копию конфигурации для команды print-config, в которой
        smtp.passwordFrom заменён маркером. Значение пароля и путь к файлу пароля
        никуда не попадают.
    #>
    param([System.Collections.IDictionary]$Config)
    $out = [ordered]@{}
    foreach ($key in $Config.Keys) {
        $name = [string]$key
        if ($name -ieq 'smtp') {
            $smtp = Get-RdpAuditValue -Dict $Config -Name 'smtp'
            $smtpOut = [ordered]@{}
            if ($null -ne $smtp) {
                foreach ($sKey in $smtp.Keys) {
                    $sName = [string]$sKey
                    if ($sName -ieq 'passwordFrom') {
                        $smtpOut[$sName] = Get-RdpAuditPasswordMarker -Config $Config
                    }
                    else {
                        $smtpOut[$sName] = $smtp[$sKey]
                    }
                }
            }
            $out[$name] = $smtpOut
        }
        else {
            $out[$name] = $Config[$key]
        }
    }
    return $out
}

#endregion