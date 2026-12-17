#requires -Version 7.0
<#
.SYNOPSIS
    Состояние rdp-audit: positions, baseline, brute-force счётчики —
    чтение из JSON и атомарная запись. Группа 4 «Состояние и идемпотентность».

.DESCRIPTION
    Dot-source модуль (src/State.ps1). Никаких внешних зависимостей — только
    встроенные командлеты PowerShell 7.

    Структура state (design D4, + lastSeen):
      {
        "version": 1,
        "positions":  { "Security": { "recordId": <long>, "lastTime": "<ISO|null>" } | null,
                        "Gateway":   { ... } | null },
        "baseline":   [ "10.0.0.5" ],
        "bruteForce": { "<ip>": { "count": <int>, "windowStart": "<ISO>", "lastSeen": "<ISO>" } }
      }

    Ключи ищутся без учёта регистра везде, где state читается (positions, counters).

    Публичный API (контракт для группы 6 run-once/dry-run):

      New-RdpAuditState
          -> IDictionary. Пустое состояние: version = 1, positions Security/Gateway = $null,
             baseline = [], bruteForce = {}.

      Read-RdpAuditState -Path <string>
          -> IDictionary state.
             - Файл не существует            -> новое состояние (info-сообщение в verbose).
             - Невалидный JSON / пустой файл / нет прав / не JSON-объект
                                             -> Warning (Write-Warning) + новое состояние;
                                                АНАЛИЗ НЕ РОНЯЕТСЯ (нет исключения).
             - Неизвестная version           -> Warning + данные трактуются как текущая
                                                версия (1); version в результате = 1.
             - Отсутствующие секции          -> дополняются дефолтами (New-RdpAuditState).

      Write-RdpAuditState -Path <string> -State <IDictionary>
          Атомарная запись: JSON пишется во временный файл В ТОЙ ЖЕ ПАПКЕ, затем
          Move-Item -Force заменяет целевой файл (никаких частичных записей).
          Кодировка UTF-8 без BOM (WriteAllText + UTF8Encoding($false));
          ConvertTo-Json -Depth 20. Каталог создаётся при необходимости.
          При ошибке записи бросает исключение с понятным русским сообщением.
          Временный файл при ошибке удаляется.

      Get-RdpAuditStatePosition -State <IDictionary> -Source <'Security'|'Gateway'>
          -> IDictionary @{ recordId = <long>; lastTime = <значение|null> } (канонические
             ключи, без учёта регистра при чтении) | $null, если позиция не задана.
             Формат совместим с параметром -Position читателя EventLogReader
             (принимает IDictionary и PSCustomObject).

      Set-RdpAuditStatePosition -State <IDictionary> -Source <'Security'|'Gateway'>
                                -Position <IDictionary|PSCustomObject|null>
          Обновляет позицию источника. Принимает результат .Position читателя
          (в т.ч. $null — сброс к «первый запуск»). Нормализует ключи
          recordId/lastTime. Возвращает state (мутирует переданный словарь).

      Update-RdpAuditStateBaseline -State <IDictionary> -Config <IDictionary>
                                   -Events <object[]>
          Автонакопление baseline (опция state.autoLearnBaseline, дефолт $true).
          Успешные подключения — Security 4624 (LogonType 10) и Gateway 300 —
          с непустым IpSource; их IP добавляются в baseline. IP из
          policies.whitelist НЕ добавляются; повторные IP не дублируются.
          Возвращает обновлённый state.

      Reset-RdpAuditExpiredBruteForce -State <IDictionary> -Config <IDictionary>
                                      -Now <DateTime>
          Удаляет счётчики brute-force с истёкшим окном:
          windowStart + policies.bruteForce.windowMinutes < Now (строгое неравенство;
          на границе окна счётчик остаётся). windowMinutes берётся из конфига
          (дефолт 10). Вызывается в начале каждого прогона (группа 6).
          Возвращает обновлённый state.

      Get-RdpAuditStateBruteForce -State <IDictionary>
          -> IDictionary счётчиков brute-force (пустой @{}, если в state нет).
             Для передачи в Invoke-RdpAuditPolicies -BruteForce.

      Set-RdpAuditStateBruteForce -State <IDictionary> -BruteForce <IDictionary|null>
          Сохраняет словарь счётчиков (результат Invoke-RdpAuditPolicies.BruteForce)
          в state. $null -> {}. Возвращает state.

    Порядок вызова на прогон (run-once; группа 6):
      1. $state = Read-RdpAuditState -Path <config.state.path>
      2. $state = Reset-RdpAuditExpiredBruteForce -State $state -Config $config -Now (Get-Date)
      3. $sec = Get-RdpAuditSecurityEvents -Config $config `
               -Position (Get-RdpAuditStatePosition -State $state -Source 'Security')
         $gw  = Get-RdpAuditGatewayEvents  -Config $config `
               -Position (Get-RdpAuditStatePosition -State $state -Source 'Gateway')
      4. $state = Update-RdpAuditStateBaseline -State $state -Config $config `
               -Events (@($sec.Events) + @($gw.Events))
         $pol = Invoke-RdpAuditPolicies -Config $config `
               -Events (@($sec.Events) + @($gw.Events)) `
               -Baseline (@($state['baseline'])) `
               -BruteForce (Get-RdpAuditStateBruteForce -State $state)
      5. $state = Set-RdpAuditStateBruteForce -State $state -BruteForce $pol.BruteForce
         $state = Set-RdpAuditStatePosition -State $state -Source 'Security' -Position $sec.Position
         $state = Set-RdpAuditStatePosition -State $state -Source 'Gateway'  -Position $gw.Position
      6. Write-RdpAuditState -Path <config.state.path> -State $state

    Идемпотентность: позиция источника передаётся читателю, обрабатываются только
    события с RecordId > сохранённого; повторный прогон без новых событий даёт
    пустой набор событий и не формирует уведомлений (см. test/State.Tests.ps1).
#>

Set-StrictMode -Version Latest

#region Внутренние хелперы (локальные копии, префикс State — без коллизий с другими модулями)

function Get-RdpAuditStateEntry {
    <#
    .SYNOPSIS
        Достаёт значение по имени ключа (без учёта регистра) из IDictionary или
        PSCustomObject (например, вложенный объект после ConvertFrom-Json
        без -AsHashtable). Возвращает значение или $null.
    #>
    param(
        [AllowNull()]
        $Dict,
        [string]$Name
    )
    if ($null -eq $Dict) { return $null }
    if ($Dict -is [System.Collections.IDictionary]) {
        foreach ($k in $Dict.Keys) {
            if ($null -ne $k -and ([string]$k) -ieq $Name) { return ,$Dict[$k] }
        }
        return $null
    }
    foreach ($p in @($Dict.PSObject.Properties)) {
        if ($p.Name -ieq $Name) { return $p.Value }
    }
    return $null
}

function Get-RdpAuditStateKey {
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

function ConvertTo-RdpAuditStateLong {
    <#
    .SYNOPSIS
        Безопасное приведение к [long] (recordId). $null/пустое -> дефолт 0.
    #>
    param([AllowNull()]$Value, [long]$Default = 0L)
    if ($null -eq $Value) { return $Default }
    $v = "$Value".Trim()
    if ($v -eq '') { return $Default }
    $n = 0L
    if ([long]::TryParse($v, [ref]$n)) { return $n }
    return $Default
}

function ConvertTo-RdpAuditStateDateTime {
    <#
    .SYNOPSIS
        Безопасное приведение к [datetime] (windowStart/lastTime). ISO-строка из JSON
        парсится; $null и неподдающееся парсингу значение -> $null.
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [ref]$d)) { return $d }
    return $null
}

function ConvertTo-RdpAuditStatePosition {
    <#
    .SYNOPSIS
        Нормализует позицию источника в каноническую хеш-таблицу
        @{ recordId = <long>; lastTime = <значение|null> } (ключи без учёта регистра
        при чтении). $null -> $null.
    #>
    param([AllowNull()]$Position)
    if ($null -eq $Position) { return $null }
    $recordId = ConvertTo-RdpAuditStateLong -Value (Get-RdpAuditStateEntry -Dict $Position -Name 'recordId')
    $lastTime = Get-RdpAuditStateEntry -Dict $Position -Name 'lastTime'
    return @{ recordId = $recordId; lastTime = $lastTime }
}

function Get-RdpAuditStateCounterValue {
    <#
    .SYNOPSIS
        Читает поле счётчика brute-force: по ключу (hashtable) или по свойству
        (PSCustomObject после ConvertFrom-Json). Имя ищется без учёта регистра.
    #>
    param(
        [AllowNull()]
        $Counter,
        [string]$Name
    )
    return (Get-RdpAuditStateEntry -Dict $Counter -Name $Name)
}

#endregion

#region Публичные функции

function New-RdpAuditState {
    <#
    .SYNOPSIS
        Возвращает пустое состояние: version 1, positions Security/Gateway = $null,
        baseline = [], bruteForce = {}.
    #>
    [ordered]@{
        version    = 1
        positions  = [ordered]@{ Security = $null; Gateway = $null }
        baseline   = @()
        bruteForce = @{}
    }
}

function Read-RdpAuditState {
    <#
    .SYNOPSIS
        Читает state из JSON-файла (или создаёт новое состояние).

    .DESCRIPTION
        Файл не существует — новое состояние (информационное сообщение — verbose,
        чтобы не засорять stdout run-once). Невалидный/пустой JSON, отсутствие прав,
        не-JSON-объект — Warning (Write-Warning) и новое состояние: анализ НЕ падает.
        Неизвестная version — Warning, данные трактуются как текущая версия (1).
        Отсутствующие секции дополняются дефолтами New-RdpAuditState.

    .PARAMETER Path
        Путь к файлу состояния (config.state.path).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Verbose "Файл состояния не найден ($Path) — создаётся новое состояние."
        return New-RdpAuditState
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding utf8
        if ([string]::IsNullOrWhiteSpace($raw)) {
            Write-Warning "Файл состояния '$Path' пуст — прогон начнётся с пустого состояния."
            return New-RdpAuditState
        }
        $parsed = $raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        if ($null -eq $parsed -or $parsed -isnot [System.Collections.IDictionary]) {
            Write-Warning "Файл состояния '$Path' содержит не JSON-объект — прогон начнётся с пустого состояния."
            return New-RdpAuditState
        }
    }
    catch {
        Write-Warning "Не удалось прочитать файл состояния '$Path': $($_.Exception.Message) — прогон начнётся с пустого состояния."
        return New-RdpAuditState
    }

    $state = New-RdpAuditState

    # Версия: неизвестная -> Warning, трактуем как текущую (1)
    $ver = Get-RdpAuditStateEntry -Dict $parsed -Name 'version'
    if ($null -ne $ver -and "$ver" -ne '1') {
        Write-Warning "Неизвестная версия файла состояния '$Path' ($ver) — трактую как текущую (1)."
    }

    # positions: Security/Gateway (ключи без учёта регистра)
    $positions = Get-RdpAuditStateEntry -Dict $parsed -Name 'positions'
    if ($null -ne $positions) {
        if ($positions -is [System.Collections.IDictionary]) {
            foreach ($src in @('Security', 'Gateway')) {
                $p = Get-RdpAuditStateEntry -Dict $positions -Name $src
                if ($null -ne $p) { $state['positions'][$src] = $p }
            }
        }
        else {
            Write-Warning "Секция positions в '$Path' повреждена — позиции сброшены."
        }
    }

    # baseline: массив непустых строк, без дублей
    $bl = Get-RdpAuditStateEntry -Dict $parsed -Name 'baseline'
    if ($null -ne $bl) {
        $state['baseline'] = @($bl | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' } | Select-Object -Unique)
    }

    # bruteForce: словарь счётчиков (значения — как загружены, счётчики нормализует Policies)
    $bf = Get-RdpAuditStateEntry -Dict $parsed -Name 'bruteForce'
    if ($null -ne $bf -and $bf -is [System.Collections.IDictionary]) {
        $state['bruteForce'] = $bf
    }

    return $state
}

function Write-RdpAuditState {
    <#
    .SYNOPSIS
        Атомарно записывает state в JSON-файл.

    .DESCRIPTION
        JSON (ConvertTo-Json -Depth 20) пишется во временный файл в той же папке,
        затем Move-Item -Force заменяет целевой файл. Кодировка UTF-8 без BOM.
        Каталог создаётся при необходимости. При ошибке временный файл удаляется
        и бросается исключение с понятным сообщением.

    .PARAMETER Path
        Путь к файлу состояния (config.state.path).

    .PARAMETER State
        Словарь состояния (результат Read-RdpAuditState / New-RdpAuditState).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State
    )
    if ([System.IO.Path]::IsPathRooted($Path)) {
        $fullPath = [System.IO.Path]::GetFullPath($Path)
    }
    else {
        $fullPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $Path))
    }
    $dir = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $dir)) {
        try {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        catch {
            throw "Не удалось создать каталог для файла состояния '$Path': $($_.Exception.Message)"
        }
    }
    $tmp = Join-Path $dir ('.' + (Split-Path -Leaf $fullPath) + '.tmp-' + [guid]::NewGuid().ToString('N'))
    try {
        $json = $State | ConvertTo-Json -Depth 20
        [System.IO.File]::WriteAllText($tmp, $json, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmp -Destination $fullPath -Force
    }
    catch {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
        throw "Не удалось записать файл состояния '$Path': $($_.Exception.Message)"
    }
}

function Get-RdpAuditStatePosition {
    <#
    .SYNOPSIS
        Возвращает позицию источника (Security/Gateway) в формате читателя
        EventLogReader: хеш-таблица @{ recordId; lastTime }, либо $null (первый запуск).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Security', 'Gateway')]
        [string]$Source
    )
    $positions = Get-RdpAuditStateEntry -Dict $State -Name 'positions'
    if ($null -eq $positions -or $positions -isnot [System.Collections.IDictionary]) { return $null }
    $p = Get-RdpAuditStateEntry -Dict $positions -Name $Source
    if ($null -eq $p) { return $null }
    return (ConvertTo-RdpAuditStatePosition -Position $p)
}

function Set-RdpAuditStatePosition {
    <#
    .SYNOPSIS
        Обновляет позицию источника в state. Принимает результат .Position читателя
        (IDictionary/PSCustomObject) или $null. Возвращает state.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Security', 'Gateway')]
        [string]$Source,
        [AllowNull()]
        $Position
    )
    $positions = Get-RdpAuditStateEntry -Dict $State -Name 'positions'
    if ($null -eq $positions -or $positions -isnot [System.Collections.IDictionary]) {
        $positions = [ordered]@{}
        $posKey = Get-RdpAuditStateKey -Keys $State.Keys -Name 'positions'
        if ($null -eq $posKey) { $posKey = 'positions' }
        $State[$posKey] = $positions
    }
    $srcKey = Get-RdpAuditStateKey -Keys $positions.Keys -Name $Source
    if ($null -eq $srcKey) { $srcKey = $Source }

    if ($null -eq $Position) {
        $positions[$srcKey] = $null
    }
    else {
        $positions[$srcKey] = (ConvertTo-RdpAuditStatePosition -Position $Position)
    }
    return $State
}

function Update-RdpAuditStateBaseline {
    <#
    .SYNOPSIS
        Автонакопление baseline известных IP (опция state.autoLearnBaseline).

    .DESCRIPTION
        Успешные подключения — Security 4624 (LogonType 10) и Gateway 300 — с непустым
        IpSource: их IP добавляются в baseline. IP из policies.whitelist НЕ добавляются;
        повторные IP не дублируются. Если опция выключена — baseline не меняется.
        Возвращает обновлённый state.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State,
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [AllowNull()]
        [object[]]$Events = $null
    )
    $stateCfg = Get-RdpAuditStateEntry -Dict $Config -Name 'state'
    $autoLearn = Get-RdpAuditStateEntry -Dict $stateCfg -Name 'autoLearnBaseline'
    if ($null -eq $autoLearn) { $autoLearn = $true } # дефолт (как в Config.ps1)
    if (-not $autoLearn) { return $State }

    # whitelist из политик: с этих IP успешные подключения в baseline не попадают
    $policies = Get-RdpAuditStateEntry -Dict $Config -Name 'policies'
    $whitelist = @()
    if ($null -ne $policies -and $policies -is [System.Collections.IDictionary]) {
        $wl = Get-RdpAuditStateEntry -Dict $policies -Name 'whitelist'
        if ($null -ne $wl) {
            $whitelist = @($wl | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' })
        }
    }

    # текущий baseline (непустые строки, без дублей)
    $baseline = [System.Collections.Generic.List[string]]::new()
    $bl = Get-RdpAuditStateEntry -Dict $State -Name 'baseline'
    if ($null -ne $bl) {
        foreach ($ip in @($bl)) {
            $s = "$ip".Trim()
            if ($s -ne '' -and -not $baseline.Contains($s)) { $baseline.Add($s) }
        }
    }

    foreach ($e in @($Events)) {
        if ($null -eq $e) { continue }
        $ip = [string]$e.IpSource
        if ([string]::IsNullOrWhiteSpace($ip)) { continue }
        $ip = $ip.Trim()

        $isSuccess = $false
        if ([string]$e.Source -ieq 'Security' -and [int]$e.EventId -eq 4624 -and [int]$e.LogonType -eq 10) {
            $isSuccess = $true
        }
        elseif ([string]$e.Source -ieq 'Gateway' -and [int]$e.EventId -eq 300) {
            $isSuccess = $true
        }
        if (-not $isSuccess) { continue }

        if ($ip -in $whitelist) { continue }         # whitelist — не накапливаем
        if (-not $baseline.Contains($ip)) { $baseline.Add($ip) } # без дублей
    }

    $blKey = Get-RdpAuditStateKey -Keys $State.Keys -Name 'baseline'
    if ($null -eq $blKey) { $blKey = 'baseline' }
    $State[$blKey] = @($baseline)
    return $State
}

function Reset-RdpAuditExpiredBruteForce {
    <#
    .SYNOPSIS
        Удаляет из state счётчики brute-force с истёкшим окном.

    .DESCRIPTION
        Счётчик удаляется, если windowStart + policies.bruteForce.windowMinutes < Now
        (строгое неравенство; счётчик на границе окна остаётся). windowMinutes из
        конфига (дефолт 10). Счётчик с некорректным windowStart трактуется как
        истёкший (удаляется) — согласовано с поведением Policies (такой счётчик
        всё равно сбрасывается при следующем событии). Вызывается в начале каждого
        прогона. Возвращает обновлённый state.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State,
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)]
        [datetime]$Now
    )
    $windowMinutes = 10
    $policies = Get-RdpAuditStateEntry -Dict $Config -Name 'policies'
    if ($null -ne $policies -and $policies -is [System.Collections.IDictionary]) {
        $bfCfg = Get-RdpAuditStateEntry -Dict $policies -Name 'bruteForce'
        if ($null -ne $bfCfg) {
            $wm = Get-RdpAuditStateEntry -Dict $bfCfg -Name 'windowMinutes'
            if ($null -ne $wm -and [int]$wm -ge 1) { $windowMinutes = [int]$wm }
        }
    }
    $window = [TimeSpan]::FromMinutes($windowMinutes)

    $bf = Get-RdpAuditStateEntry -Dict $State -Name 'bruteForce'
    if ($null -eq $bf -or $bf -isnot [System.Collections.IDictionary]) { return $State }

    $toRemove = [System.Collections.Generic.List[string]]::new()
    foreach ($ip in @($bf.Keys)) {
        $counter = $bf[$ip]
        $ws = Get-RdpAuditStateCounterValue -Counter $counter -Name 'windowStart'
        $wsDt = ConvertTo-RdpAuditStateDateTime -Value $ws
        if ($null -eq $wsDt -or ($wsDt + $window) -lt $Now) {
            $toRemove.Add("$ip")
        }
    }
    foreach ($ip in $toRemove) { [void]$bf.Remove($ip) }

    $bfKey = Get-RdpAuditStateKey -Keys $State.Keys -Name 'bruteForce'
    if ($null -eq $bfKey) { $bfKey = 'bruteForce' }
    $State[$bfKey] = $bf
    return $State
}

function Get-RdpAuditStateBruteForce {
    <#
    .SYNOPSIS
        Возвращает словарь счётчиков brute-force из state (пустой @{}, если нет) —
        для передачи в Invoke-RdpAuditPolicies -BruteForce.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State
    )
    $bf = Get-RdpAuditStateEntry -Dict $State -Name 'bruteForce'
    if ($null -eq $bf -or $bf -isnot [System.Collections.IDictionary]) { return @{} }
    return $bf
}

function Set-RdpAuditStateBruteForce {
    <#
    .SYNOPSIS
        Сохраняет словарь счётчиков brute-force (результат
        Invoke-RdpAuditPolicies.BruteForce) в state. $null -> {}. Возвращает state.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$State,
        [AllowNull()]
        [System.Collections.IDictionary]$BruteForce = $null
    )
    $bf = if ($null -eq $BruteForce) { @{} } else { $BruteForce }
    $bfKey = Get-RdpAuditStateKey -Keys $State.Keys -Name 'bruteForce'
    if ($null -eq $bfKey) { $bfKey = 'bruteForce' }
    $State[$bfKey] = $bf
    return $State
}

#endregion