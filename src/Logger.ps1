#requires -Version 7.0
<#
.SYNOPSIS
    Логирование rdp-audit: rolling-лог с ротацией по размеру.

.DESCRIPTION
    Dot-source модуль (src/Logger.ps1). Однопоточный, без внешних зависимостей —
    только встроенные возможности PowerShell 7 и .NET. Потокобезопасность не
    нужна (инструмент однопоточный).

    ПУБЛИЧНЫЙ КОНТРАКТ (для группы 6 «CLI, режимы запуска и логирование»):

      Initialize-RdpAuditLogger -Config <IDictionary> [-Command <string>]
          Инициализация логгера при старте команды: создаёт каталог для
          logging.path (по необходимости). Возвращает полный путь к файлу лога
          или $null, если лог недоступен (команда продолжает работу без
          файлового лога). Если задан -Command, пишется стартовая строка
          «Запуск команды: <имя>».

      Write-RdpAuditLog -Config <IDictionary> [-Level 'Debug'|'Info'|'Warn'|'Error']
                        -Message <string>
          Записывает строку в файл лога в формате «Время — Уровень — Сообщение»:
              2026-12-16 13:41:05 — INFO — Прогон анализа: начало
          Уровень в строке — ПРОПИСНОЙ (DEBUG/INFO/WARN/ERROR).

      Уровневая фильтрация по logging.level (debug < info < warning < error;
      дефолт info): сообщение с рангом уровня ниже порога в файл НЕ пишется.
      Ротация по размеру (logging.maxSize, формат '10MB'/'512KB'/'1GB'):
      перед записью, если файл превысит лимит, текущий файл переименовывается
      в архив '<path>.1' (существующий архив перезаписывается) и запись
      продолжается в новый файл '<path>'. Архив один — сдвига .2/.3 нет.

      Дублирование в консоль: ERROR — в stderr ([Console]::Error.WriteLine),
      WARN — в поток предупреждений (Write-Warning). Дублируется только то,
      что реально попадает в лог (уважается уровневая фильтрация).
      Info/Debug в консоль не дублируются.

    Обработка ошибок логгера: сбой записи в файл (нет прав, диск переполнен,
    невалидный путь) НЕ роняет анализ — исключение перехватывается внутри
    Write-RdpAuditLog (для WARN/ERROR консоль уже получила сообщение,
    для INFO/DEBUG — молчаливый пропуск). Код возврата команды не меняется.

    Путь лога: logging.path может быть относительным — резолвится от текущего
    каталога процесса (Get-Location).
#>

Set-StrictMode -Version Latest

#region Внутренние хелперы

function Get-RdpAuditLogValue {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
        Локальная копия хелпера Config.ps1 — чтобы логгер не зависел от порядка
        dot-source.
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

function ConvertTo-RdpAuditLogRank {
    <#
    .SYNOPSIS
        Ранг уровня для фильтрации: debug=10, info=20, warn/warning=30, error=40.
        'warn' (уровни сообщений) и 'warning' (logging.level конфига) считаются
        равными: при пороге warning в лог попадают WARN и ERROR.
    #>
    param([AllowNull()]$Level)
    switch ("$Level".ToLowerInvariant()) {
        'debug'   { return 10 }
        'info'    { return 20 }
        'warn'    { return 30 }
        'warning' { return 30 }
        'error'   { return 40 }
        default   { return 20 }
    }
}

function ConvertTo-RdpAuditLogLabel {
    <#
    .SYNOPSIS
        Метка уровня для строки лога: DEBUG/INFO/WARN/ERROR (прoписные).
        Неизвестный уровень трактуется как INFO.
    #>
    param([AllowNull()]$Level)
    switch ("$Level".ToLowerInvariant()) {
        'debug'   { return 'DEBUG' }
        'info'    { return 'INFO' }
        'warn'    { return 'WARN' }
        'warning' { return 'WARN' }
        'error'   { return 'ERROR' }
        default   { return 'INFO' }
    }
}

function ConvertTo-RdpAuditLogBytes {
    <#
    .SYNOPSIS
        Размер из строки конфига ('10MB', '512KB', '1GB') в байтах (long).
        Нераспознанный формат -> $null (ротация отключается).
    #>
    param([AllowNull()]$Size)
    $m = [regex]::Match("$Size", '^\s*(\d+)\s*(KB|MB|GB)\s*$', 'IgnoreCase')
    if (-not $m.Success) { return $null }
    $n = [long]$m.Groups[1].Value
    $mult = switch ($m.Groups[2].Value.ToUpperInvariant()) {
        'KB' { 1024L }
        'MB' { 1024L * 1024L }
        'GB' { 1024L * 1024L * 1024L }
    }
    return ($n * $mult)
}

function Resolve-RdpAuditLogPath {
    <#
    .SYNOPSIS
        Полный путь к файлу лога из config.logging.path.
        Относительный путь резолвится от текущего каталога процесса.
        Путь не задан -> $null.
    #>
    param([System.Collections.IDictionary]$Config)
    $logging = Get-RdpAuditLogValue -Dict $Config -Name 'logging'
    if ($null -eq $logging -or $logging -isnot [System.Collections.IDictionary]) { return $null }
    $p = Get-RdpAuditLogValue -Dict $logging -Name 'path'
    if ([string]::IsNullOrWhiteSpace("$p")) { return $null }
    try {
        return [System.IO.Path]::GetFullPath("$p")
    }
    catch {
        return $null
    }
}

#endregion

#region Публичные функции

function Initialize-RdpAuditLogger {
    <#
    .SYNOPSIS
        Инициализация логгера: создание каталога лога, стартовая запись.

    .DESCRIPTION
        Вызывается при старте каждой команды. Создаёт каталог для logging.path
        при необходимости; при -Command пишет стартовую строку. Возвращает
        полный путь к файлу лога (или $null, если лог недоступен — команда
        продолжает работу без файлового лога).

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig), секция logging.

    .PARAMETER Command
        Имя запускаемой команды (для стартовой строки лога).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [string]$Command = ''
    )
    $path = Resolve-RdpAuditLogPath -Config $Config
    if ($null -eq $path) { return $null }
    try {
        $dir = Split-Path -Parent $path
        if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    catch {
        return $null
    }
    if (-not [string]::IsNullOrWhiteSpace($Command)) {
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message "Запуск команды: $Command"
    }
    return $path
}

function Write-RdpAuditLog {
    <#
    .SYNOPSIS
        Записывает строку «Время — Уровень — Сообщение» в rolling-лог.

    .DESCRIPTION
        Контракт см. в шапке файла. Уровни сообщений: Debug/Info/Warn/Error
        (регистр не важен, 'Warning' нормализуется в 'Warn'). Уровневая
        фильтрация по config.logging.level; ротация по размеру
        config.logging.maxSize (архив '<path>.1'); дублирование ERROR в stderr,
        WARN — в поток предупреждений. Ошибки записи не роняют вызов.

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig), секция logging.

    .PARAMETER Level
        Уровень сообщения: Debug | Info | Warn | Error (дефолт Info).

    .PARAMETER Message
        Текст сообщения.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [string]$Level = 'Info',
        [Parameter(Mandatory = $true)]
        [string]$Message
    )
    $label = ConvertTo-RdpAuditLogLabel -Level $Level
    $msgRank = ConvertTo-RdpAuditLogRank -Level $Level

    # Порог уровня из конфига (дефолт info = 20)
    $cfgRank = 20
    $logging = Get-RdpAuditLogValue -Dict $Config -Name 'logging'
    $maxBytes = $null
    if ($null -ne $logging -and $logging -is [System.Collections.IDictionary]) {
        $lv = Get-RdpAuditLogValue -Dict $logging -Name 'level'
        if ($null -ne $lv) { $cfgRank = ConvertTo-RdpAuditLogRank -Level "$lv" }
        $ms = Get-RdpAuditLogValue -Dict $logging -Name 'maxSize'
        if ($null -ne $ms) { $maxBytes = ConvertTo-RdpAuditLogBytes -Size "$ms" }
    }

    # Уровневая фильтрация: ниже порога — сообщение никуда не идёт
    if ($msgRank -lt $cfgRank) { return }

    # Дублирование в консоль (только попадающие в лог сообщения)
    if ($label -eq 'ERROR') {
        [Console]::Error.WriteLine($Message)
    }
    elseif ($label -eq 'WARN') {
        Write-Warning $Message
    }

    $path = Resolve-RdpAuditLogPath -Config $Config
    if ($null -eq $path) { return }

    $time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "$time — $label — $Message"

    try {
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $newLine = $line + [Environment]::NewLine
        $lineBytes = [long]$utf8.GetByteCount($newLine)

        $currentLen = 0L
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $currentLen = [long](Get-Item -LiteralPath $path).Length
        }

        # Ротация по размеру: текущий файл -> архив '<path>.1' (перезапись),
        # лог продолжается в новом '<path>'. Один архив, без сдвига .2/.3.
        if ($null -ne $maxBytes -and $currentLen -gt 0 -and ($currentLen + $lineBytes) -gt $maxBytes) {
            $archive = "$path.1"
            if (Test-Path -LiteralPath $archive -PathType Leaf) {
                Remove-Item -LiteralPath $archive -Force
            }
            Move-Item -LiteralPath $path -Destination $archive -Force
        }

        [System.IO.File]::AppendAllText($path, $newLine, $utf8)
    }
    catch {
        # Сбой логгера не роняет анализ: для WARN/ERROR консоль уже получила
        # сообщение, для INFO/DEBUG — молчаливый пропуск (задокументировано).
    }
}

#endregion