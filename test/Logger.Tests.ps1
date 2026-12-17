#requires -Version 7.0
<#
.SYNOPSIS
    Тесты логгера (группа 6, src/Logger.ps1):
    6.5 формат строки «Время — Уровень — Сообщение», уровневая фильтрация,
        ротация по размеру, дублирование WARN/ERROR в консоль, инициализация.
#>

# Раннер подключает Config, EventNormalizer, EventLogReader и фикстуры.
# Модуль логгера подключаем здесь (правка раннера не требуется).
. (Join-Path $PSScriptRoot '..\src\Logger.ps1')

#region Хелперы тестов

function Get-TestLoggerTempDir {
    <# Уникальная временная папка под $env:TEMP\opencode\rdp-g6-logger-test (создаётся). #>
    $root = Join-Path $env:TEMP 'opencode\rdp-g6-logger-test'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $dir = Join-Path $root ('g6-log-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

function New-TestLoggerConfig {
    <# Минимальный конфиг для логгера: секция logging (path/level/maxSize). #>
    param(
        [string]$Path,
        [string]$Level = 'info',
        [string]$MaxSize = '10MB'
    )
    [ordered]@{
        logging = [ordered]@{
            path    = $Path
            level   = $Level
            maxSize = $MaxSize
        }
    }
}

function Read-TestLoggerLines {
    <# Читает файл лога как UTF-8, возвращает массив строк. #>
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $Path -Encoding utf8)
}

#endregion

#region 6.5 Формат строки и запись

function Test-RdpAuditLoggerLineFormat {
    <#
    Проверка: строка лога имеет формат «Время — УРОВЕНЬ — Сообщение»
    (время ЧЧ:ММ:СС с датой, разделитель «—», уровень прописными).
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $logPath = Join-Path $dir 'audit.log'
        $cfg = New-TestLoggerConfig -Path $logPath -Level 'debug'
        Write-RdpAuditLog -Config $cfg -Level 'Info' -Message 'Форматная проверка'
        Write-RdpAuditLog -Config $cfg -Level 'Warn' -Message 'Предупреждение'
        Write-RdpAuditLog -Config $cfg -Level 'Error' -Message 'Ошибка'
        Write-RdpAuditLog -Config $cfg -Level 'Debug' -Message 'Отладка'

        $lines = Read-TestLoggerLines -Path $logPath
        Assert-Equal 4 $lines.Count -Message 'Все 4 сообщения записаны'

        Assert-Match $lines[0] '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} — INFO — Форматная проверка$' `
            -Message 'Формат: Время — INFO — Сообщение'
        Assert-Match $lines[1] ' — WARN — Предупреждение$' -Message 'Уровень WARN в строке'
        Assert-Match $lines[2] ' — ERROR — Ошибка$' -Message 'Уровень ERROR в строке'
        Assert-Match $lines[3] ' — DEBUG — Отладка$' -Message 'Уровень DEBUG в строке'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditLoggerInitCreatesDirectory {
    <#
    Проверка: Initialize-RdpAuditLogger создаёт каталог лога и пишет стартовую
    строку «Запуск команды: ...».
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $logPath = Join-Path $dir 'nested\sub\audit.log'
        $cfg = New-TestLoggerConfig -Path $logPath
        $resolved = Initialize-RdpAuditLogger -Config $cfg -Command 'dry-run'
        Assert-NotNull $resolved -Message 'Initialize возвращает путь к логу'
        Assert-True (Test-Path -LiteralPath (Split-Path -Parent $logPath) -PathType Container) `
            -Message 'Каталог лога создан'

        $lines = Read-TestLoggerLines -Path $logPath
        Assert-Match ($lines -join "`n") 'Запуск команды: dry-run' -Message 'Стартовая строка с именем команды'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditLoggerNoLoggingSection {
    <#
    Проверка: конфиг без секции logging не роняет вызов (лог молча пропускается).
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $cfg = [ordered]@{ events = [ordered]@{} }   # секции logging нет
        Assert-NotThrows -ScriptBlock { Write-RdpAuditLog -Config $cfg -Level 'Info' -Message 'без лога' } `
            -Message 'Write-RdpAuditLog без logging не должен бросать'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region 6.5 Уровневая фильтрация

function Test-RdpAuditLoggerLevelFilter {
    <#
    Проверка (все комбинации порога):
      level=debug   -> пишутся все уровни;
      level=info    -> INFO/WARN/ERROR, DEBUG отфильтрован;
      level=warning -> WARN/ERROR, INFO/DEBUG отфильтрованы;
      level=error   -> только ERROR.
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $cases = @(
            @{ Level = 'debug';   Expected = @('DEBUG', 'INFO', 'WARN', 'ERROR') },
            @{ Level = 'info';    Expected = @('INFO', 'WARN', 'ERROR') },
            @{ Level = 'warning'; Expected = @('WARN', 'ERROR') },
            @{ Level = 'error';   Expected = @('ERROR') }
        )
        foreach ($case in $cases) {
            $logPath = Join-Path $dir ("level-$($case.Level).log")
            $cfg = New-TestLoggerConfig -Path $logPath -Level $case.Level
            Write-RdpAuditLog -Config $cfg -Level 'Debug' -Message 'msg-debug'
            Write-RdpAuditLog -Config $cfg -Level 'Info' -Message 'msg-info'
            Write-RdpAuditLog -Config $cfg -Level 'Warn' -Message 'msg-warn'
            Write-RdpAuditLog -Config $cfg -Level 'Error' -Message 'msg-error'

            $lines = Read-TestLoggerLines -Path $logPath
            $labels = @($lines | ForEach-Object {
                if ($_ -match ' — (DEBUG|INFO|WARN|ERROR) — ') { $Matches[1] }
            })
            Assert-Equal (@($case.Expected) -join ',') ($labels -join ',') `
                -Message "Фильтрация по уровню '$($case.Level)'"
        }
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region 6.5 Ротация по размеру

function Test-RdpAuditLoggerRotation {
    <#
    Проверка ротации (дизайн: ОДИН архив '<path>.1', при ротации архив
    перезаписывается последним куском лога, запись продолжается в '<path>'):
      - архив создан, '.2' не создаётся;
      - строки архива и текущего файла непрерывны по порядку сообщений
        (последняя строка архива — непосредственно перед первой строкой текущего);
      - текущий файл не превышает лимит размера (+ одна строка).
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $logPath = Join-Path $dir 'rotate.log'
        $cfg = New-TestLoggerConfig -Path $logPath -MaxSize '1KB'

        $total = 60
        for ($i = 1; $i -le $total; $i++) {
            Write-RdpAuditLog -Config $cfg -Level 'Info' -Message ("Сообщение номер {0} для проверки ротации файла" -f $i)
        }

        $archive = "$logPath.1"
        Assert-True (Test-Path -LiteralPath $archive -PathType Leaf) -Message 'Архив <path>.1 существует (ротация произошла)'
        Assert-False (Test-Path -LiteralPath "$logPath.2") -Message 'Архив .2 не создаётся (один архив)'

        $curLines = Read-TestLoggerLines -Path $logPath
        $archLines = Read-TestLoggerLines -Path $archive
        Assert-True ($curLines.Count -gt 0) -Message 'Текущий файл непустой'
        Assert-True ($archLines.Count -gt 0) -Message 'Архив непустой'
        Assert-True (($curLines.Count + $archLines.Count) -lt $total) `
            -Message 'Старые куски лога отброшены (rolling с одним архивом)'

        # Формат всех строк
        foreach ($line in @($archLines + $curLines)) {
            Assert-Match $line '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} — INFO — Сообщение номер \d+ для проверки ротации файла$' `
                -Message 'Строка лога в каноническом формате'
        }

        # Непрерывность: последняя строка архива -> первая строка текущего (+1)
        $archLast = $archLines[$archLines.Count - 1]
        $curFirst = $curLines[0]
        Assert-True ($archLast -match 'Сообщение номер (\d+)') -Message 'Номер в последней строке архива'
        $archNum = [int]$Matches[1]
        Assert-True ($curFirst -match 'Сообщение номер (\d+)') -Message 'Номер в первой строке текущего файла'
        $curNum = [int]$Matches[1]
        Assert-Equal ($archNum + 1) $curNum -Message 'Архив и текущий файл непрерывны по порядку'

        # Текущий файл не превышает лимит с запасом (лимит + одна строка)
        $maxBytes = 1024
        $curLen = (Get-Item -LiteralPath $logPath).Length
        Assert-True ($curLen -le ($maxBytes + 200)) -Message 'Текущий файл не вырос за пределы лимита'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region 6.5 Дублирование в консоль

function Test-RdpAuditLoggerWarnDuplicatedToConsole {
    <#
    Проверка: WARN дублируется в консоль (поток предупреждений, захват 3>&1),
    INFO не дублируется.
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $logPath = Join-Path $dir 'dup.log'
        $cfg = New-TestLoggerConfig -Path $logPath

        $warnCap = @(Write-RdpAuditLog -Config $cfg -Level 'Warn' -Message 'WARN_DUP_MARKER_77' 3>&1 | ForEach-Object { "$_" })
        $infoCap = @(Write-RdpAuditLog -Config $cfg -Level 'Info' -Message 'INFO_NO_DUP_MARKER_78' 3>&1 | ForEach-Object { "$_" })

        Assert-True (($warnCap -join "`n") -match 'WARN_DUP_MARKER_77') -Message 'WARN продублирован в поток предупреждений'
        Assert-Equal 0 $infoCap.Count -Message 'INFO в консоль не дублируется'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditLoggerErrorDuplicatedToStderr {
    <#
    Проверка: ERROR дублируется в stderr (захват stderr дочернего pwsh через 2>).
    #>
    $dir = Get-TestLoggerTempDir
    try {
        $logPath = Join-Path $dir 'dup-err.log'
        $srcRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
        $code = @"
. (Join-Path '$srcRoot' 'Logger.ps1')
`$cfg = @{ logging = @{ path = '$logPath'; level = 'info'; maxSize = '10MB' } }
Write-RdpAuditLog -Config `$cfg -Level 'Error' -Message 'ERR_DUP_MARKER_99'
"@
        $script = Join-Path $dir 'write-error.ps1'
        $outFile = Join-Path $dir 'child-out.txt'
        $errFile = Join-Path $dir 'child-err.txt'
        [System.IO.File]::WriteAllText($script, $code, [System.Text.UTF8Encoding]::new($false))

        & pwsh -NoProfile -NonInteractive -File $script 1> $outFile 2> $errFile
        Assert-Equal 0 $LASTEXITCODE -Message 'Дочерний процесс завершился кодом 0'

        $errText = Get-Content -LiteralPath $errFile -Raw -Encoding utf8
        Assert-Match $errText 'ERR_DUP_MARKER_99' -Message 'ERROR продублирован в stderr'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion