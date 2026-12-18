#requires -Version 7.0
<#
.SYNOPSIS
    Тесты CLI rdp-audit (группа 6): выходные коды команд run-once/dry-run/
    test-mail/loop, ошибки использования и конфигурации.

.DESCRIPTION
    Тесты запускают rdp-audit.ps1 в дочернем pwsh с временным конфигом.
    Живой Security-журнал машины читается реально (прав администратора не
    требуется); SMTP не используется (dry-run и недостижимый сервер 127.0.0.1:1).

    Вывод дочернего процесса перенаправляется в файлы (stdout/stderr) и
    читается как UTF-8 — cp437 консоли не искажает кириллицу, сравнения идут
    по exit-кодам и ASCII-маркерам.
#>

#region Константы и хелперы

$script:RdpAuditCliRepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$script:RdpAuditCliScript = Join-Path $script:RdpAuditCliRepoRoot 'rdp-audit.ps1'
$script:RdpAuditCliHasRdpLogon = $null   # кэш: есть ли в живом журнале RDP-вход (4624 LT10)

function Get-TestCliTempDir {
    <# Уникальная временная папка под $env:TEMP\opencode\rdp-g6-cli-test (создаётся).
       Тест обязан удалить папку в finally. #>
    $root = Join-Path $env:TEMP 'opencode\rdp-g6-cli-test'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $dir = Join-Path $root ('cli-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

function New-TestCliConfig {
    <#
    Создаёт временный JSON-конфиг (UTF-8 без BOM) и возвращает его путь.
    Все политики, кроме localAccounts (по -PoliciesOn), выключены — поведение
    детерминировано независимо от содержимого живого журнала.
    SMTP: 127.0.0.1:1 (недостижим) — в dry-run/успешных сценариях не используется.
    #>
    param(
        [string]$Dir,
        [string]$Name,
        [bool]$PoliciesOn = $false,
        [bool]$NotifyOnError = $false,
        [string]$MailOutFile = '',
        [int]$LoopIntervalMinutes = 1
    )
    $cfg = @{
        events = @{
            processEventIds = @(4778, 4779)
            gatewayLogName  = 'Microsoft-Windows-TerminalServices-Gateway/Operational'
            readEventLogs   = $true
        }
        policies = @{
            unknownIp         = @{ enabled = $false; severity = 'warning' }
            whitelist         = @()
            blacklist         = @{ enabled = $false; ips = @() }
            bruteForce        = @{ enabled = $false; maxFailures = 5; windowMinutes = 10 }
            workHours         = @{ enabled = $false; start = '09:00'; end = '18:00' }
            localAccounts     = @{ enabled = $PoliciesOn }
            gatewaySuspicious = @{ enabled = $false }
        }
        state = @{
            path             = (Join-Path $Dir "$Name-state.json")
            autoLearnBaseline = $true
        }
        smtp = @{
            host          = '127.0.0.1'
            port          = 1
            tls           = $false
            from          = 'rdp-audit@example.com'
            to            = @('admin@example.com')
            user          = ''
            passwordFrom  = $null
            notifyOnError = $NotifyOnError
        }
        scheduling = @{
            loopIntervalMinutes = $LoopIntervalMinutes
            mailOutFile         = $MailOutFile
        }
        logging = @{
            path    = (Join-Path $Dir "$Name.log")
            level   = 'info'
            maxSize = '10MB'
        }
    }
    $path = Join-Path $Dir "$Name.json"
    $json = $cfg | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    return $path
}

function Invoke-TestCliCommand {
    <#
    Запускает rdp-audit.ps1 в дочернем pwsh; stdout/stderr пишутся в файлы.
    Возвращает: @{ ExitCode; Stdout; Stderr } (тексты прочитаны как UTF-8).
    #>
    param(
        [string[]]$CliArgs = @(),
        [string]$OutFile,
        [string]$ErrFile
    )
    & pwsh -NoProfile -NonInteractive -File $script:RdpAuditCliScript @CliArgs 1> $OutFile 2> $ErrFile
    $code = $LASTEXITCODE
    $stdout = $null; $stderr = $null
    if (Test-Path -LiteralPath $OutFile) { $stdout = Get-Content -LiteralPath $OutFile -Raw -Encoding utf8 }
    if (Test-Path -LiteralPath $ErrFile) { $stderr = Get-Content -LiteralPath $ErrFile -Raw -Encoding utf8 }
    return [pscustomobject]@{ ExitCode = $code; Stdout = "$stdout"; Stderr = "$stderr" }
}

function Test-CliHasLiveRdpLogon {
    <#
    Кэшированный признак: в живом Security-журнале есть RDP-вход 4624
    (LogonType 10) — от него зависят политики localAccounts/unknownIp.
    #>
    if ($null -ne $script:RdpAuditCliHasRdpLogon) { return $script:RdpAuditCliHasRdpLogon }
    $has = $false
    try {
        $recs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624 } -MaxEvents 500 -ErrorAction Stop)
        foreach ($rec in $recs) {
            $xml = [xml]$rec.ToXml()
            $found = $false
            foreach ($d in $xml.Event.EventData.Data) {
                if (($d.GetAttribute('Name')) -ieq 'LogonType' -and "$($d.InnerText)" -eq '10') { $found = $true; break }
            }
            if ($found) { $has = $true; break }
        }
    }
    catch { $has = $false }
    $script:RdpAuditCliHasRdpLogon = $has
    return $has
}

#endregion

#region Выходные коды: использование CLI (2) и конфигурация (1)

function Test-RdpAuditCliUsageUnknownCommandExit2 {
    <#
    Проверка 6.4: запуск без команды и с неизвестной командой печатает usage
    и завершается кодом 2.
    #>
    $dir = Get-TestCliTempDir
    try {
        $r1 = Invoke-TestCliCommand -CliArgs @() -OutFile (Join-Path $dir 'o1.txt') -ErrFile (Join-Path $dir 'e1.txt')
        Assert-Equal 2 $r1.ExitCode -Message 'Без команды — код 2'
        Assert-Match $r1.Stdout 'Использование' -Message 'Без команды — выведен usage'

        $r2 = Invoke-TestCliCommand -CliArgs @('frobnicate') -OutFile (Join-Path $dir 'o2.txt') -ErrFile (Join-Path $dir 'e2.txt')
        Assert-Equal 2 $r2.ExitCode -Message 'Неизвестная команда — код 2'
        Assert-Match $r2.Stderr 'Неизвестная команда' -Message 'Неизвестная команда — сообщение в stderr'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliInspectInvalidArgsExit2 {
    <#
    Проверка: команда inspect — диагностика разбора журналов. Неверные
    -source/-limit завершаются кодом 2 с понятным сообщением, а usage
    перечисляет команду inspect. Живой журнал здесь не читается.
    #>
    $dir = Get-TestCliTempDir
    try {
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'inspect'

        $r1 = Invoke-TestCliCommand -CliArgs @('inspect', '-config', $cfgPath, '-source', 'Bogus') `
            -OutFile (Join-Path $dir 'o1.txt') -ErrFile (Join-Path $dir 'e1.txt')
        Assert-Equal 2 $r1.ExitCode -Message 'Неверный -source — код 2'
        Assert-Match $r1.Stderr 'Неверный источник' -Message 'Неверный -source — сообщение в stderr'

        $r2 = Invoke-TestCliCommand -CliArgs @('inspect', '-config', $cfgPath, '-limit', '0') `
            -OutFile (Join-Path $dir 'o2.txt') -ErrFile (Join-Path $dir 'e2.txt')
        Assert-Equal 2 $r2.ExitCode -Message 'Неверный -limit — код 2'
        Assert-Match $r2.Stderr 'Неверное значение -limit' -Message 'Неверный -limit — сообщение в stderr'

        $r3 = Invoke-TestCliCommand -CliArgs @() -OutFile (Join-Path $dir 'o3.txt') -ErrFile (Join-Path $dir 'e3.txt')
        Assert-Match $r3.Stdout 'inspect' -Message 'usage должен перечислять команду inspect'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliConfigErrorExit1 {
    <#
    Проверка 6.4: невалидный JSON-конфиг — сообщение об ошибке конфигурации и код 1.
    #>
    $dir = Get-TestCliTempDir
    try {
        $bad = Join-Path $dir 'bad.json'
        [System.IO.File]::WriteAllText($bad, '{ this is not valid json', [System.Text.UTF8Encoding]::new($false))
        $r = Invoke-TestCliCommand -CliArgs @('run-once', '-config', $bad) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 1 $r.ExitCode -Message 'Невалидный конфиг — код 1'
        Assert-Match $r.Stderr 'Ошибка конфигурации' -Message 'Сообщение об ошибке конфигурации в stderr'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region run-once: успех, идемпотентность, сбой SMTP

function Test-RdpAuditCliRunOnceSuccessExit0 {
    <#
    Проверка 6.1/6.4: run-once с выключенными политиками на живом Security-журнале
    завершается кодом 0; создаются файл состояния и лог.
    #>
    $dir = Get-TestCliTempDir
    try {
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'ro'
        $r = Invoke-TestCliCommand -CliArgs @('run-once', '-config', $cfgPath) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 0 $r.ExitCode -Message 'run-once (все политики выкл) — код 0'
        Assert-True (Test-Path -LiteralPath (Join-Path $dir 'ro-state.json')) -Message 'Файл состояния создан'
        Assert-True (Test-Path -LiteralPath (Join-Path $dir 'ro.log')) -Message 'Файл лога создан'
        $log = Get-Content -LiteralPath (Join-Path $dir 'ro.log') -Raw -Encoding utf8
        Assert-Match $log 'Прогон анализа' -Message 'Лог содержит записи прогона'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliRunOnceIdempotent {
    <#
    Проверка 4.2/6.1: повторный run-once с тем же state не обрабатывает старые
    события (в логе второго прогона «Security=0») и завершается кодом 0.
    #>
    $dir = Get-TestCliTempDir
    try {
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'idem'
        $r1 = Invoke-TestCliCommand -CliArgs @('run-once', '-config', $cfgPath) `
            -OutFile (Join-Path $dir 'o1.txt') -ErrFile (Join-Path $dir 'e1.txt')
        Assert-Equal 0 $r1.ExitCode -Message 'Первый run-once — код 0'

        $r2 = Invoke-TestCliCommand -CliArgs @('run-once', '-config', $cfgPath) `
            -OutFile (Join-Path $dir 'o2.txt') -ErrFile (Join-Path $dir 'e2.txt')
        Assert-Equal 0 $r2.ExitCode -Message 'Повторный run-once — код 0'

        $log = Get-Content -LiteralPath (Join-Path $dir 'idem.log') -Encoding utf8
        $secLines = @($log | Where-Object { $_ -match 'Security=' })
        Assert-True ($secLines.Count -ge 2) -Message 'В логе минимум две строки о числе событий'
        Assert-Match $secLines[$secLines.Count - 1] 'Security=0' `
            -Message 'Второй прогон не обрабатывает старые события (Security=0)'
        Assert-Match $secLines[$secLines.Count - 1] 'Gateway=0' -Message 'Gateway без журнала даёт 0'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region dry-run: без сети, письмо в файл

function Test-RdpAuditCliDryRunNoNetworkExit0 {
    <#
    Проверка 6.2/6.4: dry-run с включённой политикой и НЕДОСТИЖИМЫМ SMTP завершается
    кодом 0 (сеть не используется); при наличии RDP-входов в живом журнале письмо
    записывается в -mailOutFile (валидный HTML).
    #>
    $dir = Get-TestCliTempDir
    try {
        $mailFile = Join-Path $dir 'dry-mail.html'
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'dry' -PoliciesOn $true
        $r = Invoke-TestCliCommand -CliArgs @('dry-run', '-config', $cfgPath, '-mailOutFile', $mailFile) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')

        Assert-Equal 0 $r.ExitCode -Message 'dry-run с недостижимым SMTP — код 0 (сеть не использована)'

        if (Test-CliHasLiveRdpLogon) {
            Assert-True (Test-Path -LiteralPath $mailFile) -Message 'dry-run: письмо записано в файл'
            $mail = Get-Content -LiteralPath $mailFile -Raw -Encoding utf8
            Assert-Match $mail '<!DOCTYPE html>' -Message 'dry-run: файл содержит HTML-письмо'
            Assert-NotMatch ($r.Stderr) 'SMTP' -Message 'dry-run: ошибок SMTP в stderr нет'
        }
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliNotifyErrorMailWritten {
    <#
    Проверка 6.1: при smtp.notifyOnError недоступность журнала Gateway порождает
    письмо-ошибку (dry-run — в scheduling.mailOutFile), не фатально (код 0).
    Проверка выполняется, только если журнала Gateway на машине нет.
    #>
    $gwAvailable = $true
    try {
        Get-WinEvent -ListLog 'Microsoft-Windows-TerminalServices-Gateway/Operational' -ErrorAction Stop | Out-Null
    }
    catch { $gwAvailable = $false }

    if ($gwAvailable) { return }   # на машинах с журналом Gateway сценарий не применим

    $dir = Get-TestCliTempDir
    try {
        $errMail = Join-Path $dir 'err-mail.html'
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'nferr' -NotifyOnError $true -MailOutFile $errMail
        $r = Invoke-TestCliCommand -CliArgs @('dry-run', '-config', $cfgPath) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 0 $r.ExitCode -Message 'Предупреждение Gateway не фатально (код 0)'
        Assert-True (Test-Path -LiteralPath $errMail) -Message 'Письмо об ошибке записано в scheduling.mailOutFile'
        $mail = Get-Content -LiteralPath $errMail -Raw -Encoding utf8
        Assert-Match $mail 'critical' -Message 'Письмо об ошибке уровня critical'
        Assert-Match $mail '<!DOCTYPE html>' -Message 'Письмо об ошибке — валидный HTML'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region test-mail: сбой (1) и dry-run (0)

function Test-RdpAuditCliTestMailUnreachableExit1 {
    <#
    Проверка 6.3/6.4: test-mail с недостижимым SMTP-сервером (127.0.0.1:1) —
    понятное сообщение в stderr и код 1.
    #>
    $dir = Get-TestCliTempDir
    try {
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'tm'
        $r = Invoke-TestCliCommand -CliArgs @('test-mail', '-config', $cfgPath) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 1 $r.ExitCode -Message 'test-mail с недостижимым SMTP — код 1'
        Assert-Match $r.Stderr 'тестовое письмо' -Message 'Сообщение об ошибке test-mail в stderr'
        Assert-Match $r.Stderr '127\.0\.0\.1' -Message 'Сообщение упоминает SMTP-сервер'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliTestMailDryRunExit0 {
    <#
    Проверка 6.3: test-mail -dryRun пишет письмо в файл (-mailOutFile) без сети
    и завершается кодом 0 даже с недостижимым SMTP.
    #>
    $dir = Get-TestCliTempDir
    try {
        $mailFile = Join-Path $dir 'tm-mail.html'
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'tmd'
        $r = Invoke-TestCliCommand -CliArgs @('test-mail', '-dryRun', '-config', $cfgPath, '-mailOutFile', $mailFile) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 0 $r.ExitCode -Message 'test-mail -dryRun — код 0'
        Assert-True (Test-Path -LiteralPath $mailFile) -Message 'test-mail -dryRun: письмо записано в файл'
        $mail = Get-Content -LiteralPath $mailFile -Raw -Encoding utf8
        Assert-Match $mail '<!DOCTYPE html>' -Message 'test-mail: файл содержит HTML-письмо'
        Assert-Match $r.Stdout 'тестовое письмо' -Message 'test-mail -dryRun: подтверждение в stdout'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region loop: диагностический режим -maxCycles

function Test-RdpAuditCliLoopMaxCyclesExit0 {
    <#
    Проверка 6.6: loop -maxCycles 2 выполняет два полных цикла (state обновляется,
    циклы логируются) и завершается кодом 0.
    #>
    $dir = Get-TestCliTempDir
    try {
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'lp'
        $r = Invoke-TestCliCommand -CliArgs @('loop', '-config', $cfgPath, '-maxCycles', '2') `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 0 $r.ExitCode -Message 'loop -maxCycles 2 — код 0'

        $log = Get-Content -LiteralPath (Join-Path $dir 'lp.log') -Raw -Encoding utf8
        Assert-Match $log 'Цикл 2: начало анализа' -Message 'Лог содержит второй цикл'
        Assert-Match $log 'лимит циклов' -Message 'Лог содержит завершение по -maxCycles'
        Assert-True (Test-Path -LiteralPath (Join-Path $dir 'lp-state.json')) -Message 'state обновлён (файл создан)'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliLoopNegativeMaxCyclesExit2 {
    <#
    Проверка 6.6: отрицательное значение -maxCycles — ошибка использования CLI:
    сообщение в stderr и код 2 (валидация параметров диспетчером).
    #>
    $dir = Get-TestCliTempDir
    try {
        $cfgPath = New-TestCliConfig -Dir $dir -Name 'lpn'
        $r = Invoke-TestCliCommand -CliArgs @('loop', '-config', $cfgPath, '-maxCycles', '-1') `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 2 $r.ExitCode -Message 'loop с отрицательным -maxCycles — код 2'
        Assert-Match $r.Stderr 'maxCycles должен быть неотрицательным' -Message 'Сообщение о неотрицательном -maxCycles в stderr'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion