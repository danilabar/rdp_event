#requires -Version 7.0
<#
.SYNOPSIS
    Тесты Scheduled Task (группа 7, src/ScheduledTask.ps1):
    7.1 install строит и регистрирует задачу (план в -WhatIf, без регистрации);
    7.2 повторный install обновляет задачу (покрывается ручной верификацией,
        юнит-проверка — план WhatIf содержит актуальное расписание из конфига);
    7.3 uninstall удаляет задачу; отсутствующая задача — идемпотентно (exit 0).

.DESCRIPTION
    Автотесты НЕ регистрируют реальные задачи: используется -WhatIf, чтобы не
    требовать прав администратора и не плодить задачи в Планировщике. Реальная
    регистрация/обновление/удаление выполняются вручную при верификации.
    Требуется модуль ScheduledTasks (Windows) — без него проверки пропускаются.
#>

# Раннер подключает Config, EventNormalizer, EventLogReader и фикстуры.
# Модули планировщика и логгера подключаем здесь (правка раннера не требуется).
. (Join-Path $PSScriptRoot '..\src\ScheduledTask.ps1')
. (Join-Path $PSScriptRoot '..\src\Logger.ps1')

# Модуль ScheduledTasks обязателен для всей группы 7: если его нет, тесты
# не запускаются (на Windows присутствует всегда)
$script:RdpAuditScheduledTaskModuleAvailable = $true
try { Get-Module -ListAvailable -Name 'ScheduledTasks' | Out-Null } catch { $script:RdpAuditScheduledTaskModuleAvailable = $false }

#region Хелперы тестов

function Get-TestScheduledTaskTempDir {
    <# Уникальная временная папка под $env:TEMP\opencode\rdp-g7-st-test (создаётся). #>
    $root = Join-Path $env:TEMP 'opencode\rdp-g7-st-test'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $dir = Join-Path $root ('g7-st-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

function New-TestScheduledTaskUniqueName {
    <# Уникальное имя задачи, чтобы тесты не конфликтовали с реальными задачами. #>
    return ('rdp-audit-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}

function New-TestScheduledTaskInstallCfg {
    <#
    Минимальный словарь конфигурации для прямого вызова Install-/Uninstall-
    RdpAuditScheduledTask (секции scheduling.install достаточно; logging/path
    отсутствуют — логгер безопасно работает без файла).
    #>
    param(
        [string]$TaskName,
        [string]$At = '09:15',
        [string]$Privileges = 'LeastPrivilege',
        [string]$User = '',
        [AllowNull()][string]$Description = $null
    )
    $install = [ordered]@{
        at         = $At
        privileges = $Privileges
        taskName   = $TaskName
        user       = $User
    }
    if ($null -ne $Description) { $install.description = $Description }
    return [ordered]@{ scheduling = [ordered]@{ install = $install } }
}

function New-TestScheduledTaskCliConfig {
    <#
    Полный валидный JSON-конфиг для CLI-проверок install/uninstall через
    диспетчер (Get-RdpAuditConfig требует smtp и state.path). Возвращает путь.
    #>
    param(
        [string]$Dir,
        [string]$TaskName,
        [string]$At = '09:15',
        [string]$Privileges = 'LeastPrivilege'
    )
    $cfg = @{
        state = @{ path = (Join-Path $Dir 'st-state.json'); autoLearnBaseline = $true }
        smtp  = @{
            host          = '127.0.0.1'
            port          = 1
            tls           = $false
            from          = 'rdp-audit@example.com'
            to            = @('admin@example.com')
            user          = ''
            passwordFrom  = $null
            notifyOnError = $false
        }
        scheduling = @{
            loopIntervalMinutes = 60
            install             = @{ at = $At; privileges = $Privileges; taskName = $TaskName }
            mailOutFile         = ''
        }
        logging = @{ path = (Join-Path $Dir 'st.log'); level = 'info'; maxSize = '10MB' }
    }
    $path = Join-Path $Dir 'st.json'
    $json = $cfg | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    return $path
}

function Invoke-TestScheduledTaskCli {
    <# Запуск rdp-audit.ps1 в дочернем pwsh; stdout/stderr в файлы; возврат exit-кода. #>
    param(
        [string[]]$CliArgs,
        [string]$OutFile,
        [string]$ErrFile
    )
    $script = Join-Path $PSScriptRoot '..\rdp-audit.ps1'
    & pwsh -NoProfile -NonInteractive -File $script @CliArgs 1> $OutFile 2> $ErrFile
    $stdout = if (Test-Path -LiteralPath $OutFile) { Get-Content -LiteralPath $OutFile -Raw -Encoding utf8 } else { '' }
    $stderr = if (Test-Path -LiteralPath $ErrFile) { Get-Content -LiteralPath $ErrFile -Raw -Encoding utf8 } else { '' }
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Stdout = "$stdout"; Stderr = "$stderr" }
}

#endregion

#region 7.1/7.3 Юнит-проверки через -WhatIf (без реальной регистрации)

function Test-RdpAuditScheduledTaskInstallWhatIfPrintsPlan {
    <#
    Проверка 7.1: install -WhatIf показывает план (имя задачи, время, run-once,
    путь конфига, привилегии) и НЕ регистрирует задачу в Планировщике.
    #>
    if (-not $script:RdpAuditScheduledTaskModuleAvailable) { return }
    $dir = Get-TestScheduledTaskTempDir
    try {
        $taskName = New-TestScheduledTaskUniqueName
        $cfgPath = Join-Path $dir 'cfg.json'
        [System.IO.File]::WriteAllText($cfgPath, '{}', [System.Text.UTF8Encoding]::new($false))
        $cfg = New-TestScheduledTaskInstallCfg -TaskName $taskName -At '08:40' -Privileges 'LeastPrivilege'

        $out = @(& Install-RdpAuditScheduledTask -Config $cfg -ConfigPath $cfgPath -WhatIf 6>$null)
        $text = ($out -join "`n")

        Assert-Match $text $taskName -Message "WhatIf-план содержит имя задачи ($taskName)"
        Assert-Match $text 'будет создана' -Message 'WhatIf-план говорит «будет создана»'
        Assert-Match $text '08:40' -Message 'WhatIf-план содержит время из конфига'
        Assert-Match $text 'run-once' -Message 'WhatIf-план содержит команду run-once'
        Assert-Match $text ([regex]::Escape($cfgPath)) -Message 'WhatIf-план содержит путь конфига'
        Assert-Match $text 'LeastPrivilege' -Message 'WhatIf-план содержит привилегии'

        $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Assert-Null $existing -Message 'install -WhatIf НЕ регистрирует задачу'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditScheduledTaskInstallPrivilegesMapToRunLevel {
    <#
    Проверка 7.1: HighestAvailable -> уровень Highest, LeastPrivilege -> Limited
    (план WhatIf описывает взятую из конфига привилегию; недопустимая — ошибка).
    #>
    if (-not $script:RdpAuditScheduledTaskModuleAvailable) { return }
    $dir = Get-TestScheduledTaskTempDir
    try {
        $cfgPath = Join-Path $dir 'cfg.json'
        [System.IO.File]::WriteAllText($cfgPath, '{}', [System.Text.UTF8Encoding]::new($false))

        $cfgHigh = New-TestScheduledTaskInstallCfg -TaskName (New-TestScheduledTaskUniqueName) -Privileges 'HighestAvailable'
        $outHigh = @(& Install-RdpAuditScheduledTask -Config $cfgHigh -ConfigPath $cfgPath -WhatIf 6>$null)
        Assert-Match ($outHigh -join "`n") 'HighestAvailable' -Message 'HighestAvailable отражён в плане'

        $cfgBad = New-TestScheduledTaskInstallCfg -TaskName (New-TestScheduledTaskUniqueName) -Privileges 'Bogus'
        $err = Assert-Throws -ScriptBlock {
            & Install-RdpAuditScheduledTask -Config $cfgBad -ConfigPath $cfgPath -WhatIf 6>$null | Out-Null
        } -Message 'Недопустимые privileges — исключение'
        Assert-Match $err.Message 'privileges' -Message 'Сообщение упоминает privileges'
        Assert-Match $err.Message 'HighestAvailable' -Message 'Сообщение перечисляет допустимые значения'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditScheduledTaskUninstallNoTaskIdempotent {
    <#
    Проверка 7.3: uninstall отсутствующей задачи — сообщение «не найдена»,
    без исключения (идемпотентно, exit 0 в диспетчере).
    #>
    if (-not $script:RdpAuditScheduledTaskModuleAvailable) { return }
    $taskName = New-TestScheduledTaskUniqueName
    $cfg = New-TestScheduledTaskInstallCfg -TaskName $taskName
    $out = @(& Uninstall-RdpAuditScheduledTask -Config $cfg)
    $text = ($out -join "`n")
    Assert-Match $text 'не найдена' -Message 'uninstall без задачи: сообщение «не найдена»'
    Assert-True ($text -notmatch 'удалена\.') -Message 'uninstall без задачи не утверждает удаление'

    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Assert-Null $existing -Message 'Задача так и не создана'
}

function Test-RdpAuditScheduledTaskUninstallWhatIfNoRemoval {
    <#
    Проверка 7.3: uninstall -WhatIf показывает план и не выполняет удаление
    (реального удаления в юнит-тестах нет — задача отсутствует).
    #>
    if (-not $script:RdpAuditScheduledTaskModuleAvailable) { return }
    $taskName = New-TestScheduledTaskUniqueName
    $cfg = New-TestScheduledTaskInstallCfg -TaskName $taskName
    $out = @(& Uninstall-RdpAuditScheduledTask -Config $cfg -WhatIf 6>$null)
    $text = ($out -join "`n")
    Assert-Match $text 'не найдена' -Message 'uninstall -WhatIf без задачи: «не найдена» (идемпотентно)'
}

#endregion

#region Конфигурация: дефолты и валидация scheduling.install

function Test-RdpAuditScheduledTaskConfigDefaults {
    <#
    Проверка: дефолты scheduling.install содержат taskName='rdp-audit',
    непустой description и user=''; min-конфиг проходит валидацию.
    #>
    $dir = Get-TestScheduledTaskTempDir
    try {
        $cfgPath = New-TestScheduledTaskCliConfig -Dir $dir -TaskName 'rdp-audit'
        $cfg = Get-RdpAuditConfig -Path $cfgPath
        $install = $cfg['scheduling']['install']
        Assert-Equal 'rdp-audit' ([string]$install['taskName']) -Message 'Дефолт taskName = rdp-audit'
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$install['description'])) -Message 'Дефолт description — непустая строка'
        Assert-Equal '' ([string]$install['user']) -Message 'Дефолт user = пустая строка (текущий пользователь)'
        Assert-Equal 'LeastPrivilege' ([string]$install['privileges']) -Message 'Привилегии из конфига сохранены'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditScheduledTaskConfigValidationErrors {
    <#
    Проверка: невалидные поля scheduling.install (пустой taskName, недопустимые
    privileges, нестроковый user) дают понятные ошибки валидации конфига.
    #>
    $dir = Get-TestScheduledTaskTempDir
    try {
        # Пустой taskName
        $badPath = Join-Path $dir 'bad1.json'
        $cfg1 = @{
            state = @{ path = (Join-Path $dir 's.json'); autoLearnBaseline = $true }
            smtp  = @{ host = '127.0.0.1'; port = 1; tls = $false; from = 'a@b.c'; to = @('a@b.c'); user = ''; passwordFrom = $null }
            scheduling = @{ install = @{ at = '09:00'; privileges = 'LeastPrivilege'; taskName = '' } }
        }
        [System.IO.File]::WriteAllText($badPath, ($cfg1 | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $err = Assert-Throws -ScriptBlock { Get-RdpAuditConfig -Path $badPath } -Message 'Пустой taskName — ошибка валидации'
        Assert-Match $err.Message 'taskName' -Message 'Сообщение упоминает taskName'

        # Недопустимые privileges
        $badPath2 = Join-Path $dir 'bad2.json'
        $cfg2 = @{
            state = @{ path = (Join-Path $dir 's.json'); autoLearnBaseline = $true }
            smtp  = @{ host = '127.0.0.1'; port = 1; tls = $false; from = 'a@b.c'; to = @('a@b.c'); user = ''; passwordFrom = $null }
            scheduling = @{ install = @{ at = '09:00'; privileges = 'SuperUser'; taskName = 'rdp-audit' } }
        }
        [System.IO.File]::WriteAllText($badPath2, ($cfg2 | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $err2 = Assert-Throws -ScriptBlock { Get-RdpAuditConfig -Path $badPath2 } -Message 'Недопустимые privileges — ошибка валидации'
        Assert-Match $err2.Message 'privileges' -Message 'Сообщение упоминает privileges'

        # Нестроковый user
        $badPath3 = Join-Path $dir 'bad3.json'
        $cfg3 = @{
            state = @{ path = (Join-Path $dir 's.json'); autoLearnBaseline = $true }
            smtp  = @{ host = '127.0.0.1'; port = 1; tls = $false; from = 'a@b.c'; to = @('a@b.c'); user = ''; passwordFrom = $null }
            scheduling = @{ install = @{ at = '09:00'; privileges = 'LeastPrivilege'; taskName = 'rdp-audit'; user = 123 } }
        }
        [System.IO.File]::WriteAllText($badPath3, ($cfg3 | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $err3 = Assert-Throws -ScriptBlock { Get-RdpAuditConfig -Path $badPath3 } -Message 'Нестроковый user — ошибка валидации'
        Assert-Match $err3.Message 'user' -Message 'Сообщение упоминает user'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region CLI: install/uninstall через диспетчер (-WhatIf и идемпотентный uninstall)

function Test-RdpAuditCliInstallWhatIfExit0 {
    <#
    Проверка 7.1/7.3: `install -whatIf` через диспетчер завершается кодом 0,
    печатает план и НЕ создаёт задачу; `uninstall` отсутствующей задачи —
    код 0 («не найдена»).
    #>
    if (-not $script:RdpAuditScheduledTaskModuleAvailable) { return }
    $dir = Get-TestScheduledTaskTempDir
    try {
        $taskName = New-TestScheduledTaskUniqueName
        $cfgPath = New-TestScheduledTaskCliConfig -Dir $dir -TaskName $taskName
        $r1 = Invoke-TestScheduledTaskCli -CliArgs @('install', '-config', $cfgPath, '-whatIf') `
            -OutFile (Join-Path $dir 'o1.txt') -ErrFile (Join-Path $dir 'e1.txt')
        Assert-Equal 0 $r1.ExitCode -Message 'install -whatIf — код 0'
        Assert-Match $r1.Stdout 'будет создана' -Message 'install -whatIf: план в stdout'
        Assert-Match $r1.Stdout $taskName -Message 'install -whatIf: имя задачи в плане'

        $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Assert-Null $existing -Message 'install -whatIf через CLI не регистрирует задачу'

        $r2 = Invoke-TestScheduledTaskCli -CliArgs @('uninstall', '-config', $cfgPath) `
            -OutFile (Join-Path $dir 'o2.txt') -ErrFile (Join-Path $dir 'e2.txt')
        Assert-Equal 0 $r2.ExitCode -Message 'uninstall отсутствующей задачи — код 0 (идемпотентно)'
        Assert-Match $r2.Stdout 'не найдена' -Message 'uninstall: сообщение «не найдена» в stdout'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditCliInstallInvalidPrivilegesExit1 {
    <#
    Проверка 7.1: install с недопустимыми privileges — понятная ошибка
    валидации конфига и код 1 (CLI).
    #>
    $dir = Get-TestScheduledTaskTempDir
    try {
        $badPath = Join-Path $dir 'bad.json'
        $cfg = @{
            state = @{ path = (Join-Path $dir 's.json'); autoLearnBaseline = $true }
            smtp  = @{ host = '127.0.0.1'; port = 1; tls = $false; from = 'a@b.c'; to = @('a@b.c'); user = ''; passwordFrom = $null }
            scheduling = @{ install = @{ at = '09:00'; privileges = 'Nope'; taskName = 'rdp-audit-bad' } }
        }
        [System.IO.File]::WriteAllText($badPath, ($cfg | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $r = Invoke-TestScheduledTaskCli -CliArgs @('install', '-config', $badPath) `
            -OutFile (Join-Path $dir 'o.txt') -ErrFile (Join-Path $dir 'e.txt')
        Assert-Equal 1 $r.ExitCode -Message 'install с недопустимыми privileges — код 1'
        Assert-Match $r.Stderr 'privileges' -Message 'Ошибка про privileges в stderr'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion