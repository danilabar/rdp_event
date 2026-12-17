#requires -Version 7.0
<#
.SYNOPSIS
    Регистрация и удаление Scheduled Task для rdp-audit (группа 7).

.DESCRIPTION
    Dot-source модуль (src/ScheduledTask.ps1). Использует встроенные командлеты
    модуля ScheduledTasks — внешних зависимостей нет.

    ПУБЛИЧНЫЙ КОНТРАКТ:

      Install-RdpAuditScheduledTask -Config <IDictionary> -ConfigPath <string> [-WhatIf]
          Строит и регистрирует запланированную задачу:
            - Action: pwsh -NoProfile -File "<rdp-audit.ps1>" run-once -config "<конфиг>"
            - Trigger: ежедневно в scheduling.install.at (ЧЧ:ММ)
            - Settings: StartWhenAvailable, лимит выполнения 30 минут
            - Principal: UserId из scheduling.install.user (пусто = текущий пользователь),
              RunLevel из scheduling.install.privileges
              (HighestAvailable -> Highest, LeastPrivilege -> Limited)
          Повторный вызов ОБНОВЛЯЕТ задачу (Register-ScheduledTask -Force):
          новое расписание из конфига применяется, дубликаты не создаются.
          -WhatIf — только показывает, что будет создано (без регистрации).
          Возвращает строку-подтверждение; при ошибке бросает исключение
          (вызывающий — диспетчер — превращает её в понятное сообщение и exit 1).

      Uninstall-RdpAuditScheduledTask -Config <IDictionary> [-WhatIf]
          Удаляет задачу с именем scheduling.install.taskName. Если задачи нет —
          сообщение «задача не найдена» и успешный возврат (идемпотентно,
          exit 0). -WhatIf — только показывает, что будет удалено.
          Возвращает строку-подтверждение; при ошибке бросает исключение.

    Требования к правам:
      - user не задан + privileges=LeastPrivilege — регистрация НЕ требует
        прав администратора (задача от текущего пользователя);
      - privileges=HighestAvailable или явный чужой user — может потребоваться
        администрирование (понятная ошибка -> exit 1).
#>

Set-StrictMode -Version Latest

#region Внутренние хелперы

function Get-RdpAuditScheduledTaskValue {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
        Локальная копия хелпера Config.ps1 — модуль не зависит от порядка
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

function Get-RdpAuditScheduledTaskName {
    <#
    .SYNOPSIS
        Имя задачи из конфига (scheduling.install.taskName, дефолт 'rdp-audit').
        Пустая строка в конфиге трактуется как дефолт.
    #>
    param([System.Collections.IDictionary]$Config)
    $scheduling = Get-RdpAuditScheduledTaskValue -Dict $Config -Name 'scheduling'
    $install = Get-RdpAuditScheduledTaskValue -Dict $scheduling -Name 'install'
    $name = Get-RdpAuditScheduledTaskValue -Dict $install -Name 'taskName'
    if ($null -ne $name -and -not [string]::IsNullOrWhiteSpace("$name")) {
        return ([string]$name).Trim()
    }
    return 'rdp-audit'
}

function ConvertTo-RdpAuditTaskRunLevel {
    <#
    .SYNOPSIS
        Привилегии из конфига -> RunLevel для New-ScheduledTaskPrincipal.
        Допустимы только 'HighestAvailable' и 'LeastPrivilege'; иное — исключение.
    #>
    param([AllowNull()]$Privileges)
    switch ("$Privileges") {
        'HighestAvailable' { return 'Highest' }
        'LeastPrivilege'   { return 'Limited' }
        default {
            $shown = if ($null -eq $Privileges -or "$Privileges" -eq '') { '(пусто)' } else { "$Privileges" }
            throw "Недопустимое значение scheduling.install.privileges: '$shown'. Допустимы: 'HighestAvailable', 'LeastPrivilege'."
        }
    }
}

function Resolve-RdpAuditTaskFullPath {
    <#
    .SYNOPSIS
        Нормализует путь до абсолютного (от текущего каталога процесса).
    #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'Внутренняя ошибка: пустой путь для запланированной задачи.' }
    try {
        return [System.IO.Path]::GetFullPath($Path)
    }
    catch {
        throw "Не удалось получить полный путь: $Path"
    }
}

#endregion

#region Публичные функции

function Install-RdpAuditScheduledTask {
    <#
    .SYNOPSIS
        Регистрирует запланированную задачу ежедневного запуска rdp-audit
        (run-once) по расписанию из конфига.

    .DESCRIPTION
        Задача: pwsh -NoProfile -File "<полный путь rdp-audit.ps1>" run-once
        -config "<полный путь конфига>", ежедневно в scheduling.install.at,
        StartWhenAvailable, лимит выполнения 30 минут. Пользователь — из
        scheduling.install.user (пусто/не задан = текущий), уровень привилегий —
        из scheduling.install.privileges (HighestAvailable|LeastPrivilege).

        Повторный вызов обновляет существующую задачу (Register-ScheduledTask
        -Force): новое расписание применяется, дубликаты не создаются.
        -WhatIf: только печатает план, ничего не регистрирует.

        При ошибке (нет прав на регистрацию, недопустимые привилегии и т.п.)
        бросает исключение с понятным сообщением.

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig).

    .PARAMETER ConfigPath
        Путь к файлу конфигурации, который попадёт в аргументы задачи
        (полный путь в аргументе обязателен — задача не знает текущего каталога).

    .OUTPUTS
        Строка-подтверждение (что зарегистрировано / что будет создано при -WhatIf).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    # --- Параметры из конфига ---
    $scheduling = Get-RdpAuditScheduledTaskValue -Dict $Config -Name 'scheduling'
    if ($null -eq $scheduling -or $scheduling -isnot [System.Collections.IDictionary]) {
        throw 'В конфигурации отсутствует секция scheduling.install (необходима для install).'
    }
    $install = Get-RdpAuditScheduledTaskValue -Dict $scheduling -Name 'install'
    if ($null -eq $install -or $install -isnot [System.Collections.IDictionary]) {
        throw 'В конфигурации отсутствует секция scheduling.install (необходима для install).'
    }

    $taskName = Get-RdpAuditScheduledTaskName -Config $Config
    $at = Get-RdpAuditScheduledTaskValue -Dict $install -Name 'at'
    if ($null -eq $at -or "$at" -notmatch '^([01]\d|2[0-3]):[0-5]\d$') {
        throw "Недопустимое время запуска scheduling.install.at: '$at' (ожидается ЧЧ:ММ)."
    }
    $description = Get-RdpAuditScheduledTaskValue -Dict $install -Name 'description'
    if ($null -eq $description) { $description = 'rdp-audit: ежедневный аудит RDP-подключений Windows' }
    $privileges = Get-RdpAuditScheduledTaskValue -Dict $install -Name 'privileges'
    $runLevel = ConvertTo-RdpAuditTaskRunLevel -Privileges $privileges
    $user = Get-RdpAuditScheduledTaskValue -Dict $install -Name 'user'
    if ($null -eq $user -or [string]::IsNullOrWhiteSpace("$user")) {
        # Пусто = текущий пользователь (в формате ДОМЕН\Имя; на WORKGROUP-машинах
        # доменом служит имя машины)
        $userId = "$env:USERDOMAIN\$env:USERNAME"
        $userLabel = 'текущий пользователь'
    }
    else {
        $userId = ([string]$user).Trim()
        $userLabel = $userId
    }

    # --- Полные пути (задача работает вне текущего каталога) ---
    $scriptFull = Resolve-RdpAuditTaskFullPath -Path (Join-Path $PSScriptRoot '..\rdp-audit.ps1')
    $configFull = Resolve-RdpAuditTaskFullPath -Path $ConfigPath

    # --- Action / Trigger / Settings / Principal ---
    $action = New-ScheduledTaskAction -Execute (Get-Command pwsh).Source `
        -Argument ('-NoProfile -File "{0}" run-once -config "{1}"' -f $scriptFull, $configFull)
    $trigger = New-ScheduledTaskTrigger -Daily -At $at
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    $principal = New-ScheduledTaskPrincipal -UserId $userId -RunLevel $runLevel -LogonType Interactive

    if ($PSCmdlet.ShouldProcess($taskName, 'зарегистрировать запланированную задачу')) {
        try {
            $regParams = @{
                TaskName  = $taskName
                Action    = $action
                Trigger   = $trigger
                Settings  = $settings
                Principal = $principal
                Force     = $true   # повторный install обновляет задачу, дублей нет
                ErrorAction = 'Stop'
            }
            if (-not [string]::IsNullOrWhiteSpace("$description")) {
                $regParams.Description = [string]$description
            }
            Register-ScheduledTask @regParams | Out-Null
        }
        catch {
            $inner = $_.Exception.Message
            $hint = if ($privileges -eq 'HighestAvailable' -or $userLabel -ne 'текущий пользователь') {
                ' Возможно, требуются права администратора (privileges=HighestAvailable или задан явный user).'
            }
            else { '' }
            throw "Не удалось зарегистрировать задачу '$taskName': $inner.$hint"
        }
        $confirm = "Задача '$taskName' зарегистрирована: ежедневно в $at, пользователь: $userLabel, привилегии: $privileges, команда: pwsh -File `"$scriptFull`" run-once -config `"$configFull`"."
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message $confirm
        return $confirm
    }

    # -WhatIf: только показать, что будет создано (без регистрации)
    $plan = "WhatIf: задача '$taskName' будет создана: ежедневно в $at, пользователь: $userLabel, привилегии: $privileges, команда: pwsh -File `"$scriptFull`" run-once -config `"$configFull`"."
    return $plan
}

function Uninstall-RdpAuditScheduledTask {
    <#
    .SYNOPSIS
        Удаляет запланированную задачу rdp-audit (scheduling.install.taskName).

    .DESCRIPTION
        Идемпотентно: если задачи нет — сообщение «задача не найдена» и
        успешный возврат. Существующая задача удаляется без запроса
        подтверждения (Unregister-ScheduledTask -Confirm:$false).
        -WhatIf: только показывает, что будет удалено.
        При ошибке бросает исключение.

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig).

    .OUTPUTS
        Строка-подтверждение (что удалено / не найдено / что будет удалено при -WhatIf).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config
    )

    $taskName = Get-RdpAuditScheduledTaskName -Config $Config
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue

    if ($null -eq $task) {
        $confirm = "Задача '$taskName' не найдена — удалять нечего."
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message $confirm
        return $confirm
    }

    if ($PSCmdlet.ShouldProcess($taskName, 'удалить запланированную задачу')) {
        try {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
        }
        catch {
            throw "Не удалось удалить задачу '$taskName': $($_.Exception.Message)"
        }
        $confirm = "Задача '$taskName' удалена."
        Write-RdpAuditLog -Config $Config -Level 'Info' -Message $confirm
        return $confirm
    }

    # -WhatIf: показать, что будет удалено (без удаления)
    $plan = "WhatIf: задача '$taskName' будет удалена."
    return $plan
}

#endregion