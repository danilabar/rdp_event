#requires -Version 7.0
<#
.SYNOPSIS
    Тесты SMTP-уведомлений (группа 5, src/Notify.ps1):
    5.1 безопасное хранение пароля (env/файл, пароль не попадает в лог/вывод);
    5.2 HTML-письмо (заголовок с датой и числом событий, таблица, сводка,
        экранирование, отсутствие письма без подозрительных событий);
    5.3 dry-run (в файл и в консоль, без сетевых вызовов);
    5.4 уведомления об ошибках (письмо critical, опция smtp.notifyOnError).
#>

# Раннер подключает Config, EventNormalizer, EventLogReader и фикстуры.
# Модуль уведомлений подключаем здесь (правка раннера не требуется).
. (Join-Path $PSScriptRoot '..\src\Notify.ps1')

#region Хелперы тестов

function New-TestNotifyEvent {
    <# Конструктор нормализованного события, аннотированного как после Policies
       (свойства Severity и HitPolicies добавляются вручную). #>
    param(
        [datetime]$Time = [datetime]'2026-12-15T10:00:00',
        [string]$Source = 'Security',
        [int]$EventId = 4625,
        [string]$Account = 'admin',
        [string]$Domain = 'SALOVSKY-AI',
        [string]$IpSource = '198.51.100.42',
        $Severity = $null,
        [string[]]$Policies = @(),
        [string]$Details = 'Тестовое событие'
    )
    $e = New-RdpAuditEvent -Time $Time -Source $Source -EventId $EventId `
        -Account $Account -Domain $Domain -IpSource $IpSource -LogonType 0 -Details $Details
    $e | Add-Member -MemberType NoteProperty -Name 'HitPolicies' -Value @($Policies) -Force
    $e | Add-Member -MemberType NoteProperty -Name 'Severity' -Value $Severity -Force
    return $e
}

function Get-TestNotifyTempDir {
    <# Уникальная временная папка под $env:TEMP\opencode\rdp-g5-test (создаётся).
       Тест обязан удалить папку в finally. #>
    $root = Join-Path $env:TEMP 'opencode\rdp-g5-test'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $dir = Join-Path $root ('g5-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

function New-TestNotifyConfig {
    <# Конфигурация на базе дефолтов; $SmtpOverrides: ключ секции smtp -> значение #>
    param([hashtable]$SmtpOverrides = @{})
    $cfg = Get-RdpAuditConfigDefaults
    foreach ($k in $SmtpOverrides.Keys) { $cfg['smtp'][$k] = $SmtpOverrides[$k] }
    return $cfg
}

function Invoke-TestNotifyConsoleDryRun {
    <# Вызов Send-RdpAuditMail -DryRun c захватом stdout (2>&1) и возвратом текста #>
    param($Config, [string]$Subject, [string]$Body)
    $captured = @(Send-RdpAuditMail -Config $Config -Subject $Subject -Body $Body -DryRun 2>&1 | ForEach-Object { "$_" })
    return ($captured -join "`n")
}

#endregion

#region 5.2 HTML-письмо: содержимое, сортировка, экранирование, отсутствие письма

function Test-RdpAuditNotifyMailContent {
    <#
    Проверка 5.2: письмо формируется с заголовком (дата/время прогона + число
    событий), таблицей событий (все колонки), сводкой по уровням и данными событий.
    #>
    $cfg = New-TestNotifyConfig
    $events = @(
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:01:00') -Account 'admin' -Domain 'SALOVSKY-AI' -IpSource '198.51.100.42' -Severity 'critical' -Policies @('blacklist')),
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:02:00') -Account 'ivanov' -Domain 'CORP' -IpSource '203.0.113.7' -Severity 'warn' -Policies @('unknownIp', 'gatewaySuspicious')),
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:03:00') -Source 'Gateway' -EventId 300 -Account 'corp\petrov' -Domain '' -IpSource '203.0.113.9' -Severity 'info' -Policies @())
    )
    $mail = New-RdpAuditMail -Config $cfg -Events $events -RunDate ([datetime]'2026-12-15T12:30:45')
    Assert-NotNull $mail -Message 'Письмо с подозрительными событиями не должно быть $null'

    # Заголовок: дата/время прогона и число событий
    Assert-Match $mail.Subject '3 подозрительных событий' -Message 'Тема содержит число событий'
    Assert-Match $mail.Subject 'уровень: критический' -Message 'Тема содержит верхний уровень тревоги'
    Assert-Match $mail.Body 'Дата и время прогона: 15\.12\.2026 12:30:45' -Message 'Заголовок содержит дату/время прогона'
    Assert-Match $mail.Body 'Обнаружено подозрительных событий: 3' -Message 'Заголовок содержит число событий'

    # Таблица: все колонки
    foreach ($col in @('Время', 'Источник', 'ID', 'Учётная запись', 'Домен', 'IP-источник', 'Уровень', 'Сработавшие политики')) {
        Assert-Match $mail.Body ">$col<" -Message "Колонка таблицы $col присутствует"
    }

    # Данные событий в таблице
    Assert-Match $mail.Body 'admin' -Message 'Учётная запись в таблице'
    Assert-Match $mail.Body 'SALOVSKY-AI' -Message 'Домен в таблице'
    Assert-Match $mail.Body '198\.51\.100\.42' -Message 'IP-источник в таблице'
    Assert-Match $mail.Body '4625' -Message 'ID события в таблице'
    Assert-Match $mail.Body 'blacklist' -Message 'Имя политики в таблице'
    Assert-Match $mail.Body 'unknownIp' -Message 'Имя политики в таблице (unknownIp)'

    # Сводка по уровням
    Assert-Match $mail.Body 'Критических: 1' -Message 'Сводка: критических'
    Assert-Match $mail.Body 'Предупреждений: 1' -Message 'Сводка: предупреждений'
    Assert-Match $mail.Body 'Информационных: 1' -Message 'Сводка: информационных'

    # Тело — валидная структура: html + таблица
    Assert-Match $mail.Body '<!DOCTYPE html>' -Message 'Тело — HTML-документ'
    Assert-Match $mail.Body '<table>' -Message 'Тело содержит таблицу'
    Assert-Match $mail.Body '</table>' -Message 'Таблица закрыта'
}

function Test-RdpAuditNotifyMailSorting {
    <#
    Проверка 5.2: сортировка по severity (critical -> warn -> info), затем по времени
    (по возрастанию внутри уровня).
    #>
    $cfg = New-TestNotifyConfig
    $events = @(
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:03:00') -Account 'c_warn_late' -Severity 'warn' -Policies @('unknownIp')),
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:01:00') -Account 'c_crit' -Severity 'critical' -Policies @('blacklist')),
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:02:00') -Account 'c_warn_early' -Severity 'warn' -Policies @('unknownIp')),
        (New-TestNotifyEvent -Time ([datetime]'2026-12-15T10:04:00') -Account 'c_info' -Severity 'info' -Policies @())
    )
    $mail = New-RdpAuditMail -Config $cfg -Events $events
    Assert-NotNull $mail
    $b = $mail.Body
    $iCrit = $b.IndexOf('c_crit')
    $iWarnEarly = $b.IndexOf('c_warn_early')
    $iWarnLate = $b.IndexOf('c_warn_late')
    $iInfo = $b.IndexOf('c_info')
    Assert-True ($iCrit -ge 0 -and $iWarnEarly -ge 0 -and $iWarnLate -ge 0 -and $iInfo -ge 0) -Message 'Все события попали в письмо'
    Assert-True ($iCrit -lt $iWarnEarly) -Message 'critical идёт раньше warn'
    Assert-True ($iWarnEarly -lt $iWarnLate) -Message 'warn сортируются по времени (раннее раньше)'
    Assert-True ($iWarnLate -lt $iInfo) -Message 'warn идёт раньше info'
}

function Test-RdpAuditNotifyMailEscaping {
    <#
    Проверка 5.2: HTML-экранирование строковых значений событий (<, >, &, ")
    — защита от HTML-инъекции.
    #>
    $cfg = New-TestNotifyConfig
    $events = @(
        (New-TestNotifyEvent -Account '<script>alert("x")</script>' -Domain 'a&b"c' -IpSource '198.51.100.42' -Severity 'critical' -Policies @('bruteForce'))
    )
    $mail = New-RdpAuditMail -Config $cfg -Events $events
    Assert-NotNull $mail
    Assert-Match $mail.Body '&lt;script&gt;alert\(&quot;x&quot;\)&lt;/script&gt;' -Message 'Данные экранированы (&lt;script&gt;...)'
    Assert-Match $mail.Body 'a&amp;b&quot;c' -Message 'Экранированы & и " '
    Assert-NotMatch $mail.Body '<script>' -Message 'Сырой тег <script> отсутствует'
    Assert-NotMatch $mail.Body 'b"c</td>' -Message 'Кавычка не ломает разметку'
}

function Test-RdpAuditNotifyMailNullWithoutSuspicious {
    <#
    Проверка 5.2: без подозрительных событий (все Severity=$null или пустой список)
    New-RdpAuditMail возвращает $null, и отправка не выполняется (guard-паттерн
    группы 6: if ($mail) { Send-RdpAuditMail ... }): файл dry-run не создаётся.
    #>
    $cfg = New-TestNotifyConfig
    $cleanEvents = @(
        (New-TestNotifyEvent -Severity $null -Policies @()),
        (New-TestNotifyEvent -Severity $null -Policies @())
    )
    $mail = New-RdpAuditMail -Config $cfg -Events $cleanEvents
    Assert-Null $mail -Message 'Без Severity письмо не формируется ($null)'

    # Пустой список событий
    $mail2 = New-RdpAuditMail -Config $cfg -Events @()
    Assert-Null $mail2 -Message 'Пустой список событий -> $null'

    # События вообще без аннотации Policies (нет свойства Severity)
    $raw = New-RdpAuditEvent -Time ([datetime]'2026-12-15T10:00:00') -Source 'Security' -EventId 4624 -Account 'devbox' -Domain 'SALOVSKY-AI' -IpSource '192.168.1.90' -LogonType 10
    $mail3 = New-RdpAuditMail -Config $cfg -Events @($raw)
    Assert-Null $mail3 -Message 'Событие без свойства Severity -> $null'

    # Guard-паттерн: if ($mail) — отправка не выполняется, файл не создаётся
    $dir = Get-TestNotifyTempDir
    try {
        $outFile = Join-Path $dir 'never-created.html'
        if ($mail) { Send-RdpAuditMail -Config $cfg -Subject $mail.Subject -Body $mail.Body -DryRun -MailOutFile $outFile }
        Assert-False (Test-Path -LiteralPath $outFile) -Message 'Без письма отправка не выполняется, файл не создаётся'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion

#region 5.3 Dry-run: в файл и в консоль, без сети

function Test-RdpAuditNotifyDryRunToFile {
    <#
    Проверка 5.3: dry-run сохраняет письмо в файл — путь из параметра -MailOutFile
    (перекрывает scheduling.mailOutFile), файл UTF-8 без BOM, содержимое = телу письма.
    #>
    $dir = Get-TestNotifyTempDir
    try {
        $cfgPath = Join-Path $dir 'cfg-path.html'
        $cfg = New-TestNotifyConfig
        $cfg['scheduling']['mailOutFile'] = $cfgPath
        $mail = New-RdpAuditMail -Config $cfg -Events @((New-TestNotifyEvent -Account 'администратор' -Severity 'critical' -Policies @('blacklist')))
        Assert-NotNull $mail

        # 1) Путь из конфига (scheduling.mailOutFile)
        Send-RdpAuditMail -Config $cfg -Subject $mail.Subject -Body $mail.Body -DryRun
        Assert-True (Test-Path -LiteralPath $cfgPath) -Message 'Файл dry-run по конфигу создан'
        $textCfg = [System.IO.File]::ReadAllText($cfgPath, [System.Text.UTF8Encoding]::new($false))
        Assert-Equal $mail.Body $textCfg -Message 'Содержимое файла (из конфига) = тело письма'
        Assert-Match $textCfg 'администратор' -Message 'Кириллица в файле читается корректно (UTF-8)'

        # 2) Путь из параметра -MailOutFile перекрывает конфиг
        $paramPath = Join-Path $dir 'param-path.html'
        Send-RdpAuditMail -Config $cfg -Subject $mail.Subject -Body $mail.Body -DryRun -MailOutFile $paramPath
        Assert-True (Test-Path -LiteralPath $paramPath) -Message 'Файл dry-run по параметру создан'
        Assert-False (Test-Path -LiteralPath (Join-Path $dir 'another.html')) -Message 'Лишних файлов нет'
        $textParam = [System.IO.File]::ReadAllText($paramPath, [System.Text.UTF8Encoding]::new($false))
        Assert-Equal $mail.Body $textParam -Message 'Содержимое файла (из параметра) = тело письма'

        # 3) Без BOM
        $bytes = [System.IO.File]::ReadAllBytes($paramPath)
        Assert-False ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) `
            -Message 'Файл записан в UTF-8 без BOM'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditNotifyDryRunToConsole {
    <#
    Проверка 5.3: dry-run выводит письмо в консоль (stdout, Write-Output),
    когда путь не задан ни параметром, ни конфигом.
    #>
    $cfg = New-TestNotifyConfig
    $cfg['scheduling']['mailOutFile'] = ''
    $mail = New-RdpAuditMail -Config $cfg -Events @((New-TestNotifyEvent -Account 'admin' -Severity 'warn' -Policies @('unknownIp')))
    Assert-NotNull $mail
    $consoleText = Invoke-TestNotifyConsoleDryRun -Config $cfg -Subject $mail.Subject -Body $mail.Body
    Assert-Equal $mail.Body $consoleText -Message 'В консоль выведено тело письма'
    Assert-Match $consoleText '<table>' -Message 'В консоль выведен HTML'
}

function Test-RdpAuditNotifyDryRunNoNetwork {
    <#
    Проверка 5.3: в dry-run нет сетевых вызовов.
    Поведенчески: dry-run с недостижимым SMTP (127.0.0.1:1) завершается успешно и
    мгновенно. Структурно: ни в одном блоке if ($DryRun) в src/Notify.ps1 нет
    создания SmtpClient и вызовов Send(.
    #>
    # --- Поведенческая проверка ---
    $cfg = New-TestNotifyConfig -SmtpOverrides @{ host = '127.0.0.1'; port = 1 }
    $mail = New-RdpAuditMail -Config $cfg -Events @((New-TestNotifyEvent -Severity 'critical' -Policies @('blacklist')))
    Assert-NotNull $mail
    Assert-NotThrows {
        $out = Invoke-TestNotifyConsoleDryRun -Config $cfg -Subject $mail.Subject -Body $mail.Body
        Assert-Match $out 'Обнаружено подозрительных событий: 1' 'dry-run с недостижимым SMTP выполняется без сети'
    } 'dry-run не должен обращаться к сети (не бросает исключение)'

    # --- Структурная проверка исходного кода ---
    $nsrc = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\Notify.ps1') -Raw -Encoding utf8
    Assert-Match $nsrc 'SmtpClient\]::new' 'Notify.ps1 использует SmtpClient для реальной отправки (проверка не пустая)'

    $searchFrom = 0
    $foundDryRun = 0
    while ($true) {
        $idx = $nsrc.IndexOf('if ($DryRun)', $searchFrom)
        if ($idx -lt 0) { break }
        $foundDryRun++
        $open = $nsrc.IndexOf('{', $idx)
        Assert-True ($open -gt $idx) -Message 'У блока if ($DryRun) есть открывающая скобка'
        $depth = 0
        $end = -1
        for ($i = $open; $i -lt $nsrc.Length; $i++) {
            if ($nsrc[$i] -eq '{') { $depth++ }
            elseif ($nsrc[$i] -eq '}') {
                $depth--
                if ($depth -eq 0) { $end = $i; break }
            }
        }
        Assert-True ($end -gt $open) -Message 'Блок if ($DryRun) корректно закрыт'
        $block = $nsrc.Substring($open + 1, $end - $open - 1)
        Assert-False ($block -match 'SmtpClient') -Message 'В ветке dry-run не создаётся SmtpClient'
        Assert-False ($block -match '\.Send\(') -Message 'В ветке dry-run нет вызовов отправки'
        Assert-False ($block -match 'NetworkCredential') -Message 'В ветке dry-run нет аутентификационных данных'
        $searchFrom = $end + 1
    }
    Assert-True ($foundDryRun -ge 2) -Message "Ожидалось 2+ блока if (`$DryRun), найдено: $foundDryRun"
}

#endregion

#region 5.1 Безопасность пароля

function Test-RdpAuditNotifyPasswordNotLeakedEnv {
    <#
    Проверка 5.1: пароль из переменной окружения не попадает ни в dry-run-файл,
    ни в stdout, ни в сообщения об ошибке (вместо него маркер «(пароль скрыт)»).
    #>
    $secret = 'SuperSecret!@#42'
    $old = $null
    if ($null -ne $env:RDP_AUDIT_SMTP_PASSWORD) { $old = $env:RDP_AUDIT_SMTP_PASSWORD }
    $env:RDP_AUDIT_SMTP_PASSWORD = $secret
    $dir = Get-TestNotifyTempDir
    try {
        $cfg = New-TestNotifyConfig -SmtpOverrides @{
            host          = '127.0.0.1'
            port          = 25
            from          = 'rdp-audit@example.com'
            to            = @('admin@example.com')
            user          = 'rdp-audit@example.com'
            passwordFrom  = @{ env = 'RDP_AUDIT_SMTP_PASSWORD' }
        }
        $mail = New-RdpAuditMail -Config $cfg -Events @((New-TestNotifyEvent -Severity 'critical' -Policies @('blacklist')))
        Assert-NotNull $mail

        # 1) dry-run в файл: пароля нет
        $file = Join-Path $dir 'mail.html'
        Send-RdpAuditMail -Config $cfg -Subject $mail.Subject -Body $mail.Body -DryRun -MailOutFile $file
        Assert-True (Test-Path -LiteralPath $file) -Message 'Dry-run-файл создан'
        $fileText = [System.IO.File]::ReadAllText($file, [System.Text.UTF8Encoding]::new($false))
        Assert-False ($fileText.Contains($secret)) -Message 'Пароль не должен попадать в dry-run-файл'

        # 2) dry-run в консоль: пароля нет
        $consoleText = Invoke-TestNotifyConsoleDryRun -Config $cfg -Subject $mail.Subject -Body $mail.Body
        Assert-False ($consoleText.Contains($secret)) -Message 'Пароль не должен попадать в консоль (stdout)'

        # 3) Имитация сбоя отправки (SMTP недоступен: 127.0.0.1:1):
        #    в сообщении об ошибке и полном тексте исключения пароля нет,
        #    вместо него маркер «(пароль скрыт)»
        $cfgBad = New-TestNotifyConfig -SmtpOverrides @{
            host          = '127.0.0.1'
            port          = 1
            from          = 'rdp-audit@example.com'
            to            = @('admin@example.com')
            user          = 'rdp-audit@example.com'
            passwordFrom  = @{ env = 'RDP_AUDIT_SMTP_PASSWORD' }
        }
        $ex = Assert-Throws { Send-RdpAuditMail -Config $cfgBad -Subject 'тест' -Body '<p>тест</p>' } `
            'Send-RdpAuditMail должен бросать исключение при недоступном SMTP'
        Assert-False ($ex.Message.Contains($secret)) -Message 'Пароль не должен попадать в сообщение об ошибке'
        Assert-False (($ex.ToString()).Contains($secret)) -Message 'Пароль не должен попадать в полный текст исключения'
        Assert-Match $ex.Message '\(пароль скрыт\)' -Message 'В сообщении об ошибке — маркер «(пароль скрыт)»'

        # 4) Публичные функции не возвращают пароль
        $r = Send-RdpAuditMail -Config $cfg -Subject 'x' -Body '<p>x</p>' -DryRun
        Assert-False (("$r").Contains($secret)) -Message 'Возвращаемое значение dry-run не содержит пароль'
    }
    finally {
        if ($null -eq $old) { Remove-Item Env:RDP_AUDIT_SMTP_PASSWORD -ErrorAction SilentlyContinue }
        else { $env:RDP_AUDIT_SMTP_PASSWORD = $old }
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditNotifyPasswordFromFile {
    <#
    Проверка 5.1: пароль из файла вне репозитория (перевод строки обрезается);
    недоступный источник даёт пустую строку.
    #>
    $dir = Get-TestNotifyTempDir
    try {
        $file = Join-Path $dir 'smtp-password.txt'
        [System.IO.File]::WriteAllText($file, "sekret-123`r`n", [System.Text.UTF8Encoding]::new($false))
        $cfg = New-TestNotifyConfig -SmtpOverrides @{ passwordFrom = @{ file = $file } }
        Assert-Equal 'sekret-123' (Get-RdpAuditSmtpPassword -Config $cfg) -Message 'Пароль из файла, перевод строки обрезан'

        # Файл не существует -> пустая строка
        $missing = Join-Path $dir 'no-such-file.txt'
        $cfgMissing = New-TestNotifyConfig -SmtpOverrides @{ passwordFrom = @{ file = $missing } }
        Assert-Equal '' (Get-RdpAuditSmtpPassword -Config $cfgMissing) -Message 'Отсутствующий файл -> пустая строка'

        # Источник не задан -> пустая строка
        $cfgNone = New-TestNotifyConfig
        Assert-Equal '' (Get-RdpAuditSmtpPassword -Config $cfgNone) -Message 'Без passwordFrom -> пустая строка'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditNotifyRecipients {
    <#
    Проверка (замечание ревьюера): smtp.to с 2+ адресами НЕ теряет получателей —
    Resolve-RdpAuditMailRecipients возвращает каждый адрес отдельным элементом,
    и сборка MailMessage (как в Send-RdpAuditMail) добавляет всех получателей;
    один получатель работает как раньше.
    #>
    # --- 3 получателя ---
    $cfg3 = New-TestNotifyConfig -SmtpOverrides @{ to = @('one@example.com', 'two@example.com', 'three@example.com') }
    $recs = @(Resolve-RdpAuditMailRecipients -Config $cfg3)
    Assert-Equal 3 $recs.Count -Message 'Все 3 получателя разрешены по отдельности'
    Assert-True ($recs -contains 'one@example.com') -Message 'Первый получатель присутствует (не потерян)'
    Assert-True ($recs -contains 'two@example.com') -Message 'Второй получатель присутствует'
    Assert-True ($recs -contains 'three@example.com') -Message 'Третий получатель присутствует'

    # Сборка MailMessage (тот же цикл, что в Send-RdpAuditMail): каждый адрес добавлен отдельно
    $mm = [System.Net.Mail.MailMessage]::new()
    try {
        foreach ($addr in $recs) { $mm.To.Add([System.Net.Mail.MailAddress]::new($addr)) }
        Assert-Equal 3 $mm.To.Count -Message 'В To добавлены все получатели (по одному)'
        Assert-Equal 'one@example.com' ([string]$mm.To[0].Address) -Message 'Первый адрес в To'
        Assert-Equal 'two@example.com' ([string]$mm.To[1].Address) -Message 'Второй адрес в To'
    }
    finally { $mm.Dispose() }

    # --- 1 получатель (регрессия: работало как раньше) ---
    $cfg1 = New-TestNotifyConfig -SmtpOverrides @{ to = @('solo@example.com') }
    $recs1 = @(Resolve-RdpAuditMailRecipients -Config $cfg1)
    Assert-Equal 1 $recs1.Count -Message 'Один получатель -> один адрес'
    Assert-Equal 'solo@example.com' $recs1[0] -Message 'Адрес единственного получателя'

    # --- Пусто/нет секции smtp -> пустой список ---
    $cfgEmpty = New-TestNotifyConfig -SmtpOverrides @{ to = @() }
    $recsEmpty = @(Resolve-RdpAuditMailRecipients -Config $cfgEmpty)
    Assert-Equal 0 $recsEmpty.Count -Message 'Пустой smtp.to -> пустой список'
}

#endregion

#region 5.4 Уведомления об ошибках работы инструмента

function Test-RdpAuditNotifyErrorMail {
    <#
    Проверка 5.4: Send-RdpAuditErrorMail формирует письмо уровня critical с
    пометкой «Ошибка» и текстом ошибки; dry-run — в консоль и в файл
    (scheduling.mailOutFile); текст ошибки HTML-экранируется.
    #>
    $errText = 'Журнал Microsoft-Windows-TerminalServices-Gateway/Operational недоступен: ошибка чтения'
    $cfg = New-TestNotifyConfig
    $consoleText = @(Send-RdpAuditErrorMail -Config $cfg -ErrorText $errText -DryRun 2>&1 | ForEach-Object { "$_" }) -join "`n"

    Assert-Match $consoleText 'Ошибка' -Message 'Письмо содержит пометку «Ошибка»'
    Assert-Match $consoleText 'critical' -Message 'Письмо уровня critical (пометка)'
    Assert-Match $consoleText 'критический' -Message 'Письмо уровня critical (русский ярлык)'
    Assert-Match $consoleText 'Журнал Microsoft-Windows-TerminalServices-Gateway/Operational недоступен' -Message 'Письмо содержит текст ошибки'

    # Текст ошибки HTML-экранируется (не ломает разметку)
    $cfgEsc = New-TestNotifyConfig
    $escText = @(Send-RdpAuditErrorMail -Config $cfgEsc -ErrorText '<b>ошибка</b> & "кавычки"' -DryRun 2>&1 | ForEach-Object { "$_" }) -join "`n"
    Assert-Match $escText '&lt;b&gt;ошибка&lt;/b&gt; &amp; &quot;кавычки&quot;' -Message 'Текст ошибки экранирован'
    Assert-NotMatch $escText '<b>ошибка</b>' -Message 'Сырой HTML в тексте ошибки отсутствует'

    # Dry-run в файл через scheduling.mailOutFile
    $dir = Get-TestNotifyTempDir
    try {
        $outFile = Join-Path $dir 'error-mail.html'
        $cfgFile = New-TestNotifyConfig
        $cfgFile['scheduling']['mailOutFile'] = $outFile
        Send-RdpAuditErrorMail -Config $cfgFile -ErrorText $errText -DryRun
        Assert-True (Test-Path -LiteralPath $outFile) -Message 'Dry-run письмо об ошибке записано в файл'
        $fileText = [System.IO.File]::ReadAllText($outFile, [System.Text.UTF8Encoding]::new($false))
        Assert-Match $fileText 'Ошибка' -Message 'Файл содержит пометку «Ошибка»'
        Assert-Match $fileText 'недоступен' -Message 'Файл содержит текст ошибки'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

function Test-RdpAuditNotifyConfigNotifyOnError {
    <#
    Проверка 5.4: опция smtp.notifyOnError — дефолт false, валидация boolean,
    config.example.json проходит валидацию.
    #>
    # Дефолт
    $cfg = Get-RdpAuditConfigDefaults
    Assert-Equal $false ([bool]$cfg['smtp']['notifyOnError']) -Message 'Дефолт smtp.notifyOnError = false'

    # Генерация письма возможна и при notifyOnError=false (решение о вызове — за вызывающим),
    # но сама опция должна валидироваться. Проверяем валидацию через Get-RdpAuditConfig.
    $dir = Get-TestNotifyTempDir
    try {
        $good = Join-Path $dir 'good.json'
        @'
{
    "state": { "path": "state.json" },
    "smtp": {
        "host": "smtp.example.com",
        "port": 587,
        "from": "rdp-audit@example.com",
        "to": ["admin@example.com"],
        "notifyOnError": true
    }
}
'@ | Set-Content -LiteralPath $good -Encoding utf8
        $cfgGood = Get-RdpAuditConfig -Path $good
        Assert-Equal $true ([bool]$cfgGood['smtp']['notifyOnError']) -Message 'notifyOnError: true принят конфигом'

        $bad = Join-Path $dir 'bad.json'
        @'
{
    "state": { "path": "state.json" },
    "smtp": {
        "host": "smtp.example.com",
        "port": 587,
        "from": "rdp-audit@example.com",
        "to": ["admin@example.com"],
        "notifyOnError": "yes"
    }
}
'@ | Set-Content -LiteralPath $bad -Encoding utf8
        $ex = Assert-Throws { Get-RdpAuditConfig -Path $bad } 'notifyOnError: не boolean -> ошибка валидации'
        Assert-Match $ex.Message 'smtp\.notifyOnError: должно быть boolean' -Message 'Сообщение валидации notifyOnError'

        # config.example.json проходит валидацию (print-config exit 0 — эталон)
        $example = Join-Path $PSScriptRoot '..\config.example.json'
        $cfgExample = Get-RdpAuditConfig -Path $example
        Assert-Equal $false ([bool]$cfgExample['smtp']['notifyOnError']) -Message 'config.example.json: notifyOnError = false и проходит валидацию'
    }
    finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}

#endregion