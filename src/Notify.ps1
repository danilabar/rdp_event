#requires -Version 7.0
<#
.SYNOPSIS
    SMTP-уведомления rdp-audit: формирование HTML-писем, отправка по SMTP, dry-run.

.DESCRIPTION
    Dot-source модуль (src/Notify.ps1). Никаких внешних зависимостей — SMTPServer
    не требуется, вся проверка выполняется в dry-run (без сетевых вызовов).

    ПУБЛИЧНЫЙ КОНТРАКТ (для группы 6 «команды run-once/dry-run/test-mail/loop»):

      New-RdpAuditMail -Config <IDictionary> -Events <object[]>
                       [-RunDate <DateTime>]
          -> $null | [pscustomobject]@{ Subject = <string>; Body = <string> }
          Формирует HTML-письмо со списком ПОДОЗРИТЕЛЬНЫХ событий (у которых
          Severity отличен от $null — аннотация после Policies.ps1).
          Возвращает $null, если подозрительных событий нет — в этом случае
          письмо не формируется, НЕ отправляется и не пишется в dry-run:
              $mail = New-RdpAuditMail -Config $cfg -Events $events
              if ($mail) { Send-RdpAuditMail -Config $cfg -Subject $mail.Subject -Body $mail.Body ... }
          Заголовок письма: дата/время прогона + число событий. Таблица:
          Время | Источник | ID | Учётная запись | Домен | IP-источник | Уровень |
          Сработавшие политики. Сводка по уровням (critical/warn/info).
          Сортировка: по severity (critical -> warn -> info), затем по времени.
          Все строковые значения событий HTML-экранируются (<, >, &, ")
          — защита от HTML-инъекции.

      Send-RdpAuditMail -Config <IDictionary> [-Subject <string>] [-Body <string>]
                        [-DryRun] [-MailOutFile <path>]
          Реальная отправка через System.Net.Mail.SmtpClient (host/port/tls/from/to;
          Credentials = NetworkCredential(user, пароль), если заданы и user, и пароль;
          IsBodyHtml = true, кодировка UTF-8). При сбое — бросает исключение с
          понятным русским сообщением (пароль в сообщении НЕ упоминается, вместо
          него маркер «(пароль скрыт)»); группа 6 превращает исключение в exit 1.
          При -DryRun — только запись HTML-тела письма БЕЗ сетевых вызовов
          (SmtpClient не создаётся): в файл -MailOutFile (или scheduling.mailOutFile
          из конфига), а если путь не задан — в stdout (Write-Output).
          Файл пишется в UTF-8 без BOM; родительская папка создаётся при необходимости.

      Send-RdpAuditErrorMail -Config <IDictionary> -ErrorText <string> [-DryRun]
          Письмо уровня critical о сбое работы инструмента (недоступность журнала,
          сбой отправки основного уведомления). Заголовок с пометкой «Ошибка»,
          тело содержит текст ошибки (HTML-экранированный). Логика dry-run/отправки —
          как у Send-RdpAuditMail (в dry-run путь — из scheduling.mailOutFile или stdout).
          Вызывать ТОЛЬКО при smtp.notifyOnError = true — решение принимает вызывающий.

    ВНУТРЕННИЕ функции (не для вызова наружу, пароль наружу не возвращается
    публичными функциями):
      Get-RdpAuditSmtpPassword -Config <IDictionary> -> <string>
          Пароль из passwordFrom.env (переменная окружения) или passwordFrom.file
          (файл вне репозитория; завершающий перевод строки обрезается).
          Пустая строка, если источник не задан/пуст/недоступен.
      Resolve-RdpAuditMailRecipients -Config <IDictionary> -> <string[]>
          Массив строк адресов получателей из smtp.to (каждый адрес отдельным
          элементом; значение to приходит единым объектом-массивом и разворачивается
          через @()). Пустой массив, если списка нет.

    БЕЗОПАСНОСТЬ ПАРОЛЯ: пароль НИКОГДА не попадает в вывод, логи, исключения,
    dry-run-файлы и консоль. В сообщениях об ошибке SMTP вместо пароля — маркер
    «(пароль скрыт)». Значение пароля считывается только внутри
    Get-RdpAuditSmtpPassword и передаётся напрямую в NetworkCredential.
#>

# Коррекция кодировки вывода (как в rdp-audit.ps1): кириллица в консоли и файлах
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Set-StrictMode -Version Latest

#region Внутренние хелперы

function Get-RdpAuditSmtpValue {
    <#
    .SYNOPSIS
        Достаёт значение из словаря по имени ключа (без учёта регистра).
        Локальная копия хелпера Config.ps1 — чтобы модуль не зависел от порядка dot-source.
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

function Get-RdpAuditNotifySeverityRank {
    <#
    .SYNOPSIS
        Числовой ранг уровня severity для сортировки: critical=3, warn=2, info=1, прочее=0.
    #>
    param([AllowNull()]$Severity)
    switch ("$Severity") {
        'critical' { return 3 }
        'warn'     { return 2 }
        'info'     { return 1 }
        default    { return 0 }
    }
}

function ConvertTo-RdpAuditSeverityLabel {
    <#
    .SYNOPSIS
        Человекочитаемое название уровня severity для письма (русский язык).
    #>
    param([AllowNull()]$Severity)
    switch ("$Severity") {
        'critical' { return 'критический' }
        'warn'     { return 'предупреждение' }
        'info'     { return 'информационный' }
        default    { return "$Severity" }
    }
}

function ConvertTo-RdpAuditHtmlText {
    <#
    .SYNOPSIS
        HTML-экранирование строки: & < > " -> &amp; &lt; &gt; &quot;.
        Не даёт данным событий (и тексту ошибок) сломать разметку письма
        (защита от HTML-инъекции). Порядок замен: & первым.
    #>
    param([AllowNull()]$Value)
    $s = "$Value"
    if ($null -eq $s) { return '' }
    return $s.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}

function ConvertTo-RdpAuditMailTime {
    <#
    .SYNOPSIS
        Формат времени для письма: ДД.ММ.ГГГГ ЧЧ:ММ:СС (не зависит от культуры).
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    $d = $Value
    if ($d -isnot [datetime]) {
        $parsed = [datetime]::MinValue
        if (-not [datetime]::TryParse("$d", [ref]$parsed)) { return "$d" }
        $d = $parsed
    }
    return ([datetime]$d).ToString('dd.MM.yyyy HH:mm:ss')
}

function Resolve-RdpAuditMailOutFile {
    <#
    .SYNOPSIS
        Путь для dry-run: параметр -MailOutFile, иначе scheduling.mailOutFile из
        конфига, иначе '' (вывод в консоль).
    #>
    param(
        [System.Collections.IDictionary]$Config,
        [string]$MailOutFile = ''
    )
    if (-not [string]::IsNullOrWhiteSpace($MailOutFile)) { return $MailOutFile }
    $scheduling = Get-RdpAuditSmtpValue -Dict $Config -Name 'scheduling'
    if ($null -ne $scheduling) {
        $mof = Get-RdpAuditSmtpValue -Dict $scheduling -Name 'mailOutFile'
        if ($null -ne $mof -and -not [string]::IsNullOrWhiteSpace("$mof")) { return "$mof" }
    }
    return ''
}

function Resolve-RdpAuditMailRecipients {
    <#
    .SYNOPSIS
        Возвращает массив строк адресов получателей из smtp.to конфига.

    .DESCRIPTION
        Надёжно разворачивает список получателей: smtp.to приходит из
        Get-RdpAuditSmtpValue как единый объект (массив адресов), поэтому
        каждый адрес перечисляется через @() ПО ОТДЕЛЬНОСТИ — иначе первый
        получатель теряется при склейке строк в MailAddress. Скаляр (один
        адрес) обрабатывается как список из одного элемента.
        Пустой массив, если секции smtp / списка to нет.
    #>
    param([System.Collections.IDictionary]$Config)
    $smtp = Get-RdpAuditSmtpValue -Dict $Config -Name 'smtp'
    if ($null -eq $smtp -or $smtp -isnot [System.Collections.IDictionary]) { return @() }
    $toRaw = Get-RdpAuditSmtpValue -Dict $smtp -Name 'to'
    if ($null -eq $toRaw) { return @() }
    $result = [System.Collections.Generic.List[string]]::new()
    foreach ($addr in @($toRaw)) {
        if ($null -ne $addr) { $result.Add("$addr") }
    }
    return @($result)
}

function Write-RdpAuditDryRunMail {
    <#
    .SYNOPSIS
        Запись dry-run-письма: в файл (UTF-8 без BOM, родительская папка
        создаётся) или, если путь не задан, в stdout (Write-Output).
        Никаких сетевых вызовов — SmtpClient здесь не создаётся.
    #>
    param(
        [System.Collections.IDictionary]$Config,
        [string]$Body = '',
        [string]$MailOutFile = ''
    )
    $path = Resolve-RdpAuditMailOutFile -Config $Config -MailOutFile $MailOutFile
    if ([string]::IsNullOrWhiteSpace($path)) {
        Write-Output $Body
        return
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    try {
        $dir = Split-Path -Parent $path
        if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        [System.IO.File]::WriteAllText($path, $Body, $utf8NoBom)
    }
    catch {
        throw "Не удалось записать dry-run-письмо в файл '$path': $($_.Exception.Message)"
    }
}

#endregion

#region Публичные функции

function New-RdpAuditMail {
    <#
    .SYNOPSIS
        Формирует HTML-письмо со списком подозрительных событий.
        $null, если подозрительных событий нет (письмо не формируется).

    .DESCRIPTION
        Контракт см. в шапке файла. События: нормализованная модель D2 после
        Policies.ps1 (свойства HitPolicies и Severity). События с Severity = $null
        в письмо не попадают; если таких нет вовсе — возвращается $null.

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig).

    .PARAMETER Events
        Массив нормализованных и аннотированных политиками событий.

    .PARAMETER RunDate
        Дата/время прогона для заголовка письма (по умолчанию — текущее время).

    .OUTPUTS
        $null | [pscustomobject]@{ Subject; Body }.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [AllowNull()]
        [object[]]$Events = $null,
        [datetime]$RunDate = (Get-Date)
    )

    $suspicious = @($Events | Where-Object {
        $null -ne $_ -and
        $null -ne $_.PSObject.Properties['Severity'] -and
        $null -ne $_.Severity
    })
    if ($suspicious.Count -eq 0) { return $null }

    # Сортировка: по severity (critical -> warn -> info), затем по времени (по возрастанию)
    $sorted = @($suspicious | Sort-Object -Property `
        @{ Expression = { Get-RdpAuditNotifySeverityRank -Severity $_.Severity }; Descending = $true },
        @{ Expression = { $_.Time }; Descending = $false })

    $runDateText = ConvertTo-RdpAuditMailTime -Value $RunDate
    $count = $sorted.Count

    # --- Сводка по уровням ---
    $critCount = @($sorted | Where-Object { "$($_.Severity)" -ieq 'critical' }).Count
    $warnCount = @($sorted | Where-Object { "$($_.Severity)" -ieq 'warn' }).Count
    $infoCount = @($sorted | Where-Object { "$($_.Severity)" -ieq 'info' }).Count

    # --- Таблица событий ---
    $rows = [System.Text.StringBuilder]::new()
    foreach ($e in $sorted) {
        $time = ConvertTo-RdpAuditMailTime -Value $e.Time
        $source = ConvertTo-RdpAuditHtmlText -Value $e.Source
        $eventId = ConvertTo-RdpAuditHtmlText -Value $e.EventId
        $account = ConvertTo-RdpAuditHtmlText -Value $e.Account
        $domain = ConvertTo-RdpAuditHtmlText -Value $e.Domain
        $ip = ConvertTo-RdpAuditHtmlText -Value $e.IpSource
        $sev = ConvertTo-RdpAuditHtmlText -Value (ConvertTo-RdpAuditSeverityLabel -Severity $e.Severity)
        $policies = ''
        if ($null -ne $e.PSObject.Properties['HitPolicies']) { $policies = @($e.HitPolicies) -join ', ' }
        $policies = ConvertTo-RdpAuditHtmlText -Value $policies
        [void]$rows.AppendLine("<tr><td>$time</td><td>$source</td><td>$eventId</td><td>$account</td><td>$domain</td><td>$ip</td><td>$sev</td><td>$policies</td></tr>")
    }

    $topRank = 0
    foreach ($e in $sorted) {
        $r = Get-RdpAuditNotifySeverityRank -Severity $e.Severity
        if ($r -gt $topRank) { $topRank = $r }
    }
    $topLabel = switch ($topRank) {
        3 { 'критический' }
        2 { 'предупреждение' }
        1 { 'информационный' }
        default { 'неизвестный' }
    }

    $subject = "rdp-audit: $count подозрительных событий (уровень: $topLabel)"

    $escRunDate = ConvertTo-RdpAuditHtmlText -Value $runDateText
    $body = @"
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>rdp-audit: уведомление о подозрительных подключениях</title>
<style>
body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 14px; }
h1 { font-size: 18px; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #999999; padding: 4px 8px; text-align: left; }
th { background-color: #f0f0f0; }
</style>
</head>
<body>
<h1>rdp-audit: уведомление о подозрительных подключениях</h1>
<p>Дата и время прогона: $escRunDate</p>
<p>Обнаружено подозрительных событий: $count</p>
<h2>Сводка по уровням</h2>
<ul>
<li>Критических: $critCount</li>
<li>Предупреждений: $warnCount</li>
<li>Информационных: $infoCount</li>
</ul>
<h2>События</h2>
<table>
<tr><th>Время</th><th>Источник</th><th>ID</th><th>Учётная запись</th><th>Домен</th><th>IP-источник</th><th>Уровень</th><th>Сработавшие политики</th></tr>
$rows</table>
</body>
</html>
"@

    return [pscustomobject]@{
        Subject = $subject
        Body    = $body
    }
}

function Send-RdpAuditMail {
    <#
    .SYNOPSIS
        Отправляет письмо по SMTP или, при -DryRun, пишет его в файл/консоль.

    .DESCRIPTION
        Реальная отправка: System.Net.Mail.SmtpClient (host/port,
        EnableSsl = smtp.tls, Credentials = NetworkCredential(user, пароль),
        если заданы и user, и пароль). Сообщение: From, To[], Subject,
        IsBodyHtml = true, кодировка UTF-8. При сбое бросает исключение с
        понятным русским сообщением; пароль в сообщении заменён маркером
        «(пароль скрыт)».

        -DryRun: сетевых вызовов нет, SmtpClient не создаётся. HTML-тело пишется
        в файл -MailOutFile (или scheduling.mailOutFile из конфига) в UTF-8 без BOM;
        если путь не задан — в stdout (Write-Output).

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig), секция smtp.

    .PARAMETER Subject
        Тема письма.

    .PARAMETER Body
        HTML-тело письма (результат New-RdpAuditMail).

    .PARAMETER DryRun
        Не отправлять по SMTP: записать письмо в файл/консоль.

    .PARAMETER MailOutFile
        Путь файла для dry-run (перекрывает scheduling.mailOutFile из конфига).

    .OUTPUTS
        При -DryRun без пути — HTML-тело в stdout.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [string]$Subject = '',
        [string]$Body = '',
        [switch]$DryRun,
        [string]$MailOutFile = ''
    )

    if ($DryRun) {
        Write-RdpAuditDryRunMail -Config $Config -Body $Body -MailOutFile $MailOutFile
        return
    }

    # --- Реальная отправка: System.Net.Mail.SmtpClient ---
    $smtp = Get-RdpAuditSmtpValue -Dict $Config -Name 'smtp'
    if ($null -eq $smtp -or $smtp -isnot [System.Collections.IDictionary]) {
        throw 'Не удалось отправить SMTP-уведомление: в конфигурации нет секции smtp.'
    }
    $hostVal = [string](Get-RdpAuditSmtpValue -Dict $smtp -Name 'host')
    $portVal = 0
    $port = Get-RdpAuditSmtpValue -Dict $smtp -Name 'port'
    if ($null -ne $port) { [void][int]::TryParse("$port", [ref]$portVal) }
    $tls = $true
    $t = Get-RdpAuditSmtpValue -Dict $smtp -Name 'tls'
    if ($null -ne $t -and $t -is [bool]) { $tls = [bool]$t }
    $fromVal = [string](Get-RdpAuditSmtpValue -Dict $smtp -Name 'from')
    $toList = @(Resolve-RdpAuditMailRecipients -Config $Config)
    $userVal = [string](Get-RdpAuditSmtpValue -Dict $smtp -Name 'user')
    $password = Get-RdpAuditSmtpPassword -Config $Config
    $hasAuth = (-not [string]::IsNullOrWhiteSpace($userVal) -and -not [string]::IsNullOrEmpty($password))

    $client = $null
    $msg = $null
    try {
        $client = [System.Net.Mail.SmtpClient]::new($hostVal, $portVal)
        $client.EnableSsl = $tls
        $client.Timeout = 15000
        if ($hasAuth) {
            $client.UseDefaultCredentials = $false
            $client.Credentials = [System.Net.NetworkCredential]::new($userVal, $password)
        }
        $msg = [System.Net.Mail.MailMessage]::new()
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $msg.From = [System.Net.Mail.MailAddress]::new($fromVal)
        foreach ($addr in $toList) { $msg.To.Add([System.Net.Mail.MailAddress]::new("$addr")) }
        $msg.Subject = $Subject
        $msg.SubjectEncoding = $utf8
        $msg.Body = $Body
        $msg.BodyEncoding = $utf8
        $msg.IsBodyHtml = $true
        $client.Send($msg)
    }
    catch {
        $authMark = ''
        if ($hasAuth) { $authMark = " (пользователь '$userVal', пароль: (пароль скрыт))" }
        $inner = $_.Exception.Message
        throw "Не удалось отправить SMTP-уведомление на сервер '${hostVal}:${portVal}'${authMark}: $inner"
    }
    finally {
        if ($null -ne $msg) { $msg.Dispose() }
        if ($null -ne $client) { $client.Dispose() }
    }
}

function Send-RdpAuditErrorMail {
    <#
    .SYNOPSIS
        Письмо уровня critical о сбое работы инструмента (недоступность журнала,
        сбой отправки основного уведомления).

    .DESCRIPTION
        Заголовок с пометкой «Ошибка», тело содержит текст ошибки
        (HTML-экранированный). Реальная отправка — как в Send-RdpAuditMail;
        при -DryRun — запись в scheduling.mailOutFile из конфига или stdout
        (без сетевых вызовов).

        Включается опцией конфига smtp.notifyOnError (bool, дефолт false):
        решение о вызове принимает вызывающий код (группа 6) — при недоступном
        журнале и при сбое отправки основного уведомления.

    .PARAMETER Config
        Словарь конфигурации (Get-RdpAuditConfig), секция smtp.

    .PARAMETER ErrorText
        Текст ошибки (помещается в тело письма; может содержать любые символы).

    .PARAMETER DryRun
        Не отправлять по SMTP: записать письмо в файл/консоль.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)]
        [string]$ErrorText,
        [switch]$DryRun
    )

    $runDateText = ConvertTo-RdpAuditMailTime -Value (Get-Date)
    $escError = ConvertTo-RdpAuditHtmlText -Value $ErrorText
    $escRunDate = ConvertTo-RdpAuditHtmlText -Value $runDateText

    $subject = 'rdp-audit: ошибка работы инструмента (critical)'
    $body = @"
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>rdp-audit: ошибка работы инструмента</title>
</head>
<body>
<h1>rdp-audit: ошибка работы инструмента</h1>
<p>Уровень: критический (critical)</p>
<p>Дата и время: $escRunDate</p>
<h2>Текст ошибки</h2>
<pre>$escError</pre>
</body>
</html>
"@

    if ($DryRun) {
        Write-RdpAuditDryRunMail -Config $Config -Body $body
        return
    }

    Send-RdpAuditMail -Config $Config -Subject $subject -Body $body
}

function Get-RdpAuditSmtpPassword {
    <#
    .SYNOPSIS
        ВНУТРЕННЯЯ функция: возвращает пароль SMTP из источника конфигурации.
        Не предназначена для вызова наружу — публичные функции rdp-audit пароль
        не возвращают.

    .DESCRIPTION
        Источник — smtp.passwordFrom (ровно один ключ):
          { env: 'ИМЯ' }  — переменная окружения процесса;
          { file: 'путь' } — файл вне репозитория, читается как UTF-8,
                             завершающий перевод строки/пробельные символы
                             обрезаются (Trim).
        Возвращает пустую строку, если источник не задан, пуст или недоступен.
        Значение пароля НИКОГДА не выводится и не включается в исключения.
    #>
    param([System.Collections.IDictionary]$Config)
    $smtp = Get-RdpAuditSmtpValue -Dict $Config -Name 'smtp'
    if ($null -eq $smtp -or $smtp -isnot [System.Collections.IDictionary]) { return '' }
    $pf = Get-RdpAuditSmtpValue -Dict $smtp -Name 'passwordFrom'
    if ($null -eq $pf -or $pf -isnot [System.Collections.IDictionary]) { return '' }

    $envKey = $null
    $fileKey = $null
    foreach ($k in $pf.Keys) {
        if ($null -ne $k -and ([string]$k) -ieq 'env') { $envKey = $k }
        if ($null -ne $k -and ([string]$k) -ieq 'file') { $fileKey = $k }
    }

    if ($null -ne $envKey) {
        $varName = [string]$pf[$envKey]
        if ([string]::IsNullOrWhiteSpace($varName)) { return '' }
        $val = [Environment]::GetEnvironmentVariable($varName)
        if ($null -eq $val) { return '' }
        return $val
    }

    if ($null -ne $fileKey) {
        $path = [string]$pf[$fileKey]
        if ([string]::IsNullOrWhiteSpace($path)) { return '' }
        try {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return '' }
            $text = Get-Content -LiteralPath $path -Raw -Encoding utf8
            if ($null -eq $text) { return '' }
            return "$text".Trim()
        }
        catch {
            return ''
        }
    }

    return ''
}

#endregion