#requires -Version 7.0
<#
.SYNOPSIS
    Самодостаточный тестовый раннер rdp-audit (без Pester, без сети, без админа).

.DESCRIPTION
    Запуск: pwsh -File test/run-tests.ps1 [-Filter <маска имени теста>]

    Раннер:
      1) подключает модули src/ (Config, EventNormalizer, EventLogReader);
      2) подключает фикстуры test/RdpAuditFixtures.ps1;
      3) подключает все файлы test/*.tests.ps1 (их добавляет каждая группа разработки);
      4) находит все функции с именем Test-RdpAudit* и выполняет каждую;
      5) печатает результат каждого теста, в конце — сводку;
      6) завершается кодом 1, если хоть один тест упал, иначе 0.

    Функции-ассерты (бросают исключение при провале):
      Assert-True, Assert-False, Assert-Equal, Assert-NotEqual,
      Assert-Match, Assert-NotMatch, Assert-NotNull, Assert-Null,
      Assert-Throws, Assert-NotThrows.

    Новые тесты добавляются новым файлом test/<Area>.tests.ps1 с функциями
    Test-RdpAudit* — правка раннера не требуется.
#>

param(
    # Маска имени тестовой функции, например '-Filter "*Gateway*"'
    [string]$Filter = '*'
)

# Коррекция кодировки вывода (кириллица в консоли/JSON)
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

#region Счётчики

$script:RdpAuditTestsPassed = 0
$script:RdpAuditTestsFailed = 0
$script:RdpAuditFailures = [System.Collections.Generic.List[string]]::new()

#endregion

#region Функции-ассерты

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message = 'Условие Assert-True не выполнено'
    )
    if (-not $Condition) { throw "Assert-True: $Message" }
}

function Assert-False {
    param(
        [bool]$Condition,
        [string]$Message = 'Условие Assert-False выполнено'
    )
    if ($Condition) { throw "Assert-False: $Message" }
}

function Assert-Equal {
    param(
        $Expected,
        $Actual,
        [string]$Message = ''
    )
    $ok = $false
    try {
        $ok = ($Expected -eq $Actual)
    }
    catch {
        if ($null -eq $Expected -and $null -eq $Actual) { $ok = $true }
    }
    if (-not $ok) {
        $prefix = if ($Message) { "$Message; " } else { '' }
        $expStr = (($Expected | Out-String).Trim())
        $actStr = (($Actual | Out-String).Trim())
        throw "Assert-Equal: ${prefix}ожидалось [$expStr], получено [$actStr]"
    }
}

function Assert-NotEqual {
    param(
        $Expected,
        $Actual,
        [string]$Message = ''
    )
    if ($Expected -eq $Actual) {
        $prefix = if ($Message) { "$Message; " } else { '' }
        $actStr = (($Actual | Out-String).Trim())
        throw "Assert-NotEqual: ${prefix}значения не должны совпадать: [$actStr]"
    }
}

function Assert-Match {
    param(
        [string]$Actual,
        [string]$Pattern,
        [string]$Message = ''
    )
    if ($Actual -notmatch $Pattern) {
        $prefix = if ($Message) { "$Message; " } else { '' }
        throw "Assert-Match: ${prefix}значение '$Actual' не соответствует шаблону '$Pattern'"
    }
}

function Assert-NotMatch {
    param(
        [string]$Actual,
        [string]$Pattern,
        [string]$Message = ''
    )
    if ($Actual -match $Pattern) {
        $prefix = if ($Message) { "$Message; " } else { '' }
        throw "Assert-NotMatch: ${prefix}значение '$Actual' не должно соответствовать шаблону '$Pattern'"
    }
}

function Assert-NotNull {
    param(
        $Value,
        [string]$Message = 'Значение не должно быть $null'
    )
    if ($null -eq $Value) { throw "Assert-NotNull: $Message" }
}

function Assert-Null {
    param(
        $Value,
        [string]$Message = 'Значение должно быть $null'
    )
    if ($null -ne $Value) { throw "Assert-Null: $Message (получено: $Value)" }
}

function Assert-Throws {
    <#
    .SYNOPSIS
        Проверяет, что скриптблок бросает исключение. Возвращает само исключение.
    #>
    param(
        [scriptblock]$ScriptBlock,
        [string]$Message = 'Ожидалось исключение, но его не было'
    )
    try {
        & $ScriptBlock -ErrorAction Stop | Out-Null
        throw "Assert-Throws: $Message"
    }
    catch {
        if ($_.Exception.Message -like 'Assert-Throws:*') { throw }
        return $_.Exception
    }
}

function Assert-NotThrows {
    <#
    .SYNOPSIS
        Проверяет, что скриптблок НЕ бросает исключение.
    #>
    param(
        [scriptblock]$ScriptBlock,
        [string]$Message = 'Не ожидалось исключение'
    )
    try {
        & $ScriptBlock -ErrorAction Stop | Out-Null
    }
    catch {
        throw "Assert-NotThrows: $Message (поймано: $($_.Exception.Message))"
    }
}

#endregion

#region Подключение модулей и тестов

$srcRoot = Join-Path $PSScriptRoot '..\src'
. (Join-Path $srcRoot 'Config.ps1')
. (Join-Path $srcRoot 'EventNormalizer.ps1')
. (Join-Path $srcRoot 'EventLogReader.ps1')
. (Join-Path $PSScriptRoot 'RdpAuditFixtures.ps1')

$testFiles = @(Get-ChildItem -Path $PSScriptRoot -Filter '*.tests.ps1' -File | Sort-Object Name)
foreach ($file in $testFiles) {
    . $file.FullName
}

#endregion

#region Запуск тестов

# Тестовые функции собираем ТОЛЬКО из файлов *.tests.ps1 (через парсер AST),
# чтобы не подхватывать внутренние функции src/*.ps1 с префиксом Test-
$testNames = [System.Collections.Generic.List[string]]::new()
foreach ($file in $testFiles) {
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    $funcNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    foreach ($fn in $funcNodes) {
        if ($fn.Name -like 'Test-RdpAudit*') { $testNames.Add($fn.Name) }
    }
}

$testsToRun = @($testNames | Where-Object { $_ -like $Filter } | Sort-Object)

if ($testsToRun.Count -eq 0) {
    [Console]::Error.WriteLine("Нет тестовых функций, подходящих под фильтр '$Filter' (найдено всего: $($testNames.Count)).")
    exit 1
}

foreach ($testName in $testsToRun) {
    try {
        & $testName
        $script:RdpAuditTestsPassed++
        Write-Output "PASS  $testName"
    }
    catch {
        $script:RdpAuditTestsFailed++
        $script:RdpAuditFailures.Add("${testName}: $($_.Exception.Message)")
        Write-Output "FAIL  ${testName}: $($_.Exception.Message)"
    }
}

#endregion

#region Сводка

$total = $script:RdpAuditTestsPassed + $script:RdpAuditTestsFailed
Write-Output ''
Write-Output ('Сводка: {0} пройдено, {1} упало, всего {2}' -f $script:RdpAuditTestsPassed, $script:RdpAuditTestsFailed, $total)
if ($script:RdpAuditTestsFailed -gt 0) {
    Write-Output 'Упавшие тесты:'
    foreach ($f in $script:RdpAuditFailures) { Write-Output "  - $f" }
    exit 1
}
exit 0

#endregion