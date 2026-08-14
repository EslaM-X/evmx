<#
.SYNOPSIS
    يبني الأدلة القابلة للتحقق المستقل لأي commit: بصمة مصدر قبل البناء
    وبعده، بناء نظيف في دليل جديد، وهاش لكل ثنائي اختبار.

.DESCRIPTION
    مراجعة Commit 2 لاحظت الفرق الصحيح: «الشجرة نظيفة بعد التشغيل» لا يثبت
    وحده أن كل artifact بُني من المصدر الحالي. هذه الأداة تسدّ الفجوة بثلاث
    حقائق مترابطة:

      1. بصمة شجرة المصدر (sha256 على كل ملف متتبَّع، مرتبة) **قبل** البناء.
      2. دليل بناء يُنشأ الآن ولم يكن موجودًا — يُتحقق من ذلك ويُسجَّل.
      3. البصمة نفسها **بعد** البناء، مع هاش كل ثنائي اختبار أُنتج.

    تطابق البصمتين يعني أن ما بُني هو ما هو مسجَّل، وهاش الثنائيات يجعل
    الادعاء قابلًا لإعادة الإنتاج بدل أن يكون شهادة على النية.

    الأداة لا تلمس المستودع: كل مخرجاتها في -OutDir.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutDir,
    [string]$RepoRoot,
    # دليل البناء. يُترك فارغًا ليُشتق من %TEMP%، ويُمرَّر صراحةً على الأجهزة
    # التي تحجب سياسة Application Control التنفيذ من مسارات بعينها — قيد
    # مسجَّل في PROJECT_MAP تحت «قيد بيئة».
    [string]$TargetDir,
    # يمسح دليل البناء كاملًا. لا يعمل على أجهزة تحجب فيها سياسة Application
    # Control تنفيذ سكربتات البناء الجديدة — الوضع الافتراضي أدناه يتجنّب ذلك
    # ويحتفظ بما يمكن إثباته فعلًا.
    [switch]$FreshTargetDir
)

$ErrorActionPreference = 'Stop'

# ‏$PSScriptRoot لا يُعوَّل عليه داخل كتلة param في PS 5.1 عند التشغيل بـ-File،
# فيُشتق المسار من المسار الفعلي للسكربت بعد بدء التنفيذ.
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $scriptDir }
. (Join-Path $scriptDir 'lib\canon-json.ps1')

function Invoke-Native {
    <#
        PowerShell 5.1 يلفّ كل سطر stderr من أمر native في ErrorRecord، ومع
        ErrorActionPreference = 'Stop' يصير أول سطر «Compiling …» عطلًا
        قاتلًا. الحل تخفيض التفضيل حول النداء وحده، وقراءة رمز الخروج يدويًا.
    #>
    # ‏$Args اسم متغير تلقائي في PowerShell؛ استعماله كمعامل يبتلع الوسائط
    # بصمت وينفّذ الأمر بلا شيء. الاسم هنا $Arguments لهذا السبب وحده.
    param([string]$File, [string[]]$Arguments, [int]$Retries = 5)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $attempt = 0
        do {
            $attempt++
            $out  = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
            $code = $LASTEXITCODE
            # سياسة Application Control على جهاز التطوير تحجب تنفيذ ملف جديد
            # المحتوى (`os error 4551`) — ويشمل ذلك سكربتات البناء التي
            # يشغّلها cargo، لا ثنائيات الاختبار وحدها. الحجب عارض: إعادة
            # التشغيل تمر. عدد المحاولات يُعاد مع النتيجة **ويُسجَّل**، لأن
            # تشغيلًا مُعادًا بلا ذكره يجعل الأخضر يبدو أنظف مما جرى.
            $blocked = @($out | Where-Object { $_ -cmatch 'os error 4551' }).Count -gt 0
        } while ($blocked -and $attempt -lt $Retries)
        [pscustomobject]@{ Output = @($out); ExitCode = $code; Attempts = $attempt; Blocked = $blocked }
    } finally { $ErrorActionPreference = $prev }
}

function Write-Utf8 {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-SourceFingerprint {
    param([string]$Root)
    Push-Location $Root
    try {
        $files = @(git ls-files -- 'crates' 'Cargo.toml' 'Cargo.lock' '.gitattributes')
        $lines = foreach ($f in $files) {
            $bytes = [System.IO.File]::ReadAllBytes((Join-Path $Root $f))
            '{0}  {1}' -f (Get-Sha256Hex -Bytes $bytes), $f
        }
        $sorted = $lines | Sort-Object
        $joined = ($sorted -join "`n")
        [pscustomobject]@{
            Count  = $files.Count
            Lines  = $sorted
            Digest = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($joined))
        }
    } finally { Pop-Location }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Push-Location $RepoRoot
try {
    $head  = (git rev-parse HEAD).Trim()
    $short = (git rev-parse --short HEAD).Trim()
    $dirty = @(git status --porcelain).Count

    Write-Host "HEAD  : $head"
    Write-Host "dirty : $dirty"

    # ── 1. البصمة قبل البناء ────────────────────────────────────────────
    $before = Get-SourceFingerprint -Root $RepoRoot
    Write-Host "بصمة المصدر قبل البناء: $($before.Digest)  ($($before.Count) ملفًا)"

    # ── 2. دليل بناء جديد، يُتحقق أنه لم يكن موجودًا ────────────────────
    $target = if ($TargetDir) { $TargetDir } else { Join-Path $env:TEMP "evmx-evidence-$short" }
    $existedBefore = Test-Path $target
    $env:CARGO_TARGET_DIR = $target

    if ($FreshTargetDir) {
        if ($existedBefore) { Remove-Item -Recurse -Force $target }
        $rebuildScope = 'الدليل كله — بما فيه اعتماديات الطرف الثالث'
    } else {
        # **ما يُعاد بناؤه من المصدر: crates المشروع وحدها.**
        #
        # مسح الدليل كاملًا يجبر cargo على إعادة ترجمة سكربتات بناء الطرف
        # الثالث وتشغيلها، وسياسة Application Control على هذا الجهاز تحجب
        # تنفيذ ملف جديد المحتوى — **أحيانًا**. رُصد الحجب يسقط ثلاث محاولات
        # متتالية في تشغيلة، ويغيب تمامًا في أخرى بالشروط نفسها. الوضع
        # الافتراضي لا يعتمد على ذلك: يعيد بناء شفرتنا من مصدرها ويترك الطرف
        # الثالث من الكاش، وهو مثبَّت بـCargo.lock الداخل في البصمة أصلًا.
        $clean = Invoke-Native -File 'cargo' -Arguments @('clean', '-p', 'evmx-core', '-p', 'evmx-trace', '-p', 'evmx-state')
        $rebuildScope = "crates المشروع فقط (cargo clean -p ×3، رمز الخروج $($clean.ExitCode))"
    }

    $log = New-Object System.Text.StringBuilder
    function Add-Section {
        param([string]$Title, [string[]]$Output)
        [void]$log.AppendLine("=== $Title ===")
        foreach ($line in $Output) { [void]$log.AppendLine($line) }
        [void]$log.AppendLine('')
    }

    $fmt = Invoke-Native -File 'cargo' -Arguments @('fmt', '--check')
    Add-Section 'fmt --check' $fmt.Output
    $fmtOk = $fmt.ExitCode -eq 0

    $clippy = Invoke-Native -File 'cargo' -Arguments @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings')
    Add-Section 'clippy -D warnings' (@($clippy.Output) | Select-Object -Last 3)
    $clippyOk = $clippy.ExitCode -eq 0

    # سياسة Application Control على جهاز التطوير تحجب تنفيذ ثنائي جديد المحتوى
    # (`os error 4551`)، ويتكرر الحجب مع كل بناء يغيّر بايتات الملف. الحجب
    # عارض: إعادة التشغيل تمر. تُعاد المحاولة هنا **ويُسجَّل عددها** — تشغيل
    # مُعاد بلا ذكر يجعل الأخضر يبدو أنظف مما جرى فعلًا.
    $test = Invoke-Native -File 'cargo' -Arguments @('test', '--workspace')
    $attempts = $test.Attempts
    $testOut  = $test.Output
    $testOk   = $test.ExitCode -eq 0
    Write-Utf8 (Join-Path $OutDir 'tests-full.txt') (($testOut -join "`n") + "`n")

    $passed = 0
    foreach ($line in $testOut) {
        if ($line -cmatch '^test result: ok\. (\d+) passed') { $passed += [int]$Matches[1] }
    }
    $failed = @($testOut | Where-Object { $_ -cmatch 'FAILED|panicked' }).Count

    # ── 3. البصمة بعد البناء + هاش كل ثنائي اختبار ─────────────────────
    $after = Get-SourceFingerprint -Root $RepoRoot
    $bins = Get-ChildItem -Path (Join-Path $target 'debug\deps') -Filter '*.exe' -ErrorAction SilentlyContinue |
            Sort-Object Name |
            ForEach-Object {
                '{0}  {1}  {2} بايت' -f (Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes($_.FullName))), $_.Name, $_.Length
            }

    $report = @()
    $report += '# أدلة بناء قابلة للتحقق المستقل'
    $report += ''
    $report += "HEAD                    : $head"
    $report += "ملفات معدَّلة في الشجرة   : $dirty  (0 = نظيفة)"
    $report += "rustc                   : $((Invoke-Native -File 'rustc' -Arguments @('--version')).Output[0])"
    $report += "cargo                   : $((Invoke-Native -File 'cargo' -Arguments @('--version')).Output[0])"
    $report += ''
    $report += '## دليل البناء'
    $report += "المسار                  : $target"
    $report += "كان موجودًا قبل التشغيل؟ : $(if ($existedBefore) { 'نعم' } else { 'لا' })"
    $report += "أُعيد بناؤه من المصدر    : $rebuildScope"
    $report += ''
    $report += '## بصمة الأداة نفسها'
    $report += "build-evidence.ps1      : $(Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes($MyInvocation.MyCommand.Path)))"
    $report += "lib/canon-json.ps1      : $(Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes((Join-Path $scriptDir 'lib\canon-json.ps1'))))"
    $report += ''
    $report += '## بصمة شجرة المصدر'
    $report += "قبل البناء              : $($before.Digest)"
    $report += "بعد البناء              : $($after.Digest)"
    $report += "متطابقتان؟              : $(if ($before.Digest -eq $after.Digest) { 'نعم — ما بُني هو ما هو مسجَّل' } else { '**لا — المصدر تغيّر أثناء البناء**' })"
    $report += "عدد الملفات             : $($before.Count)"
    $report += ''
    $report += '## البوابات'
    $report += "fmt --check             : $(if ($fmtOk) { 'نظيف' } else { 'فشل' })"
    $report += "clippy -D warnings      : $(if ($clippyOk) { 'نظيف' } else { 'فشل' })"
    # **فشل البوابة ≠ تعذُّر تشغيلها.** الخلط بينهما هو خطأ «معاملة المجهول
    # كنفي» الذي وقعنا فيه في فحص البلوكات (08 ملاحظة المنهج). الحجب يُسمّى.
    $testState = if ($test.Blocked) { 'محجوب بسياسة المضيف — لم يكتمل التشغيل' }
                 elseif ($testOk)   { 'نجح' }
                 else               { 'فشل' }
    $report += "cargo test --workspace  : $testState  ·  $passed اختبارًا مارًّا  ·  $failed سطر فشل"
    $report += "محاولات: fmt $($fmt.Attempts) · clippy $($clippy.Attempts) · test $attempts$(if (($fmt.Attempts + $clippy.Attempts + $attempts) -gt 3) { '   (إعادة بسبب حجب Application Control — os error 4551)' })"
    $report += ''
    $report += '## ما يثبته هذا التقرير — وما لا يثبته'
    $report += ''
    $report += 'يثبت  : أن شجرة المصدر لم تتغيّر أثناء البناء (البصمتان)، وأن الثنائيات'
    $report += '        أدناه هي التي نُفِّذت فعلًا، وأن شفرة المشروع أُعيد بناؤها من مصدرها.'
    $report += 'لا يثبت: أن هذا المصدر يصف السلسلة وصفًا صحيحًا. تلك أدلة صحة مستقلة،'
    $report += '        وهي خارج v0.3-a ومحجوبة على OQ-01.'
    $report += ''
    $report += '## هاش كل ثنائي اختبار أُنتج'
    $report += ''
    $report += $bins
    $report += ''
    $report += '## بصمة كل ملف مصدر'
    $report += ''
    $report += $before.Lines

    Write-Utf8 (Join-Path $OutDir 'build-evidence.txt') (($report -join "`n") + "`n")
    # سجل البوابات الخام كان يُبنى في $log ولا يُكتب — عيب في الأداة نفسها.
    Write-Utf8 (Join-Path $OutDir 'gates-raw.txt') $log.ToString()

    $blockedAny = $fmt.Blocked -or $clippy.Blocked -or $test.Blocked
    $ok = $fmtOk -and $clippyOk -and $testOk -and ($dirty -eq 0) -and ($before.Digest -eq $after.Digest)
    Write-Host ''
    Write-Host "الاختبارات المارّة: $passed  ·  أسطر الفشل: $failed"
    Write-Host "ثنائيات مبنية    : $($bins.Count)"
    if ($ok) {
        Write-Host 'BUILD EVIDENCE OK'
    } elseif ($blockedAny) {
        # رمز خروج مستقل: البوابة لم تُشغَّل، ولم تفشل. الخلط بينهما يجعل
        # تقرير أدلة يشهد بما لم يجرِ.
        Write-Host 'BUILD EVIDENCE BLOCKED — سياسة المضيف منعت الإكمال، أعد التشغيل'
        exit 2
    } else {
        Write-Host 'BUILD EVIDENCE INCOMPLETE'
        exit 1
    }
} finally { Pop-Location }
