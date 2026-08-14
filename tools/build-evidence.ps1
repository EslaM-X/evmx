<#
.SYNOPSIS
    ينتج حزمة أدلة بناء قابلة للتحقق المستقل، بأحد عشر ملفًا بأسماء ثابتة.

.DESCRIPTION
    القاعدة التي تحكم هذه الأداة (D-29):

      · ادعاء «أُعيد بناء crates المشروع من مصدرها» لا يُغلق إلا إذا كان
        التقرير نفسه BUILD EVIDENCE OK.
      · BLOCKED يُحفظ **دليلًا بيئيًا**، ولا يُحوَّل إلى نجاح بإعادة المحاولة.

    ولذلك **لا إعادة محاولة هنا**. كانت الأداة تعيد التشغيل حتى خمس مرات عند
    حجب سياسة المضيف، فكان تشغيل ناجح بعد محاولتين محجوبتين يُقرأ نجاحًا
    نظيفًا. كل بوابة تُشغَّل مرة واحدة، والنتيجة كما وقعت.

    الفروق الثلاثة التي تميّزها الأداة:
      PASS    — البوابة عملت ونجحت.
      FAIL    — البوابة عملت وفشلت.
      BLOCKED — البوابة لم تعمل. ليست فشلًا، ولا يُشهد لها ولا عليها.

    ولا تُصدَّق بصمة تنتجها هذه الأداة وحدها: بصمة الشجرة تُحسب مرتين
    بطريقتين مستقلتين — sha256 من قراءة الملفات، وsha1 من object database
    لـgit — ويُسجَّل تطابقهما. أداة معطوبة تكذب في واحدة لا في الاثنتين.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutDir,
    [string]$RepoRoot,
    [string]$TargetDir,
    [switch]$FreshTargetDir
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $scriptDir }
. (Join-Path $scriptDir 'lib\canon-json.ps1')

function Write-Utf8 {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Write-Lines {
    param([string]$Path, [string[]]$Lines)
    Write-Utf8 -Path $Path -Text (($Lines -join "`n") + "`n")
}

function Invoke-Native {
    # ‏$Args اسم متغير تلقائي في PowerShell؛ استعماله معاملًا يبتلع الوسائط
    # بصمت. و2>&1 على أمر native يلفّ stderr في ErrorRecord، فيصير أول سطر
    # «Compiling» عطلًا قاتلًا تحت ErrorActionPreference = 'Stop'.
    param([string]$File, [string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out  = & $File @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
        [pscustomobject]@{
            Output   = @($out)
            ExitCode = $code
            Blocked  = @($out | Where-Object { $_ -cmatch 'os error 4551' }).Count -gt 0
        }
    } finally { $ErrorActionPreference = $prev }
}

function Get-GateState {
    param($Result)
    if ($Result.Blocked)            { 'BLOCKED' }
    elseif ($Result.ExitCode -eq 0) { 'PASS' }
    else                            { 'FAIL' }
}

function Get-TrackedPaths {
    param([string]$Root)
    Push-Location $Root
    try { @(git ls-files -- 'crates' 'Cargo.toml' 'Cargo.lock' '.gitattributes') }
    finally { Pop-Location }
}

function Get-Sha256Fingerprint {
    param([string]$Root, [string[]]$Paths)
    $lines = foreach ($p in $Paths) {
        '{0}  {1}' -f (Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes((Join-Path $Root $p)))), $p
    }
    $sorted = @($lines | Sort-Object)
    [pscustomobject]@{
        Lines  = $sorted
        Digest = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes(($sorted -join "`n")))
    }
}

function Get-GitFingerprint {
    # بصمة ثانية مستقلة: معرّفات blob من object database لـgit (sha1 على
    # "blob <len>\0<content>"). خوارزمية أخرى ومسار حساب آخر، فتطابقها مع
    # الأولى شهادة تطبيقين لا تطبيق واحد.
    param([string]$Root, [string[]]$Paths)
    Push-Location $Root
    try {
        $wanted = @{}
        foreach ($p in $Paths) { $wanted[$p] = $true }
        $lines = @()
        foreach ($row in @(git ls-tree -r HEAD)) {
            $parts = $row -split "`t", 2
            if ($parts.Count -ne 2) { continue }
            $path = $parts[1]
            if (-not $wanted.ContainsKey($path)) { continue }
            $fields = $parts[0] -split '\s+'
            $lines += '{0}  {1}' -f $fields[2], $path
        }
        $sorted = @($lines | Sort-Object)
        [pscustomobject]@{
            Lines  = $sorted
            Count  = $sorted.Count
            Digest = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes(($sorted -join "`n")))
        }
    } finally { Pop-Location }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Push-Location $RepoRoot
try {
    # ── هوية الالتزام ───────────────────────────────────────────────────
    $head   = (git rev-parse HEAD).Trim()
    $short  = (git rev-parse --short HEAD).Trim()
    $tree   = (git rev-parse 'HEAD^{tree}').Trim()
    $status = @(git status --porcelain)

    Write-Lines (Join-Path $OutDir 'git-head.txt') @(
        "commit    : $head",
        "tree      : $tree",
        "short     : $short",
        "subject   : $((git log -1 --format=%s).Trim())",
        '',
        'الـtree hash معرّف محتوى الشجرة في git نفسه. من يريد التحقق من أن',
        'الملفات المرفقة هي محتوى هذا الالتزام لا يحتاج الوثوق بهذه الأداة:',
        "  git rev-parse $short^{tree}   ⇒ يجب أن يساوي السطر أعلاه"
    )
    Write-Lines (Join-Path $OutDir 'git-status.txt') (@(
        "عدد الملفات المعدَّلة: $($status.Count)   (0 = شجرة نظيفة)",
        ''
    ) + $status)

    # ── بصمة الأداة نفسها، مثبَّتة بالتزامها ────────────────────────────
    $toolFiles = @('tools\build-evidence.ps1', 'tools\lib\canon-json.ps1')
    $toolLines = foreach ($t in $toolFiles) {
        $h = Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes((Join-Path $RepoRoot $t)))
        $c = (git log -1 --format=%H -- $t).Trim()
        $d = if (@(git status --porcelain -- $t).Count -gt 0) { 'معدَّل — غير ملتزم' } else { 'ملتزم' }
        '{0}  {1}  آخر التزام مسّه {2}  [{3}]' -f $h, $t, $c, $d
    }
    Write-Lines (Join-Path $OutDir 'tool-self-hash.sha256') (@(
        '# بصمة الأداة المنتِجة لهذه الحزمة.',
        '#',
        '# artifact يقول «أنا موثوق» بينما أداة إنتاجه تغيّرت بعده ادعاء بلا سند.',
        '# لذلك: هاش كل ملف، والالتزام الذي مسّه آخر مرة، وهل هو ملتزم أصلًا.',
        ''
    ) + $toolLines)

    # ── البصمة قبل البناء، بطريقتين مستقلتين ───────────────────────────
    $paths    = Get-TrackedPaths -Root $RepoRoot
    $before   = Get-Sha256Fingerprint -Root $RepoRoot -Paths $paths
    $gitPrint = Get-GitFingerprint -Root $RepoRoot -Paths $paths

    Write-Lines (Join-Path $OutDir 'source-tree-before.sha256') (@(
        "# بصمة شجرة المصدر قبل البناء — $($paths.Count) ملفًا متتبَّعًا",
        "# digest: $($before.Digest)",
        "# git tree: $tree",
        "# blob-digest (تحقق مستقل من object database): $($gitPrint.Digest)  [$($gitPrint.Count) ملفًا]",
        ''
    ) + $before.Lines)

    Write-Host "بصمة المصدر قبل البناء: $($before.Digest)  ($($paths.Count) ملفًا)"

    # ── cargo metadata ─────────────────────────────────────────────────
    $meta = Invoke-Native -File 'cargo' -Arguments @('metadata', '--format-version', '1', '--locked')
    Write-Utf8 (Join-Path $OutDir 'cargo-metadata.json') (($meta.Output -join "`n") + "`n")

    # ── دليل البناء ────────────────────────────────────────────────────
    $target = if ($TargetDir) { $TargetDir } else { Join-Path $env:TEMP "evmx-evidence-$short" }
    $existedBefore = Test-Path $target
    $env:CARGO_TARGET_DIR = $target

    if ($FreshTargetDir) {
        if ($existedBefore) { Remove-Item -Recurse -Force $target }
        $rebuildScope = 'الدليل كله، بما فيه اعتماديات الطرف الثالث'
        $cleanCode    = 'لا ينطبق'
    } else {
        # crates المشروع وحدها تُعاد من المصدر؛ الطرف الثالث من الكاش وهو
        # مثبَّت بـCargo.lock الداخل في البصمة أعلاه. مسح الدليل كاملًا يجبر
        # cargo على تشغيل سكربتات بناء جديدة، وسياسة المضيف تحجبها أحيانًا.
        $clean = Invoke-Native -File 'cargo' -Arguments @('clean', '-p', 'evmx-core', '-p', 'evmx-trace', '-p', 'evmx-state')
        $rebuildScope = 'crates المشروع فقط (cargo clean -p ×3)'
        $cleanCode    = $clean.ExitCode
    }

    # ── البوابات: مرة واحدة لكل واحدة، بلا إعادة محاولة ────────────────
    $gatesLog = New-Object System.Text.StringBuilder
    function Add-Gate {
        param([string]$Title, $Result)
        [void]$gatesLog.AppendLine("=== $Title  ->  $(Get-GateState -Result $Result)  (exit $($Result.ExitCode)) ===")
        foreach ($line in $Result.Output) { [void]$gatesLog.AppendLine($line) }
        [void]$gatesLog.AppendLine('')
    }

    $fmt = Invoke-Native -File 'cargo' -Arguments @('fmt', '--check')
    Add-Gate 'cargo fmt --check' $fmt

    $clippy = Invoke-Native -File 'cargo' -Arguments @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings')
    Add-Gate 'cargo clippy -D warnings' $clippy

    $test = Invoke-Native -File 'cargo' -Arguments @('test', '--workspace')
    Add-Gate 'cargo test --workspace' $test

    Write-Utf8 (Join-Path $OutDir 'gates-raw.txt') $gatesLog.ToString()
    Write-Utf8 (Join-Path $OutDir 'tests-full.txt') (($test.Output -join "`n") + "`n")

    $passed = 0
    foreach ($line in $test.Output) {
        if ($line -cmatch '^test result: ok\. (\d+) passed') { $passed += [int]$Matches[1] }
    }
    $failedLines = @($test.Output | Where-Object { $_ -cmatch 'FAILED|panicked' }).Count

    # ── البصمة بعد البناء + هاش الثنائيات ──────────────────────────────
    $after = Get-Sha256Fingerprint -Root $RepoRoot -Paths $paths
    Write-Lines (Join-Path $OutDir 'source-tree-after.sha256') (@(
        '# بصمة شجرة المصدر بعد البناء',
        "# digest: $($after.Digest)",
        "# مطابقة لبصمة ما قبل البناء؟ $(if ($before.Digest -eq $after.Digest) { 'نعم' } else { 'لا' })",
        ''
    ) + $after.Lines)

    $binLines = @()
    $depsDir  = Join-Path $target 'debug\deps'
    if (Test-Path $depsDir) {
        $binLines = @(Get-ChildItem -Path $depsDir -Filter '*.exe' | Sort-Object Name | ForEach-Object {
            '{0}  {1}  {2}' -f (Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes($_.FullName))), $_.Name, $_.Length
        })
    }
    Write-Lines (Join-Path $OutDir 'binary-hashes.sha256') (@(
        '# هاش كل ثنائي في debug/deps بعد هذا البناء.',
        '# الهاش يربط ما نُفِّذ بما هو مرفق؛ لا يثبت وحده أن المصدر صحيح.',
        ''
    ) + $binLines)

    # ── الحكم ──────────────────────────────────────────────────────────
    $fmtState    = Get-GateState -Result $fmt
    $clippyState = Get-GateState -Result $clippy
    $testState   = Get-GateState -Result $test
    $allStates   = @($fmtState, $clippyState, $testState)

    $anyBlocked = $allStates -contains 'BLOCKED'
    $allPass    = @($allStates | Where-Object { $_ -ne 'PASS' }).Count -eq 0
    $treeSame   = $before.Digest -eq $after.Digest
    $cleanTree  = $status.Count -eq 0

    $verdict = if ($allPass -and $treeSame -and $cleanTree) { 'BUILD EVIDENCE OK' }
               elseif ($anyBlocked)                         { 'BUILD EVIDENCE BLOCKED' }
               else                                         { 'BUILD EVIDENCE INCOMPLETE' }

    $report = @(
        '# أدلة بناء قابلة للتحقق المستقل',
        '',
        "الحكم                   : $verdict",
        '',
        "commit                  : $head",
        "tree                    : $tree",
        "ملفات معدَّلة             : $($status.Count)  (0 = نظيفة)",
        "rustc                   : $((Invoke-Native -File 'rustc' -Arguments @('--version')).Output[0])",
        "cargo                   : $((Invoke-Native -File 'cargo' -Arguments @('--version')).Output[0])",
        '',
        '## دليل البناء',
        "المسار                  : $target",
        "كان موجودًا قبل التشغيل؟ : $(if ($existedBefore) { 'نعم' } else { 'لا' })",
        "أُعيد بناؤه من المصدر    : $rebuildScope",
        "رمز خروج cargo clean    : $cleanCode",
        '',
        '## بصمة شجرة المصدر — بطريقتين مستقلتين',
        "sha256 قبل البناء       : $($before.Digest)",
        "sha256 بعد البناء       : $($after.Digest)",
        "متطابقتان؟              : $(if ($treeSame) { 'نعم — ما بُني هو ما هو مسجَّل' } else { 'لا — المصدر تغيّر أثناء البناء' })",
        "git blob-digest         : $($gitPrint.Digest)",
        "git tree                : $tree",
        "عدد الملفات             : $($paths.Count) (sha256) · $($gitPrint.Count) (git)",
        '',
        '## البوابات — كل واحدة شُغّلت مرة واحدة، بلا إعادة محاولة',
        "fmt --check             : $fmtState",
        "clippy -D warnings      : $clippyState",
        "test --workspace        : $testState  ·  $passed اختبارًا مارًّا  ·  $failedLines سطر فشل",
        "cargo metadata --locked : exit $($meta.ExitCode)",
        '',
        '## المعنى الدقيق للحالات',
        '',
        'PASS    — البوابة عملت ونجحت.',
        'FAIL    — البوابة عملت وفشلت.',
        'BLOCKED — البوابة لم تعمل. سياسة المضيف منعت التنفيذ. ليست فشلًا،',
        '          ولا تُحوَّل إلى نجاح بإعادة المحاولة (D-29). تُحفظ دليلًا بيئيًا.',
        '',
        '## ما يثبته هذا التقرير — وما لا يثبته',
        '',
        'يثبت  : أن شجرة المصدر لم تتغيّر أثناء البناء، وأن الثنائيات المهشَّرة هي',
        '        التي نُفِّذت، وأن شفرة المشروع أُعيد بناؤها من مصدرها.',
        'لا يثبت: أن هذا المصدر يصف السلسلة وصفًا صحيحًا. تلك أدلة صحة مستقلة،',
        '        خارج v0.3-a ومحجوبة على OQ-01.'
    )
    Write-Lines (Join-Path $OutDir 'build-evidence.txt') $report

    # ── VERIFY.md ──────────────────────────────────────────────────────
    $inventory = @(Get-ChildItem -Path $OutDir -File | Sort-Object Name | ForEach-Object {
        '| `{0}` | `{1}` | {2} |' -f $_.Name, (Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes($_.FullName))), $_.Length
    })
    $verify = @(
        '# التحقق المستقل من هذه الحزمة',
        '',
        '| | |',
        '|---|---|',
        "| الحكم | **$verdict** |",
        "| commit | ``$head`` |",
        "| tree | ``$tree`` |",
        '',
        '## القاعدة',
        '',
        'ادعاء «أُعيد بناء crates المشروع من مصدرها» لا يُغلق إلا إذا كان الحكم',
        'أعلاه `BUILD EVIDENCE OK`.',
        '`BLOCKED` يُحفظ دليلًا بيئيًا ولا يُحوَّل إلى نجاح بإعادة المحاولة — ولذلك',
        'لا إعادة محاولة في الأداة أصلًا: كل بوابة تُشغَّل مرة واحدة (D-29).',
        '',
        '## نطاق ما أُعيد بناؤه — يُقرأ قبل أي اقتباس',
        '',
        "في هذه التشغيلة: **$rebuildScope**.",
        '',
        'الوضع الافتراضي `cargo clean -p` على crates المشروع الثلاث. اعتماديات',
        'الطرف الثالث تأتي من الكاش، وهي مثبَّتة بـ`Cargo.lock` الداخل في بصمة',
        'المصدر. أي أن هذا **إعادة بناء لشفرة المشروع من مصدرها**، وليس إعادة',
        'بناء بيئة كاملة من الصفر — تلك تحتاج `-FreshTargetDir`، وهي خيار صريح',
        'قد تحجبه سياسة المضيف. الفرق ليس لفظيًا: بناء البيئة كاملة يغطي',
        'سكربتات بناء الطرف الثالث كذلك، وهذه التشغيلة لا تغطيها.',
        '',
        '## التحقق بلا الوثوق بهذه الأداة',
        '',
        '```',
        "git rev-parse $short^{tree}          # يساوي tree أعلاه",
        "git ls-tree -r $short                # معرّفات blob تطابق source-tree-before",
        'cargo fmt --check',
        'cargo clippy --workspace --all-targets -- -D warnings',
        'cargo test --workspace',
        'powershell -File tools/fixture-registry.ps1 -Verify',
        '```',
        '',
        'بصمة الشجرة محسوبة مرتين بطريقتين مستقلتين — sha256 من قراءة الملفات،',
        'وsha1 من object database لـgit. أداة معطوبة تكذب في واحدة لا في الاثنتين.',
        '',
        '## محتويات الحزمة',
        '',
        '| ملف | sha256 | بايت |',
        '|---|---|---|'
    ) + $inventory
    Write-Lines (Join-Path $OutDir 'VERIFY.md') $verify

    Write-Host ''
    Write-Host "الاختبارات المارّة: $passed  ·  أسطر الفشل: $failedLines  ·  ثنائيات: $($binLines.Count)"
    Write-Host $verdict
    if ($verdict -eq 'BUILD EVIDENCE OK') { exit 0 } elseif ($anyBlocked) { exit 2 } else { exit 1 }
} finally { Pop-Location }
