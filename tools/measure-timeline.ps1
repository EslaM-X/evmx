<#
.SYNOPSIS
    يعيد اشتقاق كل رقم في docs/12-v0.4-review.md من الـfixtures المجمَّدة.

.DESCRIPTION
    الوثيقة 12 كُتبت بأرقام أنتجتها سكربتات مؤقتة، وهو ضعف مسجَّل فيها
    (§T-7). هذه الأداة تسدّه: كل جدول في الوثيقة له مخرَج مقابل هنا، فيصير
    التحقق **إعادة تشغيل** لا ثقة بنصّ.

    لا تكتب شيئًا في المستودع ولا تلمس sources/. القراءة فقط.

    تشغيل:
      powershell -File tools\measure-timeline.ps1
      powershell -File tools\measure-timeline.ps1 -OutFile report.txt
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    # F-i: عنوان الإطار الجذري **مدخَل**. يُشتق من `tx.to` عند غيابه، ويفشل
    # صراحةً إن كان `to = null` (معاملة إنشاء عقد) بدل أن يخمّن.
    [string]$RootAddress,
    # لتوجيه الأداة إلى أدلة مُصنَّعة عند اختبار الحرّاس. لا يمسّ المجمَّدة.
    [string]$FixturesDir,
    # يبني أدلة مُصنَّعة مؤقتة ويشغّل الحارسين عليها، فيصير إثبات إطلاقهما
    # أمرًا واحدًا يعيده أي مراجع بدل ملفات في جهاز أحدهم.
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo      = Split-Path -Parent $scriptDir
$fixtures  = if ($FixturesDir) { $FixturesDir } else { Join-Path $repo 'tests\fixtures\tx' }

$out = New-Object System.Collections.Generic.List[string]
function Emit { param([string]$Line = '') ; $out.Add($Line) ; Write-Host $Line }

function Read-Source {
    param([string]$Dir, [string]$Name)
    $raw = Join-Path $Dir "sources\$Name"
    if (Test-Path "$raw.gz") {
        # الملفات المضغوطة تُقرأ في الذاكرة؛ أكبرها 10 ميجابايت (T-1).
        $fs = [System.IO.File]::OpenRead("$raw.gz")
        $gs = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $ms = New-Object System.IO.MemoryStream
        try { $gs.CopyTo($ms) } finally { $gs.Dispose(); $fs.Dispose() }
        $bytes = $ms.ToArray()
    } else {
        $bytes = [System.IO.File]::ReadAllBytes($raw)
    }
    [pscustomobject]@{
        Bytes = $bytes.Length
        Json  = ([System.Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json)
        Gz    = if (Test-Path "$raw.gz") { (Get-Item "$raw.gz").Length } else { 0 }
    }
}

# تطبيع كلمة hex: تُزال البادئة إن وُجدت، ثم تُبطَّن أو تُقصّ من اليسار.
function Get-Hex {
    param([string]$Word, [int]$Width)
    $h = $Word
    if ($h.StartsWith('0x') -or $h.StartsWith('0X')) { $h = $h.Substring(2) }
    if ($h.Length -lt $Width) { $h = $h.PadLeft($Width, '0') }
    '0x' + $h.Substring($h.Length - $Width).ToLower()
}
# العنوان أدنى 20 بايت من كلمة المكدس.
function Get-AddrFromWord { param([string]$Word) Get-Hex -Word $Word -Width 40 }
function Get-Slot         { param([string]$Word) Get-Hex -Word $Word -Width 64 }

# ══════════════════════════════════════════════ اختبار الحرّاس الذاتي
if ($SelfTest) {
    $root = Join-Path $env:TEMP ("evmx-selftest-" + $PID)
    if (Test-Path $root) { Remove-Item -Recurse -Force $root }
    $A = '0x1111111111111111111111111111111111111111'
    $B = '0x2222222222222222222222222222222222222222'

    function New-SynthFixture {
        param([string]$Name, $To, [object[]]$Logs)
        $dir = Join-Path $root "$Name\sources"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $dir 'S1.raw'),
            (@{ from = $A; to = $To; nonce = '0x1'; value = '0x0' } | ConvertTo-Json -Compress))
        [System.IO.File]::WriteAllText((Join-Path $dir 'S4.raw'),
            (@{ type = 'CALL'; from = $A; to = $B; gas = '0x1'; gasUsed = '0x1'; input = '0x' } | ConvertTo-Json -Compress))
        [System.IO.File]::WriteAllText((Join-Path $dir 'S5.raw'), '{"pre":{},"post":{}}')
        [System.IO.File]::WriteAllText((Join-Path $dir 'S6.raw'),
            (@{ structLogs = $Logs; gas = 1; failed = $false; returnValue = '0x' } | ConvertTo-Json -Depth 6 -Compress))
    }

    $push = @{ pc = 0; op = 'PUSH1'; gas = 100; gasCost = 3; depth = 1; stack = @() }
    New-SynthFixture -Name '9001-create-op'  -To $B    -Logs @($push, @{ pc = 2; op = 'CREATE';  gas = 97; gasCost = 32000; depth = 1; stack = @('0x0','0x0','0x0') })
    New-SynthFixture -Name '9002-null-to'    -To $null -Logs @($push)
    New-SynthFixture -Name '9003-create2-op' -To $B    -Logs @($push, @{ pc = 2; op = 'CREATE2'; gas = 97; gasCost = 32000; depth = 1; stack = @('0x0','0x0','0x0','0xdeadbeef') })

    $cases = @(
        @{ Name = 'CREATE  => يفشل';             Dir = '9001-create-op';  Extra = @();                   Expect = 1; Guard = 'F-h' },
        @{ Name = 'CREATE2 => يفشل مستقلًا';     Dir = '9003-create2-op'; Extra = @();                   Expect = 1; Guard = 'F-h' },
        @{ Name = 'tx.to = null => يفشل';        Dir = '9002-null-to';    Extra = @();                   Expect = 1; Guard = 'F-i' },
        @{ Name = 'null مع -RootAddress => يمر'; Dir = '9002-null-to';    Extra = @('-RootAddress', $B); Expect = 0; Guard = '-'   }
    )

    Write-Host '# اختبار حرّاس measure-timeline الذاتي'
    Write-Host ("# الأدلة المُصنَّعة: {0}" -f $root)
    Write-Host ''
    $bad = 0
    foreach ($c in $cases) {
        # كل حالة في دليل خاص بها، فالفشل على واحدة لا يحجب البقية.
        $one = Join-Path $root ('__' + $c.Dir)
        if (-not (Test-Path $one)) {
            New-Item -ItemType Directory -Force -Path $one | Out-Null
            Copy-Item -Recurse (Join-Path $root $c.Dir) (Join-Path $one $c.Dir)
        }
        $argv = @('-NoProfile', '-File', $PSCommandPath, '-FixturesDir', $one) + $c.Extra
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $text = ((& powershell @argv 2>&1 | ForEach-Object { "$_" }) -join "`n")
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prev

        # **المدخل يُستخرَج من المخرَج نفسه** لا من نيّة المشغّل — شرط D-36.
        $seen  = if ($text -match '(900\d-[a-z0-9-]+)') { $Matches[1] } else { '(غير محدَّد)' }
        $guard = if ($text -match '(F-[hi])')           { $Matches[1] } else { '-' }
        $ok = ($code -eq $c.Expect) -and ($seen -eq $c.Dir) -and ($guard -eq $c.Guard)
        if (-not $ok) { $bad++ }
        Write-Host ("{0,-32} exit={1} (متوقَّع {2})  المدخل={3,-16} الحارس={4,-4} {5}" -f
            $c.Name, $code, $c.Expect, $seen, $guard, $(if ($ok) { 'سليم' } else { '** تباين **' }))
    }
    Write-Host ''
    if ($bad -eq 0) { Write-Host 'GUARDS OK'; exit 0 } else { Write-Host ("GUARDS FAILED - {0}" -f $bad); exit 1 }
}

$names = if ($FixturesDir) {
    @(Get-ChildItem -Path $fixtures -Directory | Sort-Object Name | ForEach-Object { $_.Name })
} else {
    @('0001-simple-transfer', '0002-nested-defi', '0003-large-trace', '0004-nested-revert')
}
$data  = @{}

foreach ($n in $names) {
    $dir = Join-Path $fixtures $n
    $s6  = Read-Source -Dir $dir -Name 'S6.raw'
    $data[$n] = [pscustomobject]@{
        Dir   = $dir
        S6    = $s6
        Steps = @($s6.Json.structLogs)
        S4    = (Read-Source -Dir $dir -Name 'S4.raw').Json
        S5    = (Read-Source -Dir $dir -Name 'S5.raw').Json
        S1    = (Read-Source -Dir $dir -Name 'S1.raw').Json
    }
}

Emit '# إعادة اشتقاق أرقام docs/12-v0.4-review.md'
Emit "# المستودع: $repo"
Emit ''

# ───────────────────────────────────────────────────── T-1 الحجم
Emit '## T-1 — حجم structLogs'
Emit ''
Emit ('{0,-22} {1,10} {2,12} {3,8} {4,10} {5,6}' -f 'fixture', 'مضغوط', 'خام', 'خطوات', 'بايت/خطوة', 'عمق')
foreach ($n in $names) {
    $d = $data[$n]; $steps = $d.Steps
    $bps = if ($steps.Count) { [math]::Round($d.S6.Bytes / $steps.Count) } else { '-' }
    $dep = if ($steps.Count) { ($steps | Measure-Object -Property depth -Maximum).Maximum } else { 0 }
    Emit ('{0,-22} {1,10} {2,12} {3,8} {4,10} {5,6}' -f $n, $(if ($d.S6.Gz) { $d.S6.Gz } else { '—' }), $d.S6.Bytes, $steps.Count, $bps, $dep)
}
Emit ''

# ───────────────────────────────────────────── T-2/T-3 الحقول
Emit '## T-2 و T-3 — الحقول وعمليات التخزين'
Emit ''
Emit ('{0,-22} {1,8} {2,8} {3,8} {4,8} {5,10}' -f 'fixture', 'refund', 'storage', 'SLOAD', 'SSTORE', 'SL+SS')
foreach ($n in $names) {
    $steps = $data[$n].Steps
    $refund = 0; $stor = 0; $sl = 0; $ss = 0; $mem = 0
    foreach ($s in $steps) {
        if ($null -ne $s.refund)  { $refund++ }
        if ($null -ne $s.storage) { $stor++ }
        if ($null -ne $s.memory)  { $mem++ }
        if ($s.op -ceq 'SLOAD')   { $sl++ }
        if ($s.op -ceq 'SSTORE')  { $ss++ }
    }
    Emit ('{0,-22} {1,8} {2,8} {3,8} {4,8} {5,10}' -f $n, $refund, $stor, $sl, $ss, ($sl + $ss))
    if ($mem -gt 0) { Emit "    ** memory حاضر في $mem خطوة — يخالف T-2 **" }
}
Emit ''

# ─────────────────────────────────── T-4 قيمة storage على SSTORE
Emit '## T-4 — على SSTORE: هل الحقل يساوي القيمة المكتوبة؟'
Emit ''
$t4same = 0; $t4diff = 0; $t4miss = 0
foreach ($n in $names) {
    foreach ($s in $data[$n].Steps) {
        if ($s.op -cne 'SSTORE') { continue }
        $slot = Get-Slot $s.stack[-1]
        $val  = Get-Slot $s.stack[-2]
        $prop = $s.storage.PSObject.Properties | Where-Object { (Get-Slot -Word $_.Name) -eq $slot }
        if (-not $prop) { $t4miss++; continue }
        if ((Get-Slot -Word $prop.Value) -eq $val) { $t4same++ } else { $t4diff++ }
    }
}
Emit "متطابق: $t4same   ·   مختلف: $t4diff   ·   المفتاح غائب: $t4miss"
Emit '(الوثيقة تقول 57 / 0 / 0)'
Emit ''

# ───────────────────────── T-5 عدّ النداءات: الشجرة مقابل الخطوات
Emit '## T-5 — عدّ عمليات النداء: S4 مقابل S6'
Emit ''
function Get-FrameKinds {
    param($Frame, [hashtable]$Acc)
    $Acc[$Frame.type] = 1 + [int]$Acc[$Frame.type]
    foreach ($c in $Frame.calls) { Get-FrameKinds -Frame $c -Acc $Acc }
}
Emit ('{0,-22} {1,22} {2,22}' -f 'fixture', 'S4 (CALL/STATIC/DELEG)', 'S6 (CALL/STATIC/DELEG)')
foreach ($n in $names) {
    $acc = @{}; Get-FrameKinds -Frame $data[$n].S4 -Acc $acc
    $c6 = 0; $s6c = 0; $d6 = 0
    foreach ($s in $data[$n].Steps) {
        switch -CaseSensitive ($s.op) {
            'CALL'         { $c6++ }
            'STATICCALL'   { $s6c++ }
            'DELEGATECALL' { $d6++ }
        }
    }
    Emit ('{0,-22} {1,22} {2,22}' -f $n,
        ('{0}/{1}/{2}' -f [int]$acc['CALL'], [int]$acc['STATICCALL'], [int]$acc['DELEGATECALL']),
        ('{0}/{1}/{2}' -f $c6, $s6c, $d6))
}
Emit '(الوثيقة: S6.CALL = S4.CALL − 1 لأن الجذر نداء في الشجرة لا opcode)'
Emit ''

# ───────── T-5/T-6/T-7 إعادة بناء السياق ومقارنته بـprestate
Emit '## T-5 و T-6 و T-7 — إعادة بناء سياق التخزين'
Emit ''
foreach ($n in $names) {
    $d = $data[$n]; $steps = $d.Steps
    if (-not $steps.Count) { Emit "$n : صفر خطوة — لا شيء يُعاد بناؤه"; continue }

    $root = if ($RootAddress) { $RootAddress.ToLower() }
            elseif ($null -ne $d.S1.to -and $d.S1.to -is [string]) { $d.S1.to.ToLower() }
            else { throw ("$n : الحقل tx.to غائب أو null — معاملة إنشاء عقد على الأرجح. " +
                          'عنوان الإطار الجذري لا يُخمَّن؛ يُمرَّر بـ-RootAddress (F-i).') }
    $frames  = New-Object System.Collections.ArrayList
    [void]$frames.Add(@($root, $root))
    $pending = $null
    $writers = @{}
    $events  = New-Object System.Collections.ArrayList
    # F-h — CREATE/CREATE2 **توقف الأداة**، ولا تُحذّر فقط.
    #
    # الاثنتان ترفعان العمق مثل النداء، وعنوان العقد المُنشأ **لا يُقرأ من
    # المكدس**: عنوان `CREATE` يُشتق من المُنشئ وnonce، و`CREATE2` من
    # المُنشئ وsalt وhash(init_code). فيلزم المنهجَ اشتقاقٌ لا يملكه، ومكدس
    # الإطارات ينزلق فتُنسب العمليات إلى عنوان خطأ.
    #
    # تحذير مع مواصلة الإنتاج يترك مخرَجًا يستطيع قارئ أن يعامله بيانات
    # صحيحة. الفشل لا يترك ذلك.

    foreach ($s in $steps) {
        while ($frames.Count -gt $s.depth) { $frames.RemoveAt($frames.Count - 1) }
        if ($frames.Count -lt $s.depth -and $null -ne $pending) {
            [void]$frames.Add($pending); $pending = $null
        }
        $cur = $frames[$frames.Count - 1]
        switch -CaseSensitive ($s.op) {
            { $_ -in 'CALL', 'STATICCALL' } {
                $callee = Get-AddrFromWord $s.stack[-2]
                $pending = @($callee, $callee)
                [void]$events.Add(@('ENTER', $cur[0], $callee))
            }
            { $_ -in 'DELEGATECALL', 'CALLCODE' } {
                $callee = Get-AddrFromWord $s.stack[-2]
                $pending = @($cur[0], $callee)
                [void]$events.Add(@('ENTER_DELEG', $cur[0], $callee))
            }
            'SSTORE' {
                $writers[$cur[0]] = 1 + [int]$writers[$cur[0]]
                [void]$events.Add(@('SSTORE', $cur[0], (Get-Slot $s.stack[-1])))
            }
            'SLOAD' {
                [void]$events.Add(@('SLOAD', $cur[0], (Get-Slot $s.stack[-1])))
            }
            { $_ -in 'CREATE', 'CREATE2' } {
                throw ("$n : عملية $($s.op) عند الخطوة $($steps.IndexOf($s)) — " +
                       'المنهج لا يشتق عنوان العقد المُنشأ، وإعادة البناء بعدها تنسب ' +
                       'العمليات إلى عنوان خطأ. الأداة تتوقف ولا تنتج مخرَجًا ناقصًا (F-h).')
            }
        }
    }

    $postStorage = @()
    foreach ($p in $d.S5.post.PSObject.Properties) {
        if ($null -ne $p.Value.storage) { $postStorage += $p.Name.ToLower() }
    }
    $recon = @($writers.Keys | Sort-Object)
    $only6 = @($recon | Where-Object { $postStorage -notcontains $_ })

    Emit "$n"
    Emit ("    حسابات كتبت storage — من S6 : {0}" -f $recon.Count)
    Emit ("    حسابات لها storage في post   : {0}" -f $postStorage.Count)
    if ($only6.Count) {
        foreach ($a in $only6) {
            $inPre  = $null -ne $d.S5.pre.PSObject.Properties[$a]
            $inPost = $null -ne $d.S5.post.PSObject.Properties[$a]
            Emit ("    في S6 وحده: {0}   (في pre؟ {1} · في post؟ {2})  ⇒ كتابة عديمة الأثر" -f $a, $inPre, $inPost)
        }
    } else {
        Emit '    تطابق تام'
    }

    # T-7: قراءة ← نداء CALL خارجي من العنوان نفسه ← كتابة لنفس الـslot
    $rw = 0; $hits = 0; $pairs = @()
    for ($a = 0; $a -lt $events.Count; $a++) {
        if ($events[$a][0] -cne 'SLOAD') { continue }
        $addr = $events[$a][1]; $slot = $events[$a][2]
        for ($b = $a + 1; $b -lt $events.Count; $b++) {
            if ($events[$b][0] -ceq 'SSTORE' -and $events[$b][1] -eq $addr -and $events[$b][2] -eq $slot) {
                $rw++
                for ($c = $a + 1; $c -lt $b; $c++) {
                    if ($events[$c][0] -ceq 'ENTER' -and $events[$c][1] -eq $addr) {
                        $hits++; $pairs += ('{0}…/{1}…' -f $addr.Substring(0, 10), $slot.Substring(0, 10)); break
                    }
                }
                break
            }
        }
    }
    Emit ("    قراءة ثم كتابة لنفس الـslot: {0}   ومنها بنداء CALL بينهما: {1}  {2}" -f $rw, $hits, ($pairs -join ' '))
    Emit ''
}

Emit '## المقارنة'
Emit ''
Emit 'كل رقم أعلاه يقابل جدولًا في docs/12-v0.4-review.md. أي اختلاف يعني أن'
Emit 'الوثيقة أو هذه الأداة خاطئة، ولا يُغلق قبل تحديد أيّهما.'

if ($OutFile) {
    [System.IO.File]::WriteAllText($OutFile, (($out -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ''
    Write-Host "كُتب إلى $OutFile"
}
