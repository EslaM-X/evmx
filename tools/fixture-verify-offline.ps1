<#
.SYNOPSIS
  تحقق offline كامل من fixture: من المصادر المخزَّنة إلى الحقائق المشتقة.

.DESCRIPTION
  السلسلة: sources → parser → execution tree → canonical hash → detector-evaluable facts

  ثلاث قواعد تحكم هذا الملف:

  1. **لا شبكة.** لا يوجد في هذا الملف أي استدعاء HTTP. تحقّق بنفسك:
         Select-String -Path fixture-verify-offline.ps1 -Pattern 'Net.Http|Invoke-WebRequest|Invoke-RestMethod'
     يجب أن يعيد سطر التوثيق هذا فقط.

  2. **لا اعتماد على مخرجات سابقة.** كل رقم يُعاد اشتقاقه من `sources/`.
     القيم المخزَّنة في metadata.json تُقرأ **بعد** الحساب، للمقارنة فقط.

  3. **تحقق تفاضلي من الـcanonicalization.** الهاش يُحسب بتطبيقين مكتوبين
     بشكل مستقل: الماسح اليدوي في lib، ومسار ConvertFrom-Json + كاتب منفصل.
     تطابقهما دليل؛ تطابق تطبيق مع نفسه ليس دليلًا.

  **لا يصدر هذا الملف أي verdict ولا يكتب expected/.** يعرض حقائق مشتقة فقط.
#>

[CmdletBinding()]
param(
    [string]$Root = ".\tests\fixtures\tx",
    [string]$Fixture
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'lib\canon-json.ps1')

# ---------------------------------------------------------------------------
# تطبيق canonicalization مستقل (B): يبني من نموذج كائنات .NET بعد ConvertFrom-Json
# ---------------------------------------------------------------------------
function Write-CanonB {
    param($Node)
    if ($null -eq $Node) { return 'null' }
    if ($Node -is [bool]) { if ($Node) { return 'true' } else { return 'false' } }
    if ($Node -is [string]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $Node.ToCharArray()) {
            $c = [int]$ch
            if ($ch -eq '"') { [void]$sb.Append('\"') }
            elseif ($ch -eq '\') { [void]$sb.Append('\\') }
            elseif ($c -eq 8)  { [void]$sb.Append('\b') }
            elseif ($c -eq 12) { [void]$sb.Append('\f') }
            elseif ($c -eq 10) { [void]$sb.Append('\n') }
            elseif ($c -eq 13) { [void]$sb.Append('\r') }
            elseif ($c -eq 9)  { [void]$sb.Append('\t') }
            elseif ($c -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
            else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    if ($Node -is [int] -or $Node -is [long] -or $Node -is [decimal] -or $Node -is [double]) {
        return ([string]$Node)
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        $parts = @()
        foreach ($item in $Node) { $parts += (Write-CanonB -Node $item) }
        return '[' + ($parts -join ',') + ']'
    }
    # كائن
    $names = @($Node.PSObject.Properties | ForEach-Object { $_.Name })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $parts = @()
    foreach ($n in $names) {
        $parts += (Write-CanonB -Node $n) + ':' + (Write-CanonB -Node $Node.$n)
    }
    return '{' + ($parts -join ',') + '}'
}

# ---------------------------------------------------------------------------
# بناء شجرة التنفيذ من callTracer — اشتقاق address / code_address
# ---------------------------------------------------------------------------
function Build-Tree {
    param($Node, [int]$Depth, [int]$Parent, $Frames)
    $type = $Node.type
    $codeAddr = $Node.to
    $addr = $Node.to
    if ($type -eq 'DELEGATECALL' -or $type -eq 'CALLCODE') { $addr = $Node.from }   # 03 §4
    $sel = $null
    if ($Node.input -and $Node.input.Length -ge 10) { $sel = $Node.input.Substring(0, 10).ToLowerInvariant() }
    $id = $Frames.Count
    [void]$Frames.Add([pscustomobject]@{
        id = $id; parent = $Parent; depth = $Depth; type = $type
        from = $Node.from; to = $Node.to
        address = $addr; code_address = $codeAddr; selector = $sel
        gas = $Node.gas; gasUsed = $Node.gasUsed
        error = $Node.error; revert = $Node.revertReason
        outLen = $(if ($Node.output) { ($Node.output.Length - 2) / 2 } else { 0 })
    })
    if ($Node.calls) { foreach ($c in $Node.calls) { Build-Tree -Node $c -Depth ($Depth + 1) -Parent $id -Frames $Frames } }
}

function Get-Ancestors {
    param($Frames, [int]$Id)
    $out = @(); $p = $Frames[$Id].parent
    while ($p -ge 0) { $out += $p; $p = $Frames[$p].parent }
    return $out
}

function Read-StoredSource {
    param([string]$Dir, [string]$Stored)
    $p = Join-Path $Dir $Stored
    if ($Stored.EndsWith('.gz')) {
        $fs = [System.IO.File]::OpenRead($p)
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $ms = New-Object System.IO.MemoryStream
        $gz.CopyTo($ms); $gz.Close(); $fs.Close()
        $b = $ms.ToArray(); $ms.Dispose(); return $b
    }
    return [System.IO.File]::ReadAllBytes($p)
}

$dirs = Get-ChildItem $Root -Directory | Sort-Object Name
if ($Fixture) { $dirs = $dirs | Where-Object { $_.Name -like "*$Fixture*" } }

foreach ($d in $dirs) {
    $srcDir = Join-Path $d.FullName "sources"
    Write-Host ""
    Write-Host ("=" * 76) -ForegroundColor DarkCyan
    Write-Host "  OFFLINE VERIFY — $($d.Name)" -ForegroundColor Cyan
    Write-Host ("=" * 76) -ForegroundColor DarkCyan

    # --- 1. المصادر من القرص ---
    Write-Host "`n  [1] SOURCES (من القرص، بلا شبكة)" -ForegroundColor Yellow
    $man = Read-JsonFile -Path (Join-Path $srcDir "manifest.json")
    foreach ($s in $man.sources) {
        $bytes = Read-StoredSource -Dir $srcDir -Stored $s.stored_as
        $h = Get-Sha256Hex -Bytes $bytes
        $ok = ($h -eq $s.raw_sha256)
        "      {0,-4} {1,-12} {2,12:N0} B   sha {3}  {4}" -f $s.id, $s.stored_as, $bytes.LongLength, $h.Substring(0, 14), $(if ($ok) { "✓" } else { "✗ لا يطابق" })
    }

    # --- 2. الـparser ---
    $s4bytes = Read-StoredSource -Dir $srcDir -Stored 'S4.raw'
    $s4 = [System.Text.Encoding]::UTF8.GetString($s4bytes)

    Write-Host "`n  [2] CANONICALIZATION — تطبيقان مستقلان" -ForegroundColor Yellow
    $cA = (ConvertTo-Canon -Text $s4 -MaxDepth 2048).canon
    $hA = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($cA))
    $objB = $s4 | ConvertFrom-Json
    $cB = Write-CanonB -Node $objB
    $hB = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($cB))
    "      A (ماسح يدوي)          : $hA"
    "      B (ConvertFrom-Json)   : $hB"
    if ($hA -eq $hB) { Write-Host "      ✓ التطبيقان يتفقان — الهاش ليس أثرًا لتطبيق واحد" -ForegroundColor Green }
    else {
        Write-Host "      ✗ اختلاف بين التطبيقين" -ForegroundColor Red
        $min = [Math]::Min($cA.Length, $cB.Length); $i = 0
        while ($i -lt $min -and $cA[$i] -ceq $cB[$i]) { $i++ }
        "        أول اختلاف عند $i"
        "        A: ..." + $cA.Substring([Math]::Max(0, $i - 40), [Math]::Min(90, $cA.Length - [Math]::Max(0, $i - 40)))
        "        B: ..." + $cB.Substring([Math]::Max(0, $i - 40), [Math]::Min(90, $cB.Length - [Math]::Max(0, $i - 40)))
    }

    # --- 3. شجرة التنفيذ ---
    Write-Host "`n  [3] EXECUTION TREE (مشتقة)" -ForegroundColor Yellow
    $frames = New-Object 'System.Collections.Generic.List[object]'
    Build-Tree -Node $objB -Depth 0 -Parent -1 -Frames $frames
    $maxDepth = ($frames | Measure-Object -Property depth -Maximum).Maximum
    $types = @{}
    foreach ($f in $frames) { if (-not $types.ContainsKey($f.type)) { $types[$f.type] = 0 }; $types[$f.type]++ }
    "      frames            : $($frames.Count)"
    "      أقصى عمق إطار      : $maxDepth"
    "      الأنواع            : " + (($types.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '  ')
    $delegates = @($frames | Where-Object { $_.type -eq 'DELEGATECALL' -or $_.type -eq 'CALLCODE' })
    "      إطارات address≠code: $($delegates.Count)"
    foreach ($f in ($delegates | Select-Object -First 3)) {
        "        #{0}  address={1}…  code_address={2}…" -f $f.id, $f.address.Substring(0,10), $f.code_address.Substring(0,10)
    }
    $withErr = @($frames | Where-Object { $_.error -or $_.revert })
    "      إطارات فاشلة       : $($withErr.Count)"

    # --- 4. حقائق قابلة للتقييم من callTracer ---
    Write-Host "`n  [4] DETECTOR-EVALUABLE FACTS (03 §6)" -ForegroundColor Yellow
    $r2 = @(); $callbacks = @()
    foreach ($f in $frames) {
        foreach ($aid in (Get-Ancestors -Frames $frames -Id $f.id)) {
            $a = $frames[$aid]
            if ($a.address -ceq $f.address -and $a.code_address -ceq $f.code_address) {
                if ($a.selector -ceq $f.selector) { $r2 += [pscustomobject]@{ outer = $aid; inner = $f.id; addr = $f.address; sel = $f.selector } }
                else { $callbacks += [pscustomobject]@{ outer = $aid; inner = $f.id; addr = $f.address; selOuter = $a.selector; selInner = $f.selector } }
            }
        }
    }
    "      R1 إطار بـ(code_address, selector)     : متحقق ($($frames.Count) إطار)"
    if ($r2.Count -eq 0) { "      R2 عودة بنفس (address, code, selector) : غير متحقق — 0 حالة" }
    else {
        "      R2 : متحقق في $($r2.Count) حالة"
        foreach ($x in $r2) { "         #{0} → #{1}  addr={2}…  sel={3}" -f $x.outer, $x.inner, $x.addr.Substring(0,10), $x.sel }
    }
    if ($callbacks.Count -gt 0) {
        "      عودات بـselector مختلف (callback)      : $($callbacks.Count)"
        foreach ($x in ($callbacks | Select-Object -First 5)) {
            "         #{0} → #{1}  addr={2}…  {3} ← {4}" -f $x.outer, $x.inner, $x.addr.Substring(0,10), $x.selInner, $x.selOuter
        }
    }
    Write-Host "      R4 · R5 · R6 : غير قابلة للتقييم — تحتاج AccessTimeline (RISK-01)" -ForegroundColor DarkGray

    # --- 5. المقارنة مع المخزَّن (تُقرأ الآن فقط) ---
    Write-Host "`n  [5] مقارنة مع metadata المخزَّنة" -ForegroundColor Yellow
    $meta = Read-JsonFile -Path (Join-Path $d.FullName "metadata.json")
    $rows = @(
        @{ n='canonical_trace_hash'; got=$hA;              want=$meta.canonical_trace_hash }
        @{ n='frames';               got=$frames.Count;    want=$meta.measured.frames }
        @{ n='max_call_depth';       got=$maxDepth;        want=$meta.measured.max_call_depth }
    )
    foreach ($r in $rows) {
        $same = ([string]$r.got -eq [string]$r.want)
        "      {0,-22} محسوب={1,-6} مخزَّن={2,-6} {3}" -f $r.n, $(if ($r.got.ToString().Length -gt 12) { $r.got.ToString().Substring(0,12) + "…" } else { $r.got }), $(if ($r.want.ToString().Length -gt 12) { $r.want.ToString().Substring(0,12) + "…" } else { $r.want }), $(if ($same) { "✓" } else { "✗" })
    }
    "      roles                  : " + ($meta.roles -join ' + ')
    "      frozen / expected      : $($meta.frozen) / $($meta.expected_written)"
}
Write-Host ""
Write-Host "  لا verdict صدر. حقائق مشتقة فقط." -ForegroundColor DarkGray
Write-Host ""
