<#
.SYNOPSIS
  عرض fixture للمراجعة البشرية على المستويات الخمسة (docs/08 §4 — مرحلة review).

.DESCRIPTION
  **هذه الأداة تعرض ولا تحكم.** لا تكتب expected/ ولا تعدّل أي ملف.
  الغرض أن يرى إنسان ما التُقط فعلًا قبل أن يصبح مرجعًا للاختبارات.

  تتحقق آليًا مما يمكن التحقق منه (تطابق الهاشات، غياب الغلاف، اتساق الحقول)
  وتعرض ما يحتاج حكمًا بشريًا (بنية الـframes).
#>

[CmdletBinding()]
param(
    [string]$Root = ".\tests\fixtures\tx",
    [string]$Fixture,
    [int]$HeadTail = 220
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'lib\canon-json.ps1')

function Read-Source {
    param([string]$Dir, [string]$Stored)
    $p = Join-Path $Dir $Stored
    if ($Stored.EndsWith('.gz')) {
        $fs = [System.IO.File]::OpenRead($p)
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $ms = New-Object System.IO.MemoryStream
        $gz.CopyTo($ms); $gz.Close(); $fs.Close()
        $b = $ms.ToArray(); $ms.Dispose()
        return $b
    }
    return [System.IO.File]::ReadAllBytes($p)
}

function Show-Frames {
    param($Node, [int]$Depth = 0, [ref]$Counter, [ref]$Types, [ref]$Flags)
    $Counter.Value++
    $pad = "  " * $Depth
    $t = $Node.type
    if (-not $Types.Value.ContainsKey($t)) { $Types.Value[$t] = 0 }
    $Types.Value[$t]++

    $inLen = 0; if ($Node.input) { $inLen = [Math]::Max(0, ($Node.input.Length - 2) / 2) }
    $outLen = 0; if ($Node.output) { $outLen = [Math]::Max(0, ($Node.output.Length - 2) / 2) }
    $sel = "—"
    if ($Node.input -and $Node.input.Length -ge 10) { $sel = $Node.input.Substring(0, 10) }
    $val = "0x0"; if ($Node.value) { $val = $Node.value }
    $err = ""
    if ($Node.error) { $err = "  ERROR=" + $Node.error; $Flags.Value['error'] = $true }
    if ($Node.revertReason) { $err += "  REVERT=" + $Node.revertReason; $Flags.Value['revert'] = $true }
    if ($t -eq 'DELEGATECALL') { $Flags.Value['delegatecall'] = $true }
    if ($t -eq 'STATICCALL') { $Flags.Value['staticcall'] = $true }
    if ($t -like 'CREATE*') { $Flags.Value['create'] = $true }

    "{0}[{1,-13}] {2}…{3} → {4}…{5}  sel={6} in={7}B out={8}B val={9} gas={10} used={11}{12}" -f `
        $pad, $t,
        $Node.from.Substring(0, 8), $Node.from.Substring($Node.from.Length - 4),
        $(if ($Node.to) { $Node.to.Substring(0, 8) } else { "  (create)" }),
        $(if ($Node.to) { $Node.to.Substring($Node.to.Length - 4) } else { "" }),
        $sel, $inLen, $outLen, $val, $Node.gas, $Node.gasUsed, $err

    if ($Node.calls) { foreach ($c in $Node.calls) { Show-Frames -Node $c -Depth ($Depth + 1) -Counter $Counter -Types $Types -Flags $Flags } }
}

$dirs = Get-ChildItem $Root -Directory | Sort-Object Name
if ($Fixture) { $dirs = $dirs | Where-Object { $_.Name -like "*$Fixture*" } }

foreach ($d in $dirs) {
    $meta = Read-JsonFile -Path (Join-Path $d.FullName "metadata.json")
    $man  = Read-JsonFile -Path (Join-Path $d.FullName "sources\manifest.json")
    $srcDir = Join-Path $d.FullName "sources"

    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkCyan
    Write-Host ("  $($d.Name)") -ForegroundColor Cyan
    Write-Host ("=" * 78) -ForegroundColor DarkCyan

    Write-Host "`n[1] SOURCE INTEGRITY" -ForegroundColor Yellow
    "  tx_hash              : $($meta.tx_hash)"
    "  block                : $($meta.block)"
    "  chain_id             : $($meta.chain_id)   network=$($meta.network)"
    "  category             : $($meta.category)"
    "  source_host          : $($meta.captured.source_host)"
    "  provider_fingerprint : $($meta.captured.provider_fingerprint)"
    "  source_note          : $($meta.captured.source_note)"
    "  frozen               : $($meta.frozen)      expected_written : $($meta.expected_written)"

    # تطابق الهاشات المخزَّنة مع الملفات الفعلية
    $bad = @()
    foreach ($s in $man.sources) {
        $bytes = Read-Source -Dir $srcDir -Stored $s.stored_as
        $h = Get-Sha256Hex -Bytes $bytes
        if ($h -ne $s.raw_sha256) { $bad += "$($s.id) (مخزَّن=$($s.raw_sha256) فعلي=$h)" }
        if ($bytes.LongLength -ne $s.payload_bytes) { $bad += "$($s.id) حجم مختلف" }
    }
    if ($bad.Count -eq 0) { Write-Host "  ✓ كل raw_sha256 يطابق الملفات الفعلية ($($man.sources.Count) مصدر)" -ForegroundColor Green }
    else { Write-Host "  ✗ عدم تطابق: $($bad -join '; ')" -ForegroundColor Red }

    # اتساق tx_hash و block بين metadata والمصادر
    $s1 = [System.Text.Encoding]::UTF8.GetString((Read-Source -Dir $srcDir -Stored 'S1.raw'))
    $txInS1 = $null; if ($s1 -match '"hash"\s*:\s*"(0x[0-9a-f]{64})"') { $txInS1 = $Matches[1] }
    $blkInS1 = $null; if ($s1 -match '"blockNumber"\s*:\s*"(0x[0-9a-f]+)"') { $blkInS1 = $Matches[1] }
    if ($txInS1 -eq $meta.tx_hash) { Write-Host "  ✓ tx_hash يطابق S1" -ForegroundColor Green } else { Write-Host "  ✗ tx_hash لا يطابق S1 ($txInS1)" -ForegroundColor Red }
    if ($blkInS1 -eq $meta.block) { Write-Host "  ✓ block يطابق S1" -ForegroundColor Green } else { Write-Host "  ✗ block لا يطابق S1 ($blkInS1)" -ForegroundColor Red }

    Write-Host "`n[3] CANONICALIZATION" -ForegroundColor Yellow
    $s4bytes = Read-Source -Dir $srcDir -Stored 'S4.raw'
    $s4 = [System.Text.Encoding]::UTF8.GetString($s4bytes)
    $env1 = $s4.Contains('"jsonrpc"')
    $env2 = $s4 -match '^\s*\{\s*"(id|jsonrpc)"'
    if (-not $env1 -and -not $env2) { Write-Host "  ✓ لا أثر لغلاف JSON-RPC في المصدر المخزَّن (لا jsonrpc ولا id)" -ForegroundColor Green }
    else { Write-Host "  ✗ الغلاف موجود في المصدر — يخالف 05 §3.4.1" -ForegroundColor Red }
    $c = ConvertTo-Canon -Text $s4 -MaxDepth 2048
    $h = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($c.canon))
    if ($h -eq $meta.canonical_trace_hash) { Write-Host "  ✓ canonical_trace_hash يُعاد إنتاجه من المصدر" -ForegroundColor Green }
    else { Write-Host "  ✗ canonical hash مختلف! مخزَّن=$($meta.canonical_trace_hash) محسوب=$h" -ForegroundColor Red }
    "  canonical_trace_hash : $($meta.canonical_trace_hash)"
    if ($c.notes.Count -gt 0) { Write-Host "  ملاحظات canon: $($c.notes -join ', ')" -ForegroundColor Yellow }

    Write-Host "`n[2] TRACE INTEGRITY — شجرة الـframes" -ForegroundColor Yellow
    $tree = $s4 | ConvertFrom-Json
    $cnt = 0; $types = @{}; $flags = @{}
    Show-Frames -Node $tree -Depth 0 -Counter ([ref]$cnt) -Types ([ref]$types) -Flags ([ref]$flags)
    ""
    "  frames (بالعدّ الشجري)  : $cnt"
    "  frames (في metadata)    : $($meta.measured.frames)"
    if ($cnt -ne $meta.measured.frames) { Write-Host "  ✗ اختلاف في عدد الـframes" -ForegroundColor Red } else { Write-Host "  ✓ متطابق" -ForegroundColor Green }
    "  أنواع الـframes         : " + (($types.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '  ')
    "  خصائص موجودة           : " + $(if ($flags.Count) { ($flags.Keys | Sort-Object) -join ', ' } else { "—" })

    Write-Host "`n[4] DERIVED METADATA" -ForegroundColor Yellow
    "  max_call_depth           : $($meta.measured.max_call_depth)"
    "  structlogs_opcodes       : $($meta.measured.structlogs_opcodes)"
    "  structlogs_payload_bytes : $('{0:N0}' -f $meta.measured.structlogs_payload_bytes)"
    "  structlogs_gzip_bytes    : $('{0:N0}' -f $meta.measured.structlogs_gzip_bytes)"
    Write-Host "  ملاحظة: كل ما فوق مشتق ويُعاد حسابه بـfixture-remeasure.ps1 — ليس مرجعًا مستقلًا" -ForegroundColor DarkGray

    Write-Host "`n[5] FIXTURE BOUNDARIES" -ForegroundColor Yellow
    $expDir = Join-Path $d.FullName "expected"
    if (Test-Path $expDir) { Write-Host "  ✗ expected/ موجود قبل المراجعة!" -ForegroundColor Red }
    else { Write-Host "  ✓ لا يوجد expected/ — لم يُولَّد شيء من مخرج الأداة" -ForegroundColor Green }
    "  المصادر المخزَّنة        : " + (($man.sources | ForEach-Object { $_.id }) -join ', ')

    Write-Host "`n  callTracer — أول $HeadTail حرف:" -ForegroundColor DarkGray
    "  " + $s4.Substring(0, [Math]::Min($HeadTail, $s4.Length))
    Write-Host "`n  callTracer — آخر $HeadTail حرف:" -ForegroundColor DarkGray
    "  " + $s4.Substring([Math]::Max(0, $s4.Length - $HeadTail))
}
Write-Host ""
