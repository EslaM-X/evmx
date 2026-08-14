<#
.SYNOPSIS
  حساب القياسات المشتقة من sources/ وكتابتها في measurements/derived.json.

.DESCRIPTION
  الفصل المفاهيمي الذي يفرضه هذا الملف:

      sources/       الأدلة الخام        — مقدَّسة، لا تتغيّر، تدخل في content_hash
      measurements/  قياسات مشتقة        — تُحسب بالأدوات، قابلة لإعادة التوليد، لا تدخل الهاش
      expected/      أحكام بشرية         — أي خصائص يجب أن تصح ولماذا
      metadata.json  هوية ووصف           — من هي هذه الـfixture وما دورها

  الرقم المحسوب ليس حكمًا بشريًا. عدد الإطارات و الـcanonical hash قياسات،
  ولا مكان لها في expected/ حتى لو كانت صحيحة.

  لا شبكة. الحساب من القرص فقط.
  يفشل إن تغيّر canonical_trace_hash عن آخر قيمة مسجَّلة — تغيّره يعني تغيّر
  المصدر أو قواعد الـcanonicalization، وكلاهما حدث يستحق التوقف لا التمرير.
#>

[CmdletBinding()]
param(
    [string]$Root = ".\tests\fixtures\tx",
    [string]$Fixture
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'lib\canon-json.ps1')

function Read-Src {
    param([string]$Dir, [string]$Name)
    $p = Join-Path $Dir $Name
    if (-not (Test-Path $p)) { return $null }
    if ($Name.EndsWith('.gz')) {
        $fs = [System.IO.File]::OpenRead($p)
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $ms = New-Object System.IO.MemoryStream; $gz.CopyTo($ms); $gz.Close(); $fs.Close()
        $b = $ms.ToArray(); $ms.Dispose(); return $b
    }
    return [System.IO.File]::ReadAllBytes($p)
}

function Flatten {
    param($Node, [int]$Depth, [int]$Parent, $Acc)
    $addr = $Node.to
    if ($Node.type -eq 'DELEGATECALL' -or $Node.type -eq 'CALLCODE') { $addr = $Node.from }
    $sel = $null
    if ($Node.input -and $Node.input.Length -ge 10) { $sel = $Node.input.Substring(0,10).ToLowerInvariant() }
    $id = $Acc.Count
    [void]$Acc.Add([pscustomobject]@{
        id=$id; parent=$Parent; depth=$Depth; type=$Node.type
        address=$addr; code_address=$Node.to; selector=$sel
        gasUsed=[Convert]::ToInt64($Node.gasUsed.Substring(2),16)
        logs=$(if ($Node.logs) { @($Node.logs).Count } else { 0 })
        childGas=$(if ($Node.calls) { ($Node.calls | ForEach-Object { [Convert]::ToInt64($_.gasUsed.Substring(2),16) } | Measure-Object -Sum).Sum } else { 0 })
        childCount=$(if ($Node.calls) { @($Node.calls).Count } else { 0 })
    })
    if ($Node.calls) { foreach ($c in $Node.calls) { Flatten -Node $c -Depth ($Depth+1) -Parent $id -Acc $Acc } }
}

$dirs = Get-ChildItem $Root -Directory | Sort-Object Name
if ($Fixture) { $dirs = $dirs | Where-Object { $_.Name -like "*$Fixture*" } }

foreach ($d in $dirs) {
    $srcDir = Join-Path $d.FullName "sources"
    if (-not (Test-Path (Join-Path $srcDir 'S4.raw'))) { continue }
    $mDir = Join-Path $d.FullName "measurements"
    New-Item -ItemType Directory -Force -Path $mDir | Out-Null
    $outPath = Join-Path $mDir "derived.json"

    $s4t = [System.Text.Encoding]::UTF8.GetString((Read-Src -Dir $srcDir -Name 'S4.raw'))
    $canon = (ConvertTo-Canon -Text $s4t -MaxDepth 2048).canon
    $hash = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($canon))

    $frames = New-Object 'System.Collections.Generic.List[object]'
    Flatten -Node ($s4t | ConvertFrom-Json) -Depth 0 -Parent -1 -Acc $frames
    $maxDepth = ($frames | Measure-Object -Property depth -Maximum).Maximum

    $types = [ordered]@{}
    foreach ($t in (($frames | ForEach-Object { $_.type }) | Sort-Object -Unique)) {
        $types[$t] = @($frames | Where-Object { $_.type -eq $t }).Count
    }

    $r2 = 0; $cb = 0
    foreach ($f in $frames) {
        $p = $f.parent
        while ($p -ge 0) {
            $anc = $frames[$p]
            if ($anc.address -ceq $f.address -and $anc.code_address -ceq $f.code_address) {
                if ($anc.selector -ceq $f.selector) { $r2++ } else { $cb++ }
            }
            $p = $anc.parent
        }
    }

    $nonRootViolations = @($frames | Where-Object { $_.id -ne 0 -and $_.childCount -gt 0 -and $_.childGas -gt $_.gasUsed }).Count

    $s6 = Read-Src -Dir $srcDir -Name 'S6.raw'
    if ($null -eq $s6) { $s6 = Read-Src -Dir $srcDir -Name 'S6.raw.gz' }
    $opcodes = 0; $s6bytes = 0; $s6gzip = 0
    if ($null -ne $s6) {
        $s6bytes = $s6.LongLength
        $s6gzip = Get-GzipSize -Bytes $s6
        $opcodes = Count-Substring -Haystack ([System.Text.Encoding]::UTF8.GetString($s6)) -Needle '"op":'
    }

    # حماية: الهاش لا يتغيّر بلا سبب معلن
    if (Test-Path $outPath) {
        $prev = Read-JsonFile -Path $outPath
        if ($prev.trace.canonical_trace_hash -and $prev.trace.canonical_trace_hash -ne $hash) {
            throw "$($d.Name): canonical_trace_hash تغيّر ($($prev.trace.canonical_trace_hash) → $hash). المصدر أو قواعد الـcanonicalization تغيّرت."
        }
    }

    $obj = [ordered]@{
        schema = "1"
        fixture = $d.Name
        note = "قياسات مشتقة تحسبها الأدوات من sources/. ليست أحكامًا بشرية ولا مصدرًا للحقيقة. قابلة لإعادة التوليد بالكامل بـtools/fixture-measure.ps1، ولا تدخل في content_hash."
        hash_alg = "sha256"
        trace = [ordered]@{
            canonical_trace_hash = $hash
            frames = $frames.Count
            max_call_depth = $maxDepth
            frame_types = $types
            frames_with_address_ne_code_address = @($frames | Where-Object { $_.address -cne $_.code_address }).Count
            total_logs = ($frames | Measure-Object -Property logs -Sum).Sum
        }
        gas = [ordered]@{
            root_gas_used = $frames[0].gasUsed
            root_children_gas_sum = $frames[0].childGas
            root_excess = ($frames[0].childGas - $frames[0].gasUsed)
            nonroot_monotonicity_violations = $nonRootViolations
        }
        reentrancy_shape = [ordered]@{
            note = "أشكال بنيوية فقط. R4-R6 تحتاج AccessTimeline وغير محسوبة هنا."
            r2_same_address_code_selector = $r2
            callback_pairs_different_selector = $cb
        }
        structlogs = [ordered]@{
            payload_bytes = $s6bytes
            gzip_bytes = $s6gzip
            opcode_count = $opcodes
        }
    }
    Write-JsonFile -Path $outPath -Object $obj -Depth 10
    "{0,-24} frames={1,-4} depth={2,-3} R2={3} callbacks={4,-3} excess={5,8:N0}  hash={6}…" -f `
        $d.Name, $frames.Count, $maxDepth, $r2, $cb, ($frames[0].childGas - $frames[0].gasUsed), $hash.Substring(0,14)
}
