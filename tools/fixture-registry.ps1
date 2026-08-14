<#
.SYNOPSIS
  توليد/تحقّق فهرس الـFixtures Registry (docs/08 §3 و§7).

.DESCRIPTION
  -Verify  : يعيد حساب content_hash لكل fixture مجمَّد ويفشل عند أي اختلاف.
  الافتراضي: يعيد توليد registry.json.

  content_hash = sha256 على تسلسل canonical من (مسار نسبي, sha256(المحتوى))
  مرتَّبًا ببايتات المسار. أي تعديل صامت في fixture مجمَّد يكسر البناء.
#>

[CmdletBinding()]
param(
    [string]$Root = ".\tests\fixtures",
    [switch]$Verify
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'lib\canon-json.ps1')

function Get-FixtureContentHash {
    param([string]$Dir)
    # الهاش يغطي sources/ فقط — الأدلة، لا الوصف.
    # metadata.json و notes.md كلاهما توثيق بشري يتطوّر أثناء المراجعة وبعدها؛
    # إدخالهما كان يعني أن تصحيح خطأ مطبعي في ملاحظة يكسر البناء بعد التجميد.
    $srcDir = Join-Path $Dir "sources"
    if (-not (Test-Path $srcDir)) { return $null }
    $files = Get-ChildItem $srcDir -Recurse -File | Sort-Object { $_.FullName }
    $sb = New-Object System.Text.StringBuilder
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($srcDir.Length).TrimStart('\','/').Replace('\','/')
        $h = Get-Sha256Hex -Bytes ([System.IO.File]::ReadAllBytes($f.FullName))
        [void]$sb.Append($rel).Append("`0").Append($h).Append("`n")
    }
    return Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($sb.ToString()))
}

$txRoot = Join-Path $Root "tx"
$entries = New-Object 'System.Collections.Generic.List[object]'
$counts = @{}
$failed = @()

foreach ($d in (Get-ChildItem $txRoot -Directory | Sort-Object Name)) {
    $metaPath = Join-Path $d.FullName "metadata.json"
    if (-not (Test-Path $metaPath)) { continue }
    $meta = Read-JsonFile -Path $metaPath
    $derivedPath = Join-Path $d.FullName "measurements\derived.json"
    if (-not (Test-Path $derivedPath)) { throw "$($d.Name): measurements/derived.json غير موجود — شغّل fixture-measure.ps1 أولًا." }
    $derived = Read-JsonFile -Path $derivedPath
    $hash = Get-FixtureContentHash -Dir $d.FullName
    [void]$entries.Add([ordered]@{
        id = $meta.id
        path = "tx/" + $d.Name
        category = $meta.category
        roles = [string[]]$(if ($meta.roles) { $meta.roles } else { @($meta.category) })
        tx_hash = $meta.tx_hash
        canonical_trace_hash = $derived.trace.canonical_trace_hash
        frames = $derived.trace.frames
        max_call_depth = $derived.trace.max_call_depth
        content_hash = $hash
        frozen = [bool]$meta.frozen
    })
    if (-not $counts.ContainsKey($meta.category)) { $counts[$meta.category] = 0 }
    $counts[$meta.category]++
}

$regPath = Join-Path $Root "registry.json"

if ($Verify) {
    if (-not (Test-Path $regPath)) { throw "registry.json غير موجود." }
    $old = Read-JsonFile -Path $regPath
    foreach ($e in $entries) {
        $prev = $old.fixtures | Where-Object { $_.id -eq $e.id }
        if (-not $prev) { "  جديد    : $($e.path)"; continue }
        if ($prev.frozen -and $prev.content_hash -ne $e.content_hash) {
            $failed += $e.path
            Write-Host "  تغيّر    : $($e.path)  (مجمَّد!)" -ForegroundColor Red
        }
        else { "  ثابت    : $($e.path)" }
    }
    if ($failed.Count -gt 0) { throw "fixtures مجمَّدة تغيّرت: $($failed -join ', ')" }
    Write-Host "  REGISTRY OK" -ForegroundColor Green
    exit 0
}

$countsOrdered = [ordered]@{}
foreach ($k in ($counts.Keys | Sort-Object)) { $countsOrdered[$k] = $counts[$k] }

$reg = [ordered]@{
    schema = "1"
    role_semantics = [ordered]@{
        detector_known_negative = "دور مرجعي محدود بالـdetector وبالأدلة: يجب ألا يصدر مرشّح عن هذه الـfixture من الأدلة المتاحة وشروط المواصفة المقيَّمة. **ليس حكمًا على المعاملة** ولا ادعاءً بخلوها من الثغرة. الشروط غير المقيَّمة تُذكر في detector_known_negative_reason."
        detector_known_positive = "يجب أن يصدر مرشّح بمجموعة أدلة محددة. لا يوجد مثيل بعد."
        edge_delegatecall = "خاصية بنيوية: تحتوي إطارات يختلف فيها address عن code_address."
        edge_size = "خاصية بنيوية: حجم أو عمق يختبر حدود المعالجة."
    }
    note = "content_hash يغطي sources/ فقط — الأدلة لا الوصف. metadata.json و notes.md توثيق بشري يتطوّر. القياسات المشتقة في measurements/derived.json وتُعاد بـfixture-measure.ps1"
    hash_alg = "sha256"
    counts = $countsOrdered
    fixtures = [object[]]$entries.ToArray()
}
Write-JsonFile -Path $regPath -Object $reg
foreach ($e in $entries) { "  {0,-22} {1,-16} frames={2,-4} depth={3,-3} {4}" -f $e.path, $e.category, $e.frames, $e.max_call_depth, $e.content_hash.Substring(0,18) }
Write-Host ""
Write-Host "  → $regPath" -ForegroundColor Cyan
