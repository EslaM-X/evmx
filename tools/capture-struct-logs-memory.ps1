# capture-struct-logs-memory.ps1
#
# يلتقط `structLogs` **بذاكرة مفعّلة** — المصدر `S7`.
#
# لماذا `S7` لا استبدالُ `S6`:
#   `sources/` مقدَّسة وتدخل `content_hash` (`08 §1.0`). فإعادة التقاطها تكسر
#   هاش دليل مجمَّد. و`S7` **طبقة جديدة منفصلة**، والأصل يبقى كما جُمِّد.
#
# ولماذا `enableMemory` لا `disableMemory`:
#   `fixture-capture.ps1:140` أرسل `disableMemory:true`، وهو **لا أثر له** على
#   geth الحديث: الذاكرة مطفأة افتراضًا، والعَلَم الذي يشغّلها `enableMemory`.
#   فغياب الذاكرة عن `S6` كان **افتراضًا**، لا استجابةً لطلبنا (`13 §1`).
#
# والكلفة مقيسة لا مقدَّرة (`RISK-02`):
#   0004 —  1,125 خطوة :  0.37 ->   1.01 MB خام   (x2.76)
#   0002 — 13,135 خطوة :  6.77 ->  26.88 MB خام   (x3.97)  ·  مضغوط x1.79
#   0003 — 27,491 خطوة :  9.69 ->  98.19 MB خام   (x10.13) ·  مضغوط x2.92
#   النسبة تنمو مع الحجم لأن الذاكرة تكبر أثناء التنفيذ. والتخزين مضغوط،
#   فأكبر دليل 1.03 MB على القرص.
#
# والهاش على البايتات **غير المضغوطة**، كما في `08 §6`.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Fixture,
    # وضعٌ ثانٍ: معاملة ليست fixture بعد. يُلتقط معها S1 وS4 ليكتفي
    # الاختبار بهذه الطبقة — عنوان الجذر من S1، والتحقق التفاضلي من S4.
    [string]$TxHash,
    [string]$RepoRoot,
    [string]$OutDir,
    [string]$Url = 'https://docs-demo.quiknode.pro/',
    [string]$SourceNote = 'demo endpoint - ليس مزوّدًا معتمدًا; يُستعمل لأنه الوحيد المقيس الذي يخدم struct logger',
    [int]$TimeoutSec = 900,
    [long]$GzipThreshold = 2097152
)

$ErrorActionPreference = 'Stop'

if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot 'tests/fixtures/memory-traces' }

. (Join-Path $PSScriptRoot 'lib/canon-json.ps1')
. (Join-Path $PSScriptRoot 'lib/rpc-capture.ps1')

Initialize-Tls

if ($TxHash) {
    $txHash = $TxHash
}
else {
    $srcDir = Join-Path $RepoRoot "tests/fixtures/tx/$Fixture/sources"
    $s1 = Get-Content (Join-Path $srcDir 'S1.raw') -Raw -Encoding UTF8 | ConvertFrom-Json
    $txHash = $s1.hash
}

New-Item -ItemType Directory -Force -Path (Join-Path $OutDir $Fixture) | Out-Null

Write-Host "المضيف : $((([System.Uri]$Url)).Host)" -ForegroundColor Cyan
Write-Host "الدليل : $Fixture   ($txHash)" -ForegroundColor Cyan
Write-Host ""

$body = @{
    jsonrpc = '2.0'; id = 1; method = 'debug_traceTransaction'
    params  = @($txHash, @{ enableMemory = $true; disableStack = $false; disableStorage = $false })
} | ConvertTo-Json -Depth 6 -Compress

if ($TxHash) {
    foreach ($side in @(
            @{ id = 'S1'; method = 'eth_getTransactionByHash'; p = @($txHash) },
            @{ id = 'S4'; method = 'debug_traceTransaction'; p = @($txHash, @{ tracer = 'callTracer' }) })) {
        $b = @{ jsonrpc = '2.0'; id = 1; method = $side.method; params = $side.p } |
            ConvertTo-Json -Depth 6 -Compress
        $r = Invoke-WebRequest -Uri $Url -Method Post -Body $b `
            -ContentType 'application/json' -TimeoutSec $TimeoutSec -UseBasicParsing
        $slice = Get-RawResultSlice $r.Content
        [System.IO.File]::WriteAllBytes(
            (Join-Path $OutDir "$Fixture/$($side.id).raw"),
            [System.Text.Encoding]::UTF8.GetBytes($slice))
        Write-Host ("  {0} · {1:N0} بايت" -f $side.id, $slice.Length)
        Start-Sleep -Milliseconds 400
    }
}

# ── مرجع مستقل لعدد الخطوات، قبل الالتقاط الثقيل ───────────────────────
#
# `Invoke-WebRequest` **يقتطع** الردود الكبيرة صامتًا. ووقع ذلك فعلًا: ردٌّ
# من 461 ميجابايت وصل منقوصًا عند 279، فأنتج `Get-RawResultSlice` قطعةً
# **متوازنة الأقواس وصالحة JSON وناقصة** — 45,283 خطوة من 79,009.
#
# ومرّ لأن الفحص الوحيد كان «حقول memory > 0»، وهو يصدق على المقتطَع.
#
# فالمرجع يُجلب أولًا بلا ذاكرة (أخفّ بكثير)، ويُشترط تطابق العدد.
$refBody = @{ jsonrpc = '2.0'; id = 1; method = 'debug_traceTransaction'
              params = @($txHash, @{}) } | ConvertTo-Json -Depth 6 -Compress
$refResp = Invoke-WebRequest -Uri $Url -Method Post -Body $refBody `
    -ContentType 'application/json' -TimeoutSec $TimeoutSec -UseBasicParsing
$refSteps = Count-Substring -Haystack (Get-RawResultSlice $refResp.Content) -Needle '"op":'
Write-Host ("مرجع بلا ذاكرة : {0:N0} خطوة" -f $refSteps) -ForegroundColor DarkGray
# المزوّد يحدّ نداءات التتبّع بواحد في الثانية.
Start-Sleep -Seconds 3

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$resp = Invoke-WebRequest -Uri $Url -Method Post -Body $body `
    -ContentType 'application/json' -TimeoutSec $TimeoutSec -UseBasicParsing
$sw.Stop()

$text = $resp.Content
if ($text -match '"error"\s*:') { throw "الردّ يحمل خطأ: $($text.Substring(0, [Math]::Min(200, $text.Length)))" }

# `05 §3.4.1` — تُخزَّن حمولة result معزولة، بلا غلاف JSON-RPC.
$payload = Get-RawResultSlice $text
$bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
$rawHash = Get-Sha256Hex -Bytes $bytes

$steps = Count-Substring -Haystack $payload -Needle '"op":'
$withMem = Count-Substring -Haystack $payload -Needle '"memory":'

if ($withMem -eq 0) {
    throw "صفر حقل memory — الالتقاط لم يُفعّل الذاكرة، ولا يُخزَّن دليل لا يحمل ما التُقط لأجله"
}

# الحارس الحاسم: عددٌ ناقص = ردٌّ مقتطع، ولا يُخزَّن.
if ($steps -ne $refSteps) {
    throw ("عدد الخطوات {0:N0} يخالف المرجع {1:N0} — الردّ مقتطع. " -f $steps, $refSteps) +
          "لا يُخزَّن دليل ناقص يبدو كاملًا. الحدّ العملي لـInvoke-WebRequest نحو 280 ميجابايت."
}
if ($withMem -ne $steps) {
    throw ("حقول memory {0:N0} تخالف الخطوات {1:N0}" -f $withMem, $steps)
}

$stored = 'S7.raw'
if ($bytes.LongLength -gt $GzipThreshold) {
    $stored = 'S7.raw.gz'
    $fs = [System.IO.File]::Create((Join-Path $OutDir "$Fixture/$stored"))
    $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Compress)
    $gz.Write($bytes, 0, $bytes.Length); $gz.Close(); $fs.Close()
}
else {
    [System.IO.File]::WriteAllBytes((Join-Path $OutDir "$Fixture/$stored"), $bytes)
}

$onDisk = (Get-Item (Join-Path $OutDir "$Fixture/$stored")).Length

$manifest = [pscustomobject]@{
    schema        = '1'
    note          = 'structLogs captured with enableMemory=true. Stored OUTSIDE sources/ because sources/ is frozen and enters content_hash. Hash is over the UNCOMPRESSED payload.'
    fixture       = $Fixture
    tx_hash       = $txHash
    id            = 'S7'
    method        = 'debug_traceTransaction'
    tracer        = 'structLogs'
    config        = 'enableMemory=true'
    source_host   = ([System.Uri]$Url).Host
    source_note   = $SourceNote
    stored_as     = $stored
    payload_bytes = $bytes.LongLength
    on_disk_bytes = $onDisk
    steps         = $steps
    reference_steps = $refSteps
    steps_with_memory = $withMem
    raw_sha256    = $rawHash
    latency_ms    = [int]$sw.Elapsed.TotalMilliseconds
}
Write-AsciiJsonLf -Path (Join-Path $OutDir "$Fixture/manifest.json") -Object $manifest

Write-Host ("خطوات        : {0:N0}" -f $steps)
Write-Host ("منها بذاكرة  : {0:N0}" -f $withMem)
Write-Host ("الحمولة      : {0:N0} بايت  ({1:N2} MB)" -f $bytes.LongLength, ($bytes.LongLength / 1MB))
Write-Host ("على القرص    : {0:N0} بايت  ({1:N2} MB)" -f $onDisk, ($onDisk / 1MB))
Write-Host ("الزمن        : {0:N1}s" -f $sw.Elapsed.TotalSeconds)
Write-Host ""
Write-Host "CAPTURE OK" -ForegroundColor Green
