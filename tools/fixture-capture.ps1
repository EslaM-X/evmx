<#
.SYNOPSIS
  EVMX — التقاط fixture حقيقي من endpoint (Track A).

.DESCRIPTION
  ينفّذ المرحلة `record` من دورة حياة الـFixtures Registry (docs/08 §4).
  يخزّن **حمولة result معزولة** لكل مصدر حسب docs/05 §3.4.1 — لا غلاف JSON-RPC،
  لأن حقل `id` يتغيّر بين نداءين ويجعل كل التقاط فريدًا بلا معنى.

  لا يكتب `expected/` — تلك مرحلة `review` ويكتبها إنسان (docs/08 §4).

.NOTES
  الـcanonicalizer والتجزئة من tools/lib/canon-json.ps1 — نسخة واحدة مشتركة.
  طبقة النقل هنا مبسّطة ومستقلة عن أداة فحص المزوّد عن قصد: تباعد النقل لا يكسر
  الحتمية، بينما تباعد الـcanonicalizer يكسرها — فالمشترك هو ما يجب أن يكون مشتركًا.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TxHash,
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$Id,
    [string]$Url = $env:EVMX_RPC_URL,
    [string]$Root = ".\tests\fixtures\tx",
    [string]$Category = "detector_known_negative",
    [string]$SourceNote = "smoke-test endpoint — ليس مزوّدًا معتمدًا",
    [long]$GzipThreshold = 2097152,
    [long]$MaxBytes = 268435456,
    [int]$TimeoutSec = 300,
    [int]$ThrottleMs = 1500,
    [switch]$SkipStructLogs
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot 'lib\canon-json.ps1')

if ([string]::IsNullOrWhiteSpace($Url)) { throw "لم يُمرَّر -Url ولا `$env:EVMX_RPC_URL." }
if ($TxHash -notmatch '^0x[0-9a-fA-F]{64}$') { throw "tx hash غير صالح شكليًا." }

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 12288
} catch { }
Add-Type -AssemblyName System.Net.Http | Out-Null

$handler = New-Object System.Net.Http.HttpClientHandler
try { $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate } catch { }
$http = New-Object System.Net.Http.HttpClient($handler)
$http.Timeout = [TimeSpan]::FromSeconds($TimeoutSec + 60)

$script:RpcSeq = 0

function Invoke-Raw {
    param([string]$Method, [string]$ParamsJson, [int]$Attempts = 4)
    # نداءات debug_* على endpoints عامة محدودة المعدل (شوهد: 1/sec).
    # التقاط الـfixture عملية بطيئة بطبيعتها، فالانتظار أرخص من الفشل.
    if ($Method -like 'debug_*') { Start-Sleep -Milliseconds $ThrottleMs }
    $script:RpcSeq++
    $body = '{"jsonrpc":"2.0","id":' + $script:RpcSeq + ',"method":"' + $Method + '","params":' + $ParamsJson + '}'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $sc = New-Object System.Net.Http.StringContent($body, [System.Text.Encoding]::UTF8, "application/json")
    $cts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TimeoutSec))
    $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $Url)
    $req.Content = $sc
    $resp = $http.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
    $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 65536
    $total = 0L
    while ($true) {
        $n = $stream.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $total += $n
        if ($total -gt $MaxBytes) { $ms.Dispose(); $resp.Dispose(); throw "الاستجابة تجاوزت $MaxBytes بايت" }
        $ms.Write($buf, 0, $n)
    }
    $bytes = $ms.ToArray(); $ms.Dispose(); $resp.Dispose(); $cts.Dispose()
    $sw.Stop()
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    if ($text.Substring(0, [Math]::Min(4096, $text.Length)) -match '"error"\s*:\s*\{') {
        $head = $text.Substring(0, [Math]::Min(300, $text.Length))
        if ($Attempts -gt 1 -and $head -match 'limited|rate|busy|capacity|try again|-32009') {
            Start-Sleep -Milliseconds ($ThrottleMs * 3)
            return Invoke-Raw -Method $Method -ParamsJson $ParamsJson -Attempts ($Attempts - 1)
        }
        throw "استجابة خطأ من الـendpoint على $Method : $head"
    }
    return @{ text = $text; latency = $sw.ElapsedMilliseconds }
}

# أقصى تداخل لمصفوفات "calls" — قياس فعلي لعمق النداءات، لا تقدير.
function Get-MaxCallDepth {
    param([string]$Canon)
    $stack = New-Object 'System.Collections.Generic.List[bool]'
    $max = 0; $inStr = $false; $i = 0
    while ($i -lt $Canon.Length) {
        $ch = $Canon[$i]
        if ($inStr) {
            if ($ch -eq '\') { $i++ }
            elseif ($ch -eq '"') { $inStr = $false }
        }
        else {
            if ($ch -eq '"') { $inStr = $true }
            elseif ($ch -eq '[') {
                # '"calls":' طوله 8 محارف وينتهي عند الحرف السابق لـ'['
                $isCalls = ($i -ge 8 -and $Canon.Substring($i - 8, 8) -ceq '"calls":')
                [void]$stack.Add($isCalls)
                $cnt = 0
                foreach ($b in $stack) { if ($b) { $cnt++ } }
                if ($cnt -gt $max) { $max = $cnt }
            }
            elseif ($ch -eq ']') { if ($stack.Count -gt 0) { $stack.RemoveAt($stack.Count - 1) } }
        }
        $i++
    }
    return $max
}

$dir = Join-Path $Root ("{0}-{1}" -f $Id, $Name)
$srcDir = Join-Path $dir "sources"
New-Item -ItemType Directory -Force -Path $srcDir | Out-Null

$hostName = '<unknown>'
try { $hostName = ([System.Uri]$Url).Host } catch { }
$fingerprint = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($hostName))

Write-Host ""
Write-Host "EVMX fixture capture — $Id-$Name" -ForegroundColor Cyan
Write-Host "tx     : $TxHash"
Write-Host "source : $hostName   (الـURL لا يُخزَّن)"
Write-Host ""

$plan = @(
    @{ id='S1'; method='eth_getTransactionByHash';  p='["' + $TxHash + '"]';                                                          tracer=$null }
    @{ id='S2'; method='eth_getTransactionReceipt'; p='["' + $TxHash + '"]';                                                          tracer=$null }
    @{ id='S4'; method='debug_traceTransaction';    p='["' + $TxHash + '",{"tracer":"callTracer","tracerConfig":{"withLog":true}}]';   tracer='callTracer' }
    @{ id='S5'; method='debug_traceTransaction';    p='["' + $TxHash + '",{"tracer":"prestateTracer","tracerConfig":{"diffMode":true}}]'; tracer='prestateTracer/diffMode' }
)
if (-not $SkipStructLogs) {
    $plan += @{ id='S6'; method='debug_traceTransaction'; p='["' + $TxHash + '",{"disableMemory":true,"disableStack":false,"disableStorage":false,"enableReturnData":false}]'; tracer='structLogs' }
}

$manifest = New-Object 'System.Collections.Generic.List[object]'
$blockNumber = $null; $chainId = $null
$canonicalTraceHash = $null; $frames = 0; $maxDepth = 0; $opcodes = 0
$structPayload = 0; $structGzip = 0

# chain id أولًا — جزء من هوية الـfixture
$r = Invoke-Raw -Method 'eth_chainId' -ParamsJson '[]'
$chainId = (Get-RawResultSlice $r.text).Trim().Trim('"')

foreach ($step in $plan) {
    Write-Host ("  {0}  {1,-26}" -f $step.id, $step.method) -NoNewline
    $res = Invoke-Raw -Method $step.method -ParamsJson $step.p

    # §3.4.1 — نخزّن حمولة result معزولة، لا الغلاف
    $payload = Get-RawResultSlice $res.text
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
    $rawHash = Get-Sha256Hex -Bytes $payloadBytes

    $canonHash = $null
    if ($payloadBytes.LongLength -le 33554432) {
        try {
            $c = ConvertTo-Canon -Text $payload
            $canonHash = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($c.canon))
            if ($step.tracer -eq 'callTracer') {
                $canonicalTraceHash = $canonHash
                $frames = Count-Substring -Haystack $c.canon -Needle '"type":'
                $maxDepth = Get-MaxCallDepth -Canon $c.canon
            }
        }
        catch { Write-Host "  [canon فشل: $($_.Exception.Message)]" -ForegroundColor Yellow }
    }

    if ($step.id -eq 'S1') {
        if ($payload -match '"blockNumber"\s*:\s*"(0x[0-9a-fA-F]+)"') { $blockNumber = $Matches[1] }
    }
    if ($step.tracer -eq 'structLogs') {
        $opcodes = Count-Substring -Haystack $payload -Needle '"op":'
        $structPayload = $payloadBytes.LongLength
        $structGzip = Get-GzipSize -Bytes $payloadBytes
    }

    $stored = "$($step.id).raw"
    if ($payloadBytes.LongLength -gt $GzipThreshold) {
        # docs/08 §6: يُخزَّن مضغوطًا، والـhash يظل على البايتات غير المضغوطة
        $stored = "$($step.id).raw.gz"
        $fs = [System.IO.File]::Create((Join-Path $srcDir $stored))
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Compress)
        $gz.Write($payloadBytes, 0, $payloadBytes.Length); $gz.Close(); $fs.Close()
    }
    else {
        [System.IO.File]::WriteAllBytes((Join-Path $srcDir $stored), $payloadBytes)
    }

    [void]$manifest.Add([ordered]@{
        id = $step.id; method = $step.method; tracer = $step.tracer
        stored_as = $stored; payload_bytes = $payloadBytes.LongLength
        raw_sha256 = $rawHash; canonical_sha256 = $canonHash
        latency_ms = $res.latency
    })
    Write-Host ("  {0,12:N0} بايت  →  {1}" -f $payloadBytes.LongLength, $stored) -ForegroundColor Green
}

# S3 — رأس الـblock
if ($blockNumber) {
    $res = Invoke-Raw -Method 'eth_getBlockByNumber' -ParamsJson ('["' + $blockNumber + '",false]')
    $payload = Get-RawResultSlice $res.text
    $pb = [System.Text.Encoding]::UTF8.GetBytes($payload)
    [System.IO.File]::WriteAllBytes((Join-Path $srcDir "S3.raw"), $pb)
    $c = ConvertTo-Canon -Text $payload
    [void]$manifest.Add([ordered]@{
        id = 'S3'; method = 'eth_getBlockByNumber'; tracer = $null
        stored_as = 'S3.raw'; payload_bytes = $pb.LongLength
        raw_sha256 = (Get-Sha256Hex -Bytes $pb)
        canonical_sha256 = (Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($c.canon)))
        latency_ms = $res.latency
    })
    Write-Host ("  S3  {0,-26}  {1,12:N0} بايت  →  S3.raw" -f 'eth_getBlockByNumber', $pb.LongLength) -ForegroundColor Green
}

$manifestObj = [ordered]@{
    schema = "1"
    note = "حمولة result معزولة لكل مصدر — بلا غلاف JSON-RPC (docs/05 §3.4.1)"
    hash_alg = "sha256"
    sources = [object[]]$manifest.ToArray()
}
$mj = ConvertTo-Json $manifestObj -Depth 8
Write-JsonFile -Path (Join-Path $srcDir "manifest.json") -Object $manifestObj

$meta = [ordered]@{
    schema = "1"
    name = $Name
    id = $Id
    category = $Category
    chain_id = $chainId
    network = "mainnet"
    block = $blockNumber
    tx_hash = $TxHash
    canonical_trace_hash = $canonicalTraceHash
    measured = [ordered]@{
        frames = $frames
        max_call_depth = $maxDepth
        structlogs_opcodes = $opcodes
        structlogs_payload_bytes = $structPayload
        structlogs_gzip_bytes = $structGzip
    }
    captured = [ordered]@{
        source_host = $hostName
        provider_fingerprint = $fingerprint
        source_note = $SourceNote
        tool = "evmx fixture-capture"
        canon_impl = "tools/lib/canon-json.ps1"
    }
    frozen = $false
    expected_written = $false
}
$mjson = ConvertTo-Json $meta -Depth 8
Write-JsonFile -Path (Join-Path $dir "metadata.json") -Object $meta

Write-Host ""
Write-Host "  frames            : $frames"
Write-Host "  max call depth    : $maxDepth"
if ($opcodes -gt 0) { Write-Host "  opcodes           : $opcodes" }
Write-Host "  canonical trace   : $canonicalTraceHash"
Write-Host "  → $dir" -ForegroundColor Cyan
Write-Host ""
$http.Dispose()
