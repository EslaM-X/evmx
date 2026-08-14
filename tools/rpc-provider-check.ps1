<#
.SYNOPSIS
  EVMX — RPC provider capability check (OQ-01).

.DESCRIPTION
  يحسم قدرات endpoint واحد بنتيجة قابلة للتكرار، بدل الاعتماد على ما يقوله المزوّد عن نفسه.
  P1..P5 = متطلبات إجبارية (gating). P6 = قياس فقط، لا يؤثر على القرار.
  الحالات الأربع: PASS / FAIL / INCONCLUSIVE / SKIPPED.
  فشل واحد في متطلب إجباري = REJECT. لا scoring يعوّض متطلبًا ساقطًا.

.PARAMETER Name
  اسم وصفي للمزوّد. يظهر في التقرير. لا يُشتق منه أي سلوك.

.PARAMETER Url
  الـendpoint. لو غير ممرَّر، يُقرأ من $env:EVMX_RPC_URL (يُفضَّل — يمنع دخوله في سجل الأوامر).
  لا يُكتب في أي ملف مخرجات إطلاقًا. راجع docs/07-threat-model.md T-10.

.EXAMPLE
  .\rpc-provider-check.ps1 -Name "provider-a" -Url "https://host/v2/KEY"

.EXAMPLE
  $env:EVMX_RPC_URL = "https://host/v2/KEY"
  .\rpc-provider-check.ps1 -Name "self-hosted-geth"

.NOTES
  هذه الأداة تُنتج تقريرًا، لا تُنتج proof artifact.
  لذلك تستخدم SHA-256 للتجزئة، بينما محرك الإثبات يستخدم keccak256 (docs/05 D-10).
  الـcanonicalization هنا تطبيق مبسّط لقواعد docs/05 §3 لغرض واحد: مقارنة استجابتين.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Name,
    [string]$Url = $env:EVMX_RPC_URL,
    [string]$OutDir = ".\provider-check",
    [string]$TxHash,
    [string]$ArchiveBlock,
    [int]$HistoryDepth = 128,
    # عميق عن قصد (~سنتين). عمق 50k يمرّ عليه عقد بحالة محتفَظ بها جزئيًا،
    # بينما EVMX لازم يتتبّع أي معاملة تاريخية مهما قدُمت.
    [int]$ArchiveDepth = 5000000,
    [int]$SampleTx = 2,
    [int]$TimeoutSec = 60,
    [int]$StructLogsTimeoutSec = 240,
    [long]$StructLogsMaxBytes = 268435456,
    [long]$CanonMaxBytes = 8388608,
    [int]$MaxCanonDepth = 512,
    [string[]]$AuthHeader,
    [int]$Retries = 3,
    [switch]$SkipStructLogs
)

$ErrorActionPreference = "Stop"

# نسخة واحدة من الـcanonicalizer والتجزئة — راجع tools/lib/canon-json.ps1
. (Join-Path $PSScriptRoot 'lib\canon-json.ps1')

if ($PSVersionTable.PSVersion.Major -lt 5) {
    throw "PowerShell 5.0+ مطلوب (الـscript يستخدم classes)."
}
if ([string]::IsNullOrWhiteSpace($Url)) {
    throw "لم يُمرَّر -Url ولا $env:EVMX_RPC_URL."
}

# ============================================================================
# Canonical JSON — تطبيق مبسّط لقواعد docs/05 §3، لغرض المقارنة فقط
# ============================================================================


# ============================================================================
# أدوات مساعدة
# ============================================================================

$script:Lines = New-Object 'System.Collections.Generic.List[string]'

function Say {
    param([string]$Text = "", [string]$Color = "Gray", [switch]$ConsoleOnly)
    Write-Host $Text -ForegroundColor $Color
    if (-not $ConsoleOnly) { [void]$script:Lines.Add($Text) }
}

# JSON بأحرف ASCII فقط: أي حرف فوق 127 يُهرَّب \uXXXX.
# السبب: ملف بلا BOM يُقرأ على ويندوز بترميز النظام فيظهر مشوّهًا.
# JSON صالح تمامًا بهذا الشكل، وأي parser يعيد النص العربي سليمًا.


function Get-RedactedUrl {
    param([string]$U)
    try {
        $u2 = [System.Uri]$U
        $path = $u2.AbsolutePath
        $segs = $path.Trim('/').Split('/')
        for ($i = 0; $i -lt $segs.Length; $i++) {
            if ($segs[$i].Length -ge 12 -or $segs[$i] -match '^[A-Za-z0-9_\-]{8,}$') {
                if ($segs[$i] -notmatch '^(v[0-9]+|rpc|eth|mainnet|sepolia|holesky|api)$') {
                    $segs[$i] = '<REDACTED>'
                }
            }
        }
        $shown = $u2.Scheme + '://' + $u2.Host
        if ($u2.Port -gt 0 -and -not $u2.IsDefaultPort) { $shown += ':' + $u2.Port }
        if ($segs.Length -gt 0 -and $segs[0] -ne '') { $shown += '/' + ($segs -join '/') }
        if ($u2.Query.Length -gt 0) { $shown += '?<REDACTED>' }
        return $shown
    }
    catch { return '<UNPARSEABLE_URL>' }
}







# تصنيف الخطأ → أي حالة من الأربع.
# القاعدة: الغموض يذهب إلى INCONCLUSIVE، لا إلى FAIL. (docs/07 INV-5)
function Get-ErrorClass {
    param([int]$HttpStatus, [int]$RpcCode, [string]$Message)
    $m = ''
    if ($Message) { $m = $Message.ToLowerInvariant() }

    if ($HttpStatus -eq 429) { return @{ state = 'INCONCLUSIVE'; reason = "HTTP 429 — rate limited" } }
    if ($HttpStatus -eq 401 -or $HttpStatus -eq 403) { return @{ state = 'INCONCLUSIVE'; reason = "HTTP $HttpStatus — auth/plan؛ القدرة غير محسومة" } }
    if ($HttpStatus -ge 500) { return @{ state = 'INCONCLUSIVE'; reason = "HTTP $HttpStatus — عطل مؤقت في الخادم" } }
    if ($HttpStatus -eq -1)  { return @{ state = 'INCONCLUSIVE'; reason = "خطأ نقل/مهلة: $Message" } }

    if ($RpcCode -eq -32601) { return @{ state = 'FAIL'; reason = "JSON-RPC -32601 — method غير مدعوم" } }
    if ($RpcCode -eq -32602) { return @{ state = 'FAIL'; reason = "JSON-RPC -32602 — الوسائط/الـtracer غير مقبولة: $Message" } }

    foreach ($p in @('missing trie node','state is not available','required historical state',
                     'state unavailable','not available on','unsupported','is not supported',
                     'no historical state','pruned','archive')) {
        if ($m.Contains($p)) { return @{ state = 'FAIL'; reason = "القدرة غير متاحة: $Message" } }
    }
    foreach ($p in @('rate','limit','quota','capacity','busy','timeout','timed out','try again','overloaded')) {
        if ($m.Contains($p)) { return @{ state = 'INCONCLUSIVE'; reason = "حد/ضغط مؤقت: $Message" } }
    }
    if ($RpcCode -ne 0) { return @{ state = 'INCONCLUSIVE'; reason = "JSON-RPC $RpcCode — غير مصنَّف: $Message" } }
    return @{ state = 'INCONCLUSIVE'; reason = "غير مصنَّف: $Message" }
}

# ============================================================================
# طبقة النقل
# ============================================================================
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 12288  # Tls13 لو متاح
}
catch { }

Add-Type -AssemblyName System.Net.Http | Out-Null

$script:Handler = New-Object System.Net.Http.HttpClientHandler
try {
    $script:Handler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
} catch { }
$script:Http = New-Object System.Net.Http.HttpClient($script:Handler)
$script:Http.Timeout = [TimeSpan]::FromSeconds([Math]::Max($TimeoutSec, $StructLogsTimeoutSec) + 30)

$script:RpcId = 0

function Read-BoundedBytes {
    param([System.Net.Http.HttpResponseMessage]$Resp, [long]$MaxBytes)
    $stream = $Resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 65536
    $total = 0L
    while ($true) {
        $n = $stream.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $total += $n
        if ($total -gt $MaxBytes) {
            $ms.Dispose()
            return @{ truncated = $true; bytes = $null; size = $total }
        }
        $ms.Write($buf, 0, $n)
    }
    $out = $ms.ToArray()
    $ms.Dispose()
    return @{ truncated = $false; bytes = $out; size = $out.LongLength }
}

function Invoke-Rpc {
    param(
        [string]$Method,
        [object[]]$Params = @(),
        [int]$Timeout = 0,
        [long]$MaxBytes = 0,
        [int]$Attempts = 0
    )
    if ($Timeout -le 0)  { $Timeout  = $TimeoutSec }
    if ($MaxBytes -le 0) { $MaxBytes = $CanonMaxBytes * 4 }
    if ($Attempts -le 0) { $Attempts = $Retries }

    $script:RpcId++
    $payload = @{ jsonrpc = "2.0"; id = $script:RpcId; method = $Method; params = $Params }
    $body = ConvertTo-Json $payload -Depth 12 -Compress

    $lastClass = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $Url)
            $req.Content = New-Object System.Net.Http.StringContent($body, [System.Text.Encoding]::UTF8, "application/json")
            if ($AuthHeader) {
                foreach ($h in $AuthHeader) {
                    $idx = $h.IndexOf(':')
                    if ($idx -gt 0) {
                        [void]$req.Headers.TryAddWithoutValidation($h.Substring(0, $idx).Trim(), $h.Substring($idx + 1).Trim())
                    }
                }
            }
            $cts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($Timeout))
            $resp = $script:Http.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
            $status = [int]$resp.StatusCode
            $wire = -1L
            if ($resp.Content.Headers.ContentLength -ne $null) { $wire = [long]$resp.Content.Headers.ContentLength }

            if ($wire -gt $MaxBytes) {
                $sw.Stop(); $resp.Dispose(); $cts.Dispose()
                return @{ ok = $false; state = 'INCONCLUSIVE'
                          reason = "الاستجابة أكبر من الحد ($wire بايت > $MaxBytes) — لم تُحمَّل"
                          latency = $sw.ElapsedMilliseconds; size = $wire; truncated = $true }
            }

            $read = Read-BoundedBytes -Resp $resp -MaxBytes $MaxBytes
            $sw.Stop()
            $resp.Dispose(); $cts.Dispose()

            if ($read.truncated) {
                return @{ ok = $false; state = 'INCONCLUSIVE'
                          reason = "تجاوز الحد أثناء القراءة (> $MaxBytes بايت)"
                          latency = $sw.ElapsedMilliseconds; size = $read.size; truncated = $true }
            }

            $bytes = $read.bytes
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)

            if ($status -ne 200) {
                $lastClass = Get-ErrorClass -HttpStatus $status -RpcCode 0 -Message $text
                if ($lastClass.state -eq 'INCONCLUSIVE' -and $attempt -lt $Attempts) {
                    Start-Sleep -Seconds ([Math]::Min(15, 2 * $attempt)); continue
                }
                return @{ ok = $false; state = $lastClass.state; reason = $lastClass.reason
                          latency = $sw.ElapsedMilliseconds; size = $bytes.LongLength; http = $status }
            }

            # استخراج خطأ JSON-RPC بدون تحليل كامل (الاستجابة قد تكون ضخمة)
            $head = $text.Substring(0, [Math]::Min(4096, $text.Length))
            if ($head -match '"error"\s*:\s*\{') {
                $code = 0; $msg = ''
                if ($head -match '"code"\s*:\s*(-?\d+)') { $code = [int]$Matches[1] }
                if ($head -match '"message"\s*:\s*"([^"]{0,400})"') { $msg = $Matches[1] }
                $lastClass = Get-ErrorClass -HttpStatus 200 -RpcCode $code -Message $msg
                if ($lastClass.state -eq 'INCONCLUSIVE' -and $attempt -lt $Attempts -and $msg -match 'rate|limit|busy|capacity|timeout') {
                    Start-Sleep -Seconds ([Math]::Min(15, 2 * $attempt)); continue
                }
                return @{ ok = $false; state = $lastClass.state; reason = $lastClass.reason
                          latency = $sw.ElapsedMilliseconds; size = $bytes.LongLength; rpc_code = $code }
            }

            return @{ ok = $true; state = 'PASS'; bytes = $bytes; text = $text
                      latency = $sw.ElapsedMilliseconds; size = $bytes.LongLength; wire = $wire }
        }
        catch {
            $sw.Stop()
            $em = $_.Exception.Message
            if ($_.Exception.InnerException) { $em = $em + ' | ' + $_.Exception.InnerException.Message }
            $lastClass = Get-ErrorClass -HttpStatus -1 -RpcCode 0 -Message $em
            if ($attempt -lt $Attempts) { Start-Sleep -Seconds ([Math]::Min(15, 2 * $attempt)); continue }
            return @{ ok = $false; state = $lastClass.state; reason = $lastClass.reason
                      latency = $sw.ElapsedMilliseconds; size = 0 }
        }
    }
    return @{ ok = $false; state = $lastClass.state; reason = $lastClass.reason; latency = 0; size = 0 }
}

function Get-RpcResult {
    # للاستجابات الصغيرة فقط (blocks بلا txs كاملة، receipts، قيم مفردة)
    param($Res)
    if (-not $Res.ok) { return $null }
    try { return (ConvertFrom-Json $Res.text).result } catch { return $null }
}



# استخراج قيمة عضو من المستوى الأعلى في مستند canonical (بلا مسافات، مفاتيح مرتّبة).
# مفاتيح غلاف JSON-RPC (id / jsonrpc / result / error) بلا escapes، وهذا مفترض هنا.


# مقارنة استقرار البايتات الخام يجب أن تستثني الغلاف أيضًا.
# استدلالي عن قصد: يقارن حمولة result كما وصلت، بلا إعادة تسلسل.


function ConvertFrom-HexQuantity {
    param([string]$Hex)
    if (-not $Hex) { return $null }
    return [Convert]::ToInt64($Hex.Substring(2), 16)
}

function Format-HexQuantity {
    param([long]$N)
    return '0x' + ([Convert]::ToString($N, 16))
}

# ============================================================================
# حالة التشغيل
# ============================================================================
$checks = [ordered]@{}
$measure = [ordered]@{}
$evidence = [ordered]@{}
$notes = New-Object 'System.Collections.Generic.List[string]'

function Set-Check {
    param([string]$Id, [string]$State, [string]$Reason = "")
    $checks[$Id] = [ordered]@{ state = $State; reason = $Reason }
    $color = 'Gray'
    if ($State -eq 'PASS') { $color = 'Green' }
    if ($State -eq 'FAIL') { $color = 'Red' }
    if ($State -eq 'INCONCLUSIVE') { $color = 'Yellow' }
    if ($State -eq 'SKIPPED') { $color = 'DarkGray' }
    $line = "  {0,-24} {1}" -f $Id, $State
    if ($Reason) { $line += "  — $Reason" }
    Write-Host $line -ForegroundColor $color
    [void]$script:Lines.Add($line)
}

$redacted = Get-RedactedUrl -U $Url
$hostName = '<unknown>'
try { $hostName = ([System.Uri]$Url).Host } catch { }

Say ""
Say "EVMX — RPC provider capability check"
Say "provider : $Name"
# الـURL المُنقَّح يظهر على الشاشة فقط. الملفات تحفظ المضيف وحده (07 T-10).
Say "endpoint : $redacted" -ConsoleOnly
[void]$script:Lines.Add("endpoint host : $hostName")
Say "ملاحظة   : الـURL لا يُكتب في أي ملف مخرجات — المضيف فقط."
Say ""

# ============================================================================
# P1 — Basic JSON-RPC
# ============================================================================
Say "P1 — Basic JSON-RPC"
$p1state = 'PASS'; $p1reason = ""
$chainId = $null; $head = $null; $headHex = $null

$r = Invoke-Rpc -Method 'eth_chainId'
if (-not $r.ok) { $p1state = $r.state; $p1reason = "eth_chainId: $($r.reason)" }
else {
    $chainId = Get-RpcResult $r
    $evidence['chain_id'] = $chainId
    Say "    eth_chainId              → $chainId  ($($r.latency) ms)"
}

if ($p1state -eq 'PASS') {
    $r = Invoke-Rpc -Method 'eth_blockNumber'
    if (-not $r.ok) { $p1state = $r.state; $p1reason = "eth_blockNumber: $($r.reason)" }
    else {
        $headHex = Get-RpcResult $r
        $head = ConvertFrom-HexQuantity $headHex
        $evidence['chain_head'] = $headHex
        Say "    eth_blockNumber          → $headHex ($head)"
    }
}

$targetBlock = $null; $targetBlockHex = $null
if ($p1state -eq 'PASS') {
    $targetBlock = $head - $HistoryDepth
    if ($targetBlock -lt 1) { $targetBlock = [Math]::Max(1, [int]($head / 2)); [void]$notes.Add("سلسلة قصيرة — HistoryDepth خُفِّض") }
    $targetBlockHex = Format-HexQuantity $targetBlock
    $r = Invoke-Rpc -Method 'eth_getBlockByNumber' -Params @($targetBlockHex, $false)
    if (-not $r.ok) { $p1state = $r.state; $p1reason = "eth_getBlockByNumber: $($r.reason)" }
    else {
        $blk = Get-RpcResult $r
        if ($null -eq $blk) { $p1state = 'FAIL'; $p1reason = "eth_getBlockByNumber أرجع نتيجة فارغة عند $targetBlockHex" }
        else {
            $txCount = 0
            if ($blk.transactions) { $txCount = @($blk.transactions).Count }
            Say "    eth_getBlockByNumber     → $targetBlockHex، $txCount معاملة"
            # اختيار معاملة مرجعية
            if (-not $TxHash) {
                $probe = @()
                $all = @($blk.transactions)
                if ($all.Count -gt 0) {
                    $idxs = @(0)
                    # المسافات حول '-' ضرورية: داخل array literal، PowerShell يفسّر
                    # $all.Count-1 كاستدعاء عضو لا كطرح.
                    if ($all.Count -gt 4) { $idxs = @(0, [int]($all.Count / 4), [int]($all.Count / 2), [int](3 * $all.Count / 4), ($all.Count - 1)) }
                    elseif ($all.Count -gt 1) { $idxs = 0..($all.Count - 1) }
                    foreach ($ix in ($idxs | Select-Object -Unique)) { $probe += $all[$ix] }
                }
                $best = $null; $bestGas = -1
                foreach ($h in $probe) {
                    $rt = Invoke-Rpc -Method 'eth_getTransactionByHash' -Params @($h)
                    if ($rt.ok) {
                        $t = Get-RpcResult $rt
                        if ($t -and $t.to -and $t.input -and $t.input.Length -gt 10) {
                            $g = ConvertFrom-HexQuantity $t.gas
                            if ($g -gt $bestGas) { $bestGas = $g; $best = $t }
                        }
                    }
                }
                if ($best) { $TxHash = $best.hash }
                elseif ($probe.Count -gt 0) { $TxHash = $probe[0] }
            }
        }
    }
}

if ($p1state -eq 'PASS' -and $TxHash) {
    $r = Invoke-Rpc -Method 'eth_getTransactionByHash' -Params @($TxHash)
    if (-not $r.ok) { $p1state = $r.state; $p1reason = "eth_getTransactionByHash: $($r.reason)" }
    else {
        $tx = Get-RpcResult $r
        if ($null -eq $tx) { $p1state = 'FAIL'; $p1reason = "المعاملة المرجعية غير موجودة" }
        else {
            $evidence['reference_tx'] = $TxHash
            $evidence['reference_tx_block'] = $tx.blockNumber
            Say "    eth_getTransactionByHash → $TxHash"
        }
    }
}
elseif ($p1state -eq 'PASS') {
    $p1state = 'INCONCLUSIVE'; $p1reason = "لم يُعثر على معاملة مرجعية في الـblock المختار"
}

if ($p1state -eq 'PASS') {
    $r = Invoke-Rpc -Method 'eth_getTransactionReceipt' -Params @($TxHash)
    if (-not $r.ok) { $p1state = $r.state; $p1reason = "eth_getTransactionReceipt: $($r.reason)" }
    else {
        $rc = Get-RpcResult $r
        if ($null -eq $rc) { $p1state = 'FAIL'; $p1reason = "receipt فارغ لمعاملة معدَّنة" }
        else { Say "    eth_getTransactionReceipt → status $($rc.status)، gasUsed $($rc.gasUsed)" }
    }
}
Set-Check 'P1_basic_rpc' $p1state $p1reason
Say ""

# ============================================================================
# P2 — debug_traceTransaction / callTracer
# ============================================================================
Say "P2 — debug_traceTransaction (callTracer)"
$traceA = $null; $canonA = $null
if ($checks['P1_basic_rpc'].state -ne 'PASS') {
    Set-Check 'P2_callTracer' 'SKIPPED' "P1 لم ينجح"
}
else {
    $cfg = @{ tracer = 'callTracer'; tracerConfig = @{ withLog = $true } }
    $r = Invoke-Rpc -Method 'debug_traceTransaction' -Params @($TxHash, $cfg)
    if (-not $r.ok) { Set-Check 'P2_callTracer' $r.state $r.reason }
    else {
        $traceA = $r
        $measure['callTracer_bytes'] = $r.size
        $measure['callTracer_latency_ms'] = $r.latency
        $ok = $true; $why = ""
        if ($r.size -gt $CanonMaxBytes) {
            Set-Check 'P2_callTracer' 'INCONCLUSIVE' "الاستجابة $($r.size) بايت > حد التحليل $CanonMaxBytes"
            $ok = $false
        }
        else {
            try {
                $c = ConvertTo-Canon -Text $r.text -MaxDepth $MaxCanonDepth
                # الهاش يغطي حمولة result وحدها، لا غلاف JSON-RPC.
                # الغلاف يحمل `id` يتغيّر بين نداءين بالضرورة، وهو ليس جزءًا من الـtrace.
                # بدون هذا الاستثناء يسقط كل مزوّد حقيقي في P3 بإنذار كاذب.
                $canonA = Get-CanonMember -Canon $c.canon -Key 'result'
                if ($null -eq $canonA) { $canonA = $c.canon; [void]$notes.Add("ENVELOPE_UNPARSED: تعذّر عزل result — الهاش على الاستجابة كاملة") }
                foreach ($n in $c.notes) { [void]$notes.Add("P2 canon: $n") }
            }
            catch {
                Set-Check 'P2_callTracer' 'FAIL' "الاستجابة ليست JSON صالحًا للتحليل الصارم: $($_.Exception.Message)"
                $ok = $false
            }
        }
        if ($ok) {
            foreach ($k in @('"type":', '"from":', '"to":', '"gasUsed":')) {
                if (-not $canonA.Contains($k)) { $ok = $false; $why = "بنية callTracer ناقصة: $k مفقود" }
            }
            if ($ok) {
                $frames = (Count-Substring -Haystack $canonA -Needle '"type":')
                $measure['callTracer_frames'] = $frames
                $evidence['callTracer_hash'] = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($canonA))
                Say "    frames ≈ $frames، حجم $($r.size) بايت، $($r.latency) ms"
                Set-Check 'P2_callTracer' 'PASS' "trace تاريخي عند عمق $HistoryDepth block"
            }
            else { Set-Check 'P2_callTracer' 'FAIL' $why }
        }
    }
}
Say ""

# ============================================================================
# P3 — Trace determinism
# ============================================================================
Say "P3 — Trace determinism (نفس المعاملة مرتين)"
if ($checks['P2_callTracer'].state -ne 'PASS') {
    Set-Check 'P3_trace_determinism' 'SKIPPED' "P2 لم ينجح"
}
else {
    $cfg = @{ tracer = 'callTracer'; tracerConfig = @{ withLog = $true } }
    $r2 = Invoke-Rpc -Method 'debug_traceTransaction' -Params @($TxHash, $cfg)
    if (-not $r2.ok) { Set-Check 'P3_trace_determinism' $r2.state $r2.reason }
    else {
        try {
            $canonFullB = (ConvertTo-Canon -Text $r2.text -MaxDepth $MaxCanonDepth).canon
            $canonB = Get-CanonMember -Canon $canonFullB -Key 'result'
            if ($null -eq $canonB) { $canonB = $canonFullB }
            $hA = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($canonA))
            $hB = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($canonB))
            # الخام أيضًا يُقارَن بعد استبعاد الغلاف، وإلا فرق `id` وحده يرفع علمًا كاذبًا.
            $rawA = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes((Get-RawResultSlice $traceA.text)))
            $rawB = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes((Get-RawResultSlice $r2.text)))
            $evidence['trace_canon_hash_a'] = $hA
            $evidence['trace_canon_hash_b'] = $hB
            $evidence['trace_raw_bytes_stable'] = ($rawA -eq $rawB)
            Say "    canonical A : $($hA.Substring(0,18))…"
            Say "    canonical B : $($hB.Substring(0,18))…"
            if ($hA -eq $hB) {
                if ($rawA -eq $rawB) {
                    Set-Check 'P3_trace_determinism' 'PASS' "canonical متطابق، والبايتات الخام مستقرة أيضًا"
                }
                else {
                    Set-Check 'P3_trace_determinism' 'PASS' "canonical متطابق، لكن البايتات الخام تختلف بين الطلبين"
                    [void]$notes.Add("RAW_BYTES_UNSTABLE: الـcanonical مستقر لكن التسلسل الخام يتغيّر. له أثر مباشر على D-11 (raw_hash في الـfixtures يصبح مرتبطًا بالتقاط بعينه، لا بالمزوّد).")
                }
            }
            else {
                Set-Check 'P3_trace_determinism' 'FAIL' "NON_DETERMINISTIC_TRACE — نفس المعاملة أعطت trace مختلفًا"
            }
        }
        catch {
            Set-Check 'P3_trace_determinism' 'INCONCLUSIVE' "تعذّر تحليل الاستجابة الثانية: $($_.Exception.Message)"
        }
    }
}
Say ""

# ============================================================================
# P4 — prestateTracer diffMode
# ============================================================================
Say "P4 — prestateTracer (diffMode)"
if ($checks['P1_basic_rpc'].state -ne 'PASS') {
    Set-Check 'P4_prestate_diff' 'SKIPPED' "P1 لم ينجح"
}
else {
    $cfg = @{ tracer = 'prestateTracer'; tracerConfig = @{ diffMode = $true } }
    $r = Invoke-Rpc -Method 'debug_traceTransaction' -Params @($TxHash, $cfg)
    if (-not $r.ok) { Set-Check 'P4_prestate_diff' $r.state $r.reason }
    elseif ($r.size -gt $CanonMaxBytes) {
        Set-Check 'P4_prestate_diff' 'INCONCLUSIVE' "الاستجابة $($r.size) بايت > حد التحليل"
    }
    else {
        $measure['prestate_bytes'] = $r.size
        $measure['prestate_latency_ms'] = $r.latency
        try {
            $canonP = (ConvertTo-Canon -Text $r.text -MaxDepth $MaxCanonDepth).canon
            $hasPre  = $canonP.Contains('"pre":')
            $hasPost = $canonP.Contains('"post":')
            if (-not $hasPre -or -not $hasPost) {
                Set-Check 'P4_prestate_diff' 'FAIL' "diffMode لم يُنتج pre/post (pre=$hasPre post=$hasPost) — الـtracerConfig غير مُطبَّق"
            }
            else {
                $hasStorage = $canonP.Contains('"storage":')
                $hasBalance = $canonP.Contains('"balance":')
                $hasNonce   = $canonP.Contains('"nonce":')
                $evidence['prestate_fields'] = "storage=$hasStorage balance=$hasBalance nonce=$hasNonce"
                Say "    pre/post موجودان — storage=$hasStorage balance=$hasBalance nonce=$hasNonce"
                if ($hasStorage -or $hasBalance -or $hasNonce) {
                    Set-Check 'P4_prestate_diff' 'PASS' "state evidence قابل للاستخراج"
                }
                else {
                    Set-Check 'P4_prestate_diff' 'INCONCLUSIVE' "pre/post موجودان لكن بلا حقول حالة — قد تكون المعاملة بلا تغييرات"
                }
            }
        }
        catch {
            Set-Check 'P4_prestate_diff' 'FAIL' "استجابة غير قابلة للتحليل الصارم: $($_.Exception.Message)"
        }
    }
}
Say ""

# ============================================================================
# P5 — Historical State Capability (اختبار حقيقي، لا ادعاء المزوّد)
# ============================================================================
Say "P5 — Historical State Capability (عند block تاريخي مُحدَّد)"
if ($checks['P1_basic_rpc'].state -ne 'PASS') {
    Set-Check 'P5_historical_state' 'SKIPPED' "P1 لم ينجح"
}
else {
    # مثبَّت = قابل للمقارنة. بدون تثبيت، كل تشغيلة تختبر block مختلفًا لأن الـhead بيتحرك،
    # والمقارنة بين مزوّدين تفقد معناها.
    $maxWalk = 20
    if ($ArchiveBlock) {
        $maxWalk = 1
        if ($ArchiveBlock.StartsWith('0x')) { $arch = [Convert]::ToInt64($ArchiveBlock.Substring(2), 16) }
        else { $arch = [Convert]::ToInt64($ArchiveBlock) }
        [void]$notes.Add("ARCHIVE_BLOCK_PINNED: $ArchiveBlock — بلا انزلاق")
    }
    else {
        $arch = $head - $ArchiveDepth
        if ($arch -lt 2) { $arch = [Math]::Max(2, [int]($head / 2)); [void]$notes.Add("سلسلة أقصر من ArchiveDepth — استُخدم منتصف السلسلة") }
    }
    $archHex = Format-HexQuantity $arch
    $prevHex = Format-HexQuantity ($arch - 1)
    $evidence['archive_block'] = $archHex

    $sender = $null; $contract = $null
    $walk = 0
    while ($walk -lt $maxWalk -and $null -eq $sender) {
        $rb = Invoke-Rpc -Method 'eth_getBlockByNumber' -Params @($archHex, $false)
        if (-not $rb.ok) { Set-Check 'P5_historical_state' $rb.state "eth_getBlockByNumber@$archHex : $($rb.reason)"; break }
        $b = Get-RpcResult $rb
        if ($b -and $b.transactions -and @($b.transactions).Count -gt 0) {
            foreach ($h in (@($b.transactions) | Select-Object -First 5)) {
                $rt = Invoke-Rpc -Method 'eth_getTransactionByHash' -Params @($h)
                if ($rt.ok) {
                    $t = Get-RpcResult $rt
                    if ($t -and $t.from) {
                        if ($null -eq $sender) { $sender = $t.from }
                        if ($null -eq $contract -and $t.to -and $t.input -and $t.input.Length -gt 10) { $contract = $t.to }
                    }
                }
            }
        }
        if ($null -eq $sender) {
            $arch = $arch - 1
            $archHex = Format-HexQuantity $arch
            $prevHex = Format-HexQuantity ($arch - 1)
            $walk++
        }
    }

    if ($null -eq $sender -and -not $checks.Contains('P5_historical_state')) {
        Set-Check 'P5_historical_state' 'INCONCLUSIVE' "لم يُعثر على معاملة في نطاق الـblocks التاريخية المفحوصة"
    }
    elseif ($null -ne $sender) {
        # الإثبات: nonce المرسل عند (arch) يجب أن يكون > nonce عند (arch-1).
        # عقدة تخدم "latest" لأي وسم ستعطي نفس القيمة في الحالتين.
        $rBefore = Invoke-Rpc -Method 'eth_getTransactionCount' -Params @($sender, $prevHex)
        $rAfter  = Invoke-Rpc -Method 'eth_getTransactionCount' -Params @($sender, $archHex)
        if (-not $rBefore.ok) { Set-Check 'P5_historical_state' $rBefore.state "getTransactionCount@$prevHex : $($rBefore.reason)" }
        elseif (-not $rAfter.ok) { Set-Check 'P5_historical_state' $rAfter.state "getTransactionCount@$archHex : $($rAfter.reason)" }
        else {
            $nb = ConvertFrom-HexQuantity (Get-RpcResult $rBefore)
            $na = ConvertFrom-HexQuantity (Get-RpcResult $rAfter)
            $evidence['archive_probe_account'] = $sender
            $evidence['archive_nonce_before'] = $nb
            $evidence['archive_nonce_after'] = $na
            Say "    حساب الاختبار : $sender"
            Say "    nonce @ $prevHex = $nb   →   nonce @ $archHex = $na"
            if ($na -gt $nb) {
                $sub = @()
                $rc = Invoke-Rpc -Method 'eth_getCode' -Params @($(if ($contract) { $contract } else { $sender }), $archHex)
                if ($rc.ok) { $sub += "eth_getCode=OK" } else { $sub += "eth_getCode=$($rc.state)" }
                $slotTarget = $sender
                if ($contract) { $slotTarget = $contract }
                $rs = Invoke-Rpc -Method 'eth_getStorageAt' -Params @($slotTarget, '0x0', $archHex)
                if ($rs.ok) { $sub += "eth_getStorageAt=OK" } else { $sub += "eth_getStorageAt=$($rs.state)" }
                $rbal = Invoke-Rpc -Method 'eth_getBalance' -Params @($sender, $archHex)
                if ($rbal.ok) { $sub += "eth_getBalance=OK" } else { $sub += "eth_getBalance=$($rbal.state)" }
                $evidence['archive_subcalls'] = ($sub -join ', ')
                Say "    $($sub -join '  |  ')"
                # التقرير يذكر العمق **المُختبَر فعلًا**، لا قيمة الوسيط.
                # مع -ArchiveBlock المثبَّت الاثنان مختلفان، وذكر الوسيط يكون تضليلًا.
                $effDepth = $head - $arch
                $evidence['tested_block'] = $archHex
                $evidence['tested_depth'] = $effDepth
                if ($effDepth -lt 1000000) { [void]$notes.Add("SHALLOW_ARCHIVE_PROBE: العمق المُختبَر $effDepth block فقط. عقدة ذات احتفاظ جزئي قد تمرّ. استخدم -ArchiveBlock عند block أقدم بكثير قبل الاعتماد على النتيجة.") }
                if ($rc.ok -and $rs.ok -and $rbal.ok) {
                    # الصياغة مقصودة: أُثبتت الحالة عند **هذه النقطة**.
                    # لا يوجد ادعاء بأن كل تاريخ Ethereum مخدوم — ذلك غير قابل للإثبات
                    # بأي عدد منتهٍ من العيّنات، ولا نكتبه.
                    $evidence['historical_state_verified'] = $true
                    Set-Check 'P5_historical_state' 'PASS' "حالة تاريخية مُثبَتة عند block $archHex (عمق $effDepth، nonce متمايز). ليست ادعاءً بتغطية كل التاريخ"
                }
                elseif ($rc.state -eq 'FAIL' -or $rs.state -eq 'FAIL' -or $rbal.state -eq 'FAIL') {
                    Set-Check 'P5_historical_state' 'FAIL' "nonce متمايز لكن استدعاء حالة تاريخية فشل: $($sub -join ', ')"
                }
                else {
                    Set-Check 'P5_historical_state' 'INCONCLUSIVE' "nonce متمايز لكن بعض الاستدعاءات غير محسومة: $($sub -join ', ')"
                }
            }
            else {
                $evidence['historical_state_verified'] = $false
                Set-Check 'P5_historical_state' 'FAIL' "HISTORICAL_STATE_NOT_DISTINCT — nonce عند $prevHex و$archHex متساويان رغم وجود معاملة للحساب في $archHex؛ العقدة لا تخدم حالة تاريخية"
            }
        }
    }
}
Say ""

# ============================================================================
# P6 — structLogs (قياس فقط — لا يؤثر على القرار)
# ============================================================================
Say "P6 — structLogs (CAPABILITY / MEASUREMENT — غير مُلزِم)"
$p6samples = New-Object 'System.Collections.Generic.List[object]'
if ($SkipStructLogs) {
    Set-Check 'P6_structLogs' 'SKIPPED' "-SkipStructLogs"
}
elseif ($checks['P1_basic_rpc'].state -ne 'PASS') {
    Set-Check 'P6_structLogs' 'SKIPPED' "P1 لم ينجح"
}
else {
    $targets = @($TxHash)
    if ($SampleTx -gt 1 -and $targetBlockHex) {
        $rb = Invoke-Rpc -Method 'eth_getBlockByNumber' -Params @($targetBlockHex, $false)
        if ($rb.ok) {
            $b = Get-RpcResult $rb
            foreach ($h in (@($b.transactions) | Where-Object { $_ -ne $TxHash } | Select-Object -First ($SampleTx - 1))) {
                $targets += $h
            }
        }
    }
    $anyOk = $false; $anyFail = $false; $anyInc = $false
    foreach ($t in $targets) {
        $cfg = @{ disableMemory = $true; disableStack = $false; disableStorage = $false; enableReturnData = $false }
        $r = Invoke-Rpc -Method 'debug_traceTransaction' -Params @($t, $cfg) `
                        -Timeout $StructLogsTimeoutSec -MaxBytes $StructLogsMaxBytes -Attempts 1
        if ($r.ok) {
            $anyOk = $true
            $ops = Count-Substring -Haystack $r.text -Needle '"op":'
            $gz = Get-GzipSize -Bytes $r.bytes
            [void]$p6samples.Add([ordered]@{
                tx = $t; payload_bytes = $r.size; gzip_bytes = $gz
                latency_ms = $r.latency; opcode_count = $ops
            })
            Say ("    {0}…  {1,12:N0} بايت  |  gzip {2,10:N0}  |  {3,8:N0} opcode  |  {4,6} ms" -f `
                 $t.Substring(0,12), $r.size, $gz, $ops, $r.latency)
        }
        else {
            if ($r.state -eq 'FAIL') { $anyFail = $true } else { $anyInc = $true }
            [void]$p6samples.Add([ordered]@{ tx = $t; state = $r.state; reason = $r.reason })
            Say "    $($t.Substring(0,12))…  $($r.state) — $($r.reason)"
        }
    }
    if ($anyOk) { Set-Check 'P6_structLogs' 'PASS' "قياس مسجَّل على $($p6samples.Count) معاملة — لا أثر على القرار" }
    elseif ($anyFail) { Set-Check 'P6_structLogs' 'FAIL' "غير مدعوم — يؤثر على OQ-02 فقط، لا على قبول المزوّد" }
    else { Set-Check 'P6_structLogs' 'INCONCLUSIVE' "لم يُحسم (حدود/ضغط)" }
}
# ملاحظة PowerShell 5.1: إسناد @($list) داخل [ordered] dictionary يرمي
# "Argument types do not match". لازم ToArray() مع cast صريح.
$measure['structLogs_samples'] = [object[]]$p6samples.ToArray()
Say ""

# ============================================================================
# القرار — لا scoring، لا تعويض
# ============================================================================
$required = @('P1_basic_rpc','P2_callTracer','P3_trace_determinism','P4_prestate_diff','P5_historical_state')
$failed = @(); $inconclusive = @(); $skipped = @()
foreach ($k in $required) {
    $s = $checks[$k].state
    if ($s -eq 'FAIL') { $failed += $k }
    elseif ($s -eq 'INCONCLUSIVE') { $inconclusive += $k }
    elseif ($s -eq 'SKIPPED') { $skipped += $k }
}

$decision = 'ACCEPT'; $decisionReason = 'كل المتطلبات الإجبارية P1..P5 نجحت.'
if ($failed.Count -gt 0) {
    $decision = 'REJECT'
    $decisionReason = "قدرة إجبارية ساقطة: " + ($failed -join ', ') + ". لا يُعوَّض بسعر ولا بأداء."
}
elseif ($inconclusive.Count -gt 0 -or $skipped.Count -gt 0) {
    $decision = 'INCONCLUSIVE'
    $pending = @($inconclusive + $skipped)
    $decisionReason = "غير محسوم: " + ($pending -join ', ') + ". أعد التشغيل — الغموض لا يُحسم تلقائيًا."
}

Say "════════════════════════════════════════════════════════════"
$dc = 'Yellow'
if ($decision -eq 'ACCEPT') { $dc = 'Green' }
if ($decision -eq 'REJECT') { $dc = 'Red' }
Write-Host "  DECISION: $decision" -ForegroundColor $dc
[void]$script:Lines.Add("  DECISION: $decision")
Say "  $decisionReason"
Say "════════════════════════════════════════════════════════════"
Say ""

# صف جاهز للصق في docs/provider-eval.md
function Cell { param([string]$Id)
    $s = $checks[$Id].state
    if ($s -eq 'PASS') { return 'PASS' }
    if ($s -eq 'FAIL') { return 'FAIL' }
    if ($s -eq 'INCONCLUSIVE') { return 'INCONC' }
    return 'SKIP'
}
$lat = '—'
if ($measure['callTracer_latency_ms']) { $lat = "$($measure['callTracer_latency_ms']) ms" }
$pay = '—'
if ($p6samples.Count -gt 0 -and $p6samples[0].payload_bytes) { $pay = "{0:N0} B" -f $p6samples[0].payload_bytes }
$matrixRow = "| $Name | $(Cell 'P1_basic_rpc') | $(Cell 'P2_callTracer') | $(Cell 'P4_prestate_diff') | $(Cell 'P5_historical_state') | $(Cell 'P3_trace_determinism') | $(Cell 'P6_structLogs') | $lat | $pay | **$decision** |"

Say "صف جاهز للصق في docs/provider-eval.md:"
Say $matrixRow
Say ""

# المقارنة بين مزوّدين لا تصح إلا على نفس المعاملة ونفس الـblock الأرشيفي.
if ($evidence['reference_tx'] -and $evidence['archive_block']) {
    Say "لتشغيل المرشّح التالي بنفس الشروط بالضبط:" "Cyan"
    Say ("  -TxHash {0} -ArchiveBlock {1} -HistoryDepth {2} -SampleTx {3}" -f `
         $evidence['reference_tx'], $evidence['archive_block'], $HistoryDepth, $SampleTx) "Cyan"
    Say ""
}

# ============================================================================
# المخرجات
# ============================================================================
$dir = Join-Path $OutDir $Name
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

$result = [ordered]@{
    schema = "1"
    tool = "evmx rpc-provider-check"
    provider = $Name
    endpoint_host = $hostName          # المضيف فقط — لا مسار، لا مفتاح، لا query
    chain_id = $evidence['chain_id']
    checked_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    hash_alg = "sha256"
    hash_note = "أداة تقارير، لا تُنتج proof artifacts. محرك الإثبات يستخدم keccak256 (docs/05 D-10)."
    parameters = [ordered]@{
        history_depth = $HistoryDepth
        archive_depth = $ArchiveDepth
        sample_tx = $SampleTx
        timeout_sec = $TimeoutSec
        structlogs_timeout_sec = $StructLogsTimeoutSec
        tx_pinned = [bool]$PSBoundParameters.ContainsKey('TxHash')
        archive_block_pinned = [bool]$PSBoundParameters.ContainsKey('ArchiveBlock')
    }
    # بصمة شروط الاختبار: تشغيلتان بنفس البصمة قابلتان للمقارنة، وغير ذلك لا.
    conditions_fingerprint = Get-Sha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes(
        "$($evidence['chain_id'])|$($evidence['reference_tx'])|$($evidence['archive_block'])|$HistoryDepth|$SampleTx"))
    checks = $checks
    required_checks = $required
    measurements = $measure
    evidence = $evidence
    notes = [string[]]$notes.ToArray()
    decision = $decision
    decision_reason = $decisionReason
    matrix_row = $matrixRow
}

$json = ConvertTo-AsciiJson (ConvertTo-Json $result -Depth 8)
$jsonPath = Join-Path $dir "result.json"
$txtPath  = Join-Path $dir "result.txt"

# فحص أمان أخير: لا يخرج أي ملف يحتوي مسارًا أو مفتاحًا من الـURL
# نفحص فقط ما يصلح أن يكون سرًّا: الاستعلام كاملًا، وأي مقطع مسار طويل.
# المقاطع القصيرة (v2, eth, ok) تظهر في نص عادي وتُنتج إنذارًا كاذبًا.
$leakSuspect = $false
$leakWhat = ""
try {
    $u3 = [System.Uri]$Url
    $q = $u3.Query.TrimStart('?')
    if ($q.Length -ge 4 -and $json.Contains($q)) { $leakSuspect = $true; $leakWhat = "query string" }
    foreach ($seg in $u3.AbsolutePath.Trim('/').Split('/')) {
        if ($seg.Length -ge 12 -and $json.Contains($seg)) { $leakSuspect = $true; $leakWhat = "path segment" }
    }
} catch { }
if ($leakSuspect) {
    throw "أُلغيت الكتابة: التقرير يحتوي $leakWhat من الـURL. راجع docs/07 T-10."
}

# result.json: UTF-8 بلا BOM — الـBOM يكسر بعض محلّلات JSON.
# result.txt : UTF-8 بـBOM — عشان العربي يظهر صح في محرّرات ويندوز القديمة.
[System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllLines($txtPath, [string[]]$script:Lines.ToArray(), (New-Object System.Text.UTF8Encoding($true)))

Write-Host "  result.json → $jsonPath" -ForegroundColor Cyan
Write-Host "  result.txt  → $txtPath"  -ForegroundColor Cyan
Write-Host ""

$script:Http.Dispose()

if ($decision -eq 'ACCEPT') { exit 0 }
if ($decision -eq 'REJECT') { exit 1 }
exit 2
