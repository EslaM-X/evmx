# capture-rpc-prior-touch.ps1
#
# يقيس شرط صحة المقارنة عند N-1، ويجمّده دليلًا.
#
# السؤال لكل حساب في `prestate.pre`:
#   هل مسّته معاملةٌ **أسبق في البلوك نفسه**؟
#
# لماذا يلزم:
#   `eth_getBalance(addr, N-1)` يعطي الرصيد عند **بداية البلوك**، و
#   `prestate.pre` يعطيه **قبل معاملتنا مباشرةً**. فإن مسّت الحسابَ معاملةٌ
#   أسبق، فالقيمتان جوابان لسؤالين مختلفين — و**اختلافهما ليس تعارضًا**.
#   تسميته تعارضًا خطأُ تصنيف، وتجاهله ابتلاعٌ للفارق.
#
# المنهج:
#   `prestateTracer` بـ`diffMode:false` — يكشف اللمس أيًّا كان: قراءةً أو
#   كتابةً أو كتابةً صافيها صفر. و`diffMode:true` يخفي الأخيرة (12 §T-6).
#
# الكلفة:
#   تتبّعٌ لكل معاملة أسبق. `0004` وحدها 349. لذلك `-CacheDir` — فإعادة
#   التشغيل لا تُعيد الجلب.

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$OutDir,
    [ValidateSet('Prior','Later')][string]$Scan = 'Prior',
    [string]$CacheDir,
    [string]$KeyEnvVar = 'TENDERLY_NODE_KEY',
    [string]$ProviderName = 'tenderly',
    [string]$EndpointHost = 'mainnet.gateway.tenderly.co',
    [string[]]$Fixtures = @('0001-simple-transfer', '0002-nested-defi',
                            '0003-large-trace', '0004-nested-revert'),
    [int]$TimeoutSec = 180,
    [int]$MaxAttempts = 7
)

$ErrorActionPreference = 'Stop'

if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
if (-not $OutDir) {
    $leaf = if ($Scan -eq 'Later') { 'later-touch-in-block' } else { 'prior-touch-in-block' }
    $OutDir = Join-Path $RepoRoot (Join-Path 'tests/fixtures/rpc' $leaf)
}
if (-not $CacheDir) {
    $CacheDir = Join-Path $env:TEMP 'evmx-trace-cache'
}

. (Join-Path $PSScriptRoot 'lib/rpc-capture.ps1')

$key = Get-RpcKeyOrExit -EnvVarName $KeyEnvVar
$endpoint = "https://$EndpointHost/$key"
Initialize-Tls

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

Write-Host "المضيف : $EndpointHost   (المفتاح: <REDACTED>)" -ForegroundColor Cyan
Write-Host "الذاكرة: $CacheDir" -ForegroundColor DarkGray
Write-Host ""

function Get-PrestateAccounts {
    param([string]$TxHash)

    $cached = Join-Path $CacheDir ($TxHash.ToLowerInvariant() + '.txt')
    if (Test-Path $cached) {
        return @(Get-Content $cached)
    }
    $res = Invoke-RpcOrThrow -Endpoint $endpoint -Method 'debug_traceTransaction' `
        -Params @($TxHash, @{ tracer = 'prestateTracer'
                              tracerConfig = @{ diffMode = $false } }) `
        -TimeoutSec $TimeoutSec -MaxAttempts $MaxAttempts

    $names = @($res.PSObject.Properties.Name | ForEach-Object { $_.ToLowerInvariant() })
    Set-Content -Path $cached -Value $names -Encoding ascii
    return $names
}

$manifestFixtures = @()
$holdTotal = 0
$allTotal = 0

foreach ($fx in $Fixtures) {
    $srcDir = Join-Path $RepoRoot "tests/fixtures/tx\$fx\sources"
    $s1 = Get-Content (Join-Path $srcDir 'S1.raw') -Raw | ConvertFrom-Json
    $s3 = Get-Content (Join-Path $srcDir 'S3.raw') -Raw | ConvertFrom-Json
    $s5 = Get-Content (Join-Path $srcDir 'S5.raw') -Raw | ConvertFrom-Json

    $idx = [Convert]::ToInt32($s1.transactionIndex.Substring(2), 16)
    $coinbase = ''
    if ($s3.miner) { $coinbase = $s3.miner.ToLowerInvariant() }

    $targets = @($s5.pre.PSObject.Properties.Name | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object)
    $blk = Invoke-RpcOrThrow -Endpoint $endpoint -Method 'eth_getBlockByNumber' `
        -Params @($s1.blockNumber, $false) -TimeoutSec $TimeoutSec -MaxAttempts $MaxAttempts

    if ($blk.transactions[$idx].ToLowerInvariant() -ne $s1.hash.ToLowerInvariant()) {
        throw "$fx : الفهرس $idx لا يطابق معاملتنا — يوقف"
    }

    $touched = @{}
    foreach ($t in $targets) { $touched[$t] = @() }

    if ($Scan -eq 'Later') {
        $from = $idx + 1
        $to = $blk.transactions.Count - 1
    }
    else {
        $from = 0
        $to = $idx - 1
    }
    $span = [Math]::Max(0, $to - $from + 1)

    for ($i = $from; $i -le $to; $i++) {
        $names = Get-PrestateAccounts -TxHash $blk.transactions[$i]
        foreach ($n in $names) {
            if ($touched.ContainsKey($n)) { $touched[$n] += $i }
        }
        if ((($i - $from + 1) % 50) -eq 0) {
            Write-Host ("    {0,-22} {1}/{2}" -f $fx, ($i - $from + 1), $span) -ForegroundColor DarkGray
        }
    }

    $rows = @()
    foreach ($t in $targets) {
        $hits = @($touched[$t])
        $rows += [pscustomobject]@{
            address          = $t
            touched_by_count = $hits.Count
            touched_by       = $hits
            condition_holds  = ($hits.Count -eq 0)
            is_coinbase      = ($t -eq $coinbase)
        }
    }

    $hold = @($rows | Where-Object { $_.condition_holds }).Count
    $holdTotal += $hold
    $allTotal += $rows.Count

    $payload = [pscustomobject]@{
        fixture              = $fx
        method               = 'debug_traceTransaction'
        tracer               = 'prestateTracer'
        diff_mode            = $false
        scan                 = $Scan
        tx_index             = $idx
        scanned_transactions = $span
        coinbase             = $coinbase
        entries              = $rows
    }
    $file = Join-Path $OutDir "$fx.json"
    Write-AsciiJsonLf -Path $file -Object $payload

    $manifestFixtures += [pscustomobject]@{
        fixture           = $fx
        tx_index          = $idx
        scanned           = $span
        accounts          = $rows.Count
        condition_holds   = $hold
        stored_as         = "$fx.json"
        raw_sha256        = Get-FileSha256 $file
    }
    Write-Host ("{0,-24} {1,3} معاملة · الشرط يصحّ في {2}/{3}" -f $fx, $span, $hold, $rows.Count) -ForegroundColor Green
}

$manifest = [pscustomobject]@{
    schema   = '1'
    note     = 'Per account in prestate.pre: was it touched by an EARLIER transaction in the same block? Measured with prestateTracer diffMode=false over transactions 0..txIndex-1. When the condition fails, prestate.pre and getBalance(N-1) answer different questions - a mismatch is NOT an evidence conflict.'
    method   = 'debug_traceTransaction'
    provider = [pscustomobject]@{ name = $ProviderName; endpoint_host = $EndpointHost }
    hash_alg = 'sha256'
    fixtures = $manifestFixtures
}
Write-AsciiJsonLf -Path (Join-Path $OutDir 'manifest.json') -Object $manifest

Write-Host ""
Write-Host "الشرط يصحّ في $holdTotal من $allTotal حسابًا" -ForegroundColor Cyan
Write-Host "CAPTURE OK" -ForegroundColor Green
