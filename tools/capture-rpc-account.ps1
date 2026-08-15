# capture-rpc-account.ps1
#
# يلتقط `eth_getBalance` و`eth_getTransactionCount` عند N-1 لكل حساب في
# `prestate.pre`، ويجمّدهما دليلًا.
#
# نظير `capture-rpc-storage.ps1` لمعياري الرصيد والنونس في `06 v0.3-b`.
# والمشترك بينهما في `lib/rpc-capture.ps1` — لأن قواعد المفتاح ونهايات
# الأسطر وعدم ابتلاع الفشل **أمانٌ لا تكرار**، وتكرارها يعني إصلاحًا في
# نسخة دون أخرى.
#
# وحدٌّ يجب أن يُقرأ قبل استعمال المخرَج:
#   `eth_getBalance(addr, N-1)` يعطي الرصيد عند **بداية البلوك**، و
#   `prestate.pre` يعطيه **قبل معاملتنا مباشرةً**. فالمقارنة تصحّ إن لم
#   تمسّ الحسابَ معاملةٌ أسبق — وهو شرط `H-b` مطبَّقًا على الحسابات.
#   وهذه الأداة **تلتقط ولا تحكم**: فحص الشرط خارجها، ونتيجته في `16`.

[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$OutDir,
    [ValidateSet('Pre','Post')][string]$Side = 'Pre',
    [string]$KeyEnvVar = 'TENDERLY_NODE_KEY',
    [string]$ProviderName = 'tenderly',
    [string]$EndpointHost = 'mainnet.gateway.tenderly.co',
    [string[]]$Fixtures = @('0001-simple-transfer', '0002-nested-defi',
                            '0003-large-trace', '0004-nested-revert'),
    [int]$TimeoutSec = 60,
    [int]$MaxAttempts = 6
)

$ErrorActionPreference = 'Stop'
$sideKey = $Side.ToLowerInvariant()

if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
if (-not $OutDir) {
    $leaf = if ($Side -eq 'Post') { 'account-at-n' } else { 'account-at-n-minus-1' }
    $OutDir = Join-Path $RepoRoot (Join-Path 'tests/fixtures/rpc' $leaf)
}

. (Join-Path $PSScriptRoot 'lib/rpc-capture.ps1')

$key = Get-RpcKeyOrExit -EnvVarName $KeyEnvVar
$endpoint = "https://$EndpointHost/$key"
Initialize-Tls

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Write-Host "المضيف : $EndpointHost   (المفتاح: <REDACTED>)" -ForegroundColor Cyan
Write-Host "المخرَج : $OutDir" -ForegroundColor Cyan
Write-Host ""

$total = 0
$manifestFixtures = @()

foreach ($fx in $Fixtures) {
    $srcDir = Join-Path $RepoRoot "tests/fixtures/tx\$fx\sources"
    $s1 = Get-Content (Join-Path $srcDir 'S1.raw') -Raw | ConvertFrom-Json
    $s3 = Get-Content (Join-Path $srcDir 'S3.raw') -Raw | ConvertFrom-Json
    $s5 = Get-Content (Join-Path $srcDir 'S5.raw') -Raw | ConvertFrom-Json

    $blockN = [Convert]::ToInt64($s1.blockNumber.Substring(2), 16)
    if ($Side -eq 'Post') { $blockQ = $blockN } else { $blockQ = $blockN - 1 }
    $blockQHex = '0x' + [Convert]::ToString($blockQ, 16)
    $coinbase = ''
    if ($s3.miner) { $coinbase = $s3.miner.ToLowerInvariant() }

    $accounts = @($s5.$sideKey.PSObject.Properties.Name | Sort-Object)
    if ($accounts.Count -eq 0) {
        Write-Host ("{0,-24} 0 حساب" -f $fx) -ForegroundColor DarkGray
        continue
    }

    $rows = @()
    foreach ($a in $accounts) {
        $addr = $a.ToLowerInvariant()
        $bal = Invoke-RpcOrThrow -Endpoint $endpoint -Method 'eth_getBalance' `
            -Params @($addr, $blockQHex) -TimeoutSec $TimeoutSec -MaxAttempts $MaxAttempts
        Start-Sleep -Milliseconds 200
        $non = Invoke-RpcOrThrow -Endpoint $endpoint -Method 'eth_getTransactionCount' `
            -Params @($addr, $blockQHex) -TimeoutSec $TimeoutSec -MaxAttempts $MaxAttempts
        Start-Sleep -Milliseconds 200

        $rows += [pscustomobject]@{
            address           = $addr
            balance           = $bal
            transaction_count = $non
            is_coinbase       = ($addr -eq $coinbase)
        }
    }

    $payload = [pscustomobject]@{
        fixture   = $fx
        methods   = @('eth_getBalance', 'eth_getTransactionCount')
        block     = $blockQ
        block_hex = $blockQHex
        coinbase  = $coinbase
        entries   = $rows
    }
    $file = Join-Path $OutDir "$fx.json"
    Write-AsciiJsonLf -Path $file -Object $payload

    $manifestFixtures += [pscustomobject]@{
        fixture       = $fx
        block_n       = $blockN
        block_queried = $blockQ
        accounts      = $rows.Count
        stored_as     = "$fx.json"
        raw_sha256    = Get-FileSha256 $file
    }
    $total += $rows.Count
    Write-Host ("{0,-24} {1,2} حساب عند {2}" -f $fx, $rows.Count, $blockQ) -ForegroundColor Green
}

$manifest = [pscustomobject]@{
    schema   = '1'
    note     = 'eth_getBalance and eth_getTransactionCount at N-1 for every account in prestate.pre. Provider name and endpoint host only; the access key is NEVER stored. Comparison validity per account is NOT decided here - see docs/16.'
    methods  = @('eth_getBalance', 'eth_getTransactionCount')
    provider = [pscustomobject]@{ name = $ProviderName; endpoint_host = $EndpointHost }
    hash_alg = 'sha256'
    fixtures = $manifestFixtures
}
Write-AsciiJsonLf -Path (Join-Path $OutDir 'manifest.json') -Object $manifest

Write-Host ""
Write-Host "إجمالي المُلتقَط: $total حساب" -ForegroundColor Cyan
Write-Host "CAPTURE OK" -ForegroundColor Green
