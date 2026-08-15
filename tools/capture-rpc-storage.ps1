# capture-rpc-storage.ps1
#
# يلتقط `eth_getStorageAt` عند N-1 لكل slot في `prestate.pre`، ويجمّده دليلًا.
#
# لماذا أداة لا اختبار:
#   `evmx-state` ممنوعة من الشبكة (docs/03). فالاختبار يقرأ دليلًا مجمَّدًا،
#   والجلب يقع هنا مرة واحدة. وأثره أن اختبار التكامل يعاد تشغيله لاحقًا
#   **بلا شبكة ولا مفتاح** — وهو نفس نموذج المشروع في كل مصادره.
#
# المفتاح:
#   يُقرأ من متغير بيئة، ولا يُكتب في أي ملف، ولا يُطبع. المسجَّل في الدليل
#   **اسم المزوّد والمضيف فقط** — وهو ما يشترطه النوع `ProviderIdentity`.
#
# لا يُكتب في `sources/`:
#   تلك مقدَّسة وتدخل `content_hash` (docs/08 §1.0). المخرَج مسار جديد منفصل.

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

if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}
if (-not $OutDir) {
    $leaf = if ($Side -eq 'Post') { 'storage-at-n' } else { 'storage-at-n-minus-1' }
    $OutDir = Join-Path $RepoRoot (Join-Path 'tests/fixtures/rpc' $leaf)
}

# ── المفتاح: من البيئة وحدها ──────────────────────────────────────────────
$key = [Environment]::GetEnvironmentVariable($KeyEnvVar, 'Process')
if (-not $key) { $key = [Environment]::GetEnvironmentVariable($KeyEnvVar, 'User') }
if (-not $key) { $key = [Environment]::GetEnvironmentVariable($KeyEnvVar, 'Machine') }
if (-not $key) {
    Write-Host "متغير البيئة $KeyEnvVar غير مضبوط." -ForegroundColor Red
    Write-Host "اضبطه محليًا ثم افتح terminal جديدًا:" -ForegroundColor Yellow
    Write-Host "  setx $KeyEnvVar `"<Node Access Key>`"" -ForegroundColor Yellow
    exit 2
}

$endpoint = "https://$EndpointHost/$key"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 12288
}
catch { }

function Invoke-Rpc {
    param([string]$Method, [object[]]$Params)

    $body = @{ jsonrpc = '2.0'; id = 1; method = $Method; params = $Params } |
        ConvertTo-Json -Depth 6 -Compress

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            $resp = Invoke-RestMethod -Uri $endpoint -Method Post -Body $body `
                -ContentType 'application/json' -TimeoutSec $TimeoutSec
            if ($null -ne $resp.error) {
                # -32005 = حدّ معدّل: عابر، يُعاد. غيره: يوقف.
                if ($resp.error.code -eq -32005) {
                    Start-Sleep -Seconds (3 * $attempt)
                    continue
                }
                throw "JSON-RPC $($resp.error.code): $($resp.error.message)"
            }
            return $resp.result
        }
        catch [System.Net.WebException] {
            Start-Sleep -Seconds (3 * $attempt)
        }
    }
    throw "$Method لم ينجح بعد $MaxAttempts محاولات — لا يُسجَّل نجاحًا"
}

function Write-AsciiJson {
    param([string]$Path, [object]$Object)
    # ASCII فقط: ملف بلا BOM يُقرأ على ويندوز بترميز النظام فيتشوّه.
    $json = $Object | ConvertTo-Json -Depth 8
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $json.ToCharArray()) {
        if ([int]$ch -gt 127) { [void]$sb.AppendFormat('\u{0:x4}', [int]$ch) }
        else { [void]$sb.Append($ch) }
    }
    # LF صراحةً: ConvertTo-Json يعطي CRLF على ويندوز، وgit يخزّن LF. فهاشٌ
    # يُحسب على CRLF لا يطابق على أي نسخة أخرى من المستودع — والدليل يفقد
    # قابلية التحقق التي بُني لأجلها.
    $text = $sb.ToString().Replace("`r`n", "`n")
    [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-Sha256 {
    param([string]$Path)
    return '0x' + (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Write-Host "المضيف : $EndpointHost   (المفتاح: <REDACTED>)" -ForegroundColor Cyan
Write-Host "المخرَج : $OutDir" -ForegroundColor Cyan
Write-Host ""

$entriesTotal = 0
$manifestFixtures = @()

foreach ($fx in $Fixtures) {
    $srcDir = Join-Path $RepoRoot "tests/fixtures/tx\$fx\sources"
    $s1 = Get-Content (Join-Path $srcDir 'S1.raw') -Raw | ConvertFrom-Json
    $s5 = Get-Content (Join-Path $srcDir 'S5.raw') -Raw | ConvertFrom-Json

    $blockN = [Convert]::ToInt64($s1.blockNumber.Substring(2), 16)
    if ($Side -eq 'Post') { $blockQ = $blockN } else { $blockQ = $blockN - 1 }
    $blockQHex = '0x' + [Convert]::ToString($blockQ, 16)

    # كل (حساب, slot) في pre — مرتَّبة، فالمخرَج حتمي.
    $targets = @()
    $pre = $s5.$sideKey
    foreach ($acct in ($pre.PSObject.Properties.Name | Sort-Object)) {
        $storage = $pre.$acct.storage
        if ($null -eq $storage) { continue }
        foreach ($slot in ($storage.PSObject.Properties.Name | Sort-Object)) {
            $targets += [pscustomobject]@{ address = $acct.ToLowerInvariant()
                                           slot    = $slot.ToLowerInvariant() }
        }
    }

    if ($targets.Count -eq 0) {
        Write-Host ("{0,-24} 0 slot — NOT_APPLICABLE، لا يُلتقط" -f $fx) -ForegroundColor DarkGray
        continue
    }

    $rows = @()
    foreach ($t in $targets) {
        $result = Invoke-Rpc 'eth_getStorageAt' @($t.address, $t.slot, $blockQHex)
        $rows += [pscustomobject]@{ address = $t.address; slot = $t.slot; result = $result }
        Start-Sleep -Milliseconds 250
    }

    $payload = [pscustomobject]@{
        fixture   = $fx
        method    = 'eth_getStorageAt'
        block     = $blockQ
        block_hex = $blockQHex
        entries   = $rows
    }
    $file = Join-Path $OutDir "$fx.json"
    Write-AsciiJson -Path $file -Object $payload

    $manifestFixtures += [pscustomobject]@{
        fixture       = $fx
        block_n       = $blockN
        block_queried = $blockQ
        slots         = $rows.Count
        stored_as     = "$fx.json"
        raw_sha256    = Get-Sha256 $file
    }
    $entriesTotal += $rows.Count
    Write-Host ("{0,-24} {1,2} slot عند {2}" -f $fx, $rows.Count, $blockQ) -ForegroundColor Green
}

$manifest = [pscustomobject]@{
    schema   = '1'
    note     = 'eth_getStorageAt at N-1 for every slot in prestate.pre. Provider name and endpoint host only; the access key is NEVER stored.'
    method   = 'eth_getStorageAt'
    provider = [pscustomobject]@{ name = $ProviderName; endpoint_host = $EndpointHost }
    hash_alg = 'sha256'
    fixtures = $manifestFixtures
}
Write-AsciiJson -Path (Join-Path $OutDir 'manifest.json') -Object $manifest

Write-Host ""
Write-Host "إجمالي المُلتقَط: $entriesTotal slot" -ForegroundColor Cyan
Write-Host "CAPTURE OK" -ForegroundColor Green
