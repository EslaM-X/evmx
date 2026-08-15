# rpc-capture.ps1 — مشترك أدوات التقاط دليل الـRPC.
#
# سُحبت هذه الدوال إلى مكتبة لأنها تحمل **قواعد أمان وسلامة**، لا مجرد
# تكرار: قراءة المفتاح من البيئة وحدها، وكتابة LF صراحةً، وعدم تحويل الحجب
# إلى نجاح. تكرارها في أداتين يعني أن يُصلَح عطبٌ في إحداهما دون الأخرى —
# وقد حدث ذلك فعلًا مع نهايات الأسطر (15 §2).

function Get-RpcKeyOrExit {
    <#
      .SYNOPSIS
      يقرأ المفتاح من متغير البيئة وحده. لا ملف، ولا وسيط سطر أوامر.

      مفتاحٌ يُمرَّر وسيطًا يظهر في سجل الأوامر وفي `ps`. والبيئة ليست حصنًا،
      لكنها لا تُكتب في تاريخ الصدفة.
    #>
    param([string]$EnvVarName)

    foreach ($scope in @('Process', 'User', 'Machine')) {
        $v = [Environment]::GetEnvironmentVariable($EnvVarName, $scope)
        if ($v) { return $v }
    }

    Write-Host "متغير البيئة $EnvVarName غير مضبوط." -ForegroundColor Red
    Write-Host "اضبطه محليًا ثم افتح terminal جديدًا:" -ForegroundColor Yellow
    Write-Host "  setx $EnvVarName `"<Node Access Key>`"" -ForegroundColor Yellow
    exit 2
}

function Initialize-Tls {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 12288
    }
    catch { }
}

function Invoke-RpcOrThrow {
    <#
      .SYNOPSIS
      نداء JSON-RPC مع إعادة محاولة **على الحدّ المعدّل وحده**.

      `-32005` عابر فيُعاد. وأي خطأ آخر يوقف: تحويل الفشل إلى صمت يُنتج دليلًا
      ناقصًا يبدو كاملًا.
    #>
    param(
        [string]$Endpoint,
        [string]$Method,
        [object[]]$Params,
        [int]$TimeoutSec = 60,
        [int]$MaxAttempts = 6
    )

    $body = @{ jsonrpc = '2.0'; id = 1; method = $Method; params = $Params } |
        ConvertTo-Json -Depth 6 -Compress

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            $resp = Invoke-RestMethod -Uri $Endpoint -Method Post -Body $body `
                -ContentType 'application/json' -TimeoutSec $TimeoutSec
            if ($null -ne $resp.error) {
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

function Write-AsciiJsonLf {
    <#
      .SYNOPSIS
      يكتب JSON بأحرف ASCII ونهايات LF.

      ASCII: ملف بلا BOM يُقرأ على ويندوز بترميز النظام فيتشوّه.
      LF   : `ConvertTo-Json` يعطي CRLF على ويندوز، وgit يخزّن LF بحكم
             `text=auto`. فهاشٌ يُحسب على CRLF يطابق جهاز مُنشئه وحده — ودليل
             لا يُتحقَّق منه على جهاز آخر ليس دليلًا (15 §2).
    #>
    param([string]$Path, [object]$Object)

    $json = $Object | ConvertTo-Json -Depth 8
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $json.ToCharArray()) {
        if ([int]$ch -gt 127) { [void]$sb.AppendFormat('\u{0:x4}', [int]$ch) }
        else { [void]$sb.Append($ch) }
    }
    $text = $sb.ToString().Replace("`r`n", "`n")
    [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-FileSha256 {
    param([string]$Path)
    return '0x' + (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
