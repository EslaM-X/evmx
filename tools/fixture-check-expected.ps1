<#
.SYNOPSIS
  تقييم expected/assertions.json لكل fixture — offline بالكامل.

.DESCRIPTION
  الفصل المقصود: `expected/` كُتب بشريًا، وهذا الملف يقيّمه.
  المؤلِّف والمدقِّق ليسا نفس الشيء، ولا يُشتق أحدهما من الآخر.

  لا شبكة. تحقّق:
      Select-String -Path fixture-check-expected.ps1 -Pattern 'Net.Http|Invoke-WebRequest'

  النتائج: PASS / FAIL / DEFERRED / UNKNOWN_CHECK.
  `UNKNOWN_CHECK` ليس نجاحًا — تأكيد بلا مدقِّق هو تأكيد غير مُختبَر، ويُحسب فشلًا للبوابة.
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
    if ($Name.EndsWith('.gz')) {
        $fs = [System.IO.File]::OpenRead($p)
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $ms = New-Object System.IO.MemoryStream; $gz.CopyTo($ms); $gz.Close(); $fs.Close()
        $b = $ms.ToArray(); $ms.Dispose(); return [System.Text.Encoding]::UTF8.GetString($b)
    }
    return [System.IO.File]::ReadAllText($p, [System.Text.Encoding]::UTF8)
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
        from=$Node.from; to=$Node.to; address=$addr; code_address=$Node.to; selector=$sel
        gasUsed=$Node.gasUsed; error=$Node.error; revertReason=$Node.revertReason
        output=$(if ($Node.output) { $Node.output } else { '0x' })
        logs=$(if ($Node.logs) { @($Node.logs).Count } else { 0 })
        children=$(if ($Node.calls) { @($Node.calls).Count } else { 0 })
        childGas=$(if ($Node.calls) { ($Node.calls | ForEach-Object { [Convert]::ToInt64($_.gasUsed.Substring(2),16) } | Measure-Object -Sum).Sum } else { 0 })
    })
    if ($Node.calls) { foreach ($c in $Node.calls) { Flatten -Node $c -Depth ($Depth+1) -Parent $id -Acc $Acc } }
}

# فكّ Error(string) من hex — تطبيق مستقل تمامًا عن Rust وعن geth.
# اتفاق ثلاثة تطبيقات مكتوبة على حدة دليل أقوى من اتفاق اثنين.
function Get-ErrorString {
    param([string]$OutputHex)
    if (-not $OutputHex -or -not $OutputHex.StartsWith('0x')) { return $null }
    $hex = $OutputHex.Substring(2)
    if ($hex.Length -lt 8) { return $null }
    if ($hex.Substring(0,8).ToLowerInvariant() -ne '08c379a0') { return $null }
    $body = $hex.Substring(8)
    if ($body.Length -lt 128) { return $null }
    $offset = [Convert]::ToInt64($body.Substring(0,64), 16)
    if ($offset % 32 -ne 0) { return $null }
    $lenStart = [int]($offset * 2)
    if ($body.Length -lt $lenStart + 64) { return $null }
    $len = [Convert]::ToInt64($body.Substring($lenStart, 64), 16)
    $dataStart = $lenStart + 64
    if ($body.Length -lt $dataStart + ($len * 2)) { return $null }
    $bytes = New-Object byte[] $len
    for ($i = 0; $i -lt $len; $i++) {
        $bytes[$i] = [Convert]::ToByte($body.Substring($dataStart + ($i * 2), 2), 16)
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

function Get-OutputSelector {
    param([string]$OutputHex)
    if (-not $OutputHex -or $OutputHex.Length -lt 10) { return $null }
    return $OutputHex.Substring(0,10).ToLowerInvariant()
}
$dirs = Get-ChildItem $Root -Directory | Sort-Object Name
if ($Fixture) { $dirs = $dirs | Where-Object { $_.Name -like "*$Fixture*" } }
$totalFail = 0; $totalUnknown = 0

foreach ($d in $dirs) {
    $expPath = Join-Path $d.FullName "expected\assertions.json"
    if (-not (Test-Path $expPath)) { continue }
    $srcDir = Join-Path $d.FullName "sources"
    $exp  = Read-JsonFile -Path $expPath
    $meta = Read-JsonFile -Path (Join-Path $d.FullName "metadata.json")

    $s1t = Read-Src -Dir $srcDir -Name 'S1.raw'
    $s2t = Read-Src -Dir $srcDir -Name 'S2.raw'
    $s4t = Read-Src -Dir $srcDir -Name 'S4.raw'
    $s1 = $s1t | ConvertFrom-Json
    $s2 = $s2t | ConvertFrom-Json
    $s4 = $s4t | ConvertFrom-Json

    $frames = New-Object 'System.Collections.Generic.List[object]'
    Flatten -Node $s4 -Depth 0 -Parent -1 -Acc $frames
    $maxDepth = ($frames | Measure-Object -Property depth -Maximum).Maximum
    $rootGas = [Convert]::ToInt64($s4.gasUsed.Substring(2),16)
    $rootChildGas = $frames[0].childGas

    Write-Host ""
    Write-Host ("─" * 74) -ForegroundColor DarkCyan
    Write-Host "  CHECK EXPECTED — $($d.Name)   [$($exp.assertions.Count) تأكيد]" -ForegroundColor Cyan
    Write-Host ("─" * 74) -ForegroundColor DarkCyan

    foreach ($a in $exp.assertions) {
        $res = 'UNKNOWN_CHECK'; $detail = ''
        if ($null -eq $a.check) { $res = 'DEFERRED'; $detail = 'يُفعَّل في milestone لاحق' }
        else {
            switch ($a.check) {
                'root_from_eq_s1'           { $res = $(if ($s4.from -ceq $s1.from) { 'PASS' } else { 'FAIL' }); $detail = $s4.from }
                'root_to_eq_s1'             { $res = $(if ($s4.to -ceq $s1.to) { 'PASS' } else { 'FAIL' }); $detail = $s4.to }
                'root_value_eq_s1'          { $res = $(if ($s4.value -ceq $s1.value) { 'PASS' } else { 'FAIL' }); $detail = "value=$($s1.value)" }
                'root_input_eq_s1'          { $res = $(if ($s4.input -ceq $s1.input) { 'PASS' } else { 'FAIL' }); $detail = "$(($s1.input.Length-2)/2) بايت" }
                'root_gasused_eq_receipt'   { $res = $(if ($s4.gasUsed -ceq $s2.gasUsed) { 'PASS' } else { 'FAIL' }); $detail = $s2.gasUsed }
                'root_gas_eq_s1_gas'        { $res = $(if ($s4.gas -ceq $s1.gas) { 'PASS' } else { 'FAIL' }); $detail = $s1.gas }
                'tree_log_count_eq_receipt' {
                    $tl = ($frames | Measure-Object -Property logs -Sum).Sum
                    $rl = @($s2.logs).Count
                    $res = $(if ($tl -eq $rl) { 'PASS' } else { 'FAIL' }); $detail = "شجرة=$tl إيصال=$rl"
                }
                'nonroot_gas_monotonic' {
                    $bad = @($frames | Where-Object { $_.id -ne 0 -and $_.children -gt 0 -and $_.childGas -gt [Convert]::ToInt64($_.gasUsed.Substring(2),16) })
                    $res = $(if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' })
                    $detail = "عقد غير جذرية مفحوصة=$(@($frames | Where-Object { $_.id -ne 0 -and $_.children -gt 0 }).Count) انتهاكات=$($bad.Count)"
                }
                'block_consistent' {
                    $ok = ($s1.blockNumber -ceq $s2.blockNumber) -and ($s1.blockNumber -ceq $meta.block)
                    $res = $(if ($ok) { 'PASS' } else { 'FAIL' }); $detail = $s1.blockNumber
                }
                'no_frame_error' {
                    $bad = @($frames | Where-Object { $_.error -or $_.revertReason })
                    $res = $(if ($bad.Count -eq 0 -and $s2.status -ceq '0x1') { 'PASS' } else { 'FAIL' })
                    $detail = "status=$($s2.status) إطارات فاشلة=$($bad.Count)"
                }
                'null_in_s2_preserved' {
                    $hasNull = $s2t.Contains('null')
                    $canonOk = $false
                    try { $c = (ConvertTo-Canon -Text $s2t -MaxDepth 2048).canon; $canonOk = $c.Contains('null') } catch { $canonOk = $false }
                    $res = $(if ($hasNull -and $canonOk) { 'PASS' } else { 'FAIL' })
                    $detail = "null في S2=$hasNull محفوظ بعد canon=$canonOk"
                }
                'delegatecall_address_differs' {
                    $dl = @($frames | Where-Object { $_.type -eq 'DELEGATECALL' -or $_.type -eq 'CALLCODE' })
                    $bad = @($dl | Where-Object { $_.address -ceq $_.code_address })
                    $expected = $a.value.delegatecall_frames
                    $res = $(if ($dl.Count -eq $expected -and $bad.Count -eq 0) { 'PASS' } else { 'FAIL' })
                    $detail = "عدد=$($dl.Count) متوقع=$expected متطابقة-العنوان=$($bad.Count)"
                }
                'staticcall_distinct' {
                    $sc = @($frames | Where-Object { $_.type -eq 'STATICCALL' })
                    $res = $(if ($sc.Count -eq $a.value.staticcall_frames) { 'PASS' } else { 'FAIL' })
                    $detail = "عدد=$($sc.Count) متوقع=$($a.value.staticcall_frames)"
                }
                'no_delegatecall' {
                    $dl = @($frames | Where-Object { $_.type -eq 'DELEGATECALL' -or $_.type -eq 'CALLCODE' })
                    $diff = @($frames | Where-Object { $_.address -cne $_.code_address })
                    $res = $(if ($dl.Count -eq 0 -and $diff.Count -eq 0) { 'PASS' } else { 'FAIL' })
                    $detail = "delegatecall=$($dl.Count) عناوين مختلفة=$($diff.Count)"
                }

                'root_children_gas_excess' {
                    $ok = ($rootChildGas -eq $a.value.children_sum) -and ($rootGas -eq $a.value.root_gas_used) -and (($rootChildGas - $rootGas) -eq $a.value.excess)
                    $res = $(if ($ok) { 'PASS' } else { 'FAIL' })
                    $detail = "أبناء={0:N0} جذر={1:N0} فارق={2:N0}" -f $rootChildGas, $rootGas, ($rootChildGas - $rootGas)
                }
                'receipt_status_is_failure' {
                    $failed = @($frames | Where-Object { $_.error })
                    $ok = ($s2.status -ceq $a.value.receipt_status) -and ($failed.Count -eq $a.value.failed_frames)
                    $res = $(if ($ok) { 'PASS' } else { 'FAIL' })
                    $detail = "status=$($s2.status) إطارات فاشلة=$($failed.Count)/$($a.value.failed_frames)"
                }
                'child_error_string_decodes' {
                    $f = $frames[$a.value.frame]
                    $text = Get-ErrorString -OutputHex $f.output
                    $res = $(if ($text -ceq $a.value.text) { 'PASS' } else { 'FAIL' })
                    $detail = "مفكوك='$text' متوقَّع='$($a.value.text)'"
                }
                'root_custom_error_stays_unknown' {
                    $f = $frames[$a.value.frame]
                    $sel = Get-OutputSelector -OutputHex $f.output
                    $len = [int](($f.output.Length - 2) / 2)
                    $notError = ($null -eq (Get-ErrorString -OutputHex $f.output))
                    $ok = ($sel -ceq $a.value.selector) -and ($len -eq $a.value.len) -and $notError
                    $res = $(if ($ok) { 'PASS' } else { 'FAIL' })
                    $detail = "selector=$sel len=$len ليس Error(string)=$notError"
                }
                'revert_reason_cross_source' {
                    $f1 = $frames[1]; $f0 = $frames[0]
                    $ours1 = Get-ErrorString -OutputHex $f1.output
                    $ours0 = Get-ErrorString -OutputHex $f0.output
                    $agree1 = ($null -ne $ours1) -and ($ours1 -ceq $f1.revertReason)
                    $neither0 = ($null -eq $ours0) -and (-not $f0.revertReason)
                    $res = $(if ($agree1 -and $neither0) { 'PASS' } else { 'FAIL' })
                    $detail = "الابن: فكّنا='$ours1' client='$($f1.revertReason)' اتفاق=$agree1 · الجذر: صمت الطرفين=$neither0"
                }                'callback_counts' {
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
                    $ok = ($r2 -eq $a.value.r2_matches) -and ($cb -eq $a.value.callback_pairs)
                    $res = $(if ($ok) { 'PASS' } else { 'FAIL' })
                    $detail = "R2=$r2/$($a.value.r2_matches) callbacks=$cb/$($a.value.callback_pairs)"
                }
            }
        }
        if ($res -eq 'FAIL') { $totalFail++ }
        if ($res -eq 'UNKNOWN_CHECK') { $totalUnknown++ }
        $col = switch ($res) { 'PASS' { 'Green' } 'FAIL' { 'Red' } 'DEFERRED' { 'DarkGray' } default { 'Yellow' } }
        Write-Host ("  {0,-4} {1,-9} {2,-14} {3}" -f $a.id, $a.kind, $res, $detail) -ForegroundColor $col
    }
}

Write-Host ""
if ($totalFail -eq 0 -and $totalUnknown -eq 0) { Write-Host "  كل التأكيدات القابلة للتقييم مرّت. لا verdict أمني صدر." -ForegroundColor Green }
else { Write-Host "  فشل=$totalFail  بلا مدقِّق=$totalUnknown" -ForegroundColor Red }
Write-Host ""
