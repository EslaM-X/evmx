<#
  EVMX — canonical JSON + hashing (نسخة واحدة يشترك فيها كل أدوات tools/).
  تطبيق مبسّط لقواعد docs/05 §3، وتستبعد غلاف JSON-RPC حسب §3.4.1.
  ممنوع نسخ هذا الملف: نسختان من الـcanonicalizer تتباعدان، وهي أخطر حالة
  في مشروع كل قيمته قائمة على أن نفس المدخل يعطي نفس الهاش.
#>
class CanonJson {
    [char[]]$C
    [int]$I
    [int]$Depth
    [int]$MaxDepth
    [System.Collections.Generic.List[string]]$Notes

    CanonJson([string]$text, [int]$maxDepth) {
        $this.C = $text.ToCharArray()
        $this.I = 0
        $this.Depth = 0
        $this.MaxDepth = $maxDepth
        $this.Notes = New-Object 'System.Collections.Generic.List[string]'
    }

    [string] Run() {
        $this.Ws()
        $out = $this.Value()
        $this.Ws()
        if ($this.I -lt $this.C.Length) { throw "CANON_TRAILING_DATA" }
        return $out
    }

    [void] Ws() {
        while ($this.I -lt $this.C.Length) {
            $ch = $this.C[$this.I]
            if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`n" -or $ch -eq "`r") { $this.I++ }
            else { break }
        }
    }

    [char] Peek() {
        if ($this.I -ge $this.C.Length) { throw "CANON_UNEXPECTED_EOF" }
        return $this.C[$this.I]
    }

    [string] Value() {
        $ch = $this.Peek()
        if ($ch -eq '{') { return $this.Obj() }
        if ($ch -eq '[') { return $this.Arr() }
        if ($ch -eq '"') { return $this.EmitStr($this.Str()) }
        if ($ch -eq 't') { $this.Lit('true');  return 'true' }
        if ($ch -eq 'f') { $this.Lit('false'); return 'false' }
        if ($ch -eq 'n') { $this.Lit('null');  return 'null' }
        return $this.Num()
    }

    [void] Lit([string]$w) {
        if ($this.I + $w.Length -gt $this.C.Length) { throw "CANON_BAD_LITERAL" }
        $s = -join $this.C[$this.I..($this.I + $w.Length - 1)]
        if ($s -cne $w) { throw "CANON_BAD_LITERAL" }
        $this.I += $w.Length
    }

    [string] Num() {
        $start = $this.I
        if ($this.Peek() -eq '-') { $this.I++ }
        while ($this.I -lt $this.C.Length) {
            $ch = $this.C[$this.I]
            if (($ch -ge '0' -and $ch -le '9') -or $ch -eq '.' -or $ch -eq 'e' -or `
                $ch -eq 'E' -or $ch -eq '+' -or $ch -eq '-') { $this.I++ } else { break }
        }
        if ($this.I -eq $start) { throw "CANON_BAD_TOKEN" }
        $tok = -join $this.C[$start..($this.I - 1)]
        if ($tok -match '[.eE]') { $this.Note("NON_CANONICAL_NUMBER") }
        return $tok
    }

    [string] Str() {
        # يُرجع النص المفكوك (decoded)
        if ($this.Peek() -ne '"') { throw "CANON_EXPECTED_STRING" }
        $this.I++
        $sb = New-Object System.Text.StringBuilder
        while ($true) {
            if ($this.I -ge $this.C.Length) { throw "CANON_UNTERMINATED_STRING" }
            $ch = $this.C[$this.I]
            if ($ch -eq '"') { $this.I++; break }
            if ($ch -eq '\') {
                $this.I++
                $e = $this.C[$this.I]; $this.I++
                switch ($e) {
                    '"'  { [void]$sb.Append('"') }
                    '\'  { [void]$sb.Append('\') }
                    '/'  { [void]$sb.Append('/') }
                    'b'  { [void]$sb.Append([char]8) }
                    'f'  { [void]$sb.Append([char]12) }
                    'n'  { [void]$sb.Append([char]10) }
                    'r'  { [void]$sb.Append([char]13) }
                    't'  { [void]$sb.Append([char]9) }
                    'u'  {
                        $hex = -join $this.C[$this.I..($this.I + 3)]
                        $this.I += 4
                        [void]$sb.Append([char][Convert]::ToInt32($hex, 16))
                    }
                    default { throw "CANON_BAD_ESCAPE" }
                }
            }
            else { [void]$sb.Append($ch); $this.I++ }
        }
        return $sb.ToString()
    }

    [string] EmitStr([string]$s) {
        # C-8: نهرّب " و \ وأكواد التحكم C0 فقط. غير ASCII يُكتب خامًا.
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $s.ToCharArray()) {
            $code = [int]$ch
            if ($ch -eq '"') { [void]$sb.Append('\"') }
            elseif ($ch -eq '\') { [void]$sb.Append('\\') }
            elseif ($code -eq 8)  { [void]$sb.Append('\b') }
            elseif ($code -eq 12) { [void]$sb.Append('\f') }
            elseif ($code -eq 10) { [void]$sb.Append('\n') }
            elseif ($code -eq 13) { [void]$sb.Append('\r') }
            elseif ($code -eq 9)  { [void]$sb.Append('\t') }
            elseif ($code -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
            else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }

    [string] Arr() {
        $this.Depth++
        if ($this.Depth -gt $this.MaxDepth) { throw "CANON_DEPTH_EXCEEDED" }
        $this.I++   # [
        $parts = New-Object 'System.Collections.Generic.List[string]'
        $this.Ws()
        if ($this.Peek() -eq ']') { $this.I++; $this.Depth--; return '[]' }
        while ($true) {
            $this.Ws()
            [void]$parts.Add($this.Value())
            $this.Ws()
            $ch = $this.Peek()
            if ($ch -eq ',') { $this.I++; continue }
            if ($ch -eq ']') { $this.I++; break }
            throw "CANON_BAD_ARRAY"
        }
        $this.Depth--
        return '[' + ($parts -join ',') + ']'
    }

    [string] Obj() {
        $this.Depth++
        if ($this.Depth -gt $this.MaxDepth) { throw "CANON_DEPTH_EXCEEDED" }
        $this.I++   # {
        $keys = New-Object 'System.Collections.Generic.List[string]'
        # Dictionary وليس hashtable: hashtable في PowerShell غير حساس لحالة الأحرف،
        # وJSON حساس لها — لولا ده لكان "From" و"from" يبدوان مفتاحًا مكررًا.
        $map  = New-Object 'System.Collections.Generic.Dictionary[string,string]'
        $this.Ws()
        if ($this.Peek() -eq '}') { $this.I++; $this.Depth--; return '{}' }
        while ($true) {
            $this.Ws()
            $k = $this.Str()
            if ($map.ContainsKey($k)) { throw "CANON_DUPLICATE_KEY" }   # C-4
            foreach ($ch in $k.ToCharArray()) {
                if ([int]$ch -gt 127) { $this.Note("NON_ASCII_KEY") ; break }
            }
            $this.Ws()
            if ($this.Peek() -ne ':') { throw "CANON_EXPECTED_COLON" }
            $this.I++
            $this.Ws()
            $map[$k] = $this.Value()
            [void]$keys.Add($k)
            $this.Ws()
            $ch2 = $this.Peek()
            if ($ch2 -eq ',') { $this.I++; continue }
            if ($ch2 -eq '}') { $this.I++; break }
            throw "CANON_BAD_OBJECT"
        }
        # C-3: ترتيب المفاتيح. مفاتيح JSON-RPC كلها ASCII، فالترتيب الترتيبي = ترتيب بايتات UTF-8.
        $sorted = [string[]]$keys
        [Array]::Sort($sorted, [StringComparer]::Ordinal)
        $parts = New-Object 'System.Collections.Generic.List[string]'
        foreach ($k in $sorted) { [void]$parts.Add(($this.EmitStr($k)) + ':' + $map[$k]) }
        $this.Depth--
        return '{' + ($parts -join ',') + '}'
    }

    [void] Note([string]$n) { if (-not $this.Notes.Contains($n)) { [void]$this.Notes.Add($n) } }
}

function Get-Sha256Hex {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return '0x' + (($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) -join '') }
    finally { $sha.Dispose() }
}

function Get-GzipSize {
    param([byte[]]$Bytes)
    $ms = New-Object System.IO.MemoryStream
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress)
    try {
        $gz.Write($Bytes, 0, $Bytes.Length)
        $gz.Close()
        return $ms.ToArray().Length
    }
    finally { $ms.Dispose() }
}

function Count-Substring {
    param([string]$Haystack, [string]$Needle)
    $n = 0; $i = 0
    while ($true) {
        $i = $Haystack.IndexOf($Needle, $i, [StringComparison]::Ordinal)
        if ($i -lt 0) { break }
        $n++; $i += $Needle.Length
    }
    return $n
}

function ConvertTo-Canon {
    # MaxDepth صريح: الاعتماد على متغير من نطاق المُستدعي كان يجعل هذه الدالة
    # تعمل في أداة وتفشل صامتة في أخرى بـCANON_DEPTH_EXCEEDED كاذب.
    param([string]$Text, [int]$MaxDepth = 512)
    $p = [CanonJson]::new($Text, $MaxDepth)
    $canon = $p.Run()
    return @{ canon = $canon; notes = [string[]]$p.Notes.ToArray() }
}

# استخراج قيمة عضو من المستوى الأعلى في أي مستند JSON صالح (بمسافات أو بدونها).
# ماسح حقيقي: يتتبّع السلاسل والأقواس ويحدّد نهاية القيمة بدقة.
# البديل الاستدلالي (IndexOf ثم TrimEnd) كان يقتطع أقواسًا تخصّ الحمولة نفسها.
function Get-JsonMember {
    param([string]$Text, [string]$Key)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    $i = 0
    while ($i -lt $Text.Length -and [char]::IsWhiteSpace($Text[$i])) { $i++ }
    if ($i -ge $Text.Length -or $Text[$i] -ne '{') { return $null }
    $i++
    while ($i -lt $Text.Length) {
        while ($i -lt $Text.Length -and [char]::IsWhiteSpace($Text[$i])) { $i++ }
        if ($i -ge $Text.Length -or $Text[$i] -eq '}') { return $null }
        if ($Text[$i] -ne '"') { return $null }
        $i++
        $ks = $i
        while ($i -lt $Text.Length -and $Text[$i] -ne '"') {
            if ($Text[$i] -eq '\') { $i++ }
            $i++
        }
        $k = $Text.Substring($ks, $i - $ks)
        $i++
        while ($i -lt $Text.Length -and [char]::IsWhiteSpace($Text[$i])) { $i++ }
        if ($i -ge $Text.Length -or $Text[$i] -ne ':') { return $null }
        $i++
        while ($i -lt $Text.Length -and [char]::IsWhiteSpace($Text[$i])) { $i++ }
        $vs = $i
        $depth = 0
        $inStr = $false
        while ($i -lt $Text.Length) {
            $ch = $Text[$i]
            if ($inStr) {
                if ($ch -eq '\') { $i++ }
                elseif ($ch -eq '"') { $inStr = $false }
            }
            else {
                if ($ch -eq '"') { $inStr = $true }
                elseif ($ch -eq '{' -or $ch -eq '[') { $depth++ }
                elseif ($ch -eq '}' -or $ch -eq ']') {
                    if ($depth -eq 0) { break }
                    $depth--
                }
                elseif ($ch -eq ',' -and $depth -eq 0) { break }
            }
            $i++
        }
        if ($k -ceq $Key) { return $Text.Substring($vs, $i - $vs).TrimEnd() }
        if ($i -lt $Text.Length -and $Text[$i] -eq ',') { $i++ } else { return $null }
    }
    return $null
}

function Get-CanonMember {
    param([string]$Canon, [string]$Key)
    return Get-JsonMember -Text $Canon -Key $Key
}

# حمولة result كما وصلت، بلا إعادة تسلسل (docs/05 §3.4.1 + D-11).
function Get-RawResultSlice {
    param([string]$Text)
    $v = Get-JsonMember -Text $Text -Key 'result'
    if ($null -eq $v) { return $Text }
    return $v
}

# ---------------------------------------------------------------------------
# I/O للـJSON — إغلاق فئة كاملة من أخطاء الترميز على ويندوز.
#
# Get-Content يقرأ ملف UTF-8 بلا BOM بترميز النظام، فينتج نصًا مشوّهًا.
# لو أُعيدت كتابته بعد ذلك، يصبح التشويه دائمًا على القرص (حدث فعلًا).
#
# الحل: القراءة بـUTF8 صريح دائمًا، والكتابة بـASCII خالص (\uXXXX).
# ملف ASCII لا يمكن إساءة قراءته بأي ترميز.
# ---------------------------------------------------------------------------

function ConvertTo-AsciiJson {
    param([string]$Json)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Json.ToCharArray()) {
        $code = [int]$ch
        if ($code -gt 127) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
        else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Read-JsonFile {
    param([string]$Path)
    return ([System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
}

function Write-JsonFile {
    param([string]$Path, $Object, [int]$Depth = 8)
    $json = ConvertTo-AsciiJson (ConvertTo-Json $Object -Depth $Depth)
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
}
