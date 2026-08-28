//! غلافُ `JSON-RPC` — **اقتطاعُ الحمولة بمواضعها، لا بإعادة تسلسلها**.
//!
//! # لماذا وحدةٌ مستقلة
//!
//! المسار الحيّ والمسار المُعاد يتشاركان هذا الاستخراج بعينه. فاختبارُ
//! الإعادة على أدلةٍ حقيقية **هو اختبارٌ للاستخراج الحيّ** — لا محاكاةٌ له.
//!
//! ولا تبعية هنا وراء `serde_json`، فتُبنى دائمًا.

/// لماذا تعذّر استخراج الحمولة من ردٍّ وصل.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcFailure {
    /// الردّ ليس `JSON` صالحًا — **وأشهرُ سببٍ لذلك البتر**.
    NotJson(String),
    /// ردٌّ صالح يحمل خطأ `JSON-RPC`.
    RpcError { code: i64, message: String },
    /// صالح، وبلا حقل `result`.
    NoResult,
}

/// يقتطع حمولة `result` **بمواضعها**، بعد التحقق من الردّ كاملًا.
///
/// والمُعاد شريحةٌ من المُدخل نفسه — لا نسخةٌ أُعيد تسلسلها.
pub fn result_slice(body: &str) -> Result<&str, RpcFailure> {
    // (١) تحققٌ كامل. ردٌّ مبتور يسقط هنا، قبل أن يُقتطع منه شيء.
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| RpcFailure::NotJson(e.to_string()))?;

    if let Some(err) = value.get("error") {
        return Err(RpcFailure::RpcError {
            code: err
                .get("code")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0),
            message: err
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned(),
        });
    }
    if value.get("result").is_none() || value["result"].is_null() {
        return Err(RpcFailure::NoResult);
    }

    // (٢) اقتطاعٌ بالمواضع. آمنٌ لأن (١) أثبت أن الوثيقة كاملة.
    let bytes = body.as_bytes();
    let start = member_value_start(bytes, "result").ok_or(RpcFailure::NoResult)?;
    let end = value_end(bytes, start).ok_or(RpcFailure::NoResult)?;
    Ok(&body[start..end])
}

/// موضع بداية قيمة العضو `key` على **العمق الأول**.
///
/// ويُشترط أن يليَ الاسمَ نقطتان — فقيمةٌ نصّية تصادف أن تساوي `key` لا
/// يليها `:` بل `,` أو `}`.
fn member_value_start(b: &[u8], key: &str) -> Option<usize> {
    let (mut i, mut depth, mut in_str, mut esc, mut str_start) =
        (0usize, 0i32, false, false, 0usize);
    while i < b.len() {
        let c = b[i];
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
                if depth == 1 && &b[str_start..i] == key.as_bytes() {
                    let mut j = i + 1;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if b.get(j) == Some(&b':') {
                        j += 1;
                        while j < b.len() && b[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        return Some(j);
                    }
                }
            }
        } else {
            match c {
                b'"' => {
                    in_str = true;
                    esc = false;
                    str_start = i + 1;
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// نهاية القيمة التي تبدأ عند `start` — **واعيةٌ بالنصوص والهروب**.
fn value_end(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    match *b.get(i)? {
        b'{' | b'[' => {
            let (mut depth, mut in_str, mut esc) = (0i32, false, false);
            while i < b.len() {
                let c = b[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if c == b'\\' {
                        esc = true;
                    } else if c == b'"' {
                        in_str = false;
                    }
                } else {
                    match c {
                        b'"' => {
                            in_str = true;
                            esc = false;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(i + 1);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            None
        }
        b'"' => {
            i += 1;
            let mut esc = false;
            while i < b.len() {
                let c = b[i];
                if esc {
                    esc = false;
                } else if c == b'\\' {
                    esc = true;
                } else if c == b'"' {
                    return Some(i + 1);
                }
                i += 1;
            }
            None
        }
        _ => {
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']') {
                i += 1;
            }
            Some(i)
        }
    }
}
