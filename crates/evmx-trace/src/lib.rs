//! # evmx-trace
//!
//! `callTracer` خام → [`ExecutionTree`].
//!
//! لا شبكة في هذه الـcrate. المدخل نص، والمخرج بنية. جلب النص وظيفة
//! `evmx-rpc` التي لم تُنشأ بعد لأن v0.1 تقرأ من fixtures مجمَّدة.
//!
//! ## قواعد الـparser
//!
//! - **لا تخمين ولا ترميم.** حقل مطلوب غائب أو نوع غير معروف ⇒ خطأ صريح.
//!   الترميم الصامت فبركة (`docs/07 T-02`).
//! - **حد للعمق.** شجرة أعمق من [`MAX_DEPTH`] تُرفض كحد لا كعطل (`docs/07 T-08`).
//! - **اشتقاق سياق التخزين** يتبع [`FrameKind::borrows_caller_storage`].

#![forbid(unsafe_code)]

pub mod labels;
pub mod timeline;

use evmx_core::{
    Address, B256, Bytes, ExecutionTree, Frame, FrameId, FrameKind, FrameStatus, JsonValue,
    TraceError, TraceLog, U256, decode_revert, derive_storage_context,
};

/// حد عمق الشجرة. عمق EVM الأقصى 1024؛ نتجاوزه قليلًا لنميّز الرفض المشروع
/// عن الفيضان.
pub const MAX_DEPTH: u16 = 1100;

/// يبني شجرة التنفيذ من نص استجابة `callTracer` (حمولة `result` معزولة —
/// بلا غلاف JSON-RPC، `docs/05 §3.4.1`).
pub fn parse_call_tracer(raw: &str) -> Result<ExecutionTree, TraceError> {
    let value = JsonValue::parse_strict(raw)?;
    parse_call_tracer_value(&value)
}

/// خاص بالـcrate عمدًا (F-2 في `docs/09`).
///
/// كان عامًّا بمبرر مستقبلي: `evmx-rpc` ستملك `JsonValue` مفكوكًا فتتجنّب
/// إعادة التحليل. لكن `evmx-rpc` غير موجودة، فالمبرر افتراض لا حاجة.
/// يُرفَع إلى `pub` عند ظهور مستهلك فعلي، لا قبله.
fn parse_call_tracer_value(root: &JsonValue) -> Result<ExecutionTree, TraceError> {
    let mut frames = Vec::new();
    build(root, None, 0, &mut frames)?;
    Ok(ExecutionTree { frames, root: 0 })
}

fn build(
    node: &JsonValue,
    parent: Option<FrameId>,
    depth: u16,
    frames: &mut Vec<Frame>,
) -> Result<FrameId, TraceError> {
    if depth > MAX_DEPTH {
        return Err(TraceError::DepthExceeded { limit: MAX_DEPTH });
    }

    let ctx = || format!("depth={depth} index={}", frames.len());

    let kind_str = req_str(node, "type", &ctx)?;
    let kind =
        FrameKind::from_tracer_str(kind_str).ok_or_else(|| TraceError::UnknownFrameKind {
            kind: kind_str.to_owned(),
        })?;

    let from = parse_address(req_str(node, "from", &ctx)?, "from")?;
    let to = match node.get("to").and_then(JsonValue::as_str) {
        Some(s) => Some(parse_address(s, "to")?),
        None => None,
    };

    // اشتقاق سياق التخزين — نقطة قرار واحدة في evmx-core، لا تُكرَّر هنا.
    let (address, code_address) = derive_storage_context(kind, from, to);

    let value = match node.get("value").and_then(JsonValue::as_str) {
        Some(s) => parse_u256(s, "value")?,
        None => U256::ZERO,
    };
    let input = parse_bytes(
        node.get("input")
            .and_then(JsonValue::as_str)
            .unwrap_or("0x"),
        "input",
    )?;
    let output = parse_bytes(
        node.get("output")
            .and_then(JsonValue::as_str)
            .unwrap_or("0x"),
        "output",
    )?;
    let gas = parse_u64(req_str(node, "gas", &ctx)?, "gas")?;
    let gas_used = parse_u64(req_str(node, "gasUsed", &ctx)?, "gasUsed")?;

    let status = match node.get("error").and_then(JsonValue::as_str) {
        Some(err) => FrameStatus::Failed {
            error: err.to_owned(),
            // بلاغ الـclient يُحفظ كما ورد، منفصلًا عن فكّنا. الاثنان دليلان
            // مستقلان، والمقارنة بينهما تُحسب عند الطلب لا هنا.
            client_revert_reason: node
                .get("revertReason")
                .and_then(JsonValue::as_str)
                .map(str::to_owned),
            decoded: decode_revert(&output),
        },
        None => FrameStatus::Success,
    };

    let logs = match node.get("logs").and_then(JsonValue::as_array) {
        Some(items) => items.iter().map(parse_log).collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    let id = frames.len() as FrameId;
    frames.push(Frame {
        id,
        parent,
        depth,
        kind,
        from,
        to,
        address,
        code_address,
        value,
        input,
        output,
        gas,
        gas_used,
        status,
        children: Vec::new(),
        logs,
    });

    if let Some(children) = node.get("calls").and_then(JsonValue::as_array) {
        for child in children {
            let child_id = build(child, Some(id), depth + 1, frames)?;
            frames[id as usize].children.push(child_id);
        }
    }

    Ok(id)
}

fn parse_log(node: &JsonValue) -> Result<TraceLog, TraceError> {
    let ctx = || "log".to_owned();
    let address = parse_address(req_str(node, "address", &ctx)?, "log.address")?;
    let topics = node
        .get("topics")
        .and_then(JsonValue::as_array)
        .unwrap_or(&[])
        .iter()
        .map(|t| {
            let s = t.as_str().ok_or_else(|| TraceError::InvalidValue {
                field: "log.topic",
                value: format!("{t:?}"),
            })?;
            parse_b256(s)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let data = parse_bytes(
        node.get("data").and_then(JsonValue::as_str).unwrap_or("0x"),
        "log.data",
    )?;
    Ok(TraceLog {
        address,
        topics,
        data,
    })
}

fn req_str<'a>(
    node: &'a JsonValue,
    field: &'static str,
    ctx: &dyn Fn() -> String,
) -> Result<&'a str, TraceError> {
    node.get(field)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| TraceError::MissingField {
            field,
            frame: ctx(),
        })
}

fn strip_hex<'a>(s: &'a str, field: &'static str) -> Result<&'a str, TraceError> {
    s.strip_prefix("0x")
        .ok_or_else(|| TraceError::InvalidValue {
            field,
            value: s.to_owned(),
        })
}

fn parse_address(s: &str, field: &'static str) -> Result<Address, TraceError> {
    s.parse::<Address>().map_err(|_| TraceError::InvalidValue {
        field,
        value: s.to_owned(),
    })
}

fn parse_b256(s: &str) -> Result<B256, TraceError> {
    s.parse::<B256>().map_err(|_| TraceError::InvalidValue {
        field: "log.topic",
        value: s.to_owned(),
    })
}

fn parse_bytes(s: &str, field: &'static str) -> Result<Bytes, TraceError> {
    let hex = strip_hex(s, field)?;
    if hex.len() % 2 != 0 {
        // `docs/05 §3.2`: DATA بعدد فردي من الأرقام غير صالحة.
        return Err(TraceError::InvalidValue {
            field,
            value: s.to_owned(),
        });
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| TraceError::InvalidValue {
            field,
            value: s.to_owned(),
        })?;
    Ok(Bytes::from(bytes))
}

fn parse_u64(s: &str, field: &'static str) -> Result<u64, TraceError> {
    let hex = strip_hex(s, field)?;
    u64::from_str_radix(hex, 16).map_err(|_| TraceError::InvalidValue {
        field,
        value: s.to_owned(),
    })
}

fn parse_u256(s: &str, field: &'static str) -> Result<U256, TraceError> {
    U256::from_str_radix(strip_hex(s, field)?, 16).map_err(|_| TraceError::InvalidValue {
        field,
        value: s.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"{"type":"CALL","from":"0x1111111111111111111111111111111111111111","to":"0x2222222222222222222222222222222222222222","gas":"0x61a8","gasUsed":"0x5208","input":"0x"}"#;

    #[test]
    fn parses_minimal_frame() {
        let tree = parse_call_tracer(MINIMAL).unwrap();
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.max_depth(), 0);
        assert_eq!(tree.frame(0).gas_used, 21_000);
    }

    #[test]
    fn rejects_unknown_frame_kind() {
        let raw = MINIMAL.replace("CALL", "TELEPORT");
        assert!(matches!(
            parse_call_tracer(&raw),
            Err(TraceError::UnknownFrameKind { .. })
        ));
    }

    #[test]
    fn rejects_missing_required_field() {
        let raw = MINIMAL.replace(r#""gasUsed":"0x5208","#, "");
        assert!(matches!(
            parse_call_tracer(&raw),
            Err(TraceError::MissingField {
                field: "gasUsed",
                ..
            })
        ));
    }

    #[test]
    fn delegatecall_splits_address_from_code_address() {
        let proxy = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let implementation = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let raw = format!(
            r#"{{"type":"DELEGATECALL","from":"{proxy}","to":"{implementation}","gas":"0x1","gasUsed":"0x1","input":"0x"}}"#
        );
        let tree = parse_call_tracer(&raw).unwrap();
        let f = tree.frame(0);
        assert_eq!(f.address, proxy.parse::<Address>().unwrap());
        assert_eq!(
            f.code_address,
            Some(implementation.parse::<Address>().unwrap())
        );
        assert_ne!(Some(f.address), f.code_address);
    }

    #[test]
    fn plain_call_keeps_address_equal_to_code_address() {
        let tree = parse_call_tracer(MINIMAL).unwrap();
        let f = tree.frame(0);
        assert_eq!(Some(f.address), f.code_address);
    }
}
