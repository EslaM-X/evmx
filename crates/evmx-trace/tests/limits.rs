//! F-4 — حدود العمق والتعشيش، مُختبَرة في حالة **إطلاقها** لا صمتها.
//!
//! ## لماذا وُجد هذا الملف
//!
//! مراجعة v0.2 (`docs/09`) وجدت أن `MAX_DEPTH` و`DepthExceeded` موجودان في
//! الشفرة ولا يمسّهما أي اختبار. الفحص كشف ما هو أسوأ من فجوة تغطية:
//!
//! `serde_json` يفرض حدّ تعاود افتراضيًا قدره 128 مستوى. كل إطار في
//! `callTracer` يستهلك مستويين (كائن الإطار ثم مصفوفة `calls`)، فالحد الفعلي
//! كان **عمق 63 إطارًا**. عمق النداءات في EVM يبلغ **1024**، أي أن الـparser
//! كان يرفض traces مشروعة تمامًا برسالة «JSON غير صالح»، و`MAX_DEPTH = 1100`
//! كان شفرة ميتة لا يمكن بلوغها.
//!
//! أعمق fixture لدينا عمقها 7، فلم يظهر شيء.
//!
//! ## الحارسان الآن
//!
//! | الحارس | متى يطلق | الطبقة |
//! |---|---|---|
//! | `CanonError::NestingTooDeep` | تعشيش JSON > 2400 | قبل أي تعاود، بمرور خطي |
//! | `TraceError::DepthExceeded` | عمق إطارات > 1100 | أثناء بناء الشجرة |
//!
//! كلاهما رفض نظيف بقيمة قابلة للقراءة، لا انهيار ولا اقتطاع (`docs/07 T-08`).

use evmx_core::{CanonError, JsonValue, TraceError, json::max_nesting};
use evmx_trace::{MAX_DEPTH, parse_call_tracer};

const LEAF: &str = r#"{"type":"CALL","from":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","to":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","gas":"0x1","gasUsed":"0x1","input":"0x""#;

/// شجرة خطية بعمق `depth` (أي `depth + 1` إطارًا).
fn nested(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 180);
    for _ in 0..depth {
        s.push_str(LEAF);
        s.push_str(r#","calls":["#);
    }
    s.push_str(LEAF);
    s.push('}');
    for _ in 0..depth {
        s.push_str("]}");
    }
    s
}

/// **الانحدار الذي كان مستترًا**: أقصى عمق نداءات في EVM يجب أن يُحلَّل.
#[test]
fn evm_maximum_call_depth_parses() {
    let tree = parse_call_tracer(&nested(1024)).expect("عمق 1024 مشروع في EVM ويجب أن يُقبَل");
    assert_eq!(tree.max_depth(), 1024);
    assert_eq!(tree.len(), 1025);
}

/// الحد القديم الذي فرضه `serde_json` ضمنًا — لم يعد قائمًا.
#[test]
fn depth_beyond_the_old_serde_json_limit_parses() {
    // 63 كان آخر عمق ينجح، و64 أول عمق يفشل. الآن كلاهما ينجح.
    assert!(parse_call_tracer(&nested(63)).is_ok());
    assert!(parse_call_tracer(&nested(64)).is_ok());
    assert!(parse_call_tracer(&nested(200)).is_ok());
}

/// تجاوز حد الإطارات: رفض نظيف بالقيمة، لا انهيار.
#[test]
fn beyond_max_depth_is_rejected_cleanly() {
    let over = usize::from(MAX_DEPTH) + 1;
    match parse_call_tracer(&nested(over)) {
        Err(TraceError::DepthExceeded { limit }) => assert_eq!(limit, MAX_DEPTH),
        other => panic!("متوقَّع DepthExceeded عند عمق {over}، وجاء {other:?}"),
    }
    // والحد نفسه يمر — الرفض عند التجاوز لا عنده
    assert!(parse_call_tracer(&nested(usize::from(MAX_DEPTH))).is_ok());
}

/// تعشيش خيالي يُرفض **قبل** أي تعاود — لا يصل إلى مسار يمكنه إسقاط المكدس.
#[test]
fn absurd_nesting_is_rejected_before_any_recursion() {
    let bomb = format!("{}{}", "[".repeat(50_000), "]".repeat(50_000));
    match JsonValue::parse_strict(&bomb) {
        Err(CanonError::NestingTooDeep { depth, limit }) => {
            assert_eq!(depth, 50_000);
            assert_eq!(limit, evmx_core::json::MAX_NESTING);
        }
        other => panic!("متوقَّع NestingTooDeep، وجاء {other:?}"),
    }
}

/// الحارسان طبقتان مستقلتان، وكلاهما يعطي رفضًا نظيفًا.
#[test]
fn both_guards_fire_in_their_own_range() {
    // فوق حد الإطارات وتحت حد التعشيش ⇒ DepthExceeded
    assert!(matches!(
        parse_call_tracer(&nested(1101)),
        Err(TraceError::DepthExceeded { .. })
    ));
    // فوق حد التعشيش ⇒ يُوقَف أبكر
    assert!(matches!(
        parse_call_tracer(&nested(1300)),
        Err(TraceError::Canon(CanonError::NestingTooDeep { .. }))
    ));
}

/// عدّاد التعشيش واعٍ بالسلاسل: قوس داخل نص ليس تعشيشًا.
#[test]
fn nesting_counter_ignores_brackets_inside_strings() {
    assert_eq!(max_nesting(r#"{"k":"[[[{{{"}"#), 1);
    assert_eq!(max_nesting(r#"{"k":"a\"[b"}"#), 1);
    assert_eq!(max_nesting(r#"{"a":{"b":[1]}}"#), 3);
    assert_eq!(max_nesting(""), 0);
}
