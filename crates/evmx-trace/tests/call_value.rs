//! `E1.value` — معامل القيمة، **مُتحقَّق بمصدر مستقل**.
//!
//! ## العقد الدلالي
//!
//! | العملية | الحال | السبب |
//! |---|---|---|
//! | `CALL` · `CALLCODE` | `Some(v)` | معامل صريح على المكدس |
//! | `DELEGATECALL` | `None` | **لا معامل** — القيمة موروثة |
//! | `STATICCALL` | `None` | **لا معامل** — ممنوعة من النقل (`EIP-214`) |
//!
//! و`None` تعني «العملية لا تحمل هذا المعامل»، لا «تعذّرت القراءة»: فشلُ
//! المكدس يوقف البناء بخطأ.
//!
//! ## واختلافٌ مقصود عن `callTracer`
//!
//! `callTracer` يسجّل `DELEGATECALL` بـ`value: "0x0"`، ويحذف الحقل من
//! `STATICCALL`. ونحن نعطي `None` للاثنين.
//!
//! والفرق ليس خلافًا على واقعة: العمليتان **بلا معامل قيمة** في الـEVM. وقول
//! «صفر» يخلط «لم يُمرَّر شيء» بـ«مُرِّر صفر» — وهو الخلط نفسه الذي بُني هذا
//! المشروع على رفضه.

use evmx_core::{Address, U256};
use evmx_trace::timeline::{AccessKind, CallKind, timeline_from_struct_logs};
use std::io::Read;
use std::path::PathBuf;

const FIXTURE: &str = "9103-same-pair-surviving-chain";
const STEP_LIMIT: usize = 100_000;

/// مقيس: تسعة وعشرون نداءً — عشرون بمعامل قيمة وتسعة بلا.
const CALLS: usize = 29;
const WITH_OPERAND: usize = 20;
const WITHOUT_OPERAND: usize = 9;
const STATIC_CALLS: usize = 8;
const DELEGATE_CALLS: usize = 1;

/// وقيمتان غير صفريتين فقط.
const NONZERO: usize = 2;

/// الإطار الوحيد الذي لا يظهر في `structLogs`: **تحويل أثير إلى حساب بلا
/// شفرة**.
///
/// وهذا يغلق فجوتين بسببٍ واحد: فرقُ الإطارات (29 مقابل 30) وفرقُ القيم
/// (اثنتان غير صفريتين مقابل ثلاث). فلا يبقى فرقٌ بلا تفسير مقيس.
const CODELESS_TARGET: &str = "0x396343362be2a4da1ce0c1c210945346fb82aa49";
const CODELESS_VALUE: &str = "0x301b82ff000";

fn base() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/memory-traces")
        .join(FIXTURE)
}

/// `(النوع, القيمة, عنوان الشفرة)` بترتيب التنفيذ.
///
/// **`code` لا `to`**: `DELEGATECALL` يبقي `to` صاحبَ التخزين، و`callTracer`
/// يسجّل عنوان الشفرة. فالمقارِن الصحيح `code`.
fn ours() -> Vec<(CallKind, Option<U256>, Address)> {
    let mut raw = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(base().join("S7.raw.gz")).unwrap())
        .read_to_string(&mut raw)
        .unwrap();
    let s1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(base().join("S1.raw")).unwrap()).unwrap();
    let root: Address = s1["to"].as_str().unwrap().parse().unwrap();

    timeline_from_struct_logs(&raw, root, STEP_LIMIT)
        .unwrap()
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            AccessKind::CallEnter {
                kind, value, code, ..
            } => Some((*kind, *value, *code)),
            _ => None,
        })
        .collect()
}

/// `(النوع, حقل value كما هو, المستدعى)` من `callTracer`.
fn theirs() -> Vec<(String, Option<String>, Address)> {
    let tree: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(base().join("S4.raw")).unwrap()).unwrap();

    fn walk(node: &serde_json::Value, out: &mut Vec<(String, Option<String>, Address)>) {
        let Some(children) = node.get("calls").and_then(|c| c.as_array()) else {
            return;
        };
        for c in children {
            out.push((
                c["type"].as_str().unwrap_or("CALL").to_owned(),
                c.get("value").and_then(|v| v.as_str()).map(str::to_owned),
                c["to"].as_str().unwrap().parse().unwrap(),
            ));
            walk(c, out);
        }
    }
    let mut out = Vec::new();
    walk(&tree, &mut out);
    out
}

fn hex_u256(text: &str) -> U256 {
    U256::from_str_radix(text.strip_prefix("0x").unwrap(), 16).unwrap()
}

/// **المعامل حاضر في العمليتين اللتين تحملانه، وغائب عن الأخريين.**
#[test]
fn the_operand_is_present_exactly_where_the_opcode_carries_one() {
    let calls = ours();
    assert_eq!(calls.len(), CALLS);

    let with = calls.iter().filter(|(_, v, _)| v.is_some()).count();
    assert_eq!(with, WITH_OPERAND);
    assert_eq!(calls.len() - with, WITHOUT_OPERAND);

    // والتسعة ليست صنفًا واحدًا — ثمانية ساكنة وتفويضٌ واحد. فالاختبار يمرّ
    // على العمليتين معًا، لا على إحداهما.
    let statics = calls
        .iter()
        .filter(|(k, _, _)| *k == CallKind::StaticCall)
        .count();
    let delegates = calls
        .iter()
        .filter(|(k, _, _)| *k == CallKind::DelegateCall)
        .count();
    assert_eq!(statics, STATIC_CALLS);
    assert_eq!(delegates, DELEGATE_CALLS);
    assert_eq!(statics + delegates, WITHOUT_OPERAND);

    for (kind, value, code) in &calls {
        match kind {
            CallKind::Call | CallKind::CallCode => {
                assert!(value.is_some(), "{kind:?} إلى {code:?} بلا معامل")
            }
            CallKind::StaticCall | CallKind::DelegateCall => {
                assert!(value.is_none(), "{kind:?} إلى {code:?} ومعه معامل")
            }
        }
    }

    assert_eq!(
        calls
            .iter()
            .filter(|(_, v, _)| v.is_some_and(|x| !x.is_zero()))
            .count(),
        NONZERO,
        "قيمتان غير صفريتين"
    );
}

/// **وكل قيمة تطابق `callTracer`** — بمحاذاة تقدُّمية، لا بالطول.
///
/// والفارق الوحيد المسموح إطارٌ واحد: تحويل الأثير إلى الحساب بلا شفرة.
/// فارقٌ ثانٍ يُوقف الاختبار.
#[test]
fn every_call_value_agrees_with_the_call_tracer() {
    let mine = ours();
    let theirs = theirs();

    let mut skipped = Vec::new();
    let mut i = 0usize;
    for (kind, value, code) in &mine {
        while i < theirs.len() && theirs[i].2 != *code {
            skipped.push(theirs[i].clone());
            i += 1;
        }
        assert!(i < theirs.len(), "{kind:?} إلى {code:?} بلا نظير");

        let (their_kind, their_value, _) = &theirs[i];
        match kind {
            CallKind::Call | CallKind::CallCode => {
                let expected = hex_u256(their_value.as_deref().expect("callTracer يسجّل القيمة"));
                assert_eq!(*value, Some(expected), "قيمة النداء إلى {code:?}");
            }
            CallKind::StaticCall => {
                assert_eq!(*value, None);
                assert!(
                    their_value.is_none(),
                    "callTracer يحذف الحقل من STATICCALL — و{their_kind} حمله"
                );
            }
            CallKind::DelegateCall => {
                assert_eq!(*value, None);
                assert_eq!(
                    their_value.as_deref(),
                    Some("0x0"),
                    "callTracer يسجّل 0x0 للتفويض — والاختلاف مقصود وموثَّق"
                );
            }
        }
        i += 1;
    }
    while i < theirs.len() {
        skipped.push(theirs[i].clone());
        i += 1;
    }

    assert_eq!(skipped.len(), 1, "فارق واحد متوقَّع، وُجد {skipped:?}");
    assert_eq!(skipped[0].2, CODELESS_TARGET.parse::<Address>().unwrap());
}

/// **والفارق الوحيد هو تحويل أثير إلى حساب بلا شفرة** — سببٌ واحد لفجوتين.
///
/// `callTracer` يسجّل ثلاث قيم غير صفرية، ونحن نسجّل اثنتين. والثالثة هي
/// قيمة ذلك الإطار بعينه. فلا يبقى فارقٌ بلا تفسير.
#[test]
fn the_missing_frame_is_the_missing_value() {
    let theirs = theirs();
    let nonzero: Vec<_> = theirs
        .iter()
        .filter(|(_, v, _)| v.as_deref().is_some_and(|s| s != "0x0"))
        .collect();

    assert_eq!(nonzero.len(), NONZERO + 1, "ثلاث في callTracer");

    let missing: Vec<_> = nonzero
        .iter()
        .filter(|(_, _, to)| *to == CODELESS_TARGET.parse::<Address>().unwrap())
        .collect();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].1.as_deref(), Some(CODELESS_VALUE));

    // ونحن نحمل الاثنتين الأخريين بالضبط.
    let mine: Vec<U256> = ours()
        .iter()
        .filter_map(|(_, v, _)| v.filter(|x| !x.is_zero()))
        .collect();
    let expected: Vec<U256> = nonzero
        .iter()
        .filter(|(_, _, to)| *to != CODELESS_TARGET.parse::<Address>().unwrap())
        .map(|(_, v, _)| hex_u256(v.as_deref().unwrap()))
        .collect();
    assert_eq!(mine, expected);
}
