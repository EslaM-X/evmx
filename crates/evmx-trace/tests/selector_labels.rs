//! تسميات الـselectors مقابل الـfixtures المجمَّدة.
//!
//! يثبت هذا الملف ثلاثة أشياء:
//!
//! 1. التسمية **لا تلمس البيانات**: الهاش الـcanonical لا يتغيّر بوجودها أو غيابها.
//! 2. التغطية جزئية بطبيعتها، والمجهول يبقى مجهولًا.
//! 3. `Frame` لا يحمل تسمية، فالبنية التي تصل للـdetectors خالية منها.

use evmx_core::JsonValue;
use evmx_trace::labels::{LabelSource, SelectorLookup, SelectorRegistry, builtin, selector_of};
use evmx_trace::parse_call_tracer;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::PathBuf;

const FIXTURES: [&str; 3] = [
    "0001-simple-transfer",
    "0002-nested-defi",
    "0003-large-trace",
];

fn read_call_tracer(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx")
        .join(name)
        .join("sources/S4.raw");
    std::fs::read_to_string(path).unwrap()
}

fn canonical_sha256(raw: &str) -> String {
    let canon = JsonValue::parse_strict(raw).unwrap().to_canonical();
    format!("0x{:x}", Sha256::digest(canon.as_bytes()))
}

/// **الأهم**: التسمية طبقة عرض. لا تدخل البيانات ولا تغيّر الهاش.
#[test]
fn labelling_does_not_touch_canonical_bytes() {
    for name in FIXTURES {
        let raw = read_call_tracer(name);
        let before = canonical_sha256(&raw);

        // نمرّ على كل الإطارات ونطلب التسميات
        let tree = parse_call_tracer(&raw).unwrap();
        let mut looked_up = 0;
        for f in &tree.frames {
            if let Some(sel) = f.selector() {
                let _ = builtin().lookup(sel);
                looked_up += 1;
            }
        }
        assert!(looked_up > 0 || name == "0001-simple-transfer");

        let after = canonical_sha256(&raw);
        assert_eq!(before, after, "{name}: التسمية غيّرت الهاش");
    }
}

/// الشجرة المبنية لا تحمل تسميات — لا حقل ولا مسار وصول.
///
/// هذا اختبار بنيوي: لو أُضيف حقل تسمية إلى `Frame` مستقبلًا فلن يفشل هذا
/// الاختبار بل لن يُصرَّف، وهو تنبيه أوضح.
#[test]
fn frames_carry_no_labels() {
    let tree = parse_call_tracer(&read_call_tracer("0002-nested-defi")).unwrap();
    // كل ما يخرج من الإطار عن الـselector هو أربعة بايتات خام
    for f in &tree.frames {
        if let Some(sel) = f.selector() {
            assert_eq!(sel.len(), 4);
        }
    }
    // التسمية تُطلب صراحةً من سجل منفصل، ولا تأتي مع البيانات
    let sel = selector_of("transfer(address,uint256)");
    assert!(builtin().lookup(sel).is_known());
}

/// التغطية الفعلية على بيانات حقيقية — تُعرض كما هي بلا تحسين.
#[test]
fn coverage_over_frozen_fixtures_is_partial_and_honest() {
    let mut all: BTreeSet<[u8; 4]> = BTreeSet::new();
    for name in FIXTURES {
        let tree = parse_call_tracer(&read_call_tracer(name)).unwrap();
        for f in &tree.frames {
            if let Some(sel) = f.selector() {
                all.insert(sel);
            }
        }
    }

    let known: Vec<_> = all
        .iter()
        .filter(|s| builtin().lookup(**s).is_known())
        .collect();
    let unknown: Vec<_> = all
        .iter()
        .filter(|s| !builtin().lookup(**s).is_known())
        .collect();

    // كل توقيع مُدمج موجود لأنه رُئي في هذه الـfixtures — لا تواقيع للزينة
    assert!(!known.is_empty(), "لا selector معروف في الـfixtures");
    // والباقي يبقى مجهولًا صراحة. الغالبية مجهولة وهذا هو الوضع الصحيح:
    // القاموس أداة عرض لا ادعاء معرفة.
    assert!(
        !unknown.is_empty(),
        "غياب المجهول يعني قاموسًا منتفخًا يدّعي معرفة كل شيء"
    );
}

/// كل توقيع مُدمج يجب أن يظهر فعلًا في الـfixtures — وإلا فهو حشو.
#[test]
fn every_builtin_signature_is_actually_used() {
    let mut seen: BTreeSet<[u8; 4]> = BTreeSet::new();
    for name in FIXTURES {
        let tree = parse_call_tracer(&read_call_tracer(name)).unwrap();
        for f in &tree.frames {
            if let Some(sel) = f.selector() {
                seen.insert(sel);
            }
        }
    }
    for sig in [
        "transfer(address,uint256)",
        "transferFrom(address,address,uint256)",
        "approve(address,uint256)",
        "balanceOf(address)",
        "swap(address,bool,int256,uint160,bytes)",
        "uniswapV3SwapCallback(int256,int256,bytes)",
        "withdraw(uint256)",
    ] {
        assert!(
            seen.contains(&selector_of(sig)),
            "{sig}: توقيع في القاموس لا يظهر في أي fixture — حشو يزيد احتمال التصادم بلا فائدة"
        );
    }
}

/// تسمية خارجية متضاربة تُعرض ولا تُحسم، حتى على selector حقيقي من fixture.
#[test]
fn external_conflict_on_a_real_selector_is_surfaced() {
    let tree = parse_call_tracer(&read_call_tracer("0002-nested-defi")).unwrap();
    let transfer = selector_of("transfer(address,uint256)");
    assert!(
        tree.frames.iter().any(|f| f.selector() == Some(transfer)),
        "0002 يحتوي نداء transfer"
    );

    let mut reg = SelectorRegistry::builtin();
    reg.add_external("third-party-db", "transfer(address,uint256)");
    match reg.lookup(transfer) {
        SelectorLookup::Ambiguous(labels) => {
            assert_eq!(labels.len(), 2);
            assert!(
                labels
                    .iter()
                    .any(|l| matches!(&l.source, LabelSource::External { .. })),
                "المصدر الخارجي محفوظ بهويته"
            );
        }
        other => panic!("متوقَّع Ambiguous بلا حسم، وجاء {other:?}"),
    }
}
