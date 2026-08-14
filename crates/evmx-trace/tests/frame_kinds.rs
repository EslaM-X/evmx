//! تغطية كل `FrameKind` — v0.2 الخطوة الأولى.
//!
//! ## حدود ما تثبته هذه الاختبارات
//!
//! `CALL` و`STATICCALL` و`DELEGATECALL` مُتحقَّقة على mainnet عبر الـfixtures
//! المجمَّدة (اختبارات `fixtures.rs`). الأنواع الأربعة الباقية — `CALLCODE`
//! و`CREATE` و`CREATE2` و`SELFDESTRUCT` — **لا fixture حقيقية لها بعد**.
//!
//! ما يلي اختبارات بنيوية على مدخلات مُصنَّعة: تثبت أن الـparser يقرأ النوع
//! ويشتق سياق التخزين حسب الجدول في `evmx_core::derive_storage_context`.
//! **لا تثبت** أن الشكل الذي يصدره geth لهذه الأنواع مطابق لما صنعناه هنا.
//! التحقق من ذلك يحتاج fixture من mainnet لكل نوع، وهو عمل لاحق مسجَّل.

use evmx_core::{Address, FrameKind, derive_storage_context};
use evmx_trace::parse_call_tracer;

const A: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn addr(s: &str) -> Address {
    s.parse().unwrap()
}

fn frame_json(kind: &str) -> String {
    format!(
        r#"{{"type":"{kind}","from":"{A}","to":"{B}","gas":"0x186a0","gasUsed":"0x5208","input":"0xdeadbeef"}}"#
    )
}

/// كل نوع معروف يُحلَّل بلا `Unknown` — معيار v0.2 رقم 1.
#[test]
fn every_known_kind_parses() {
    for kind in FrameKind::all() {
        let raw = frame_json(kind.as_str());
        let tree = parse_call_tracer(&raw)
            .unwrap_or_else(|e| panic!("{}: فشل التحليل: {e}", kind.as_str()));
        assert_eq!(tree.len(), 1, "{}", kind.as_str());
        assert_eq!(tree.frame(0).kind, kind, "{}", kind.as_str());
    }
}

/// الرحلة كاملة: نص النوع → enum → نص. لا نوع يضيع في الترجمة.
#[test]
fn kind_string_round_trips() {
    for kind in FrameKind::all() {
        assert_eq!(FrameKind::from_tracer_str(kind.as_str()), Some(kind));
    }
}

/// جدول اشتقاق سياق التخزين — نقطة القرار الوحيدة في المشروع.
///
/// يُختبر مباشرة لا عبر الـparser، حتى يبقى الجدول نفسه تحت الاختبار
/// بمعزل عن أي تغيير في القراءة.
#[test]
fn storage_context_table_matches_specification() {
    let (from, to) = (addr(A), Some(addr(B)));

    // ينفّذ الكود بسياق تخزين الهدف
    for kind in [
        FrameKind::Call,
        FrameKind::StaticCall,
        FrameKind::Create,
        FrameKind::Create2,
    ] {
        let (address, code) = derive_storage_context(kind, from, to);
        assert_eq!(address, addr(B), "{}: التخزين على الهدف", kind.as_str());
        assert_eq!(code, to, "{}: الكود من الهدف", kind.as_str());
        assert_eq!(Some(address), code, "{}: العنوانان متطابقان", kind.as_str());
    }

    // يستعير تخزين المتصل — مصدر الـfalse positives لو أُهمل
    for kind in [FrameKind::DelegateCall, FrameKind::CallCode] {
        let (address, code) = derive_storage_context(kind, from, to);
        assert_eq!(address, addr(A), "{}: التخزين على المتصل", kind.as_str());
        assert_eq!(code, to, "{}: الكود من الهدف", kind.as_str());
        assert_ne!(Some(address), code, "{}: العنوانان مختلفان", kind.as_str());
    }

    // لا كود يُنفَّذ: الحساب المعني هو المحذوف لا المستفيد
    let (address, code) = derive_storage_context(FrameKind::SelfDestruct, from, to);
    assert_eq!(address, addr(A), "SELFDESTRUCT: الحساب المحذوف");
    assert_eq!(code, None, "SELFDESTRUCT: لا كود يُنفَّذ");
}

/// `CREATE` قبل معرفة العنوان الناتج: لا سياق تخزين معروف، ولا تخمين.
#[test]
fn create_without_target_has_no_known_context() {
    let (address, code) = derive_storage_context(FrameKind::Create, addr(A), None);
    assert_eq!(address, Address::ZERO);
    assert_eq!(code, None);
}

/// خصائص النوع متسقة مع بعضها: ما لا ينفّذ كودًا لا يستعير تخزينًا.
#[test]
fn kind_predicates_are_consistent() {
    for kind in FrameKind::all() {
        if !kind.executes_code() {
            assert!(
                !kind.borrows_caller_storage(),
                "{}: لا يُنفّذ كودًا فلا معنى لاستعارة التخزين",
                kind.as_str()
            );
        }
        if kind.is_create() {
            assert!(
                kind.executes_code(),
                "{}: الإنشاء ينفّذ init code",
                kind.as_str()
            );
            assert!(
                !kind.borrows_caller_storage(),
                "{}: الإنشاء يكتب في تخزين العقد الجديد",
                kind.as_str()
            );
        }
    }
}

/// الـparser يطبّق نفس الجدول الذي تختبره `storage_context_table_matches_specification`.
#[test]
fn parser_applies_the_same_table() {
    for kind in FrameKind::all() {
        let tree = parse_call_tracer(&frame_json(kind.as_str())).unwrap();
        let f = tree.frame(0);
        let (address, code) = derive_storage_context(kind, f.from, f.to);
        assert_eq!(f.address, address, "{}", kind.as_str());
        assert_eq!(f.code_address, code, "{}", kind.as_str());
    }
}

/// نوع خارج المجموعة المغلقة يُرفض صراحة ولا يُعامَل كـ`CALL`.
#[test]
fn unknown_kind_is_rejected_not_defaulted() {
    for bogus in ["AUTHCALL", "call", "Call", "", "CALL2"] {
        let raw = frame_json(bogus);
        assert!(
            parse_call_tracer(&raw).is_err(),
            "النوع {bogus:?} كان يجب أن يُرفض"
        );
    }
}

/// تداخل بين أنواع مختلفة: الأنواع لا تتسرّب بين المستويات.
#[test]
fn mixed_kinds_nest_correctly() {
    let raw = format!(
        r#"{{"type":"CALL","from":"{A}","to":"{B}","gas":"0x2","gasUsed":"0x1","input":"0x",
             "calls":[
               {{"type":"DELEGATECALL","from":"{B}","to":"{A}","gas":"0x1","gasUsed":"0x1","input":"0x"}},
               {{"type":"SELFDESTRUCT","from":"{B}","to":"{A}","gas":"0x0","gasUsed":"0x0","input":"0x"}}
             ]}}"#
    );
    let tree = parse_call_tracer(&raw).unwrap();
    assert_eq!(tree.len(), 3);
    assert_eq!(tree.frame(0).kind, FrameKind::Call);
    assert_eq!(tree.frame(1).kind, FrameKind::DelegateCall);
    assert_eq!(tree.frame(2).kind, FrameKind::SelfDestruct);

    // الـDELEGATECALL يستعير تخزين المتصل، والأخ الذي يليه لا يتأثر
    assert_eq!(tree.frame(1).address, addr(B));
    assert_eq!(tree.frame(1).code_address, Some(addr(A)));
    assert_eq!(tree.frame(2).address, addr(B));
    assert_eq!(tree.frame(2).code_address, None);
    assert_eq!(tree.max_depth(), 1);
}
