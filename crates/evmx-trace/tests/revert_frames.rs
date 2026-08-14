//! فك بيانات الـrevert على مستوى الإطار، ومقارنتها ببلاغ الـclient.
//!
//! ## دليلان مستقلان لا مرجع وتابع
//!
//! geth يفكّ `Error(string)` بنفسه ويضعه في `revertReason`. فكّنا مصدر ثانٍ
//! مستقل من `output` الخام. عند الاختلاف **يُكشف الاختلاف** ولا يُصحَّح أحدهما
//! بالآخر — نفس منطق الـdifferential المؤجَّل لـv0.8، مطبَّقًا هنا على مصدرين
//! متاحين اليوم.
//!
//! ## حدود ما تثبته
//!
//! الـfixtures المجمَّدة الثلاث ناجحة كلها (صفر إطار فاشل)، فلا بيانات revert
//! حقيقية من mainnet. ما يلي مدخلات مُصنَّعة:
//! `structural behavior only; no real fixture validation yet`.

use evmx_core::{FrameStatus, RevertAgreement, RevertData, RevertDecode, U256};
use evmx_trace::parse_call_tracer;

const A: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn hex(bytes: &[u8]) -> String {
    let mut s = String::from("0x");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn error_payload(text: &str) -> Vec<u8> {
    let mut v = vec![0x08, 0xc3, 0x79, 0xa0];
    v.extend_from_slice(&U256::from(0x20).to_be_bytes::<32>());
    v.extend_from_slice(&U256::from(text.len()).to_be_bytes::<32>());
    let mut padded = text.as_bytes().to_vec();
    padded.resize(text.len().div_ceil(32) * 32, 0);
    v.extend_from_slice(&padded);
    v
}

/// إطار فاشل بمخرج معيّن، وبلاغ client اختياري.
fn failing_frame(output: &[u8], client_reason: Option<&str>) -> String {
    let reason = client_reason
        .map(|r| format!(r#","revertReason":"{r}""#))
        .unwrap_or_default();
    format!(
        r#"{{"type":"CALL","from":"{A}","to":"{B}","gas":"0x2710","gasUsed":"0x1f4",
            "input":"0x12345678","output":"{}","error":"execution reverted"{reason}}}"#,
        hex(output)
    )
}

fn status_of(raw: &str) -> FrameStatus {
    parse_call_tracer(raw).unwrap().frame(0).status.clone()
}

// ── الاتفاق والاختلاف ────────────────────────────────────────────────────────

#[test]
fn both_sources_agree_on_the_same_reason() {
    let raw = failing_frame(
        &error_payload("insufficient balance"),
        Some("insufficient balance"),
    );
    let tree = parse_call_tracer(&raw).unwrap();
    assert_eq!(
        tree.frame(0).revert_agreement(),
        Some(RevertAgreement::Agree)
    );
}

/// **الاختبار الأهم في هذا الملف.**
///
/// عند الاختلاف لا يفوز أحد الطرفين. المخرج هو الاختلاف نفسه، ليقرر إنسان.
#[test]
fn divergence_between_client_and_evmx_is_surfaced() {
    let raw = failing_frame(&error_payload("ours"), Some("theirs"));
    let tree = parse_call_tracer(&raw).unwrap();
    let agreement = tree.frame(0).revert_agreement().unwrap();

    assert_eq!(
        agreement,
        RevertAgreement::Diverge {
            evmx: "ours".into(),
            client: "theirs".into()
        }
    );

    // ولا أحدهما استُبدل بالآخر في البيانات المخزَّنة
    match &tree.frame(0).status {
        FrameStatus::Failed {
            client_revert_reason,
            decoded,
            ..
        } => {
            assert_eq!(client_revert_reason.as_deref(), Some("theirs"));
            assert_eq!(
                decoded,
                &RevertDecode::Decoded(RevertData::Error("ours".into()))
            );
        }
        FrameStatus::Success => panic!("الإطار يجب أن يكون فاشلًا"),
    }
}

#[test]
fn custom_error_leaves_only_the_client_reason() {
    // خطأ مخصص لا نعرف شكله — نحتفظ بالـselector ولا نخمّن
    let mut custom = vec![0x12, 0x34, 0x56, 0x78];
    custom.extend_from_slice(&U256::from(7).to_be_bytes::<32>());
    let raw = failing_frame(&custom, Some("client decoded something"));
    let tree = parse_call_tracer(&raw).unwrap();

    assert_eq!(
        tree.frame(0).revert_agreement(),
        Some(RevertAgreement::ClientOnly {
            client: "client decoded something".into()
        })
    );
    match &tree.frame(0).status {
        FrameStatus::Failed { decoded, .. } => assert_eq!(
            decoded,
            &RevertDecode::Decoded(RevertData::Unknown {
                selector: Some([0x12, 0x34, 0x56, 0x78]),
                len: 36
            })
        ),
        FrameStatus::Success => panic!("فاشل"),
    }
}

#[test]
fn evmx_only_when_client_reports_nothing() {
    let raw = failing_frame(&error_payload("only ours"), None);
    let tree = parse_call_tracer(&raw).unwrap();
    assert_eq!(
        tree.frame(0).revert_agreement(),
        Some(RevertAgreement::EvmxOnly {
            evmx: "only ours".into()
        })
    );
}

// ── الفشل مسجَّل لا مبتلَع ───────────────────────────────────────────────────

#[test]
fn malformed_error_payload_is_recorded_not_swallowed() {
    // selector صحيح وحمولة مقتطعة — لا يتحول إلى Unknown
    let raw = failing_frame(&[0x08, 0xc3, 0x79, 0xa0, 0x00], None);
    match status_of(&raw) {
        FrameStatus::Failed { decoded, .. } => {
            assert!(
                matches!(decoded, RevertDecode::Failed(_)),
                "حمولة مكسورة يجب أن تُسجَّل كفشل فك، لا كخطأ غير معروف: {decoded:?}"
            );
        }
        FrameStatus::Success => panic!("فاشل"),
    }
}

#[test]
fn failed_decode_does_not_abort_the_whole_trace() {
    // إطار واحد بحمولة مكسورة لا يمنع تحليل بقية الشجرة
    let broken = failing_frame(&[0x08, 0xc3, 0x79, 0xa0, 0x00], None);
    let raw = format!(
        r#"{{"type":"CALL","from":"{A}","to":"{B}","gas":"0x1","gasUsed":"0x1","input":"0x",
             "calls":[{broken}]}}"#
    );
    let tree = parse_call_tracer(&raw).unwrap();
    assert_eq!(tree.len(), 2);
    assert!(!tree.frame(0).is_failed());
    assert!(tree.frame(1).is_failed());
}

// ── حالات الحدود ────────────────────────────────────────────────────────────

#[test]
fn revert_without_data_is_empty_not_unknown() {
    let raw = failing_frame(&[], None);
    match status_of(&raw) {
        FrameStatus::Failed { decoded, .. } => {
            assert_eq!(decoded, RevertDecode::Decoded(RevertData::Empty));
        }
        FrameStatus::Success => panic!("فاشل"),
    }
}

#[test]
fn successful_frame_has_no_agreement_to_report() {
    let raw = format!(
        r#"{{"type":"CALL","from":"{A}","to":"{B}","gas":"0x1","gasUsed":"0x1","input":"0x"}}"#
    );
    let tree = parse_call_tracer(&raw).unwrap();
    assert!(!tree.frame(0).is_failed());
    assert_eq!(tree.frame(0).revert_agreement(), None);
}

#[test]
fn panic_payload_decodes_at_frame_level() {
    let mut p = vec![0x4e, 0x48, 0x7b, 0x71];
    p.extend_from_slice(&U256::from(0x11).to_be_bytes::<32>());
    let raw = failing_frame(&p, None);
    match status_of(&raw) {
        FrameStatus::Failed { decoded, .. } => assert_eq!(
            decoded,
            RevertDecode::Decoded(RevertData::Panic(U256::from(0x11)))
        ),
        FrameStatus::Success => panic!("فاشل"),
    }
}

/// كل إطارات الـfixtures المجمَّدة ناجحة — تسجيل صريح للفجوة.
#[test]
fn frozen_fixtures_contain_no_revert_data() {
    for name in [
        "0001-simple-transfer",
        "0002-nested-defi",
        "0003-large-trace",
    ] {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/tx")
            .join(name)
            .join("sources/S4.raw");
        let raw = std::fs::read_to_string(path).unwrap();
        let tree = parse_call_tracer(&raw).unwrap();
        assert!(
            tree.frames.iter().all(|f| !f.is_failed()),
            "{name}: يُتوقَّع صفر إطار فاشل"
        );
        assert!(
            tree.frames.iter().all(|f| f.revert_agreement().is_none()),
            "{name}: لا مقارنة revert على إطار ناجح"
        );
    }
    // النتيجة: مسار المقارنة أعلاه غير مُتحقَّق على mainnet بعد.
    // يلزم fixture بمعاملة فاشلة قبل الاعتماد عليه.
}
