//! fixture 0004 — أول معاملة فاشلة حقيقية من mainnet.
//!
//! ## ما تغلقه هذه الـfixture
//!
//! حتى v0.2 كانت الـfixtures الثلاث ناجحة كلها، فمسار الفشل بأكمله — شكل
//! الإطار الفاشل، فكّ `Error(string)`، مقارنة `revertReason` مع فكّنا —
//! كان مغطّى بمدخلات **مُصنَّعة** فقط.
//!
//! ## ما لا تغلقه
//!
//! `Panic(uint256)` لم يظهر في هذه المعاملة، ولم يُرصَد اختلاف بين فكّنا
//! وفكّ الـclient. المساران يبقيان مُصنَّعين. **غياب الاختلاف ليس دليلًا على
//! استحالته.**
//!
//! ## ثلاثة تطبيقات مستقلة
//!
//! نص «Already initialized» أنتجه ثلاثة فاكّين مكتوبين على حدة: geth في
//! `revertReason`، وفاكّ EVMX في `evmx-core::decode`، وفاكّ PowerShell في
//! `tools/fixture-check-expected.ps1`. اتفاقهم أقوى من اتفاق اثنين.

use evmx_core::{FrameStatus, RevertAgreement, RevertData, RevertDecode};
use evmx_trace::parse_call_tracer;
use std::path::PathBuf;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tx/0004-nested-revert")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(fixture_dir().join(rel)).unwrap()
}

fn tree() -> evmx_core::ExecutionTree {
    parse_call_tracer(&read("sources/S4.raw")).expect("معاملة فاشلة يجب أن تُحلَّل كأي معاملة")
}

/// معاملة فاشلة تُحلَّل كاملة — الفشل ليس غياب بيانات.
#[test]
fn failed_transaction_parses_completely() {
    let t = tree();
    assert_eq!(t.len(), 2);
    assert_eq!(t.max_depth(), 1);
    assert!(
        t.frames.iter().all(evmx_core::Frame::is_failed),
        "الإطاران فاشلان"
    );
}

/// تقاطع مع الإيصال: الغاز يُستهلَك رغم الفشل.
#[test]
fn failed_transaction_still_consumes_gas() {
    let t = tree();
    let receipt: serde_json::Value = serde_json::from_str(&read("sources/S2.raw")).unwrap();
    assert_eq!(receipt["status"].as_str().unwrap(), "0x0");

    let receipt_gas = u64::from_str_radix(
        receipt["gasUsed"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap();
    assert_eq!(t.frame(t.root).gas_used, receipt_gas);
    assert!(receipt_gas > 0, "الفشل لا يعني غازًا صفرًا");
}

/// **أول فكّ `Error(string)` من حمولة mainnet.**
#[test]
fn child_frame_decodes_real_error_string() {
    let t = tree();
    match &t.frame(1).status {
        FrameStatus::Failed { decoded, .. } => assert_eq!(
            decoded,
            &RevertDecode::Decoded(RevertData::Error("Already initialized".into()))
        ),
        FrameStatus::Success => panic!("الإطار الابن فاشل"),
    }
}

/// خطأ مخصص من عقد حقيقي يبقى `Unknown` — لا تخمين على بيانات حقيقية أيضًا.
#[test]
fn root_custom_error_is_not_guessed() {
    let t = tree();
    match &t.frame(0).status {
        FrameStatus::Failed { decoded, .. } => assert_eq!(
            decoded,
            &RevertDecode::Decoded(RevertData::Unknown {
                selector: Some([0xa1, 0x18, 0xeb, 0xb7]),
                len: 260
            })
        ),
        FrameStatus::Success => panic!("الإطار الجذري فاشل"),
    }
}

/// **تقاطع مصدرين على بيانات حقيقية**: فكّنا مقابل فكّ geth.
#[test]
fn our_decode_agrees_with_the_client_on_real_data() {
    let t = tree();
    assert_eq!(
        t.frame(1).revert_agreement(),
        Some(RevertAgreement::Agree),
        "geth وEVMX فكّا النص نفسه"
    );
    // والجذر: خطأ مخصص لا نفكّه، والـclient لم يبلّغ نصًا
    assert_eq!(
        t.frame(0).revert_agreement(),
        Some(RevertAgreement::Neither)
    );
}

/// الطرفان محفوظان منفصلين في البيانات — لا استبدال ولا دمج.
#[test]
fn both_sources_are_stored_side_by_side() {
    let t = tree();
    match &t.frame(1).status {
        FrameStatus::Failed {
            error,
            client_revert_reason,
            decoded,
        } => {
            assert_eq!(error, "execution reverted");
            assert_eq!(client_revert_reason.as_deref(), Some("Already initialized"));
            assert!(matches!(
                decoded,
                RevertDecode::Decoded(RevertData::Error(_))
            ));
        }
        FrameStatus::Success => panic!("فاشل"),
    }
}

/// ما لم تُثبته هذه الـfixture — مثبَّت كاختبار حتى لا يُنسى.
#[test]
fn documents_what_remains_unproven() {
    let t = tree();
    let has_panic = t.frames.iter().any(|f| {
        matches!(
            &f.status,
            FrameStatus::Failed {
                decoded: RevertDecode::Decoded(RevertData::Panic(_)),
                ..
            }
        )
    });
    assert!(
        !has_panic,
        "لا Panic(uint256) هنا — يبقى غير مُثبَت على mainnet"
    );

    let has_divergence = t
        .frames
        .iter()
        .any(|f| matches!(f.revert_agreement(), Some(RevertAgreement::Diverge { .. })));
    assert!(
        !has_divergence,
        "لم يُرصَد اختلاف بين فكّنا والـclient — المسار يبقى مُصنَّعًا"
    );
}
