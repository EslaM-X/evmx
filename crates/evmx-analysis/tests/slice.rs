//! الشريحة الرأسية كاملة — **بلا شبكة**.
//!
//! ```text
//! RecordedProvider ──► RawTrace ──► AccessTimeline ──► Detectors ──► JSON
//! ```
//!
//! وهذا ما طُلب في البند السادس من checkpoint النواة، بالقرار الذي اتُّخذ:
//! المسجَّلات لا RPC حيّ. فالمُختبَر **التحويل والتصنيف**، لا الاتصال —
//! ونجاحُ الاختبار دالةٌ في الشفرة لا في حالة الشبكة يوم التشغيل.

use evmx_analysis::report::Status;
use evmx_analysis::{Analysis, analyze, analyze_with_limit};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::PathBuf;

/// `9206` — `Lendf.Me`، إعادة الدخول المتقاطعة الموثَّقة عبر `ERC-777`.
const LENDF_ME: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";
/// `9201` — `Visor Finance`، يرصده `classic`.
const VISOR: &str = "0x69272d8c84d67d1da2f6425b339192fa472898dce936f24818fda415c1c1ff3f";

fn provider() -> RecordedProvider {
    RecordedProvider::open(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces"),
        ChainId::ETHEREUM,
    )
    .expect("مجلد الأدلة")
}

fn completed(tx: &str) -> evmx_analysis::Report {
    match analyze(&provider(), tx.parse::<B256>().unwrap()) {
        Analysis::Completed(r) => r,
        other => panic!("متوقَّع اكتمالًا، وُجد {other:?}"),
    }
}

/// **الشريحة تعمل: معاملة موثَّقة تُنتج إشارة بأدلتها الخمس.**
#[test]
fn the_slice_produces_a_candidate_with_full_evidence() {
    let report = completed(LENDF_ME);

    assert_eq!(report.tx, LENDF_ME);
    assert!(report.source.recorded, "أُعيد الإنتاج من دليل محفوظ");
    assert!(report.evidence.steps > 0 && report.evidence.events > 0);
    assert_eq!(report.verdicts.len(), 2, "detectoran");

    let cross = report
        .verdicts
        .iter()
        .find(|v| v.detector == "reentrancy.cross_function")
        .expect("حكم التقاطع");
    assert_eq!(cross.status, Status::PatternCandidate);

    let e = cross.evidence.as_ref().expect("الأدلة الخمس");
    assert_eq!(
        e.e2_state_read_before_call.addr,
        e.e3_state_write_after_call.addr
    );
    assert_eq!(
        e.e2_state_read_before_call.slot,
        e.e3_state_write_after_call.slot
    );
    assert_eq!(
        e.e5_stale_read.stale_value, e.e2_state_read_before_call.value,
        "القراءة القديمة هي ما قُرئ قبل النداء"
    );
    assert_eq!(e.e4_reentry.lineage.first(), Some(&e.e4_reentry.outer));
    assert_eq!(e.e4_reentry.lineage.last(), Some(&e.e4_reentry.inner));
}

/// **والتقرير يحمل الدليل لا حكمًا مجرَّدًا.**
///
/// القيمة التي تُباع هنا **إعادة إنتاج الحكم**: مَن يقرأ التقرير يستطيع أن
/// يتتبّع الترتيب `R4 → R3 → R6 → R5` بمفاتيحه، ويعرف من أي مضيف جاء الدليل
/// وأنه مسجَّل. فـ`"vulnerability": true` وحدها لا تُراجَع.
#[test]
fn the_report_carries_reproducible_evidence_not_a_bare_flag() {
    let report = completed(LENDF_ME);
    let json = serde_json::to_value(&report).unwrap();

    assert_eq!(json["source"]["recorded"], true);
    assert!(
        !json["source"]["endpoint_host"]
            .as_str()
            .unwrap()
            .contains("://"),
        "المضيف وحده — لا رابط ولا مفتاح"
    );

    let e = &json["verdicts"][1]["evidence"];
    let (r4, r3, r6, r5) = (
        e["e2_state_read_before_call"]["seq"].as_u64().unwrap(),
        e["e1_external_call"]["seq"].as_u64().unwrap(),
        e["e5_stale_read"]["seq"].as_u64().unwrap(),
        e["e3_state_write_after_call"]["seq"].as_u64().unwrap(),
    );
    assert!(
        r4 < r3 && r3 < r6 && r6 < r5,
        "الترتيب مقروء من التقرير وحده"
    );
}

/// **وحكم `classic` غير حكم `cross_function` — والتقرير يحمل الاثنين.**
///
/// `Visor` يرصده `classic` ولا يرصده التقاطع. وطيُّهما إلى حكم واحد يفقد
/// أيَّهما قال ماذا.
#[test]
fn both_detectors_report_independently() {
    let report = completed(VISOR);
    let classic = &report.verdicts[0];
    let cross = &report.verdicts[1];

    assert_eq!(classic.detector, "reentrancy.classic");
    assert_eq!(classic.status, Status::PatternCandidate);
    assert_eq!(cross.detector, "reentrancy.cross_function");
    assert_ne!(cross.status, Status::PatternCandidate);
    assert!(cross.reason.is_some(), "وللنفي سببٌ مسمّى");
}

// ═══════════════════════ الفشل مصنَّف لا مطويّ

/// **معاملة غير مسجَّلة ⇒ «الدليل لم يُجلَب»، لا «لا شيء».**
#[test]
fn an_unknown_transaction_is_evidence_unavailable_not_a_negative() {
    let missing: B256 = "0x00000000000000000000000000000000000000000000000000000000000000ff"
        .parse()
        .unwrap();
    match analyze(&provider(), missing) {
        Analysis::EvidenceUnavailable { reason, .. } => {
            assert_eq!(reason, "TRANSACTION_NOT_FOUND")
        }
        other => panic!("متوقَّع تعذُّر إحضار، وُجد {other:?}"),
    }
}

/// **وأثرٌ يتجاوز حدّ الخطوات ⇒ «غير قابل للتمثيل»، لا نفيًا.**
///
/// والحدُّ خطأٌ لا بتر: `StepLimitExceeded` يُعلَن ولا يُقتطع منه شيء.
#[test]
fn a_trace_beyond_the_step_limit_is_not_representable() {
    match analyze_with_limit(&provider(), VISOR.parse().unwrap(), 10) {
        Analysis::NotRepresentable { reason, source, .. } => {
            assert_eq!(reason, "STEP_LIMIT_EXCEEDED");
            assert!(source.recorded, "والمنشأ يبقى مسجَّلًا في التقرير");
        }
        other => panic!("متوقَّع تعذُّر تمثيل، وُجد {other:?}"),
    }
}

/// **والحالات الثلاث متمايزة على السلك.**
///
/// `status` عند الجذر يفصل «لم يُجلَب» عن «لا يُمثَّل» عن «اكتمل». وطيُّها
/// إلى خطأ واحد يجعل المستهلك يخمّن — وهو `INV-2` في طبقة الواجهة.
#[test]
fn the_three_root_states_are_distinguishable_on_the_wire() {
    let ok = serde_json::to_value(analyze(&provider(), LENDF_ME.parse().unwrap())).unwrap();
    let missing: B256 = "0x00000000000000000000000000000000000000000000000000000000000000ff"
        .parse()
        .unwrap();
    let gone = serde_json::to_value(analyze(&provider(), missing)).unwrap();
    let big =
        serde_json::to_value(analyze_with_limit(&provider(), VISOR.parse().unwrap(), 10)).unwrap();

    assert_eq!(ok["status"], "COMPLETED");
    assert_eq!(gone["status"], "EVIDENCE_UNAVAILABLE");
    assert_eq!(big["status"], "NOT_REPRESENTABLE");
}
