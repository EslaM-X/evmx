//! `Summary` — **وصفٌ لا حكم**، وإثباتُ أنه عاجزٌ عن أن يصير حكمًا.
//!
//! القرار: لا حكم جامع فوق أحكام الـdetectors. والاختبار هنا على **عجز**، لا
//! على سلوك — فيُفحص الشكل على السلك، لا مخرَج دالة.

use evmx_analysis::report::Status;
use evmx_analysis::{Analysis, Detectors, analyze, analyze_with};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::PathBuf;

/// `9201` — `classic` يرصده، والتقاطع ينفي بسند.
const VISOR: &str = "0x69272d8c84d67d1da2f6425b339192fa472898dce936f24818fda415c1c1ff3f";
/// `9206` — `classic` لا يحسم، والتقاطع يرصد.
const LENDF_ME: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";
/// `9203` — لا إشارة من أيٍّ منهما، وحكماهما مختلفان.
const JAYPEGGERS: &str = "0xd4fafa1261f6e4f9c8543228a67caf9d02811e4ad3058a2714323964a8db61f6";
/// `9211` — الاثنان يرصدان.
const NOODLESWAP: &str = "0x8037b3dc0bf9d5d396c10506824096afb8125ea96ada011d35faa89fa3893aea";

const CLASSIC: &str = "reentrancy.classic";
const CROSS: &str = "reentrancy.cross_function";

fn provider() -> RecordedProvider {
    RecordedProvider::open(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces"),
        ChainId::ETHEREUM,
    )
    .expect("مجلد الأدلة")
}

fn report(tx: &str) -> evmx_analysis::Report {
    match analyze(&provider(), tx.parse::<B256>().unwrap()) {
        Analysis::Completed(r) => r,
        other => panic!("متوقَّع اكتمالًا، وُجد {other:?}"),
    }
}

// ═══════════════════════ التوزيع بلا فقدان

/// **كل حكم يقع في مجموعة واحدة بالضبط.**
///
/// فمجموع الثلاث هو عدد الأحكام — ولا حكم يُسقَط ولا يُحتسب مرتين.
#[test]
fn every_verdict_lands_in_exactly_one_bucket() {
    for tx in [VISOR, LENDF_ME, JAYPEGGERS, NOODLESWAP] {
        let r = report(tx);
        assert_eq!(r.summary.total(), r.verdicts.len(), "{tx}");

        for v in &r.verdicts {
            let bucket = match v.status {
                Status::PatternCandidate => &r.summary.candidates,
                Status::Inconclusive => &r.summary.inconclusive,
                Status::NoFinding => &r.summary.no_finding,
            };
            assert!(bucket.contains(&v.detector), "{tx}: {}", v.detector);
        }
    }
}

/// **والاختلاف يبقى ظاهرًا: من قال ماذا.**
#[test]
fn disagreement_is_preserved_not_resolved() {
    // إشارة من `classic`، ونفيٌ مسنود من التقاطع.
    let visor = report(VISOR).summary;
    assert_eq!(visor.candidates, vec![CLASSIC]);
    assert_eq!(visor.no_finding, vec![CROSS]);
    assert!(visor.inconclusive.is_empty());

    // والعكس: تعذُّرٌ من `classic`، وإشارة من التقاطع.
    let lendf = report(LENDF_ME).summary;
    assert_eq!(lendf.candidates, vec![CROSS]);
    assert_eq!(lendf.inconclusive, vec![CLASSIC]);
    assert!(lendf.no_finding.is_empty());

    // ولا إشارة من أيٍّ منهما — وحكماهما مع ذلك مختلفان.
    let jay = report(JAYPEGGERS).summary;
    assert!(jay.candidates.is_empty());
    assert_eq!(jay.inconclusive, vec![CLASSIC]);
    assert_eq!(jay.no_finding, vec![CROSS]);
}

/// **والاتفاق يظهر كما هو، بلا امتياز.**
#[test]
fn agreement_is_recorded_the_same_way() {
    let s = report(NOODLESWAP).summary;
    assert_eq!(s.candidates, vec![CLASSIC, CROSS]);
    assert!(s.inconclusive.is_empty() && s.no_finding.is_empty());
}

// ═══════════════════════ العجز — وهو المقصود

/// **لا مفتاح جامع على السلك.**
///
/// `overall` · `verdict` · `final` · `conclusion` — لا شيء منها. ومن أراد
/// حكمًا واحدًا فعليه أن يعرّف قاعدته ويتحمّلها، لا أن يجدها جاهزة بلا سند.
#[test]
fn the_wire_format_carries_no_aggregate_verdict() {
    for tx in [VISOR, LENDF_ME, JAYPEGGERS, NOODLESWAP] {
        let json = serde_json::to_string(&report(tx)).unwrap();
        for forbidden in ["\"overall\"", "\"verdict\"", "\"final\"", "\"conclusion\""] {
            assert!(!json.contains(forbidden), "{tx}: وُجد {forbidden}");
        }
    }
}

/// **وقيمةُ الحالة لا تظهر إلا في أحكام الـdetectors أنفسهم.**
///
/// فلو تسرّبت حالةٌ إلى `summary` — أو إلى أي حقل جامع — لزاد عددُها عن عدد
/// الأحكام. والعدّ هنا يمنع ذلك **مهما تغيّر شكل التقرير لاحقًا**.
///
/// و`Summary` يحمل **أسماء** الـdetectors لا حالاتها، فلا موضع لحكمٍ رابع.
#[test]
fn no_status_value_exists_outside_the_detector_verdicts() {
    for tx in [VISOR, LENDF_ME, JAYPEGGERS, NOODLESWAP] {
        let r = report(tx);
        let json = serde_json::to_string(&r).unwrap();

        for (name, want) in [
            ("PATTERN_CANDIDATE", Status::PatternCandidate),
            ("INCONCLUSIVE", Status::Inconclusive),
            ("NO_FINDING", Status::NoFinding),
        ] {
            let in_json = json.matches(name).count();
            let in_verdicts = r.verdicts.iter().filter(|v| v.status == want).count();
            assert_eq!(
                in_json, in_verdicts,
                "{tx}: `{name}` ظهر {in_json} مرة وأحكامها {in_verdicts}"
            );
        }
    }
}

// ═══════════════════════ اختيار الـdetectors

/// **detector واحد ⇒ حكمٌ واحد، والإحصاء يتبعه.**
#[test]
fn a_single_detector_yields_a_single_verdict() {
    let a = analyze_with(
        &provider(),
        VISOR.parse().unwrap(),
        &Detectors::Named(vec![CLASSIC.to_owned()]),
        evmx_analysis::DEFAULT_STEP_LIMIT,
    );
    let Analysis::Completed(r) = a else {
        panic!("متوقَّع اكتمالًا")
    };

    assert_eq!(r.verdicts.len(), 1);
    assert_eq!(r.verdicts[0].detector, CLASSIC);
    assert_eq!(r.summary.total(), 1);
    assert_eq!(r.summary.candidates, vec![CLASSIC]);
}

/// **واسمٌ مجهول خطأٌ لا تجاهُل** — ويُفحص قبل أن يُمَسّ أي دليل.
///
/// تجاهلُه يُشغّل مجموعة غير المطلوبة، ويُرجع تقريرًا يبدو جوابًا عن سؤال
/// لم يُسأل.
#[test]
fn an_unknown_detector_is_refused_not_ignored() {
    for names in [vec!["reentrancy.nonexistent".to_owned()], vec![]] {
        match analyze_with(
            &provider(),
            VISOR.parse().unwrap(),
            &Detectors::Named(names.clone()),
            evmx_analysis::DEFAULT_STEP_LIMIT,
        ) {
            Analysis::InvalidRequest { .. } => {}
            other => panic!("{names:?}: متوقَّع رفض الطلب، وُجد {other:?}"),
        }
    }
}

/// **والطلب الباطل يُفحص قبل الإحضار** — فلا يستهلك دليلًا.
///
/// معاملةٌ غير مسجَّلة **مع** اسم مجهول تعطي `INVALID_REQUEST` لا
/// `EVIDENCE_UNAVAILABLE`: الترتيب مقصود.
#[test]
fn an_invalid_request_is_refused_before_any_evidence_is_touched() {
    let missing: B256 = "0x00000000000000000000000000000000000000000000000000000000000000ff"
        .parse()
        .unwrap();
    match analyze_with(
        &provider(),
        missing,
        &Detectors::Named(vec!["nope".to_owned()]),
        evmx_analysis::DEFAULT_STEP_LIMIT,
    ) {
        Analysis::InvalidRequest { .. } => {}
        other => panic!("متوقَّع رفض الطلب قبل الإحضار، وُجد {other:?}"),
    }
}
