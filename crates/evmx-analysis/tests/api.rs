//! `POST /v1/analyze` — العقد والمعالج، **بلا شبكة ولا منفذ**.
//!
//! المنطق في المكتبة، والنقل قشرةٌ فوقه (`docs/03 §2`). فكلُّ ما يخصّ صحة
//! الطلب والتقرير مُختبَرٌ هنا، ولا ينتظر خادمًا.

use evmx_analysis::api::{AnalyzeRequest, handle, handle_json};
use evmx_analysis::Analysis;
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::PathBuf;

const LENDF_ME: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";
const CLASSIC: &str = "reentrancy.classic";

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces")
}

fn provider() -> RecordedProvider {
    RecordedProvider::open(fixtures(), ChainId::ETHEREUM).expect("مجلد الأدلة")
}

fn body(json: &str) -> Analysis {
    handle_json(&provider(), json)
}

/// **الطلب الكامل يمرّ، والتقرير يحمل هوية الشبكة.**
#[test]
fn a_valid_request_yields_a_report_carrying_chain_identity() {
    let a = body(&format!(r#"{{"chain":"ethereum","tx_hash":"{LENDF_ME}"}}"#));
    let Analysis::Completed(r) = a else {
        panic!("متوقَّع اكتمالًا، وُجد {a:?}")
    };

    assert_eq!(r.tx, LENDF_ME);
    assert_eq!(r.source.chain_id, 1);
    assert_eq!(r.source.chain, Some("ethereum"));
    assert!(r.source.recorded);
    assert_eq!(r.verdicts.len(), 2);
}

/// **واختيار الـdetectors يمرّ عبر السلك.**
#[test]
fn the_detector_selection_travels_over_the_wire() {
    let a = body(&format!(
        r#"{{"chain":"ethereum","tx_hash":"{LENDF_ME}","detectors":["{CLASSIC}"]}}"#
    ));
    let Analysis::Completed(r) = a else {
        panic!("متوقَّع اكتمالًا")
    };
    assert_eq!(r.verdicts.len(), 1);
    assert_eq!(r.verdicts[0].detector, CLASSIC);
}

// ═══════════════════════ الطلب الباطل يُرفض قبل الدليل

/// **شبكةٌ مجهولة تُرفض — ولا تُفترض شبكة.**
///
/// وهذا ما يجعل إضافة شبكةٍ لاحقًا **قرارًا** لا أثرًا جانبيًا: اليوم تُعرف
/// أسماءٌ ثلاثة، وما عداه مرفوض بالاسم. ولأن `base` صارت اسمًا معروفًا
/// (`ChainId::BASE_MAINNET`)، انحسرت القائمةُ إلى ما **لا** يعرفه الـresolver —
/// فالطلبُ لشبكةٍ معروفةٍ بمزوّدٍ لا يخدمها له اختبارٌ مستقلّ أدناه.
#[test]
fn an_unknown_chain_is_refused_never_assumed() {
    for chain in ["arbitrum", "optimism", "", "ETHEREUM"] {
        let a = body(&format!(r#"{{"chain":"{chain}","tx_hash":"{LENDF_ME}"}}"#));
        match a {
            Analysis::InvalidRequest { reason } => {
                assert!(reason.contains("شبكة مجهولة"), "{chain}: {reason}")
            }
            other => panic!("{chain}: متوقَّع رفضًا، وُجد {other:?}"),
        }
    }
}

/// **وطلبٌ لشبكةٍ غير التي يخدمها المزوّد يُرفض — ولا يُنفَّذ على غيرها.**
///
/// فهاشُ المعاملة قد يوجد على شبكتين بمعنيين مختلفين، وتنفيذُ الطلب على
/// الشبكة الخطأ يُنتج تقريرًا **صحيح الشكل عن معاملة أخرى**.
#[test]
fn a_request_for_a_chain_the_provider_does_not_serve_is_refused() {
    let elsewhere = RecordedProvider::open(fixtures(), ChainId(10)).unwrap();
    let request = AnalyzeRequest {
        chain: "ethereum".to_owned(),
        tx_hash: LENDF_ME.to_owned(),
        detectors: None,
        step_limit: None,
    };
    match handle(&elsewhere, &request) {
        Analysis::InvalidRequest { reason } => assert!(reason.contains("المزوّد يخدم"), "{reason}"),
        other => panic!("متوقَّع رفضًا، وُجد {other:?}"),
    }
}

/// **وهاشٌ غير صالح يُرفض بصيغته، لا بعد محاولة إحضاره.**
#[test]
fn a_malformed_transaction_hash_is_refused() {
    for hash in ["0x00", "not-a-hash", ""] {
        match body(&format!(r#"{{"chain":"ethereum","tx_hash":"{hash}"}}"#)) {
            Analysis::InvalidRequest { reason } => {
                assert!(reason.contains("هاش معاملة غير صالح"), "{hash}: {reason}")
            }
            other => panic!("{hash}: متوقَّع رفضًا، وُجد {other:?}"),
        }
    }
}

/// **وجسمٌ غير مقروء يُصنَّف كسائر الطلبات الباطلة.**
///
/// فلا يحتاج المستهلك أن يفرّق بين خطأ نقلٍ وخطأ تحليل.
#[test]
fn an_unreadable_body_is_classified_the_same_way() {
    for bad in ["", "{", "[]", r#"{"chain":"ethereum"}"#] {
        match body(bad) {
            Analysis::InvalidRequest { .. } => {}
            other => panic!("{bad:?}: متوقَّع رفضًا، وُجد {other:?}"),
        }
    }
}

// ═══════════════════════ الشكل على السلك

/// **والمخرَج ليس علمًا واحدًا.**
///
/// يحمل هوية المعاملة، ومنشأ الدليل، وأحكام الـdetectors كلٌّ على حدة —
/// ولا `"vulnerability"` ولا حكمًا جامعًا. فالقيمة المعروضة **إعادة إنتاج
/// الحكم**، لا الحكم وحده.
#[test]
fn the_response_is_auditable_not_a_boolean() {
    let a = body(&format!(r#"{{"chain":"ethereum","tx_hash":"{LENDF_ME}"}}"#));
    let json = serde_json::to_value(&a).unwrap();

    assert_eq!(json["status"], "COMPLETED");
    assert_eq!(json["source"]["chain"], "ethereum");
    assert_eq!(json["source"]["chain_id"], 1);
    assert!(json["evidence"]["steps"].as_u64().unwrap() > 0);

    // مفاتيح لا أسماء جزئية: `"verdicts"` مشروع، و`"verdict"` ليس كذلك.
    let wire = serde_json::to_string(&a).unwrap();
    for forbidden in [
        "\"vulnerability\"",
        "\"overall\"",
        "\"verdict\"",
        "\"safe\"",
    ] {
        assert!(!wire.contains(forbidden), "وُجد {forbidden}");
    }

    // وأحكام الـdetectors حاضرة كلٌّ باسمه.
    let names: Vec<&str> = json["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["detector"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec![CLASSIC, "reentrancy.cross_function"]);
}

/// **وحالات الفشل تصل بنفس الشكل** — لا استثناءَ ولا شكلًا ثانيًا.
#[test]
fn failure_states_share_one_shape() {
    let missing = format!("0x{}", "ff".repeat(32));
    let cases = [
        (
            format!(r#"{{"chain":"ethereum","tx_hash":"{missing}"}}"#),
            "EVIDENCE_UNAVAILABLE",
        ),
        (
            format!(r#"{{"chain":"solana","tx_hash":"{LENDF_ME}"}}"#),
            "INVALID_REQUEST",
        ),
        (
            format!(r#"{{"chain":"ethereum","tx_hash":"{LENDF_ME}","step_limit":10}}"#),
            "NOT_REPRESENTABLE",
        ),
    ];
    for (req, want) in cases {
        let json = serde_json::to_value(body(&req)).unwrap();
        assert_eq!(json["status"], want, "{req}");
    }
}

/// وحالةٌ لا تُنتج حكمًا لا تُنتج أحكامًا فارغة تُقرأ نفيًا.
#[test]
fn a_failed_analysis_carries_no_verdicts_at_all() {
    let missing = format!("0x{}", "ff".repeat(32));
    let json = serde_json::to_value(body(&format!(
        r#"{{"chain":"ethereum","tx_hash":"{missing}"}}"#
    )))
    .unwrap();

    assert_eq!(json["status"], "EVIDENCE_UNAVAILABLE");
    assert!(json.get("verdicts").is_none(), "لا أحكام فارغة");
    assert!(json.get("summary").is_none(), "ولا إحصاء فارغ");
}
