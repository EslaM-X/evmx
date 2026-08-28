//! **أول شبكة ثانية** — Arbitrum One عبر السلسلة كاملة.
//!
//! ```text
//! manifest.chain = 42161 ──► RecordedProvider ──► evmx-trace
//!                                             ──► evmx-detectors
//!                                             ──► evmx-analysis
//! ```
//!
//! والادعاء المُثبَت ليس «الشبكة أُضيفت»، بل: **الدليل يحمل شبكته، ولا
//! يُفتح على غيرها، ويمرّ بنفس المسار الذي تمرّ به أدلة إيثيريوم بلا تعديل
//! في `R1`..`R6`**.

use evmx_analysis::api::{AnalyzeRequest, handle};
use evmx_analysis::report::Status;
use evmx_analysis::{Analysis, analyze};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider, TraceProvider};
use std::path::PathBuf;

/// المعاملة المُلتقَطة — كتلة 499,396,900، أي بعد حدّ Nitro بكثير.
const ARB_TX: &str = "0x138623623974647775a90ee4a7e1a9a257d030b76faeb0db9c6b460d3edc0a06";

/// `9206` Lendf.Me — دليلُ إيثيريوم، للتقابل.
const ETH_TX: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";

fn traces() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces")
}

fn provider(chain: ChainId) -> RecordedProvider {
    RecordedProvider::open(traces(), chain).expect("مجلد الأدلة")
}

// ═══════════════════════ هويّة الشبكة جزءٌ من الدليل

/// **الشبكة تفصل الأدلة — ولا يُفتح دليلٌ على غير شبكته.**
///
/// وهذا هو الحارس نفسه الذي يفرضه `eth_chainId` في المسار الحيّ، مطبَّقًا
/// على المسار المسجَّل: لا دليل يقبل أن يُقرأ بشبكةٍ لم يُلتقط عليها.
#[test]
fn a_fixture_is_readable_only_on_its_own_chain() {
    let arb: B256 = ARB_TX.parse().unwrap();
    let eth: B256 = ETH_TX.parse().unwrap();

    let on_arbitrum = provider(ChainId::ARBITRUM_ONE);
    let on_ethereum = provider(ChainId::ETHEREUM);

    assert_eq!(on_arbitrum.chain(), ChainId::ARBITRUM_ONE);
    assert!(on_arbitrum.fetch(arb).is_ok(), "دليل Arbitrum على شبكته");
    assert!(
        matches!(
            on_arbitrum.fetch(eth),
            Err(evmx_rpc::ProviderError::TransactionNotFound { .. })
        ),
        "ودليل إيثيريوم **لا يُرى** من فهرس Arbitrum"
    );

    assert!(on_ethereum.fetch(eth).is_ok(), "دليل إيثيريوم على شبكته");
    assert!(
        matches!(
            on_ethereum.fetch(arb),
            Err(evmx_rpc::ProviderError::TransactionNotFound { .. })
        ),
        "ودليل Arbitrum **لا يُرى** من فهرس إيثيريوم"
    );
}

/// والاسم يُترجَم في الاتجاهين — و`arbitrum` وحدها ليست اسمًا.
///
/// فـ`Arbitrum Nova` شبكةٌ أخرى (`42170`)، واسمٌ عامٌّ يجمعهما يدعو إلى
/// الخلط الذي بُني الحارس لمنعه.
#[test]
fn the_name_round_trips_and_the_ambiguous_one_is_refused() {
    assert_eq!(ChainId::ARBITRUM_ONE.0, 42161);
    assert_eq!(ChainId::ARBITRUM_ONE.name(), Some("arbitrum-one"));
    assert_eq!(ChainId::from_name("arbitrum-one"), Some(ChainId::ARBITRUM_ONE));

    assert_eq!(ChainId::from_name("arbitrum"), None, "اسمٌ ملتبس لا يُقبل");
    assert_eq!(ChainId::from_name("arbitrum-nova"), None, "لم تُقَس بعد");
    assert_eq!(ChainId(42170).name(), None, "Nova بلا اسم — ولا تُخلَط");
}

/// **وطلبُ شبكةٍ غير التي يخدمها المزوّد يُرفض مصنَّفًا.**
#[test]
fn asking_the_wrong_chain_is_refused_with_both_numbers_named() {
    let on_arbitrum = provider(ChainId::ARBITRUM_ONE);

    let out = handle(
        &on_arbitrum,
        &AnalyzeRequest {
            chain: "ethereum".to_owned(),
            tx_hash: ARB_TX.to_owned(),
            detectors: None,
            step_limit: None,
        },
    );
    match out {
        Analysis::InvalidRequest { reason } => {
            assert!(reason.contains("ethereum"), "يسمّي المطلوب: {reason}");
            assert!(reason.contains("arbitrum-one"), "ويسمّي المخدوم: {reason}");
        }
        other => panic!("متوقَّع رفضًا، وُجد {other:?}"),
    }

    // وبالاسم الصحيح يمرّ.
    assert!(matches!(
        handle(
            &on_arbitrum,
            &AnalyzeRequest {
                chain: "arbitrum-one".to_owned(),
                tx_hash: ARB_TX.to_owned(),
                detectors: None,
                step_limit: None,
            },
        ),
        Analysis::Completed(_)
    ));
}

// ═══════════════════════ السلسلة كاملة

/// **الأثر يمرّ بنفس المسار، ويُخرج حكمًا ثلاثيًّا سليم البنية.**
///
/// # وحدّ الادعاء
///
/// لا يُدّعى أن هذه المعاملة فيها ثغرة ولا أنها خالية منها. المُثبَت أن
/// `evmx-trace` يبني منها خطًّا زمنيًّا متوازنًا، وأن الكاشفَين يقرآنه
/// ويخرجان بحكمٍ **مسنودٍ بسببه** — لا بنعم/لا.
#[test]
fn the_whole_chain_runs_on_arbitrum_without_touching_the_rules() {
    let tx: B256 = ARB_TX.parse().unwrap();
    let Analysis::Completed(report) = analyze(&provider(ChainId::ARBITRUM_ONE), tx) else {
        panic!("متوقَّع تحليلًا مكتملًا")
    };

    assert_eq!(report.source.chain_id, 42161);
    assert!(report.source.recorded, "دليلٌ مسجَّل لا استعلامٌ حيّ");
    assert_eq!(report.evidence.steps, 14_227, "الخطوات كما التُقطت");
    assert_eq!(report.evidence.events, 104, "والأحداث المستخرجة منها");

    // والحكم ثلاثيّ: `INCONCLUSIVE` بسببٍ مسمّى، لا `NO_FINDING` صامتة.
    assert_eq!(report.verdicts.len(), 2);
    for v in &report.verdicts {
        assert_eq!(v.status, Status::Inconclusive, "{}", v.detector);
        assert!(
            v.reason.is_some_and(|r| r.contains("NO_REENTRY_PAIR")),
            "{}: السبب يُسمّى — {:?}",
            v.detector,
            v.reason
        );
    }
}

/// **والمُحدِّدات مقروءة** — أي أن استخراج الذاكرة يعمل على Arbitrum.
///
/// وهذا ليس تفصيلًا: بلا مُحدِّد تسقط `R1`/`R2` إلى `Undecidable`، فيصير كل
/// حكمٍ على الشبكة `SelectorUnavailable` — صحيحًا وعديم الفائدة.
#[test]
fn selectors_are_readable_so_the_pairing_rules_can_decide() {
    use evmx_detectors::reentrancy::{index_frames, scan_reentry};
    use evmx_trace::timeline::{SelectorEvidence, timeline_from_struct_logs};

    let raw = provider(ChainId::ARBITRUM_ONE)
        .fetch(ARB_TX.parse().unwrap())
        .expect("إحضار");
    let tx: serde_json::Value = serde_json::from_str(&raw.transaction).unwrap();
    let root = tx["to"].as_str().unwrap().parse().unwrap();
    let t = timeline_from_struct_logs(&raw.payload, root, 5_000_000).expect("خط زمني");

    let frames = index_frames(&t);
    assert_eq!(frames.len(), 9, "أطر مرئية — والـprecompiles القياسية صامتة");
    assert!(
        frames
            .iter()
            .all(|f| matches!(f.identity.selector, SelectorEvidence::Known(_))),
        "كل الأطر مُحدِّدها معروف"
    );

    // ولا زوجَ إعادة دخول، ولا شيء متعذّر الحسم — فالسبب المُبلَّغ صادق.
    let scan = scan_reentry(&frames);
    assert!(scan.pairs.is_empty());
    assert_eq!(scan.undecidable, 0);
}
