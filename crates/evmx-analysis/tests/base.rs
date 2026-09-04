//! **أول شبكة Layer-2 ثالثة** — Base Mainnet عبر السلسلة كاملة.
//!
//! ```text
//! manifest.chain = 8453 ──► RecordedProvider ──► evmx-trace
//!                                             ──► evmx-detectors
//!                                             ──► evmx-analysis
//! ```
//!
//! والادعاء المُثبَت ليس «الشبكة أُضيفت»، بل: **الدليل يحمل شبكته، ولا
//! يُفتح على غيرها، ويمرّ بنفس المسار الذي تمرّ به أدلة إيثيريوم بلا تعديل
//! في `R1`..`R6`**. ودليل `9401` معاملةُ DeFi حقيقية (WETH↔USDC عبر مجمّع
//! سيولة)، التُقطت بذواكرة (`enableMemory=true`) كما قِيس الدليل `9301`.

use evmx_analysis::api::{AnalyzeRequest, handle};
use evmx_analysis::report::Status;
use evmx_analysis::{Analysis, analyze};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider, TraceProvider};
use std::path::PathBuf;

/// المعاملة المُلتقَطة — كتلة 50,845,852، معاملةَ DeFi متوسطةً تُظهر
/// المقاييسَ المطلوبة: 1,826 خطوة · عمق 7 · 8 أطر · 24 قراءة تخزين · 6 كتابات.
const BASE_TX: &str = "0xda5b56cbd70f4a76a13f973f8b13d3de42b4556d484667e3a36585108cee108d";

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
    let base: B256 = BASE_TX.parse().unwrap();
    let eth: B256 = ETH_TX.parse().unwrap();

    let on_base = provider(ChainId::BASE_MAINNET);
    let on_ethereum = provider(ChainId::ETHEREUM);

    assert_eq!(on_base.chain(), ChainId::BASE_MAINNET);
    assert!(on_base.fetch(base).is_ok(), "دليل Base على شبكته");
    assert!(
        matches!(
            on_base.fetch(eth),
            Err(evmx_rpc::ProviderError::TransactionNotFound { .. })
        ),
        "ودليل إيثيريوم **لا يُرى** من فهرس Base"
    );

    assert!(on_ethereum.fetch(eth).is_ok(), "دليل إيثيريوم على شبكته");
    assert!(
        matches!(
            on_ethereum.fetch(base),
            Err(evmx_rpc::ProviderError::TransactionNotFound { .. })
        ),
        "ودليل Base **لا يُرى** من فهرس إيثيريوم"
    );
}

/// والاسم يُترجَم في الاتجاهين — والاسم `base` لا `base-mainnet`.
#[test]
fn the_name_round_trips() {
    assert_eq!(ChainId::BASE_MAINNET.0, 8453);
    assert_eq!(ChainId::BASE_MAINNET.name(), Some("base"));
    assert_eq!(ChainId::from_name("base"), Some(ChainId::BASE_MAINNET));

    assert_eq!(
        ChainId::from_name("base-mainnet"),
        None,
        "الاسم المتعارف قصيرٌ — لا شكلٌ مفترض"
    );
}

/// **وطلبُ شبكةٍ غير التي يخدمها المزوّد يُرفض مصنَّفًا.**
#[test]
fn asking_the_wrong_chain_is_refused_with_both_numbers_named() {
    let on_base = provider(ChainId::BASE_MAINNET);

    let out = handle(
        &on_base,
        &AnalyzeRequest {
            chain: "ethereum".to_owned(),
            tx_hash: BASE_TX.to_owned(),
            detectors: None,
            step_limit: None,
        },
    );
    match out {
        Analysis::InvalidRequest { reason } => {
            assert!(reason.contains("ethereum"), "يسمّي المطلوب: {reason}");
            assert!(reason.contains("base"), "ويسمّي المخدوم: {reason}");
        }
        other => panic!("متوقَّع رفضًا، وُجد {other:?}"),
    }

    // وبالاسم الصحيح يمرّ.
    assert!(matches!(
        handle(
            &on_base,
            &AnalyzeRequest {
                chain: "base".to_owned(),
                tx_hash: BASE_TX.to_owned(),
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
fn the_whole_chain_runs_on_base_without_touching_the_rules() {
    let tx: B256 = BASE_TX.parse().unwrap();
    let Analysis::Completed(report) = analyze(&provider(ChainId::BASE_MAINNET), tx) else {
        panic!("متوقَّع تحليلًا مكتملًا")
    };

    assert_eq!(report.source.chain_id, 8453);
    assert!(report.source.recorded, "دليلٌ مسجَّل لا استعلامٌ حيّ");
    assert_eq!(report.evidence.steps, 1826, "الخطوات كما التُقطت");
    assert_eq!(report.evidence.events, 46, "والأحداث المستخرجة منها");
    assert_eq!(report.evidence.frames, 8, "أطر مرئية — والـprecompiles صامتة");
    assert_eq!(report.evidence.contracts, 5);
    assert_eq!(report.evidence.max_depth, 7);
    assert_eq!(report.evidence.storage_reads, 24);

    // والحكم ثلاثيّ مسنودٌ بسببه، لا نعم/لا. هنا «ما بين القراءة والكتابة
    // كلّه STATICCALL» — سالبٌ مبرَّرٌ يدلّ على غيابٍ مقيس لا جهل.
    assert_eq!(report.verdicts.len(), 2);
    for v in &report.verdicts {
        assert_eq!(v.status, Status::NoFinding, "{}", v.detector);
        assert!(
            v.reason.is_some_and(|r| r.contains("ONLY_STATIC_CALLS_BETWEEN")),
            "{}: السبب يُسمّى — {:?}",
            v.detector,
            v.reason
        );
    }
}

/// **والمُحدِّدات مقروءة** — أي أن استخراج الذاكرة يعمل على Base.
///
/// وهذا ليس تفصيلًا: بلا مُحدِّد تسقط `R1`/`R2` إلى `Undecidable`، فيصير كل
/// حكمٍ على الشبكة `SelectorUnavailable` — صحيحًا وعديم الفائدة. وكونُها
/// كلِّها `Known` مع ذاكرةٍ في الدليل (`enableMemory=true`) هو ما يجعل السالب
/// المُبلَّغ صادقًا.
#[test]
fn selectors_are_readable_so_the_pairing_rules_can_decide() {
    use evmx_detectors::reentrancy::{index_frames, scan_reentry};
    use evmx_trace::timeline::{SelectorEvidence, timeline_from_struct_logs};

    let raw = provider(ChainId::BASE_MAINNET)
        .fetch(BASE_TX.parse().unwrap())
        .expect("إحضار");
    let tx: serde_json::Value = serde_json::from_str(&raw.transaction).unwrap();
    let root = tx["to"].as_str().unwrap().parse().unwrap();
    let t = timeline_from_struct_logs(&raw.payload, root, 5_000_000).expect("خط زمني");

    let frames = index_frames(&t);
    assert_eq!(frames.len(), 8, "أطر مرئية — والـprecompiles صامتة");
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
