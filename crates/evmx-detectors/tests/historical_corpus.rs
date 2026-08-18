//! `B-5` — الحكم على حوادث **موثَّقة ومنشورة**، لا على أدلة اخترعناها.
//!
//! المصدر: `pcaversaccio/reentrancy-attacks`. وكل hash **مُتحقَّق منه على
//! السلسلة**: المعاملة موجودة، وتاريخ بلوكها يطابق التاريخ المنشور. راجع
//! `docs/20`.
//!
//! ## وحدّ ما يثبته هذا الملف
//!
//! أن الـdetector يُنتج على هذه الأدلة ما هو **مقيس** منه. لا أكثر: أربعٌ من
//! ثمانٍ وعشرين، وليست عيّنة تمثيلية.

use evmx_core::Address;
use evmx_detectors::reentrancy::{ReentrancyClassic, index_frames, scan_reentry};
use evmx_detectors::{Detector, InconclusiveReason, Outcome};
use evmx_trace::timeline::{
    AccessKind, AccessTimeline, SelectorEvidence, timeline_from_struct_logs,
};
use std::io::Read;
use std::path::PathBuf;

const STEP_LIMIT: usize = 1_000_000;

fn timeline_of(fixture: &str) -> AccessTimeline {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/memory-traces")
        .join(fixture);
    let mut raw = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(dir.join("S7.raw.gz")).unwrap())
        .read_to_string(&mut raw)
        .unwrap();
    let s1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("S1.raw")).unwrap()).unwrap();
    let root: Address = s1["to"].as_str().unwrap().parse().unwrap();
    timeline_from_struct_logs(&raw, root, STEP_LIMIT).unwrap()
}

/// حادثة `Visor Finance` · 2021-12-21 · بلوك 13,849,007.
const VISOR: &str = "9201-visor-finance";

/// **أول رصدٍ لبنية `R1`..`R6` على معاملةِ حادثةٍ موثَّقة.**
///
/// البنية المقروءة من الأثر:
///
/// ```text
/// F_outer  0x10c509aa…  sel 0x2e88fb97     خزنة Visor
///   ├─ 0xc9f27a50…  sel 0x2e2d2984         عقد المهاجم
///   └─── F_inner  0x10c509aa…  sel 0x2e88fb97
/// ```
///
/// والقراءة القديمة داخل `F_inner` تساوي ما قُرئ قبل النداء، وتسبق كتابةَ
/// الخارجي.
///
/// # وحدّ الادعاء
///
/// رُصدت **البنية** بأدلتها على معاملة الحادثة. ولم يُثبَت هنا أن هذه السلسلة
/// بعينها هي آلية فقدان الأموال — ذلك تحليلٌ آخر لم يُجرَ.
#[test]
fn visor_finance_yields_a_candidate_with_complete_evidence() {
    let t = timeline_of(VISOR);
    let scan = scan_reentry(&index_frames(&t));
    assert_eq!(scan.pairs.len(), 2, "زوجان: الخزنة وعقد المهاجم");
    assert_eq!(scan.undecidable, 0);

    let Outcome::PatternCandidate(f) = ReentrancyClassic.run(&t) else {
        panic!("متوقَّع إشارة، وُجد {:?}", ReentrancyClassic.run(&t))
    };

    let vault: Address = "0x10c509aa9ab291c76c45414e7cdbd375e1d5ace8"
        .parse()
        .unwrap();
    assert_eq!(f.e2.addr, vault, "السلسلة على تخزين الخزنة");
    assert_eq!(f.e1.from, vault, "والنداء صادر منها");
    assert_ne!(f.e1.to, vault, "إلى عقدٍ خارجي");

    // القراءة القديمة داخل `F_inner`، وتساوي ما قُرئ قبل النداء.
    assert_eq!(f.e5.frame, f.e4.inner);
    assert_eq!(f.e5.stale_value, f.e2.value);
    assert_eq!(f.e3.old, Some(f.e2.value), "الكتابة على الحالة القديمة");
    assert_ne!(f.e3.new, f.e2.value, "والحالة تغيّرت");

    // والترتيب `R4 → R3 → R6 → R5`.
    assert!(f.e2.seq < f.e1.seq);
    assert!(f.e1.seq < f.e5.seq);
    assert!(f.e5.seq < f.e3.seq);
}

/// وثلاث حوادث أخرى: سلاسل موجودة، **ولا زوج `Same`**.
const NO_PAIR: [&str; 3] = ["9202-nft-trader", "9203-jaypeggers", "9204-curve"];

/// **لا زوج ⇒ `R1`/`R2`/`R6` غير مُقيَّمة ⇒ تعذُّر.**
///
/// وليس هذا إخفاقًا مُثبَتًا: قد لا تكون هذه الحوادث من نمط `R1`..`R6` أصلًا
/// (إعادة دخول عبر دوال مختلفة · عبر عقود مختلفة · read-only). ولم تُصنَّف
/// بعد، فلا تُعَدّ `false negative`.
#[test]
fn three_incidents_have_chains_but_no_reentry_pair() {
    for name in NO_PAIR {
        let t = timeline_of(name);
        let scan = scan_reentry(&index_frames(&t));
        assert!(scan.pairs.is_empty(), "{name}: لا زوج");
        assert_eq!(scan.undecidable, 0, "{name}: ولا شيء متعذّر الحسم");
        assert!(
            ReentrancyClassic.chain_count_unrestricted(&t) > 0,
            "{name}: سلاسل موجودة"
        );
        assert!(
            matches!(ReentrancyClassic.run(&t), Outcome::Inconclusive { .. }),
            "{name}"
        );
    }
}

/// **`B5-D1` — عيبٌ مُثبَت في تسمية السبب.**
///
/// الأدلة الأربعة كلها بذاكرة مفعّلة: **صفر `Unavailable`**. ومع ذلك تخرج
/// الثلاثةُ بـ`SelectorUnavailable`.
///
/// والسبب الحقيقي أن `scan.pairs` فارغة و`undecidable = 0` — أي أن
/// المُحدِّدات كانت **حاسمة** وحسمت بـ`Different`.
///
/// فالحكم (`Inconclusive`) صحيح، و**اسم السبب كاذب على هذه الأدلة**.
///
/// ويُثبَّت هنا كي لا يُنسى ولا يُقرأ الأخضرُ إقرارًا به. و`core-v1` مقفل،
/// فالإصلاح — فصلُ «لا مُحدِّد» عن «لا زوج» — قرارٌ لم يُتَّخذ بعد.
#[test]
fn b5_d1_the_inconclusive_reason_misnames_the_evidence() {
    for name in NO_PAIR {
        let t = timeline_of(name);

        let unavailable = t
            .events
            .iter()
            .filter(|e| {
                matches!(
                    &e.kind,
                    AccessKind::CallEnter {
                        selector: SelectorEvidence::Unavailable,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(unavailable, 0, "{name}: المُحدِّد متاح في كل نداء");

        // والمخرَج مع ذلك يسمّي المُحدِّد سببًا.
        assert!(
            matches!(
                ReentrancyClassic.run(&t),
                Outcome::Inconclusive {
                    reason: InconclusiveReason::SelectorUnavailable { .. }
                }
            ),
            "{name}: العيب `B5-D1` قائم — راجع `docs/20 §4`"
        );
    }
}
