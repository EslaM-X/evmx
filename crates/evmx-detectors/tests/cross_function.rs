//! `reentrancy.cross_function` — detector مستقل، وقاعدةُ زوجٍ واحدة مختلفة.
//!
//! ## ما يشاركه مع `classic` وما يفارقه
//!
//! `R3`..`R6` و`E1`..`E5` **بلا تغيير حرف**. الفرق في `R1`/`R2` وحدهما:
//!
//! | | `classic` | `cross_function` |
//! |---|---|---|
//! | العنوان والشفرة | متطابقان | متطابقان |
//! | المُحدِّد | **نفسه** | **مختلف** |
//! | مُحدِّد غائب | `Undecidable` | `Undecidable` |
//!
//! و`Undecidable` مشتركة عمدًا: غيابُ المُحدِّد يمنع الحسم في الاتجاهين. ولا
//! يُدَّعى تطابقٌ ولا اختلاف من نقصِ دليل.
//!
//! ## ولماذا detector مستقل
//!
//! توسيعُ `R1` ليقبل مُحدِّدًا مختلفًا كان سيغيّر معنى `classic` نفسه. والفصل
//! يُبقي كلَّ حدٍّ مقروءًا وحده، ويجعل الفرق بينهما **قابلًا للقياس**.

use evmx_core::Address;
use evmx_detectors::reentrancy::{
    FrameIdentity, PairVerdict, PairingRule, ReentrancyClassic, ReentrancyCrossFunction,
    index_frames, scan_cross_function, scan_reentry,
};
use evmx_detectors::{Detector, Outcome};
use evmx_trace::timeline::{AccessTimeline, SelectorEvidence, timeline_from_struct_logs};
use std::io::Read;
use std::path::PathBuf;

const STEP_LIMIT: usize = 5_000_000;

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

fn ident(a: u8, c: u8, s: SelectorEvidence) -> FrameIdentity {
    FrameIdentity {
        address: Address::from([a; 20]),
        code: Address::from([c; 20]),
        selector: s,
    }
}

// ═══════════════════════════ القاعدة، حالةً حالة

/// **القاعدتان متعاكستان على المُحدِّد، ومتفقتان على ما عداه.**
#[test]
fn the_two_rules_disagree_only_about_the_selector() {
    let a = ident(1, 2, SelectorEvidence::Known([0xaa; 4]));
    let same = ident(1, 2, SelectorEvidence::Known([0xaa; 4]));
    let other = ident(1, 2, SelectorEvidence::Known([0xbb; 4]));

    assert_eq!(
        PairingRule::SameIdentity.verdict(&a, &same),
        PairVerdict::Matches
    );
    assert_eq!(
        PairingRule::CrossFunction.verdict(&a, &same),
        PairVerdict::DoesNotMatch,
        "نفس الدالة ليس تقاطعًا"
    );

    assert_eq!(
        PairingRule::SameIdentity.verdict(&a, &other),
        PairVerdict::DoesNotMatch
    );
    assert_eq!(
        PairingRule::CrossFunction.verdict(&a, &other),
        PairVerdict::Matches
    );
}

/// **واختلاف العنوان أو الشفرة يُسقط الزوج في القاعدتين.**
///
/// و«التقاطع» تقاطعُ دوالِّ **العقد نفسه**. فعقدان مختلفان ليسا تقاطعًا، وإن
/// اختلف مُحدِّداهما.
#[test]
fn a_different_contract_is_not_a_cross_function_pair() {
    let a = ident(1, 2, SelectorEvidence::Known([0xaa; 4]));
    for other in [
        ident(9, 2, SelectorEvidence::Known([0xbb; 4])),
        ident(1, 9, SelectorEvidence::Known([0xbb; 4])),
    ] {
        for rule in [PairingRule::SameIdentity, PairingRule::CrossFunction] {
            assert_eq!(
                rule.verdict(&a, &other),
                PairVerdict::DoesNotMatch,
                "{rule:?} على عقد آخر"
            );
        }
    }
}

/// **وغيابُ المُحدِّد يمنع الحسم في الاتجاهين.**
///
/// لا يُدَّعى تطابقٌ ولا اختلاف من نقصِ دليل. وهذا شرطُ ألّا يصير الـdetector
/// الجديد أوسعَ بالجهل.
#[test]
fn an_absent_selector_decides_neither_rule() {
    let u = ident(1, 2, SelectorEvidence::Unavailable);
    for other in [
        SelectorEvidence::Known([0xaa; 4]),
        SelectorEvidence::NoCalldata,
        SelectorEvidence::Unavailable,
    ] {
        let b = ident(1, 2, other);
        for rule in [PairingRule::SameIdentity, PairingRule::CrossFunction] {
            assert_eq!(rule.verdict(&u, &b), PairVerdict::Undecidable, "{rule:?}");
            assert_eq!(rule.verdict(&b, &u), PairVerdict::Undecidable, "{rule:?}");
        }
    }
}

// ═══════════════════════════ على corpus الحوادث

/// أزواج التقاطع لكل حادثة — **مقيسة، ومطابقة لما حُسب يدويًا في `B-5`**.
const CROSS_PAIRS: [(&str, usize); 12] = [
    ("9201-visor-finance", 1),
    ("9202-nft-trader", 1),
    ("9203-jaypeggers", 13),
    ("9204-curve", 8),
    ("9205-chainpaint", 820),
    ("9206-lendf-me", 8),
    ("9207-dfx-finance", 1),
    ("9208-revest", 13),
    ("9209-rugged-art", 3),
    ("9210-peapods", 7),
    ("9211-n00dleswap", 28),
    ("9212-hypebears", 0),
];

/// **`scan_cross_function` يوافق الحساب المستقل في `historical_corpus`.**
///
/// تلك الأعداد حُسبت هناك بمرورٍ يدوي على الأطر قبل أن يوجد هذا الـdetector.
/// فتطابقُهما تحقّقٌ تفاضلي، لا تكرارُ التأكيد.
#[test]
fn the_cross_scan_agrees_with_the_independent_count() {
    for (name, expected) in CROSS_PAIRS {
        let scan = scan_cross_function(&index_frames(&timeline_of(name)));
        assert_eq!(scan.pairs.len(), expected, "{name}");
        assert_eq!(scan.undecidable, 0, "{name}: الذاكرة مفعّلة");
    }
}

/// حوادث يرصدها `cross_function` **ولا يراها `classic`**.
const CROSS_ONLY: [&str; 3] = ["9202-nft-trader", "9204-curve", "9207-dfx-finance"];

/// **ثلاث حوادث موثَّقة جديدة — بتغييرٍ في `R1`/`R2` وحدهما.**
///
/// `R3`..`R6` و`E1`..`E5` كما هي حرفيًا. فالفرق كلُّه في تعريف الزوج، وهو
/// ما قاسه `B-5` قبل أن يُكتب هذا الـdetector.
#[test]
fn cross_function_detects_three_incidents_classic_cannot() {
    for name in CROSS_ONLY {
        let t = timeline_of(name);

        assert!(
            matches!(ReentrancyClassic.run(&t), Outcome::Inconclusive { .. }),
            "{name}: `classic` لا يحسمها"
        );
        assert!(
            scan_reentry(&index_frames(&t)).pairs.is_empty(),
            "{name}: ولا زوج بنفس المُحدِّد"
        );

        let Outcome::PatternCandidate(f) = ReentrancyCrossFunction.run(&t) else {
            panic!(
                "{name}: متوقَّع إشارة، وُجد {:?}",
                ReentrancyCrossFunction.run(&t)
            )
        };
        assert_eq!(f.detector, "reentrancy.cross_function");

        // والأدلة متسقة، كما في `classic`.
        assert_eq!(f.e1.from, f.e2.addr, "{name}");
        assert_eq!((f.e2.addr, f.e2.slot), (f.e3.addr, f.e3.slot), "{name}");
        assert_eq!(f.e3.old, Some(f.e2.value), "{name}");
        assert_eq!(f.e5.frame, f.e4.inner, "{name}");
        assert_eq!(f.e5.stale_value, f.e2.value, "{name}");
        assert!(
            f.e2.seq < f.e1.seq && f.e1.seq < f.e5.seq && f.e5.seq < f.e3.seq,
            "{name}: `R4 → R3 → R6 → R5`"
        );
    }
}

/// **والاثنان ليسا مترادفين ولا أحدهما يغني عن الآخر.**
///
/// | | |
/// |---|---|
/// | `classic` وحده | `9201` · `9208` · `9212` |
/// | `cross_function` وحده | `9202` · `9204` · `9207` |
/// | كلاهما | `9205` · `9211` |
///
/// فلو كان أحدهما توسيعًا للآخر لخلا أحد العمودين.
#[test]
fn the_two_detectors_cover_different_incidents() {
    let classic_only = ["9201-visor-finance", "9208-revest", "9212-hypebears"];
    let both = ["9205-chainpaint", "9211-n00dleswap"];

    for name in classic_only {
        let t = timeline_of(name);
        assert!(
            matches!(ReentrancyClassic.run(&t), Outcome::PatternCandidate(_)),
            "{name}: `classic` يرصدها"
        );
        assert!(
            !matches!(
                ReentrancyCrossFunction.run(&t),
                Outcome::PatternCandidate(_)
            ),
            "{name}: و`cross_function` لا"
        );
    }
    for name in CROSS_ONLY {
        let t = timeline_of(name);
        assert!(!matches!(
            ReentrancyClassic.run(&t),
            Outcome::PatternCandidate(_)
        ));
        assert!(matches!(
            ReentrancyCrossFunction.run(&t),
            Outcome::PatternCandidate(_)
        ));
    }
    for name in both {
        let t = timeline_of(name);
        assert!(matches!(
            ReentrancyClassic.run(&t),
            Outcome::PatternCandidate(_)
        ));
        assert!(matches!(
            ReentrancyCrossFunction.run(&t),
            Outcome::PatternCandidate(_)
        ));
    }
}

/// **`B5-D2` — `Lendf.Me` يُرصَد حين تُفحَص كلُّ الأزواج المغطِّية.**
///
/// كان `covering_pair` يعيد **أول** زوج مغطٍّ، فيُحسم `R6` على إطارٍ من
/// حدثين لا يقرأ الهدف — بينما زوجٌ لاحق يقرؤه.
///
/// والمقيس قبل الإصلاح: عشرُ سلاسل لها زوجٌ مغطٍّ يقرأ الهدف، **وفي صفرٍ
/// منها كان الأولُ هو ذاك** (`docs/22 §4`).
///
/// و`03 §6` في `R2` صيغتُه **وجودية**، فحصرُ الفحص في الأول تضييقٌ لا يسنده
/// النصّ.
#[test]
fn lendf_me_is_detected_once_every_covering_pair_is_examined() {
    let t = timeline_of("9206-lendf-me");
    let frames = index_frames(&t);
    let scan = scan_cross_function(&frames);
    assert_eq!(scan.pairs.len(), 8);

    let Outcome::PatternCandidate(f) = ReentrancyCrossFunction.run(&t) else {
        panic!("متوقَّع إشارة، وُجد {:?}", ReentrancyCrossFunction.run(&t))
    };

    // الزوج المختار ليس أوّلَ زوجٍ يشترك معه في `F_outer`.
    let chosen = scan
        .pairs
        .iter()
        .position(|(_, ii)| frames[*ii].id == f.e4.inner)
        .expect("الإطار المختار من الأزواج");
    let same_outer_before = scan.pairs[..chosen]
        .iter()
        .filter(|(oi, _)| frames[*oi].id == f.e4.outer)
        .count();
    assert!(
        same_outer_before > 0,
        "زوجٌ أسبق يشارك `F_outer` نفسه كان سيُختار بالقاعدة القديمة"
    );

    // والأدلة متسقة.
    assert_eq!(f.e5.frame, f.e4.inner);
    assert_eq!(f.e5.stale_value, f.e2.value);
    assert_eq!(f.e3.old, Some(f.e2.value));
}

/// **وأحكام `classic` لم تتغيّر بالإصلاح** — وهذا كان شرطه.
///
/// قِيس قبل التنفيذ: صفرُ دليل من تسعة عشر يتغيّر فيه العدد تحت `classic`
/// (`docs/22 §4`). ويُثبَّت هنا على الـcorpus كاملًا.
#[test]
fn the_pair_selection_fix_leaves_classic_untouched() {
    let candidates = [
        "9201-visor-finance",
        "9205-chainpaint",
        "9208-revest",
        "9211-n00dleswap",
        "9212-hypebears",
    ];
    let no_pair = [
        "9202-nft-trader",
        "9203-jaypeggers",
        "9204-curve",
        "9206-lendf-me",
        "9207-dfx-finance",
        "9209-rugged-art",
        "9210-peapods",
    ];
    for name in candidates {
        assert!(
            matches!(
                ReentrancyClassic.run(&timeline_of(name)),
                Outcome::PatternCandidate(_)
            ),
            "{name}: `classic` كما كان"
        );
    }
    for name in no_pair {
        assert!(
            matches!(
                ReentrancyClassic.run(&timeline_of(name)),
                Outcome::Inconclusive { .. }
            ),
            "{name}: `classic` كما كان"
        );
    }
}
