//! `B-5` — الحكم على حوادث **موثَّقة ومنشورة**، لا على أدلة اخترعناها.
//!
//! المصدر: `pcaversaccio/reentrancy-attacks`. وكل hash **مُتحقَّق منه على
//! السلسلة**: المعاملة موجودة، وتاريخ بلوكها يطابق التاريخ المنشور
//! (`docs/20 §1`).
//!
//! ## أهم ما يقيسه هذا الملف
//!
//! **حدَّ التغطية**، لا عددَ النجاحات. اثنتا عشرة حادثة حُكم عليها، فانقسمت
//! قسمين حادّين:
//!
//! * **خمسٌ** فيها إعادة دخول بنفس المُحدِّد ⇒ `PATTERN_CANDIDATE`.
//! * **وسبعٌ** فيها إعادة دخول **بمُحدِّد آخر** ⇒ خارج نطاق `classic` بنصّه.
//!
//! والسبع ليست `false negative`: `R1`/`R2` يشترطان **نفس** الهوية، ومنها
//! المُحدِّد. فهي صنفٌ آخر — `cross-function reentrancy` — يحتاج detector
//! آخر، لا تخفيفًا لهذا.

use evmx_core::Address;
use evmx_detectors::reentrancy::{ReentrancyClassic, index_frames, scan_reentry};
use evmx_detectors::{Detector, InconclusiveReason, Outcome};
use evmx_trace::timeline::{
    AccessKind, AccessTimeline, SelectorEvidence, timeline_from_struct_logs,
};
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

/// الحوادث التي تُنتج إشارة — `(الدليل, أزواج, سلاسل قبل, سلاسل بعد)`.
///
/// كلها مقيسة من المنفِّذ.
const DETECTED: [(&str, usize, usize, usize); 5] = [
    ("9201-visor-finance", 2, 1, 1),
    ("9205-chainpaint", 1640, 250, 239),
    ("9208-revest", 2, 57, 7),
    ("9211-n00dleswap", 36, 112, 10),
    ("9212-hypebears", 4290, 66, 65),
];

/// **خمس حوادث موثَّقة تُنتج إشارة بأدلة كاملة.**
///
/// ولكلٍّ يُفحص اتساق `E1`..`E5` فيما بينها، لا وجودُ الإشارة وحده: إشارةٌ
/// بحقول متناقضة أسوأ من غيابها.
///
/// # وحدّ الادعاء
///
/// رُصدت **البنية** بأدلتها على معاملات حوادث منشورة. ولم يُثبَت هنا أن
/// السلسلة المُبلَّغة في كلٍّ هي آلية فقدان الأموال — ذلك تحليلٌ آخر لم يُجرَ.
#[test]
fn five_documented_incidents_yield_candidates_with_coherent_evidence() {
    for (name, pairs, before, after) in DETECTED {
        let t = timeline_of(name);
        let scan = scan_reentry(&index_frames(&t));
        assert_eq!(scan.pairs.len(), pairs, "{name}: أزواج");
        assert_eq!(scan.undecidable, 0, "{name}: الذاكرة مفعّلة");
        assert_eq!(
            ReentrancyClassic.chain_count_unrestricted(&t),
            before,
            "{name}: سلاسل قبل التقييد"
        );
        assert_eq!(
            ReentrancyClassic.chain_count_within_pairs(&t),
            after,
            "{name}: وبعده"
        );

        let Outcome::PatternCandidate(f) = ReentrancyClassic.run(&t) else {
            panic!("{name}: متوقَّع إشارة، وُجد {:?}", ReentrancyClassic.run(&t))
        };

        assert_eq!(f.e1.from, f.e2.addr, "{name}: النداء من صاحب التخزين");
        assert_ne!(f.e1.to, f.e1.from, "{name}: وخارجي");
        assert_eq!((f.e2.addr, f.e2.slot), (f.e3.addr, f.e3.slot), "{name}");
        assert_eq!(f.e3.old, Some(f.e2.value), "{name}: الكتابة على ما قُرئ");
        assert_ne!(f.e3.new, f.e2.value, "{name}: والحالة تغيّرت");
        assert_eq!(f.e5.frame, f.e4.inner, "{name}: القراءة داخل `F_inner`");
        assert_eq!(f.e5.stale_value, f.e2.value, "{name}: وهي القيمة القديمة");
        assert!(
            f.e2.seq < f.e1.seq && f.e1.seq < f.e5.seq && f.e5.seq < f.e3.seq,
            "{name}: `R4 → R3 → R6 → R5`"
        );
    }
}

/// `9201` — أول حادثة مرصودة. البنية بالتفصيل.
///
/// ```text
/// F_outer  0x10c509aa…  sel 0x2e88fb97      خزنة Visor
///   ├─ 0xc9f27a50…  sel 0x2e2d2984          عقد المهاجم
///   └─── F_inner  0x10c509aa…  sel 0x2e88fb97
/// ```
#[test]
fn visor_finance_reads_stale_state_of_its_own_vault() {
    let t = timeline_of("9201-visor-finance");
    let Outcome::PatternCandidate(f) = ReentrancyClassic.run(&t) else {
        panic!("متوقَّع إشارة")
    };
    let vault: Address = "0x10c509aa9ab291c76c45414e7cdbd375e1d5ace8"
        .parse()
        .unwrap();
    assert_eq!(f.e2.addr, vault, "السلسلة على تخزين الخزنة");
    assert_eq!(f.e1.from, vault, "والنداء صادر منها");
    let slot_two: evmx_core::B256 =
        "0x0000000000000000000000000000000000000000000000000000000000000002"
            .parse()
            .unwrap();
    assert_eq!(f.e2.slot, slot_two);
}

/// الحوادث التي **لا** تحوي زوجًا بنفس المُحدِّد — وعددُ الأزواج المتقاطعة
/// فيها، مقيسًا.
const CROSS_FUNCTION: [(&str, usize); 7] = [
    ("9202-nft-trader", 1),
    ("9203-jaypeggers", 13),
    ("9204-curve", 8),
    ("9206-lendf-me", 8),
    ("9207-dfx-finance", 1),
    ("9209-rugged-art", 3),
    ("9210-peapods", 7),
];

/// **سبع حوادث خارج نطاق `classic` — لا إخفاقات فيه.**
///
/// في كلٍّ منها يُعاد دخول **نفس العنوان بنفس الشفرة**، لكن **بمُحدِّد آخر**.
/// و`R1`/`R2` يشترطان الهوية الثلاثية كاملة، فلا زوج — وهذا هو التعريف يعمل،
/// لا يفشل.
///
/// وأوضحها `9206-lendf-me`: `0x0eee3e38…` يُعاد دخوله بـ`0xf2b9fdb8` ثم
/// `0x7dc0d1d0` — إعادة الدخول المتقاطعة الكلاسيكية عبر خُطّاف `ERC-777`.
///
/// # ولذلك لا تُعَدّ `false negative`
///
/// `false negative` تعني: الحالة داخل نطاق الشرط وسقطت. وهذه **خارجه بنصّه**.
/// وتغطيتها تحتاج detector آخر — `cross-function` — لا تخفيفًا لـ`R1`.
#[test]
fn seven_incidents_are_cross_function_reentrancy_not_classic() {
    for (name, expected) in CROSS_FUNCTION {
        let t = timeline_of(name);
        let frames = index_frames(&t);
        let scan = scan_reentry(&frames);

        assert!(scan.pairs.is_empty(), "{name}: لا زوج بنفس المُحدِّد");
        assert_eq!(scan.undecidable, 0, "{name}: ولا شيء متعذّر الحسم");

        // أطر متداخلة بنفس العنوان والشفرة، ومُحدِّدها مختلف.
        let cross = frames
            .iter()
            .enumerate()
            .flat_map(|(oi, o)| {
                frames.iter().enumerate().filter(move |(ii, i)| {
                    oi != *ii
                        && i.ancestors.contains(&o.id)
                        && o.identity.address == i.identity.address
                        && o.identity.code == i.identity.code
                        && o.identity.selector != i.identity.selector
                })
            })
            .count();
        assert_eq!(cross, expected, "{name}: أزواج متقاطعة الدوال");
        assert!(
            ReentrancyClassic.chain_count_unrestricted(&t) > 0,
            "{name}: وسلاسل `R4→R3→R5` موجودة"
        );
    }
}

/// **`B5-D1` — مُصحَّح: السبب يُسمّى بالدليل.**
///
/// السبعُ كلها كانت تخرج بـ`Inconclusive { SelectorUnavailable }`،
/// و**المُحدِّد متاح في كل نداء فيها**: صفر `Unavailable`.
///
/// والسبب الحقيقي أن `scan.pairs` فارغة و`undecidable = 0` — أي أن
/// المُحدِّدات كانت **حاسمة** وحسمت بـ`Different`. فالحكم صحيح، والسببُ
/// المسمّى كان كاذبًا على هذه الأدلة.
///
/// وهذا الاختبار يحرس التصحيح على **دليل حقيقي**: `NoReentryPair`، وصفرُ
/// `Unavailable` سندًا لها.
#[test]
fn b5_d1_the_reason_names_what_was_actually_missing() {
    for (name, _) in CROSS_FUNCTION {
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

        match ReentrancyClassic.run(&t) {
            Outcome::Inconclusive {
                reason: InconclusiveReason::NoReentryPair { surviving_chains },
            } => assert!(surviving_chains > 0, "{name}"),
            other => panic!("{name}: متوقَّع `NoReentryPair`، وُجد {other:?}"),
        }
    }
}

/// **والضبط: `SelectorUnavailable` لا يزال مبلوغًا حيث يصدق.**
///
/// `0003` بلا ذاكرة فيه **عشرة أزواج** تطابقت عنوانًا وشفرةً وتعذّر حسمها
/// لغياب المُحدِّد. فلو استُبدل السببان استبدالًا أعمى لَما بقي لهذا الاسم
/// مورد — وصار الإصلاح حذفًا لا تمييزًا.
///
/// ولا يبلغ `0003` هذا الفرع في `run` (لا سلاسل فيه)، فيُفحص الشرط عند مصدره.
#[test]
fn the_selector_reason_still_has_a_real_source() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx/0003-large-trace/sources/S6.raw.gz");
    let mut raw = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(dir).unwrap())
        .read_to_string(&mut raw)
        .unwrap();
    let s1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/tx/0003-large-trace/sources/S1.raw"),
        )
        .unwrap(),
    )
    .unwrap();
    let root: Address = s1["to"].as_str().unwrap().parse().unwrap();
    let t = timeline_from_struct_logs(&raw, root, STEP_LIMIT).unwrap();

    let scan = scan_reentry(&index_frames(&t));
    assert_eq!(scan.undecidable, 10, "عشرة أزواج تعذّر حسمها لغياب المُحدِّد");
    assert!(scan.pairs.is_empty());
}
