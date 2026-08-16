//! `R1`/`R2` كطبقة هوية — **مُثبَتة وحدها، غير موصولة بالحكم**.
//!
//! ## لماذا منفصلة عن `reentrancy.rs`
//!
//! وضعُ هذه الطبقة بوابةَ خروج مبكرة في [`Detector::run`] جعل مسارات النفي
//! الصريح — `OnlyStaticCallsBetween` و`ExternalCallReverted` و`GuardDetected` —
//! **غير قابلة للوصول** على كل مدخلاتنا، وغيّر ستة أحكام قائمة.
//!
//! وذلك **إعادة تعريف لعقد الـdetector** لا إضافةَ شرط. فالطبقة تُختبَر هنا
//! بمفردها، ويُؤجَّل وصلها حتى يوجد زوج `Same` حقيقي يبرهن سلوكها داخل المسار.
//!
//! ## وما تحرسه هذه الاختبارات
//!
//! أن `Unavailable` **لا يتحول** إلى مطابقة ولا إلى نفي، وأن
//! `NoCalldata ↔ NoCalldata` **يطابق** — وهما القاعدتان اللتان يسقط عليهما
//! التصميم كله لو انزلقتا.

use evmx_core::Address;
use evmx_detectors::reentrancy::{
    FrameIdentity, IdentityMatch, index_frames, match_identity, scan_reentry,
};
use evmx_trace::timeline::{SelectorEvidence, timeline_from_struct_logs};
use std::io::Read;
use std::path::PathBuf;

const STEP_LIMIT: usize = 100_000;

/// `0003` — مقيس: عشرة أزواج متداخلة بنفس `(address, code)`، وكلها يتضمن
/// أحد طرفيها `Unavailable` لأن `S6` بلا ذاكرة.
const NESTED_PAIRS_IN_0003: usize = 10;

fn addr(byte: u8) -> Address {
    Address::from([byte; 20])
}

fn identity(a: u8, c: u8, selector: SelectorEvidence) -> FrameIdentity {
    FrameIdentity {
        address: addr(a),
        code: addr(c),
        selector,
    }
}

// ═══════════════════════════ قاعدة المطابقة، حالةً حالة

/// `Known` يطابق نظيره ويخالف غيره.
#[test]
fn known_selectors_match_only_themselves() {
    let a = identity(1, 2, SelectorEvidence::Known([0xaa; 4]));
    let same = identity(1, 2, SelectorEvidence::Known([0xaa; 4]));
    let other = identity(1, 2, SelectorEvidence::Known([0xbb; 4]));

    assert_eq!(match_identity(&a, &same), IdentityMatch::Same);
    assert_eq!(match_identity(&a, &other), IdentityMatch::Different);
}

/// **و`NoCalldata` هوية قابلة للمطابقة، لا حاجز.**
///
/// الـreentrancy الكلاسيكية تعود عبر `fallback` بـcalldata فارغة. فمعاملتها
/// «غير قابلة للحسم» تُسقط أشهر أنماطها، ومعاملتها مخالِفةً لنفسها تُسقطها
/// كذلك.
#[test]
fn empty_calldata_is_a_matchable_identity() {
    let a = identity(1, 2, SelectorEvidence::NoCalldata);
    let b = identity(1, 2, SelectorEvidence::NoCalldata);
    assert_eq!(match_identity(&a, &b), IdentityMatch::Same);

    // ولا تطابق مُحدِّدًا معلومًا — «بلا بيانات» ≠ «بهذه البيانات».
    let known = identity(1, 2, SelectorEvidence::Known([0xaa; 4]));
    assert_eq!(match_identity(&a, &known), IdentityMatch::Different);
    assert_eq!(match_identity(&known, &a), IdentityMatch::Different);
}

/// **و`Unavailable` لا يطابق شيئًا ولا يخالف شيئًا.**
///
/// هذا حارس القاعدة الأخطر: تحويله إلى `Same` يخترع إعادة دخول، وتحويله إلى
/// `Different` ينفيها — وكلاهما ادعاءٌ عن العالم من نقصٍ في الدليل.
#[test]
fn unavailable_never_decides() {
    let u = identity(1, 2, SelectorEvidence::Unavailable);
    for other in [
        SelectorEvidence::Known([0xaa; 4]),
        SelectorEvidence::NoCalldata,
        SelectorEvidence::Unavailable,
    ] {
        let b = identity(1, 2, other);
        assert_eq!(
            match_identity(&u, &b),
            IdentityMatch::Undecidable,
            "Unavailable مقابل {other:?}"
        );
        assert_eq!(match_identity(&b, &u), IdentityMatch::Undecidable);
    }
}

/// **والعنوان والشفرة يُحسمان قبل المُحدِّد.**
///
/// فاختلاف أيٍّ منهما يعطي `Different` **ولو كان المُحدِّد غائبًا** — إذ لا
/// حاجة إليه أصلًا. ولو أُخِّر الفحص لأعطى `Undecidable`، فبدا النظام عاجزًا
/// حيث هو حاسم.
#[test]
fn address_and_code_decide_before_the_selector_is_consulted() {
    let base = identity(1, 2, SelectorEvidence::Unavailable);
    let other_address = identity(9, 2, SelectorEvidence::Unavailable);
    let other_code = identity(1, 9, SelectorEvidence::Unavailable);

    assert_eq!(
        match_identity(&base, &other_address),
        IdentityMatch::Different
    );
    assert_eq!(match_identity(&base, &other_code), IdentityMatch::Different);
}

// ═══════════════════════════ على دليل حقيقي

fn timeline_of(fixture: &str) -> evmx_trace::timeline::AccessTimeline {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx")
        .join(fixture);

    let mut raw = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(dir.join("sources/S6.raw.gz")).unwrap())
        .read_to_string(&mut raw)
        .unwrap();

    let s1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sources/S1.raw")).unwrap())
            .unwrap();
    let root: Address = s1["to"].as_str().unwrap().parse().unwrap();

    timeline_from_struct_logs(&raw, root, STEP_LIMIT).unwrap()
}

/// **الـgate على دليل حقيقي.**
///
/// `0003` فيه عشرة أزواج متداخلة بنفس `(address, code)`. و`S6` بلا ذاكرة، فكل
/// زوج يتضمن `Unavailable` ⇒ **عشرة `Undecidable` وصفر `Same`**.
///
/// وهذا بالضبط ما صُمِّم `Unavailable` له: أن يمنع المطابقة **دون** أن يُنتج
/// نفيًا. ولو تحوّل إلى `Same` لظهرت عشر إعادات دخول مخترعة.
#[test]
fn the_ten_nested_pairs_in_0003_are_undecidable_without_memory() {
    let frames = index_frames(&timeline_of("0003-large-trace"));
    let scan = scan_reentry(&frames);

    assert_eq!(
        scan.undecidable, NESTED_PAIRS_IN_0003,
        "عشرة أزواج تتطابق عنوانًا وشفرةً، ومُحدِّدها غائب"
    );
    assert!(
        scan.pairs.is_empty(),
        "ولا زوج مطابق — المُحدِّد غير متاح فلا يُدَّعى تطابق"
    );
}

/// **والضبط**: `0002` لا يحوي أزواجًا متداخلة أصلًا.
///
/// فحكمه `Different` **حاسم** لا `Undecidable` — والفرق يثبت أن العدّ أعلاه
/// ليس أثرًا لبناء المكدس بل خاصية الدليل.
#[test]
fn zero_nested_pairs_in_0002_and_none_are_undecidable() {
    let frames = index_frames(&timeline_of("0002-nested-defi"));
    let scan = scan_reentry(&frames);

    assert!(scan.pairs.is_empty());
    assert_eq!(
        scan.undecidable, 0,
        "لا زوج مرشَّح، فلا شيء يتعذّر حسمه — التكرارات إخوة لا أسلاف"
    );
}

/// والسلالة تُبنى فعلًا: أطر `0003` الثلاثون، وبعضها له أسلاف.
///
/// بلا هذا قد يمرّ `scan_reentry` بمكدس فارغ دائمًا، فيعطي صفرًا في كل شيء.
#[test]
fn the_lineage_is_actually_reconstructed() {
    let frames = index_frames(&timeline_of("0003-large-trace"));
    assert_eq!(frames.len(), 30, "ثلاثون إطارًا دخل");
    assert!(
        frames.iter().any(|f| !f.ancestors.is_empty()),
        "أطر متداخلة موجودة — وإلا فالمكدس لا يُبنى"
    );
}
