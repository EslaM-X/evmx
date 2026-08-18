//! `reentrancy.classic` على الأدلة المجمَّدة — `v0.4-b`.
//!
//! ## أقصى ادعاء تثبته هذه الاختبارات
//!
//! أن الـdetector **يقيّم الجزء القابل للاشتقاق** من `R1..R6`، **ويصرّح
//! بعدم كفاية الدليل** حيثما تعذّر. لا أكثر.
//!
//! وهي **لا تثبت** أنه يكتشف ثغرة: `detector_known_positive` = صفر، و
//! `PATTERN_CANDIDATE` غير قابل للإنتاج على أدلتنا (`docs/13`).
//!
//! ## وحدٌّ أدق على اختبارات النفي
//!
//! `NoFinding` هنا **لا يعني أن الـdetector يثبت الغياب**. يعني أن حالة نفي
//! **صريحة ومحدَّدة** أسقطت السلسلة: لا ترتيب أصلًا، أو النداء ارتدّ، أو
//! المتخلل `STATICCALL`، أو حارس مرصود.
//!
//! والفرق جوهري: «سقط شرط بعينه» جملة عن الدليل، و«لا ثغرة» جملة عن العالم.
//! والثانية تحتاج تقييم الشروط الستة، وثلاثة منها محجوبة.

use evmx_core::Address;
use evmx_detectors::reentrancy::ReentrancyClassic;
use evmx_detectors::reentrancy::StaleReadOutcome;
use evmx_detectors::reentrancy::{index_frames, scan_reentry};
use evmx_detectors::{
    Detector, InconclusiveReason, MissingStaleRead, NoFindingReason, Outcome, UnknownStaleRead,
};
use evmx_trace::timeline::{
    AccessKind, AccessTimeline, CallKind, ExitOutcome, timeline_from_struct_logs,
};
use std::io::Read;
use std::path::PathBuf;

const STEP_LIMIT: usize = 100_000;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx")
        .join(name)
}

fn struct_logs(name: &str) -> String {
    let base = fixture(name).join("sources/S6.raw");
    let gz = base.with_extension("raw.gz");
    if gz.exists() {
        let mut out = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(gz).unwrap())
            .read_to_string(&mut out)
            .unwrap();
        out
    } else {
        std::fs::read_to_string(base).unwrap()
    }
}

fn root_of(name: &str) -> Address {
    let s1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture(name).join("sources/S1.raw")).unwrap(),
    )
    .unwrap();
    s1["to"].as_str().unwrap().parse().unwrap()
}

fn timeline(name: &str) -> AccessTimeline {
    timeline_from_struct_logs(&struct_logs(name), root_of(name), STEP_LIMIT).unwrap()
}

fn run(name: &str) -> Outcome {
    ReentrancyClassic.run(&timeline(name))
}

// ═══════════════════════════════════════════════ الأدلة الأربع

/// **أهم اختبار في هذا الملف.**
///
/// `0002` مسجَّلة `detector_known_negative`، وتحتوي الترتيب البنيوي
/// `R4→R3→R5` مرتين (`docs/12 §T-7`). فالمخرَج الصادق **ليس** إشارةً — لأن
/// `R1`·`R2`·`R6` لم تُقيَّم — و**ليس** `NO_FINDING` — لأن ذلك نفيٌ بلا سند.
///
/// هو `INCONCLUSIVE`. وهذا بالضبط ما بُني له `D-42` و`F-b`.
///
/// # والسبب `NoReentryPair` لا `SelectorUnavailable`
///
/// `S6` بلا ذاكرة، فكل مُحدِّداته `Unavailable`. **ومع ذلك ليس المُحدِّد سببَ
/// التعذّر هنا**: `0002` لا يحوي إطارين متداخلين بنفس `(العنوان, الشفرة)`
/// أصلًا (`zero_nested_pairs_in_0002_and_none_are_undecidable`)، فلا زوج
/// **ولو كانت المُحدِّدات كلها معلومة**.
///
/// وهذا هو `B5-D1` مصحَّحًا: السبب يُسمّى بما مُنع فعلًا، لا بما هو غائب.
#[test]
fn structural_pattern_without_a_pair_is_inconclusive_not_a_negative() {
    match run("0002-nested-defi") {
        Outcome::Inconclusive {
            reason: InconclusiveReason::NoReentryPair { surviving_chains },
        } => {
            assert!(
                surviving_chains > 0,
                "سلسلة واحدة على الأقل صمدت أمام النفي الصريح"
            );
        }
        other => panic!("متوقَّع Inconclusive، وُجد {other:?}"),
    }
}

/// وأدلة بلا الترتيب أصلًا تعطي نفيًا **مسنودًا** — الشرط سقط بالقياس.
#[test]
fn evidence_without_the_structure_yields_a_supported_negative() {
    for name in [
        "0001-simple-transfer",
        "0003-large-trace",
        "0004-nested-revert",
    ] {
        match run(name) {
            Outcome::NoFinding {
                reason: NoFindingReason::NoReadCallWriteStructure,
            } => {}
            other => panic!("{name}: متوقَّع نفيًا مسنودًا، وُجد {other:?}"),
        }
    }
}

/// معرّف الـdetector مستقر — يظهر في الـproof لاحقًا.
#[test]
fn detector_id_is_stable() {
    assert_eq!(ReentrancyClassic.id(), "reentrancy.classic");
}

// ═════════════════════════════════════════ النفي الصريح — مدخلات مُصنَّعة

/// بنية مُصنَّعة: قراءة ← نداء ← كتابة لنفس الـslot، بضبط سلوك النداء.
fn synthetic(call_op: &str, revert_inner: bool, guard: bool) -> String {
    const SLOT: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
    // كلمة مكدس = 32 بايت: 24 صفرًا ثم عنوان من 40 نصف بايت.
    const CALLEE: &str = "0x0000000000000000000000003333333333333333333333333333333333333333";
    let mut steps: Vec<String> = Vec::new();
    let mut pc = 0;
    let mut push = |op: &str, depth: u32, stack: &str, extra: &str| {
        steps.push(format!(
            r#"{{"pc":{pc},"op":"{op}","gas":100,"gasCost":1,"depth":{depth},"stack":[{stack}]{extra}}}"#
        ));
        pc += 1;
    };

    if guard {
        // ضبط الحارس بقيمة غير صفرية قبل النداء.
        push("SSTORE", 1, &format!(r#""0x1","{SLOT}""#), "");
    }
    push(
        "SLOAD",
        1,
        &format!(r#""{SLOT}""#),
        &format!(r#","storage":{{"{SLOT}":"{SLOT}"}}"#),
    );
    // النداء: العنصران الأعلى بعد gas هما العنوان.
    push(
        call_op,
        1,
        &format!(r#""0x0","0x0","0x0","{CALLEE}","0xffff""#),
        "",
    );
    push("STOP", 2, "", ""); // داخل الإطار المستدعى
    if revert_inner {
        push("REVERT", 2, "", "");
    }
    push("SSTORE", 1, &format!(r#""0x2","{SLOT}""#), "");
    if guard {
        push("SSTORE", 1, &format!(r#""0x0","{SLOT}""#), "");
    }

    format!(
        r#"{{"structLogs":[{}],"gas":1,"failed":false,"returnValue":"0x"}}"#,
        steps.join(",")
    )
}

fn root() -> Address {
    "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap()
}

fn run_synthetic(raw: &str) -> Outcome {
    let t = timeline_from_struct_logs(raw, root(), STEP_LIMIT).unwrap();
    ReentrancyClassic.run(&t)
}

/// نداء متخلل من نوع `STATICCALL` وحده ⇒ نفي مسنود: لا يمكن الكتابة عبره.
#[test]
fn only_static_calls_between_is_a_supported_negative() {
    assert_eq!(
        run_synthetic(&synthetic("STATICCALL", false, false)),
        Outcome::NoFinding {
            reason: NoFindingReason::OnlyStaticCallsBetween
        }
    );
}

/// وارتداد النداء الخارجي ⇒ نفي مسنود: التنفيذ رجع للخلف.
#[test]
fn reverted_external_call_is_a_supported_negative() {
    match run_synthetic(&synthetic("CALL", true, false)) {
        Outcome::NoFinding {
            reason: NoFindingReason::ExternalCallReverted { .. },
        } => {}
        other => panic!("متوقَّع نفيًا بالارتداد، وُجد {other:?}"),
    }
}

/// ونمط الحارس ⇒ نفي مسنود بـ`GUARD_DETECTED`.
#[test]
fn guard_pattern_is_a_supported_negative() {
    match run_synthetic(&synthetic("CALL", false, true)) {
        Outcome::NoFinding {
            reason: NoFindingReason::GuardDetected { .. },
        } => {}
        other => panic!("متوقَّع GUARD_DETECTED، وُجد {other:?}"),
    }
}

/// **والضبط**: البنية نفسها بلا نفيٍ صريح ⇒ `INCONCLUSIVE` لا نفي.
///
/// هذا ما يمنع الاختبارات الثلاثة أعلاه من المرور لسبب خاطئ: لو كان
/// المخرَج نفيًا في كل الأحوال لمرّت كلها بلا أن تثبت شيئًا.
#[test]
fn the_same_structure_without_any_negation_is_inconclusive() {
    match run_synthetic(&synthetic("CALL", false, false)) {
        Outcome::Inconclusive {
            reason: InconclusiveReason::NoReentryPair { surviving_chains },
        } => assert_eq!(surviving_chains, 1),
        other => panic!("متوقَّع Inconclusive، وُجد {other:?}"),
    }
}

// ═════════════════════════════ تكامل على زوج `Same` حقيقي

/// معاملة من mainnet تحمل زوج إطارين **متطابقي الهوية** — `R1`+`R2`
/// يتحققان عليها فعلًا، وهو ما لا يقع في الأدلة الأربعة.
///
/// **لكنها بلا سلسلة `R4→R3→R5` واحدة.** فتقييد النطاق لا يجد ما يقيّده،
/// والحكم واحد بالوصل وبدونه. أُبقيت لأنها تثبت وقوع `Same`، ولا تُستعمل
/// لإثبات الوصل.
const SAME_PAIR: &str = "9101-same-pair-callback";

/// ومعاملة ثانية تحمل **الخاصيتين معًا**: زوج `Same` **وسبع سلاسل**.
///
/// وهي وحدها ما يستطيع إثبات أن الوصل يفعل شيئًا: بلا سلاسل يكون التقييد
/// شفرةً ميتة، ويمرّ اختبار التكامل فارغًا.
const SAME_PAIR_WITH_CHAINS: &str = "9102-same-pair-with-chains";

fn timeline_from_memory_layer(fixture: &str) -> AccessTimeline {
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

/// **أول مرور فعلي عبر `R1`/`R2` داخل المسار.**
///
/// الأدلة الأربعة تعطي صفر `Same`، فطبقة الهوية كانت تمرّ بلا أثر. وهذه
/// المعاملة تحمل زوجًا حقيقيًا، فتُفعِّل تقييد النطاق ثم تُكمل إلى `R3`..`R5`
/// القائمة.
///
/// **والمطلوب أنها تبقى سلبية.** `Same` شرط لازم لا كافٍ: مُحدِّدها نمط
/// callback مشروع، والبروتوكولات العودية تُنتجه روتينيًا. فخروج
/// `PATTERN_CANDIDATE` منها **إخفاق لا إنجاز**.
#[test]
fn a_real_same_pair_passes_r1_r2_and_still_yields_no_candidate() {
    let outcome = ReentrancyClassic.run(&timeline_from_memory_layer(SAME_PAIR));

    assert!(
        !matches!(outcome, Outcome::PatternCandidate(_)),
        "زوج Same وحده لا يكفي لإشارة — وُجد {outcome:?}"
    );
}

/// **والضبط الذي يمنع الاختبار أعلاه من المرور فارغًا.**
///
/// لو لم يوجد زوج `Same` أصلًا لمرّ الأول بلا أن يمسّ الطبقة. وهذا يثبت أن
/// المسار **دخلها فعلًا**: زوج واحد على الأقل، ومُحدِّده معلوم.
#[test]
fn the_wiring_is_actually_exercised_by_this_fixture() {
    let frames = index_frames(&timeline_from_memory_layer(SAME_PAIR));
    let scan = scan_reentry(&frames);

    assert!(
        !scan.pairs.is_empty(),
        "الدليل يحمل زوجًا — وإلا فالتكامل صوري"
    );
    assert_eq!(scan.undecidable, 0, "الذاكرة مفعّلة");
}

/// **الحارس الذي يثبت أن الوصل ليس شكليًا.**
///
/// هذا الدليل يحمل زوج `Same` **وسلاسل** معًا. فتقييد النطاق يجد ما يقيّده،
/// وأثره يظهر في الحكم.
///
/// وتعطيلُ التقييد — كأن يُتجاهل `scan.pairs` — يغيّر المخرَج، فيسقط هذا
/// الاختبار. وذلك ما يفرّق الاستدعاء الفعلي عن الشفرة الميتة.
#[test]
fn restricting_the_search_to_the_reentry_pair_changes_the_outcome() {
    let t = timeline_from_memory_layer(SAME_PAIR_WITH_CHAINS);

    // السلاسل قبل التقييد — من المسار القائم بلا مساس.
    let unrestricted = ReentrancyClassic.chain_count_unrestricted(&t);
    let scan = scan_reentry(&index_frames(&t));

    assert!(!scan.pairs.is_empty(), "الدليل يحمل زوج Same");
    assert!(unrestricted > 0, "ويحمل سلاسل — وإلا فلا شيء ليُقيَّد");

    let restricted = ReentrancyClassic.chain_count_within_pairs(&t);
    assert!(
        restricted < unrestricted,
        "التقييد يجب أن يحصر النطاق فعلًا: {restricted} من {unrestricted}"
    );
}

/// **ويبقى سلبيًا.** `Same` + سلاسل لا يكفيان لإشارة: `R6` غير مُقيَّم،
/// و`E4`/`E5` يحتاجان `F_inner` غير المبنيّ. فخروج مرشَّح هنا **إخفاق**.
#[test]
fn the_richer_fixture_is_still_not_a_candidate() {
    let outcome = ReentrancyClassic.run(&timeline_from_memory_layer(SAME_PAIR_WITH_CHAINS));
    assert!(
        !matches!(outcome, Outcome::PatternCandidate(_)),
        "وُجد {outcome:?}"
    );
}

// ═════════════════════════ سلسلة **تنجو** من التقييد

/// ودليل ثالث يسدّ ما عجز عنه الاثنان: سلسلة **تعبر** التقييد إلى `R3`..`R5`.
///
/// # لماذا لم يكفِ `9102`
///
/// فيه زوج `Same` وخمس سلاسل، وينتهي التقييد بـ**صفر**. فهو يثبت أن الحاجز
/// **يمنع**، ولا يثبت أنه **يمرِّر**. والفرق هو الفرق بين حارسٍ يعمل وحارسٍ
/// معطَّل يرفض كل شيء: كلاهما يعطي صفرًا، ولا اختبار يفرّق بينهما.
///
/// # وما يثبته هذا
///
/// `7 -> 1`. فالتقييد **حصر** (7 ≠ 1) و**أبقى** (1 ≠ 0) معًا. ولا يمرّ هذا
/// الاختبار على حاجزٍ يرفض كل شيء، ولا على حاجزٍ لا يفعل شيئًا.
///
/// # وحدّ الادعاء
///
/// أن السلسلة **دخلت** التقييم اللاحق — لا أن حكمها صحيح، ولا أنها ثغرة.
const SURVIVING_CHAIN: &str = "9103-same-pair-surviving-chain";

/// أعداد مقيسة من Rust على `S7` — لا من الفرز الخارجي.
///
/// والفرق ليس شكليًا: الفرز الذي عثر على هذا الدليل قال `بعد = 28`، وهو
/// يَعُدّ السلسلة مرةً لكل زوج إطارين يطابقها، بينما `chains_in_scope`
/// **يرشِّح** فيبقى العدد ≤ 7. فالرقم المعتمد ما قاسه المنفِّذ.
const CHAINS_BEFORE: usize = 7;
const CHAINS_AFTER: usize = 1;

/// **التقييد يحصر ويُبقي — الاتجاهان معًا.**
#[test]
fn the_restriction_narrows_the_search_without_emptying_it() {
    let t = timeline_from_memory_layer(SURVIVING_CHAIN);
    let scan = scan_reentry(&index_frames(&t));

    assert_eq!(scan.pairs.len(), 1, "زوج Same واحد");
    assert_eq!(scan.undecidable, 0, "الذاكرة مفعّلة فلا مُحدِّد غائب");

    let before = ReentrancyClassic.chain_count_unrestricted(&t);
    let after = ReentrancyClassic.chain_count_within_pairs(&t);

    assert_eq!(before, CHAINS_BEFORE);
    assert_eq!(
        after, CHAINS_AFTER,
        "سلسلة واحدة تقع على عنوان الزوج وبين دخول إطاريه"
    );
    assert!(after < before, "التقييد يحصر فعلًا");
    assert!(after > 0, "**ولا يُفرغ** — وهذا ما لم يثبته 9102");
}

/// **والسلسلة الناجية تُقيَّم حتى النهاية** — لا تُعَدّ ثم تُهمَل.
///
/// `run` يمرّرها على [`negate`] فتصمد، ثم على `R6` فيسقط بواقعة مقيسة:
/// `F_inner` دخل ولم يقرأ هدف السلسلة إطلاقًا.
///
/// # وهذا الحكم **تغيّر عمدًا**
///
/// كان `INCONCLUSIVE` بسلسلة ناجية واحدة — أي
/// «الدليل لا يكفي». وصار نفيًا مسنودًا، لأن الدليل **صار يكفي**: مدى
/// `F_inner` محدود، وأحداثه مقروءة، والقيمة السابقة معروفة.
///
/// وهو **الحكم الوحيد** الذي تغيّر بدخول `R6`. وسائر الأدلة لا زوج فيها،
/// فـ`R6` لا يُقيَّم عليها ولا يمسّ أحكامها.
#[test]
fn the_surviving_chain_reaches_the_downstream_rules() {
    match ReentrancyClassic.run(&timeline_from_memory_layer(SURVIVING_CHAIN)) {
        Outcome::NoFinding {
            reason: NoFindingReason::NoStaleReadInInner { inner, detail },
        } => {
            assert_eq!(inner, INNER_FRAME);
            assert_eq!(detail, MissingStaleRead::NoReadOfTarget);
        }
        other => panic!("متوقَّع نفيًا مسنودًا من `R6`، وُجد {other:?}"),
    }
}

// ═════════════════════════ `R3` — النداء الخارجي، **مضمونًا لا عددًا**

/// وقائع السلسلة الناجية في `9103` — مقيسة من المنفِّذ عبر
/// [`ReentrancyClassic::chains_in_scope_facts`].
///
/// | الموضع | الحدث | |
/// |---|---|---|
/// | `3` | `SLOAD` | `0x2aae…eda10` · slot `8` |
/// | `6` | `CALL` | **منه** إلى WETH · `a9059cbb` |
/// | `196` | `SSTORE` | نفس `(العنوان, الـslot)` |
///
/// وهو نمط `UniswapV2Pair::swap` حرفيًا: قراءة الاحتياطيات (slot `8` يحزم
/// `reserve0`/`reserve1`/`blockTimestampLast`)، ثم تحويل الرمز خارجًا، ثم
/// `_update`. فالبنية **حقيقية وشائعة ومشروعة** — وحمايتها مُعامِل `lock`
/// الذي لا يرصده [`guard_detected`] اليوم.
///
/// ولذلك يبقى الحكم `INCONCLUSIVE`: `R6` محجوب. ولو خرج `PATTERN_CANDIDATE`
/// من هذا الدليل لكان **إيجابًا كاذبًا على عقد Uniswap**.
const R3_READ: usize = 3;
const R3_CALL: usize = 6;
const R3_WRITE: usize = 196;

/// نداءات النافذة `(read, write)`: أربعة من صاحب التخزين، وعشرون من غيره.
const CALLS_BY_OWNER: usize = 4;
const CALLS_BY_OTHERS: usize = 20;

fn surviving_chain() -> (AccessTimeline, evmx_detectors::reentrancy::ChainFacts) {
    let t = timeline_from_memory_layer(SURVIVING_CHAIN);
    let facts = ReentrancyClassic.chains_in_scope_facts(&t);
    assert_eq!(facts.len(), CHAINS_AFTER, "سلسلة ناجية واحدة");
    let c = facts[0];
    (t, c)
}

/// **`R3` نداءٌ خارجي صادر من صاحب التخزين، واقعٌ بين القراءة والكتابة.**
///
/// العدّ لا يمسّ أيًّا من الشرطين: «سلسلة واحدة نجت» يصدق ولو كان النداء
/// صادرًا عن طرف ثالث، أو واقعًا خارج النافذة. فيُفحص الحدث نفسه.
#[test]
fn r3_is_an_external_call_issued_by_the_storage_owner_between_read_and_write() {
    let (t, c) = surviving_chain();

    assert_eq!(
        (c.read, c.call, c.write),
        (R3_READ, R3_CALL, R3_WRITE),
        "مواضع السلسلة كما قاسها المنفِّذ"
    );
    assert!(c.read < c.call && c.call < c.write, "`R3` **بين** الطرفين");

    // مرساة السلسلة: الطرفان على نفس `(العنوان, الـslot)`.
    match &t.events[c.read].kind {
        AccessKind::SLoad { addr, slot, .. } => {
            assert_eq!((*addr, *slot), (c.addr, c.slot), "طرف القراءة")
        }
        other => panic!("الموضع {} ليس قراءة: {other:?}", c.read),
    }
    match &t.events[c.write].kind {
        AccessKind::SStore { addr, slot, .. } => {
            assert_eq!((*addr, *slot), (c.addr, c.slot), "طرف الكتابة")
        }
        other => panic!("الموضع {} ليست كتابة: {other:?}", c.write),
    }

    // و`R3` نفسه.
    match &t.events[c.call].kind {
        AccessKind::CallEnter { from, to, kind, .. } => {
            assert_eq!(*from, c.addr, "**صادر من صاحب التخزين** — جوهر `R3`");
            assert_ne!(*to, c.addr, "و**خارجي** — إلى غيره");
            assert_eq!(*kind, CallKind::Call, "نداء ينقل التنفيذ ويسمح بالكتابة");
        }
        other => panic!("الموضع {} ليس نداءً: {other:?}", c.call),
    }
}

/// **والضبط الذي يمنع الاختبار أعلاه من المرور بمصادفة.**
///
/// لو كانت كل نداءات النافذة صادرة عن صاحب التخزين، لصدق `from == addr`
/// مهما فعل الشرط — ولَما أثبت شيئًا.
///
/// والمقيس: **أربعة** من صاحب التخزين مقابل **عشرين** من غيره. فاشتراط
/// المصدر اختيارٌ فعلي بين أربعة وعشرين، لا وصفٌ للجميع.
///
/// ويُثبَّت كذلك أن المختار **أول** ما صدر عنه بعد القراءة — وهو ما تعنيه
/// `position` في [`collect_chains`].
#[test]
fn the_window_holds_foreign_calls_that_r3_declines_to_count() {
    let (t, c) = surviving_chain();

    let calls: Vec<(usize, bool)> = (c.read + 1..c.write)
        .filter_map(|i| match &t.events[i].kind {
            AccessKind::CallEnter { from, .. } => Some((i, *from == c.addr)),
            _ => None,
        })
        .collect();

    let owner: Vec<usize> = calls.iter().filter(|(_, o)| *o).map(|(i, _)| *i).collect();
    let others = calls.len() - owner.len();

    assert_eq!(owner.len(), CALLS_BY_OWNER, "نداءات صاحب التخزين");
    assert_eq!(others, CALLS_BY_OTHERS, "ونداءات غيره — يرفضها `R3`");
    assert_eq!(
        owner.first().copied(),
        Some(c.call),
        "المختار أول نداء صدر عن صاحب التخزين بعد القراءة"
    );
}

// ═════════════════════════ `R4` — القراءة التي تُبنى عليها الكتابة

/// أول كتابة يختارها شرط `R4` المركّب — **ولو حُذف أحد شقّيه**.
///
/// | الشرط | الكتابة المختارة |
/// |---|---|
/// | العنوان **و** الـslot (القائم) | `196` |
/// | العنوان وحده | `192` |
/// | الـslot وحده | `88` |
/// | لا هذا ولا ذاك | `9` |
///
/// أربع قيم متمايزة. فكلا شقّي الربط **حامل**، وإسقاط أيٍّ منهما يختار حدثًا
/// آخر فعلًا — لا يوسّع مجموعةً نظريًا فحسب.
const WRITE_BOTH: usize = 196;
const WRITE_ADDR_ONLY: usize = 192;
const WRITE_SLOT_ONLY: usize = 88;
const WRITE_NEITHER: usize = 9;

/// قراءات على **العنوان نفسه بـslot آخر** تسبق النداء: `#1`·`#4`·`#5`.
const READS_SAME_ADDR_OTHER_SLOT_BEFORE_CALL: usize = 3;

/// و`SLOAD` على هذا العنوان: عشرة، منها أربعة على الـslot المعني.
const SLOADS_ON_ADDR: usize = 10;
const SLOADS_ON_ADDR_AND_SLOT: usize = 4;

/// **`R4` قراءةٌ لِما ستكتبه السلسلة — لا مجرد قراءة سابقة.**
///
/// `03 §6` يربط الطرفين بـ`(العنوان, الـslot)` معًا، ويضع القراءة **قبل**
/// النداء. والعدّ لا يمسّ شيئًا من ذلك.
///
/// وأدقّ ما يثبته هذا: **سابق الكتابة عين ما قُرئ**. أي أن الكتابة عند `#196`
/// تُبنى على قيمةٍ قُرئت عند `#3` — **قبل** النداء الخارجي عند `#6`. وهذه هي
/// بعينها الخاصية التي تجعل النمط خطِرًا حين لا يوجد حارس: القرار مُتَّخذ على
/// حالة سابقة للنداء.
#[test]
fn r4_reads_the_very_value_the_write_is_based_on() {
    let (t, c) = surviving_chain();

    assert!(c.read < c.call, "`R4` تسبق `R3`");

    let AccessKind::SLoad { addr, slot, value } = &t.events[c.read].kind else {
        panic!("الموضع {} ليس قراءة: {:?}", c.read, t.events[c.read].kind)
    };
    assert_eq!((*addr, *slot), (c.addr, c.slot), "القراءة على هدف السلسلة");

    let AccessKind::SStore {
        addr: waddr,
        slot: wslot,
        old,
        ..
    } = &t.events[c.write].kind
    else {
        panic!(
            "الموضع {} ليست كتابة: {:?}",
            c.write, t.events[c.write].kind
        )
    };
    assert_eq!(
        (*waddr, *wslot),
        (c.addr, c.slot),
        "الكتابة على **نفس** ما قُرئ — هذا هو الربط"
    );

    assert_eq!(
        Some(*value),
        *old,
        "سابق الكتابة عين ما قُرئ: لا كتابة تخلّلت الـslot بين الطرفين، \
         فالكتابة مبنية على حالة ما قبل النداء"
    );
}

/// **والضبط: كلا شقّي الربط يختار حدثًا مختلفًا.**
///
/// اختبارٌ يقول «الكتابة على نفس العنوان والـslot» يمرّ بلا معنى لو لم توجد
/// في الدليل كتاباتٌ **تكسر** أحد الشرطين. وهنا توجد: إسقاط شرط الـslot
/// يقدّم الكتابة إلى `#192`، وإسقاط شرط العنوان إلى `#88`.
///
/// والحساب هنا **يُقاس على مخرَج المنفِّذ نفسه** أولًا — `first(both) == c.write`
/// — ثم يُستعمل لإظهار الفرق. فليس بديلًا عن الشفرة بل مقارنٌ بها.
#[test]
fn each_half_of_the_r4_binding_selects_a_different_write() {
    let (t, c) = surviving_chain();

    let first_after = |keep_addr: bool, keep_slot: bool| {
        t.events
            .iter()
            .enumerate()
            .skip(c.read + 1)
            .find_map(|(i, e)| match &e.kind {
                AccessKind::SStore { addr, slot, .. }
                    if (!keep_addr || *addr == c.addr) && (!keep_slot || *slot == c.slot) =>
                {
                    Some(i)
                }
                _ => None,
            })
    };

    // أولًا: المقياس يوافق ما بناه المنفِّذ.
    assert_eq!(
        first_after(true, true),
        Some(c.write),
        "الشرط المركّب يعطي كتابة السلسلة نفسها"
    );
    assert_eq!(first_after(true, true), Some(WRITE_BOTH));

    // ثم: إسقاط أيٍّ من الشقّين يختار غيرها.
    assert_eq!(
        first_after(true, false),
        Some(WRITE_ADDR_ONLY),
        "بلا شرط الـslot تُختار كتابة أبكر على العنوان نفسه"
    );
    assert_eq!(
        first_after(false, true),
        Some(WRITE_SLOT_ONLY),
        "وبلا شرط العنوان تُختار كتابة على عقد آخر"
    );
    assert_eq!(first_after(false, false), Some(WRITE_NEITHER), "وبلا الاثنين");

    assert!(
        [WRITE_ADDR_ONLY, WRITE_SLOT_ONLY, WRITE_NEITHER]
            .iter()
            .all(|w| *w != WRITE_BOTH),
        "الأربعة متمايزة — وإلا لما أثبت الاختبار شيئًا"
    );
}

/// **و«قراءة قبل النداء على هذا العنوان» لا تكفي.**
///
/// ثلاث قراءات على العنوان نفسه بـslots أخرى تسبق النداء (`#1`·`#4`·`#5`).
/// فلو اكتفى `R4` بالعنوان لبدأت منها سلاسل لا صلة لها بما كُتب.
#[test]
fn reads_on_the_same_address_but_other_slots_precede_the_call() {
    let (t, c) = surviving_chain();

    let mut same_addr = 0usize;
    let mut same_addr_and_slot = 0usize;
    let mut other_slot_before_call = 0usize;

    for (i, e) in t.events.iter().enumerate() {
        let AccessKind::SLoad { addr, slot, .. } = &e.kind else {
            continue;
        };
        if *addr != c.addr {
            continue;
        }
        same_addr += 1;
        if *slot == c.slot {
            same_addr_and_slot += 1;
        } else if i < c.call {
            other_slot_before_call += 1;
        }
    }

    assert_eq!(same_addr, SLOADS_ON_ADDR);
    assert_eq!(same_addr_and_slot, SLOADS_ON_ADDR_AND_SLOT);
    assert_eq!(
        other_slot_before_call, READS_SAME_ADDR_OTHER_SLOT_BEFORE_CALL,
        "قراءات تسبق النداء على العنوان نفسه بـslot آخر — يرفضها `R4`"
    );
}

// ═════════════════════════ `R5` — الكتابة بعد عودة النداء

/// خروج الإطار الذي دخله `R3` — **قبل الكتابة بكثير**.
const CALL_FRAME_EXIT: usize = 12;

/// وبين النداء والكتابة تنفيذٌ كامل: 190 حدثًا من 211.
const EVENTS_BETWEEN_CALL_AND_WRITE: usize = 190;
const FRAMES_ENTERED_BETWEEN: usize = 23;
const FRAMES_EXITED_BETWEEN: usize = 24;

/// و36 كتابةً تقع بينهما — كلها يرفضها `R5` لاختلاف `(العنوان, الـslot)`.
const WRITES_DECLINED_BETWEEN: usize = 36;

/// **الكتابة الوحيدة على هدف السلسلة في التتبّع كله.**
///
/// ولذلك فطفرة `position` ← `rposition` **لا تغيّر وقائع هذه السلسلة**: أول
/// كتابة على الهدف وآخرها واحدة.
///
/// ومع ذلك **تُسقط أحد عشر اختبارًا** — لا عبر هذه السلسلة بل باختلاق سلسلة
/// ثانية من قراءةٍ أخرى. والتفصيل في
/// [`the_first_write_rule_rejects_the_guard_slot`].
const TARGET_SLOT_WRITES: [usize; 1] = [196];

/// وأول **قراءة** على الهدف بعد قراءة السلسلة — لو قَبِل `R5` قراءةً لاختارها.
const FIRST_TARGET_READ_AFTER: usize = 124;

/// **`R5` كتابةٌ مغيِّرة للحالة، بعد أن عاد النداء الخارجي.**
///
/// و«بعد» هنا ليست «بعد بدء النداء» بل **بعد اكتماله**: الإطار الذي دخله
/// `R3` عند `#6` خرج عند `#12`، والكتابة عند `#196`. فبينهما تنفيذٌ كامل لا
/// خطوة.
///
/// وأنه عاد `Returned` لا `Reverted` هو سبب عدم سقوط نفي
/// `ExternalCallReverted` — فالنفي غائب لأن الدليل لا يحمله، لا لأن الفحص
/// معطَّل.
#[test]
fn r5_is_a_state_changing_write_after_the_external_call_returned() {
    let (t, c) = surviving_chain();

    assert!(c.call < c.write, "`R5` **بعد** `R3` — هذا تعريفها");

    let AccessKind::SStore {
        addr,
        slot,
        old,
        new,
    } = &t.events[c.write].kind
    else {
        panic!(
            "الموضع {} ليست كتابة: {:?}",
            c.write, t.events[c.write].kind
        )
    };
    assert_eq!((*addr, *slot), (c.addr, c.slot), "على هدف السلسلة");
    assert_ne!(
        Some(*new),
        *old,
        "الكتابة **تغيّر** الحالة — وإلا فلا انتقال حالة أصلًا"
    );

    // والنداء عاد قبلها.
    let frame = t.events[c.call].frame;
    let exit = t
        .events
        .iter()
        .enumerate()
        .skip(c.call + 1)
        .find(|(_, e)| e.frame == frame && matches!(e.kind, AccessKind::CallExit { .. }));

    let Some((exit_at, exit_event)) = exit else {
        panic!("إطار النداء بلا خروج مسجَّل — لا يمكن القول إن الكتابة بعده")
    };
    assert_eq!(exit_at, CALL_FRAME_EXIT);
    assert!(
        exit_at < c.write,
        "الكتابة بعد **عودة** النداء لا بعد بدئه: خروج #{exit_at} < كتابة #{}",
        c.write
    );
    assert!(
        matches!(
            exit_event.kind,
            AccessKind::CallExit {
                outcome: ExitOutcome::Returned
            }
        ),
        "عاد ولم يرتدّ — ولهذا لا يسقط نفي ExternalCallReverted"
    );
}

/// **والضبط: الفجوة حقيقية، والرفض حقيقي.**
///
/// لو كانت الكتابة تلي النداء مباشرةً لما أثبت الترتيب شيئًا. والمقيس أن
/// بينهما **190 حدثًا من 211** — 23 دخول إطار و24 خروجًا و36 كتابةً
/// **يرفضها** `R5` كلها لاختلاف الهدف.
///
/// ويُثبَّت كذلك أن لا كتابة على الهدف تسبق النداء: لو وقعت واحدة بين
/// `#3` و`#6` لَاختارها [`collect_chains`] كتابةً للسلسلة، ولَما وُجد نداء
/// **قبلها**، فسقطت السلسلة كلها. فغيابها شرطٌ حامل لا تفصيل.
#[test]
fn the_gap_between_r3_and_r5_is_a_whole_sub_execution() {
    let (t, c) = surviving_chain();

    assert_eq!(c.write - c.call, EVENTS_BETWEEN_CALL_AND_WRITE);

    let (mut enters, mut exits, mut writes) = (0usize, 0usize, 0usize);
    for e in &t.events[c.call + 1..c.write] {
        match e.kind {
            AccessKind::CallEnter { .. } => enters += 1,
            AccessKind::CallExit { .. } => exits += 1,
            AccessKind::SStore { .. } => writes += 1,
            AccessKind::SLoad { .. } => {}
        }
    }
    assert_eq!(enters, FRAMES_ENTERED_BETWEEN);
    assert_eq!(exits, FRAMES_EXITED_BETWEEN);
    assert_eq!(
        writes, WRITES_DECLINED_BETWEEN,
        "كتاباتٌ بينهما يرفضها `R5` — فاختياره انتقاء لا التقاط لأول ما يمرّ"
    );

    // الكتابة على الهدف وحيدة، ولا شيء منها قبل النداء.
    let on_target: Vec<usize> = t
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            matches!(&e.kind, AccessKind::SStore { addr, slot, .. }
                     if *addr == c.addr && *slot == c.slot)
        })
        .map(|(i, _)| i)
        .collect();

    assert_eq!(on_target, TARGET_SLOT_WRITES, "كتابة واحدة على الهدف");
    assert_eq!(
        on_target.iter().filter(|i| **i < c.call).count(),
        0,
        "ولا كتابة على الهدف تسبق النداء — وإلا لسقطت السلسلة"
    );
}

/// **و`R5` كتابةٌ لا قراءة.**
///
/// على الهدف نفسه توجد قراءةٌ لاحقة عند `#124`. فلو قَبِل `R5` قراءةً
/// لاختارها — وهي **قبل** `#196`. فاشتراط `SSTORE` اختيارٌ فعلي بين حدثين
/// موجودين، لا وصفٌ لواقعٍ وحيد.
#[test]
fn r5_declines_a_later_read_of_the_same_target() {
    let (t, c) = surviving_chain();

    let first_read_after = t
        .events
        .iter()
        .enumerate()
        .skip(c.read + 1)
        .find_map(|(i, e)| {
            matches!(&e.kind, AccessKind::SLoad { addr, slot, .. }
                     if *addr == c.addr && *slot == c.slot)
            .then_some(i)
        });

    assert_eq!(first_read_after, Some(FIRST_TARGET_READ_AFTER));
    assert!(
        FIRST_TARGET_READ_AFTER < c.write,
        "القراءة أسبق من الكتابة، فالاشتراط يفرّق بينهما فعلًا"
    );
}

/// موضع الـslot الحارس: يُقرأ ثم يُكتب في مستهلّ التنفيذ، ويُكتب ثانيةً في
/// ختامه.
const GUARD_READ: usize = 1;
const GUARD_FIRST_WRITE: usize = 2;
const GUARD_LAST_WRITE: usize = 197;

/// **«أول كتابة» شرطٌ حامل: بدونه يصير الحارسُ نفسُه سلسلةً.**
///
/// على العنوان نفسه slot آخر (`0x0c`) سلوكه في الدليل:
///
/// ```text
/// #1   SLOAD  0x0c        ← قراءة
/// #2   SSTORE 0x0c        ← كتابة، **قبل أي نداء**
/// #6   CALL   من العنوان
/// …
/// #197 SSTORE 0x0c        ← كتابة ثانية، بعد كل شيء
/// ```
///
/// وهذا **شكل** مُعامِل `lock`: يُرفع العلم عند الدخول ويُنزَل عند الخروج.
///
/// فبأخذ **أول** كتابة يجد [`collect_chains`] الكتابة عند `#2`، ولا نداء بين
/// `#1` و`#2`، فتسقط السلسلة. وبأخذ **آخر** كتابة يجدها عند `#197`، والنداء
/// `#6` بينهما، فتُقبَل — أي أن **آلية الحماية ذاتها** تُبلَّغ كنمط.
///
/// وهذا ما تقيسه طفرة `rposition`: السلاسل قبل التقييد `7 ← 16`، والناجية
/// `1 ← 2`، والثانية على هذا الـslot بالضبط.
#[test]
fn the_first_write_rule_rejects_the_guard_slot() {
    let (t, c) = surviving_chain();

    let AccessKind::SLoad {
        addr, slot: guard, ..
    } = &t.events[GUARD_READ].kind
    else {
        panic!("#{GUARD_READ} ليس قراءة: {:?}", t.events[GUARD_READ].kind)
    };
    assert_eq!(*addr, c.addr, "على العنوان نفسه");
    assert_ne!(*guard, c.slot, "وعلى slot غير هدف السلسلة");

    let writes: Vec<usize> = t
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            matches!(&e.kind, AccessKind::SStore { addr, slot, .. }
                     if *addr == c.addr && slot == guard)
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        writes,
        vec![GUARD_FIRST_WRITE, GUARD_LAST_WRITE],
        "كتابتان تحيطان بالتنفيذ"
    );

    let first_call = t
        .events
        .iter()
        .enumerate()
        .find_map(|(i, e)| {
            matches!(&e.kind, AccessKind::CallEnter { from, .. } if *from == c.addr).then_some(i)
        })
        .expect("نداء صادر عن العنوان");
    assert_eq!(first_call, c.call, "وهو نداء السلسلة نفسه");

    assert!(
        GUARD_FIRST_WRITE < first_call,
        "أول كتابة تسبق كل نداء ⇒ لا نداء بينها وبين القراءة ⇒ تُرفض السلسلة"
    );
    assert!(
        GUARD_LAST_WRITE > first_call,
        "وآخر كتابة تليه ⇒ لو أخذ `R5` آخرَ كتابة لَقُبِل الحارس نمطًا"
    );

    assert!(
        ReentrancyClassic
            .chains_in_scope_facts(&t)
            .iter()
            .all(|f| f.slot != *guard),
        "ولا سلسلة على الـslot الحارس فعلًا"
    );
}

// ═════════════════════════ `R6` — القراءة القديمة داخل `F_inner`

/// `F_inner` في `9103` — المعرّف مقيس.
const INNER_FRAME: evmx_trace::timeline::TimelineFrameId =
    evmx_trace::timeline::TimelineFrameId(19);

/// مداه: ثلاثة أحداث، وخروجه **ارتداد**.
const INNER_SPAN: (usize, usize) = (129, 131);

/// **`R6` يسقط في `9103` بواقعة، لا بتعذّر.**
///
/// `F_inner` دخل، وقرأ `slot 0x0c` — علم القفل — ثم ارتدّ. ولم يقرأ هدف
/// السلسلة (`slot 8`) إطلاقًا. فالواقعة التي يطلبها `R6` **لم تقع**.
///
/// وهذا نفيٌ مسنود لا «لا نعرف»: المدى محدود، والأحداث داخله مقروءة كلها،
/// والقيمة السابقة معروفة. فلا شيء ينقص للحسم.
#[test]
fn r6_is_absent_in_9103_because_the_inner_frame_never_read_the_target() {
    let t = timeline_from_memory_layer(SURVIVING_CHAIN);
    let scoped = ReentrancyClassic.stale_reads_in_scope(&t);

    assert_eq!(scoped.len(), CHAINS_AFTER, "سلسلة معتبَرة واحدة");
    let (chain, r6) = &scoped[0];

    assert_eq!(
        *r6,
        Some(StaleReadOutcome::Absent(
            MissingStaleRead::NoReadOfTarget,
            None
        )),
        "لا قراءة على الهدف داخل `F_inner`"
    );

    // والواقعة المقابلة: داخل المدى قراءةٌ واحدة، وليست على الهدف.
    let inner = index_frames(&t)
        .into_iter()
        .find(|f| f.id == INNER_FRAME)
        .expect("الإطار الداخلي مفهرس");
    assert_eq!(
        (inner.enter_at, inner.exit_at),
        (INNER_SPAN.0, Some(INNER_SPAN.1))
    );

    let mut reads_in_span = Vec::new();
    for e in &t.events[inner.enter_at..=inner.exit_at.unwrap()] {
        if let AccessKind::SLoad { addr, slot, .. } = &e.kind {
            reads_in_span.push((*addr, *slot));
        }
    }
    assert_eq!(reads_in_span.len(), 1, "قراءة واحدة داخل `F_inner`");
    assert_eq!(reads_in_span[0].0, chain.addr, "على العنوان نفسه");
    assert_ne!(
        reads_in_span[0].1, chain.slot,
        "وعلى slot آخر — علم القفل، لا هدف السلسلة"
    );

    // وخرج بارتداد: المحاولة رُفضت في وقت التنفيذ.
    assert!(
        matches!(
            t.events[inner.exit_at.unwrap()].kind,
            AccessKind::CallExit {
                outcome: ExitOutcome::Reverted
            }
        ),
        "`F_inner` ارتدّ — والقفل هو ما ردّه"
    );
}

/// **و`R6` لا يُقيَّم حيث لا زوج** — فلا يمسّ حكمًا قائمًا.
///
/// `0002` بلا `selector` فبلا زوج. فكل سلسلة معتبَرة تعود بـ`None`، والحكم
/// يبقى `INCONCLUSIVE` كما كان قبل `R6` — وسببه `NoReentryPair`: لا زوج.
#[test]
fn r6_is_not_evaluated_where_no_pair_exists() {
    let t = timeline("0002-nested-defi");
    let scoped = ReentrancyClassic.stale_reads_in_scope(&t);

    assert!(!scoped.is_empty(), "سلاسل موجودة");
    assert!(
        scoped.iter().all(|(_, r6)| r6.is_none()),
        "لا زوج ⇒ `R6` غير مُقيَّم — لا ساقط"
    );
    assert!(matches!(
        ReentrancyClassic.run(&t),
        Outcome::Inconclusive {
            reason: InconclusiveReason::NoReentryPair { .. }
        }
    ));
}

// ───────────────────────── الفرعان الآخران، بأدلة مُصنَّعة

const X: &str = "0x0000000000000000000000003333333333333333333333333333333333333333";
const Y: &str = "0x0000000000000000000000004444444444444444444444444444444444444444";
const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// خطوة `structLogs` واحدة.
fn step(pc: usize, op: &str, depth: u32, stack: &[&str], extra: &str) -> String {
    let stack = stack
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"pc":{pc},"op":"{op}","gas":100,"gasCost":1,"depth":{depth},"stack":[{stack}]{extra}}}"#
    )
}

/// نداء بـ`argsLength = 0` ⇒ [`SelectorEvidence::NoCalldata`] — وهي **هوية
/// قابلة للمطابقة**، فتكفي لتكوين زوج `Same` بلا ذاكرة.
fn call_step(pc: usize, depth: u32, callee: &str) -> String {
    // المكدس من الأسفل: argsLength, argsOffset, value, to, gas
    step(
        pc,
        "CALL",
        depth,
        &["0x0", "0x0", "0x0", callee, "0xffff"],
        "",
    )
}

fn sload_step(pc: usize, depth: u32) -> String {
    step(
        pc,
        "SLOAD",
        depth,
        &[ZERO],
        &format!(r#","storage":{{"{ZERO}":"{ZERO}"}}"#),
    )
}

fn wrap(steps: Vec<String>) -> String {
    format!(
        r#"{{"structLogs":[{}],"gas":1,"failed":false,"returnValue":"0x"}}"#,
        steps.join(",")
    )
}

/// إعادة دخول **مكتملة**: `F_inner` يقرأ هدف السلسلة بالقيمة القديمة.
///
/// ```text
/// CALL  →X   d1        دخول F_outer
/// SLOAD      d2        R4
/// CALL  →Y   d2        R3
/// CALL  →X   d3        دخول F_inner (نفس الهوية)
/// SLOAD      d4        R6 — القراءة القديمة
/// STOP       d4
/// SSTORE     d2        R5
/// ```
fn synthetic_stale_read() -> String {
    wrap(vec![
        call_step(0, 1, X),
        sload_step(1, 2),
        call_step(2, 2, Y),
        call_step(3, 3, X),
        sload_step(4, 4),
        step(5, "STOP", 4, &[], ""),
        step(6, "SSTORE", 2, &["0x2", ZERO], ""),
        step(7, "STOP", 2, &[], ""),
    ])
}

/// وإعادة دخول **لم تُغلَق**: الأثر ينتهي و`F_inner` مفتوح.
fn synthetic_open_inner() -> String {
    wrap(vec![
        call_step(0, 1, X),
        sload_step(1, 2),
        call_step(2, 2, Y),
        step(3, "STOP", 3, &[], ""),
        step(4, "SSTORE", 2, &["0x2", ZERO], ""),
        call_step(5, 2, X),
        step(6, "PUSH1", 3, &[], ""),
    ])
}

fn run_raw(raw: &str) -> Outcome {
    ReentrancyClassic.run(&timeline_from_struct_logs(raw, root(), STEP_LIMIT).unwrap())
}

/// **الشروط الستة ⇒ إشارة بأدلتها الخمس.**
///
/// أول `PATTERN_CANDIDATE` يُنتَج في هذا المشروع. ويُفحص هنا **كل حقل من
/// `E1`..`E5`** لا وجودُ الإشارة وحده — فإشارةٌ بحقول خاطئة أسوأ من غيابها.
///
/// # وحدّ الادعاء
///
/// الدليل **مُصنَّع**. فهذا يثبت أن المسار
/// `E1→E5 → Finding → PATTERN_CANDIDATE` قابل للتنفيذ حين يتوفر الدليل،
/// **ولا يثبت أن الأداة تكتشف ثغرة حقيقية**. ذاك `B-3`، ولم يُغلَق:
/// `detector_known_positive` لا يزال صفرًا.
#[test]
fn the_six_conditions_yield_a_candidate_with_all_five_evidence_items() {
    let Outcome::PatternCandidate(f) = run_raw(&synthetic_stale_read()) else {
        panic!("متوقَّع إشارة، وُجد {:?}", run_raw(&synthetic_stale_read()))
    };

    assert_eq!(f.detector, "reentrancy.classic");

    let target: Address = "0x3333333333333333333333333333333333333333"
        .parse()
        .unwrap();
    let callee: Address = "0x4444444444444444444444444444444444444444"
        .parse()
        .unwrap();

    // `E1` — النداء الخارجي، ومعامل قيمته مقروء لا مفترض.
    assert_eq!(f.e1.from, target);
    assert_eq!(f.e1.to, callee);
    assert_eq!(
        f.e1.value,
        Some(evmx_core::U256::ZERO),
        "`CALL` بمعامل صفري"
    );

    // `E2` و`E3` على هدفٍ واحد.
    assert_eq!((f.e2.addr, f.e3.addr), (target, target));
    assert_eq!(f.e2.slot, f.e3.slot);
    assert_eq!(f.e3.old, Some(f.e2.value), "الكتابة مبنية على ما قُرئ");
    assert_ne!(f.e3.new, f.e2.value, "والحالة تغيّرت");

    // والترتيب `R4 → R3 → R5` محفوظ في الأدلة نفسها.
    assert!(f.e2.seq < f.e1.seq, "القراءة قبل النداء");
    assert!(f.e1.seq < f.e3.seq, "والنداء قبل الكتابة");

    // `E4` — السلالة من `F_outer` إلى `F_inner`، طرفاها هما هما.
    assert_eq!(f.e4.lineage.first(), Some(&f.e4.outer));
    assert_eq!(f.e4.lineage.last(), Some(&f.e4.inner));
    assert!(f.e4.lineage.len() >= 2, "بينهما إطارٌ على الأقل");
    assert_ne!(f.e4.outer, f.e4.inner);

    // `E5` — القراءة القديمة **داخل** `F_inner`، على هدف السلسلة نفسه.
    assert_eq!(f.e5.frame, f.e4.inner);
    assert_eq!((f.e5.addr, f.e5.slot), (f.e2.addr, f.e2.slot));
    assert_eq!(f.e5.stale_value, f.e2.value, "رأى ما قُرئ قبل النداء");
    assert!(
        f.e1.seq < f.e5.seq && f.e5.seq < f.e3.seq,
        "بين النداء والكتابة"
    );
}

/// **والفرع مبلوغ فعلًا**: `R6` يعطي `Found` على هذا الدليل.
///
/// بلا هذا قد يمرّ الاختبار أعلاه لسببٍ آخر تمامًا.
#[test]
fn the_synthetic_reentry_actually_satisfies_r6() {
    let t = timeline_from_struct_logs(&synthetic_stale_read(), root(), STEP_LIMIT).unwrap();
    let scoped = ReentrancyClassic.stale_reads_in_scope(&t);

    assert_eq!(scoped.len(), 1, "سلسلة واحدة داخل الزوج");
    assert!(
        matches!(scoped[0].1, Some(StaleReadOutcome::Found { .. })),
        "متوقَّع `Found`، وُجد {:?}",
        scoped[0].1
    );
}

/// **ومدًى مفتوح ⇒ تعذُّر، لا نفي.**
///
/// `F_inner` دخل ولم يُغلَق. ولو عومل مداه ممتدًّا إلى آخر الأثر لصار الحكم
/// نفيًا مسنودًا — نفيًا مبنيًّا على جهلٍ بحدود الإطار.
#[test]
fn an_open_inner_span_is_undetermined_not_a_negative() {
    match run_raw(&synthetic_open_inner()) {
        Outcome::Inconclusive {
            reason: InconclusiveReason::StaleReadUndetermined { detail, .. },
        } => assert_eq!(detail, UnknownStaleRead::InnerSpanOpen),
        other => panic!("متوقَّع تعذُّرًا، وُجد {other:?}"),
    }
}

/// نداء تفويض بـ`argsLength = 0`: هويته `NoCalldata`، ومعامل قيمته **غائب**.
///
/// المكدس من الأسفل: `argsLength, argsOffset, to, gas` — ولا `value` بينها.
fn delegate_step(pc: usize, depth: u32, callee: &str) -> String {
    step(
        pc,
        "DELEGATECALL",
        depth,
        &["0x0", "0x0", callee, "0xffff"],
        "",
    )
}

/// إعادة دخول مكتملة، و**نداؤها الخارجي تفويضٌ** — فلا معامل قيمة له.
///
/// ولا يمكن بلوغ هذه الحال بـ`CALL`: معاملها حاضر دائمًا. فبلا هذا الدليل
/// تكون طفرة «`None` ← `Some(0)`» غير قابلة للاصطياد.
fn synthetic_stale_read_via_delegate() -> String {
    wrap(vec![
        call_step(0, 1, X),
        sload_step(1, 2),
        delegate_step(2, 2, Y),
        call_step(3, 3, X),
        sload_step(4, 4),
        step(5, "STOP", 4, &[], ""),
        step(6, "SSTORE", 2, &["0x2", ZERO], ""),
        step(7, "STOP", 2, &[], ""),
    ])
}

/// **`E1.value` = `None` حين يكون النداء تفويضًا — ولا يُقلَب إلى صفر.**
///
/// و«صفر» هنا ادعاءٌ عن العالم: أن النداء حمل صفرًا. والحقيقة أن العملية
/// **لا معامل قيمة لها** أصلًا. والخلط بينهما هو عين ما رفضه `a106e19` في
/// طبقة الأثر — ويجب ألّا يعود في طبقة الدليل.
#[test]
fn a_delegate_call_carries_no_value_operand_into_the_evidence() {
    let Outcome::PatternCandidate(f) = run_raw(&synthetic_stale_read_via_delegate()) else {
        panic!("متوقَّع إشارة")
    };

    assert_eq!(f.e1.value, None, "تفويضٌ بلا معامل قيمة — لا صفر");
    assert_ne!(
        f.e1.value,
        Some(evmx_core::U256::ZERO),
        "«لم يُمرَّر شيء» ≠ «مُرِّر صفر»"
    );

    // والضبط: الشكل نفسه بـ`CALL` يعطي `Some(0)` — فالفرق من العملية لا الشفرة.
    let Outcome::PatternCandidate(via_call) = run_raw(&synthetic_stale_read()) else {
        panic!("متوقَّع إشارة")
    };
    assert_eq!(via_call.e1.value, Some(evmx_core::U256::ZERO));
}

/// **الأدلة الثمانية السلبية تبقى سلبية** — و`9105` وحده يخرج عنها.
///
/// قبل `B-4` كان هذا الحدّ يسري بحكم البناء: لا `Finding` يُبنى أصلًا. والآن
/// يُبنى، فصار **دعوى قابلة للسقوط**.
///
/// وسقوطُ أيٍّ من هذه الثمانية يعني أحد أمرين: إمّا إيجابٌ جديد يُراجَع قبل
/// أن يُصدَّق، وإمّا شرطٌ انكسر. ولا يُعدَّل هذا الاختبار قبل الفصل بينهما.
#[test]
fn the_eight_negative_fixtures_stay_negative() {
    for name in [
        "0001-simple-transfer",
        "0002-nested-defi",
        "0003-large-trace",
        "0004-nested-revert",
    ] {
        assert!(
            !matches!(run(name), Outcome::PatternCandidate(_)),
            "{name}: إشارة على دليل حقيقي — راجع قبل التصديق"
        );
    }
    for name in [
        SAME_PAIR,
        SAME_PAIR_WITH_CHAINS,
        SURVIVING_CHAIN,
        PROXY_NO_CHAIN,
    ] {
        let outcome = ReentrancyClassic.run(&timeline_from_memory_layer(name));
        assert!(
            !matches!(outcome, Outcome::PatternCandidate(_)),
            "{name}: إشارة على دليل حقيقي — راجع قبل التصديق"
        );
    }
}

// ═════════════════ `B-3` — أول `PATTERN_CANDIDATE` على دليل حقيقي

/// معاملة mainnet على **Uniswap V4 PoolManager**.
///
/// # ما تثبته — بالضبط
///
/// أن الشروط الستة تتحقق على **دليل حقيقي**، وأن `E1`..`E5` تُبنى منه. أي أن
/// مسار الكشف يعمل خارج المُصنَّعات.
///
/// # وما **لا** تثبته
///
/// **ليست ثغرة، ولا يُدّعى أنها ثغرة.** البنية هنا معمارية `V4` المقصودة:
/// `PoolManager.swap` (`0xf3cd914c`) ينادي hook، والـhook يعود فينادي `swap`
/// نفسه. فيقرأ الإطارُ الداخلي `slot0` قبل أن يكتبه الخارجي.
///
/// و`PATTERN_CANDIDATE` في هذا المشروع يعني — بنصّ `06 v0.4` — «إشارة بأدلة
/// كاملة، لا ادعاء أقوى». وهذا بالضبط حدّه هنا.
///
/// # وقيمته المنهجية
///
/// أنه يقيس **معدّل الإشارة على معمارٍ مشروع**: نمطُ ردّ النداء في `V4`
/// يستوفي `R1`..`R6` كاملة. فأيّ قراءة لهذه الإشارة على أنها ثغرة تكون
/// خطأً، والتمييز بينهما يحتاج `R7`+ لم تُعرَّف بعد.
const V4_CANDIDATE: &str = "9105-v4-candidate";

/// وأرقامه مقيسة من المنفِّذ.
const V4_PAIRS: usize = 2;
const V4_CHAINS_BEFORE: usize = 8;
const V4_CHAINS_AFTER: usize = 4;
const V4_R6_FOUND: usize = 3;
const V4_R6_VALUE_DIFFERS: usize = 1;

/// **الشروط الستة تتحقق على دليل حقيقي، وتُبنى `E1`..`E5` منه.**
#[test]
fn a_real_transaction_produces_a_candidate_with_complete_evidence() {
    let t = timeline_from_memory_layer(V4_CANDIDATE);
    let scan = scan_reentry(&index_frames(&t));
    assert_eq!(scan.pairs.len(), V4_PAIRS);
    assert_eq!(scan.undecidable, 0, "الذاكرة مفعّلة");

    assert_eq!(
        ReentrancyClassic.chain_count_unrestricted(&t),
        V4_CHAINS_BEFORE
    );
    assert_eq!(
        ReentrancyClassic.chain_count_within_pairs(&t),
        V4_CHAINS_AFTER
    );

    let Outcome::PatternCandidate(f) = ReentrancyClassic.run(&t) else {
        panic!("متوقَّع إشارة، وُجد {:?}", ReentrancyClassic.run(&t))
    };

    // الأدلة الخمسة متسقة فيما بينها — لا وجودها فحسب.
    assert_eq!(f.e1.from, f.e2.addr, "النداء صادر من صاحب التخزين");
    assert_ne!(f.e1.to, f.e1.from, "وخارجي");
    assert_eq!((f.e2.addr, f.e2.slot), (f.e3.addr, f.e3.slot));
    assert_eq!(f.e3.old, Some(f.e2.value), "الكتابة على ما قُرئ قبل النداء");
    assert_ne!(f.e3.new, f.e2.value, "والحالة تغيّرت");

    assert!(f.e2.seq < f.e1.seq && f.e1.seq < f.e3.seq, "`R4 → R3 → R5`");

    assert_eq!(f.e4.lineage.first(), Some(&f.e4.outer));
    assert_eq!(f.e4.lineage.last(), Some(&f.e4.inner));
    assert_ne!(f.e4.outer, f.e4.inner);

    assert_eq!(f.e5.frame, f.e4.inner, "القراءة القديمة داخل `F_inner`");
    assert_eq!((f.e5.addr, f.e5.slot), (f.e2.addr, f.e2.slot));
    assert_eq!(f.e5.stale_value, f.e2.value, "رأى ما قُرئ قبل النداء");
    assert!(f.e1.seq < f.e5.seq && f.e5.seq < f.e3.seq);
}

/// **ومقارنة القيمة في `R6` تميّز على دليل حقيقي، لا على مُصنَّع فقط.**
///
/// أربع سلاسل داخل الزوجين: **ثلاث** قراءتها القديمة تساوي ما قبل `R5`،
/// و**واحدة** تخالفها. فالشرط يفصل بين حالتين واقعتين في المعاملة نفسها.
///
/// ولولا هذه الواحدة لكان `ValueDiffers` فرعًا لم يبلغه دليل حقيقي قط.
#[test]
fn the_value_comparison_separates_real_chains_within_one_transaction() {
    let t = timeline_from_memory_layer(V4_CANDIDATE);
    let scoped = ReentrancyClassic.stale_reads_in_scope(&t);
    assert_eq!(scoped.len(), V4_CHAINS_AFTER);

    let found = scoped
        .iter()
        .filter(|(_, r6)| matches!(r6, Some(StaleReadOutcome::Found { .. })))
        .count();
    let differs = scoped
        .iter()
        .filter(|(_, r6)| {
            matches!(
                r6,
                Some(StaleReadOutcome::Absent(MissingStaleRead::ValueDiffers, _))
            )
        })
        .count();

    assert_eq!(found, V4_R6_FOUND);
    assert_eq!(differs, V4_R6_VALUE_DIFFERS, "قراءة قديمة بقيمة مختلفة");
    assert_eq!(found + differs, V4_CHAINS_AFTER, "لا حالة ثالثة");
}

/// دليلٌ ثالث: **وكيلٌ (proxy) يجعل الفرزَ بلا مُحدِّد يخطئ.**
///
/// `0x8dd652e5…` وكيل يفوّض كل نداء إلى `0x7ca7b5ea…`. ففرزٌ يطابق على
/// `(العنوان, الشفرة)` وحدهما يجد **أحد عشر** زوجًا، و`R1` بمُحدِّده يجد
/// **واحدًا**. والسلاسل المعتبَرة `4 ← 0`.
///
/// وهو ما رشّحه فرزُ `B-3` ورفضه المنفِّذ — فبقي هنا دليلًا على أن التضييق
/// بالمُحدِّد يعمل على معمار وكيلٍ حقيقي، لا على مُصنَّع.
const PROXY_NO_CHAIN: &str = "9104-proxy-selector-narrows";

#[test]
fn the_selector_narrows_eleven_proxy_pairs_to_one() {
    let t = timeline_from_memory_layer(PROXY_NO_CHAIN);
    let scan = scan_reentry(&index_frames(&t));

    assert_eq!(scan.pairs.len(), 1, "زوج واحد بعد فحص المُحدِّد");
    assert_eq!(scan.undecidable, 0);
    assert_eq!(ReentrancyClassic.chain_count_unrestricted(&t), 5);
    assert_eq!(
        ReentrancyClassic.chain_count_within_pairs(&t),
        0,
        "ولا سلسلة تقع داخل ذلك الزوج"
    );

    assert!(matches!(
        ReentrancyClassic.run(&t),
        Outcome::NoFinding {
            reason: NoFindingReason::NoReadCallWriteStructure
        }
    ));
}

/// نداء بـ`argsLength = 4` **وبلا حقل `memory`** ⇒ المُحدِّد موجود ولا نراه
/// ⇒ [`SelectorEvidence::Unavailable`].
fn call_step_opaque(pc: usize, depth: u32, callee: &str) -> String {
    // المكدس من الأسفل: argsLength=4, argsOffset, value, to, gas
    step(
        pc,
        "CALL",
        depth,
        &["0x4", "0x0", "0x0", callee, "0xffff"],
        "",
    )
}

/// نفس بنية إعادة الدخول، **ومُحدِّداتها غير مقروءة**.
///
/// فيتطابق الإطاران عنوانًا وشفرةً، ويتعذّر حسم الهوية ⇒ `Undecidable`.
fn synthetic_opaque_selector() -> String {
    wrap(vec![
        call_step_opaque(0, 1, X),
        sload_step(1, 2),
        call_step_opaque(2, 2, Y),
        call_step_opaque(3, 3, X),
        sload_step(4, 4),
        step(5, "STOP", 4, &[], ""),
        step(6, "SSTORE", 2, &["0x2", ZERO], ""),
        step(7, "STOP", 2, &[], ""),
    ])
}

/// **و`SelectorUnavailable` مبلوغٌ فعلًا — لا فرعًا ميتًا.**
///
/// بعد تصحيح `B5-D1` صار السببان يُفرَّقان بـ`scan.undecidable`. ولا دليل
/// حقيقي عندنا يجمع **سلاسل** و**تعذُّرَ حسم** معًا: `0002` سلاسلُه بلا زوج
/// مرشَّح، و`0003` أزواجُه المتعذّرة بلا سلاسل.
///
/// فلولا هذا الدليل المُصنَّع لبقي الفرع بلا مورد — وصار الإصلاح حذفًا
/// لأحد الاسمين لا تمييزًا بينهما.
///
/// وهنا: الهوية تتطابق عنوانًا وشفرةً، والمُحدِّد **غير مقروء**، فيتعذّر
/// الحسم — وهذا بالضبط ما يصفه الاسم.
#[test]
fn the_selector_reason_is_reachable_when_the_selector_is_truly_missing() {
    let t = timeline_from_struct_logs(&synthetic_opaque_selector(), root(), STEP_LIMIT).unwrap();

    let scan = scan_reentry(&index_frames(&t));
    assert!(scan.pairs.is_empty(), "لا زوج محسوم");
    assert_eq!(scan.undecidable, 1, "وزوجٌ واحد تعذّر حسمه");

    match ReentrancyClassic.run(&t) {
        Outcome::Inconclusive {
            reason:
                InconclusiveReason::SelectorUnavailable {
                    surviving_chains,
                    undecidable_pairs,
                },
        } => {
            assert_eq!(surviving_chains, 1);
            assert_eq!(undecidable_pairs, 1, "العدد سندُ التسمية");
        }
        other => panic!("متوقَّع `SelectorUnavailable`، وُجد {other:?}"),
    }
}

/// سلسلةٌ يغطّيها **زوجان**: أوّلهما مُغلَق ولا يقرأ الهدف، والثاني مفتوح
/// المدى.
///
/// ```text
/// CALL →X   d1        F_outer
/// SLOAD     d2        R4
/// CALL →Y   d2        R3
/// STOP      d3
/// CALL →X   d2   ┐
/// STOP      d3   ┘    inner₁ — مُغلَق، ولا يقرأ الهدف   ⇒ Absent
/// SSTORE    d2        R5
/// CALL →X   d2   ┐
/// PUSH1     d3   ┘    inner₂ — الأثر ينتهي عليه        ⇒ Undetermined
/// ```
fn synthetic_absent_then_undetermined() -> String {
    wrap(vec![
        call_step(0, 1, X),
        sload_step(1, 2),
        call_step(2, 2, Y),
        step(3, "STOP", 3, &[], ""),
        call_step(4, 2, X),
        step(5, "STOP", 3, &[], ""),
        step(6, "SSTORE", 2, &["0x2", ZERO], ""),
        call_step(7, 2, X),
        step(8, "PUSH1", 3, &[], ""),
    ])
}

/// **والتعذُّر يعلو على الغياب بين الأزواج المغطِّية.**
///
/// `R2` وجودية، فتُفحص الأزواج كلها. ولو رُدَّ أولُ حكمٍ حاسم لَخرج نفيٌ
/// مسنود بينما زوجٌ آخر **لم يُفحص مداه أصلًا**.
///
/// ونفيٌ مع بقاء احتمالٍ غير مفحوص نفيٌ بلا سند — وهو `INV-2` بعينه.
#[test]
fn an_undetermined_pair_outranks_an_absent_one() {
    let t = timeline_from_struct_logs(&synthetic_absent_then_undetermined(), root(), STEP_LIMIT)
        .unwrap();

    let frames = index_frames(&t);
    let scan = scan_reentry(&frames);
    assert_eq!(scan.pairs.len(), 2, "زوجان يغطّيان السلسلة");
    assert!(frames[scan.pairs[0].1].exit_at.is_some(), "الأول مُغلَق المدى");
    assert_eq!(
        frames[scan.pairs[1].1].exit_at, None,
        "والثاني مفتوح — الأثر ينتهي عليه"
    );

    match ReentrancyClassic.run(&t) {
        Outcome::Inconclusive {
            reason: InconclusiveReason::StaleReadUndetermined { detail, .. },
        } => assert_eq!(detail, UnknownStaleRead::InnerSpanOpen),
        other => panic!("متوقَّع تعذُّرًا لا نفيًا، وُجد {other:?}"),
    }
}
