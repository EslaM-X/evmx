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
use evmx_detectors::{Detector, InconclusiveReason, NoFindingReason, Outcome};
use evmx_trace::timeline::{AccessTimeline, timeline_from_struct_logs};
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
#[test]
fn structural_pattern_without_selector_is_inconclusive_not_a_negative() {
    match run("0002-nested-defi") {
        Outcome::Inconclusive {
            reason: InconclusiveReason::SelectorUnavailable { surviving_chains },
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

/// **ولا إشارة على أي دليل عندنا** — وهذا وصف حالة الدليل لا نقص الشفرة.
///
/// `PATTERN_CANDIDATE` يحتاج `E1..E5` كاملة، و`E4`/`E5` يحتاجان `F_inner`،
/// و`F_inner` معلَّق على `R2` المحجوب. الاختبار يثبّت الحدّ حتى لا يُقرأ
/// الأخضر إثباتًا لقدرة كشف.
#[test]
fn no_pattern_candidate_is_producible_on_current_evidence() {
    for name in [
        "0001-simple-transfer",
        "0002-nested-defi",
        "0003-large-trace",
        "0004-nested-revert",
    ] {
        assert!(
            !matches!(run(name), Outcome::PatternCandidate(_)),
            "{name}: إشارة على أدلة لا تسمح بها"
        );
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
            reason: InconclusiveReason::SelectorUnavailable { surviving_chains },
        } => assert_eq!(surviving_chains, 1),
        other => panic!("متوقَّع Inconclusive، وُجد {other:?}"),
    }
}
