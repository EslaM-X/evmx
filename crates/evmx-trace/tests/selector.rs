//! المُحدِّد من الذاكرة — **مُتحقَّق بمصدر مستقل، لا مفترض**.
//!
//! ## ما يثبته هذا الملف بالضبط
//!
//! أن المنتِج يشتقّ `selector` من `memory` **اشتقاقًا صحيحًا** — لا أنه ينتج
//! أربعة بايتات معقولة الشكل.
//!
//! والفرق ليس لفظيًا: قراءةٌ من إزاحة خاطئة تعطي بايتات صالحة الشكل تمامًا،
//! ولا يكشفها إلا مصدر ثانٍ. فالمرجع هنا حقل `input` في `callTracer` المجمَّد
//! (`S4`) — مُلتقَط من الشبكة قبل شهور، ولا علاقة له بالذاكرة ولا بمسارنا.
//!
//! ## ولماذا `S7` طبقة منفصلة
//!
//! `sources/` مقدَّسة وتدخل `content_hash` (`08 §1.0`). و`S6` التُقط بلا
//! `enableMemory` — والعَلَم `disableMemory` الذي أُرسل **لا أثر له** على geth
//! الحديث، فالذاكرة غابت افتراضًا لا استجابةً لطلبنا.
//!
//! فأُعيد الالتقاط بذاكرة مفعّلة في `tests/fixtures/memory-traces/`، والأصل
//! باقٍ كما جُمِّد.
//!
//! ## والضبط هو نصف الاختبار
//!
//! لو أعطى المنتِج `Known` دائمًا لمرّ اختبار المطابقة وحده. ولذلك يُبنى
//! الـtimeline نفسه من `S6` **بلا ذاكرة**، ويجب أن يعطي `Unavailable` في كل
//! نداء — فيثبت أن الفرق **من الدليل** لا من الشفرة.

use evmx_core::Address;
use evmx_trace::timeline::{AccessKind, SelectorEvidence, timeline_from_struct_logs};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

const FIXTURE: &str = "0002-nested-defi";
const STEP_LIMIT: usize = 100_000;

/// عدد النداءات في `0002` — مقيس، ومطابق لعدد إطارات `callTracer`.
const EXPECTED_CALLS: usize = 20;

/// `0003` — مقيس: 30 إطارًا دخل، منها **اثنان** بـ`argsLength = 0`.
const LARGE_FIXTURE: &str = "0003-large-trace";
const LARGE_FRAMES: usize = 30;
const LARGE_NO_CALLDATA: usize = 2;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn gunzip(path: PathBuf) -> String {
    let mut out = String::new();
    flate2::read::GzDecoder::new(
        std::fs::File::open(&path).unwrap_or_else(|e| panic!("تعذّر فتح {}: {e}", path.display())),
    )
    .read_to_string(&mut out)
    .unwrap();
    out
}

/// `S7` — بذاكرة مفعّلة، من الطبقة المنفصلة.
fn with_memory() -> String {
    gunzip(
        root()
            .join("tests/fixtures/memory-traces")
            .join(FIXTURE)
            .join("S7.raw.gz"),
    )
}

/// `S6` — الأصل المجمَّد، بلا ذاكرة.
fn without_memory() -> String {
    gunzip(
        root()
            .join("tests/fixtures/tx")
            .join(FIXTURE)
            .join("sources/S6.raw.gz"),
    )
}

fn tx_to() -> Address {
    let s1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root()
                .join("tests/fixtures/tx")
                .join(FIXTURE)
                .join("sources/S1.raw"),
        )
        .unwrap(),
    )
    .unwrap();
    s1["to"].as_str().unwrap().parse().unwrap()
}

/// `(عنوان الشفرة, المُحدِّد)` بترتيب الأحداث.
///
/// **`code` لا `to`** — والفرق ليس تفصيلًا: في `DELEGATECALL` يبقى `to`
/// صاحبَ التخزين ويحمل `code` عنوانَ الشفرة المنفَّذة (`T-5` · قيد `F-a`
/// الأول). و`callTracer` يسجّل في `to` **عنوان الشفرة**، فالمقارِن الصحيح
/// `code`. وفي `CALL`/`STATICCALL` يتساويان، فالاختيار سليم في الحالتين.
///
/// أمسك هذا الاختبارُ الفرقَ عند أول `DELEGATECALL` (النداء #3).
fn calls(raw: &str) -> Vec<(Address, SelectorEvidence)> {
    timeline_from_struct_logs(raw, tx_to(), STEP_LIMIT)
        .unwrap()
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            AccessKind::CallEnter { code, selector, .. } => Some((*code, *selector)),
            _ => None,
        })
        .collect()
}

/// `(المستدعى, أول أربعة بايتات من `input`)` من شجرة `callTracer`، بالترتيب.
fn call_tracer_frames() -> Vec<(Address, Option<[u8; 4]>)> {
    let tree: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root()
                .join("tests/fixtures/tx")
                .join(FIXTURE)
                .join("sources/S4.raw"),
        )
        .unwrap(),
    )
    .unwrap();

    fn walk(node: &serde_json::Value, out: &mut Vec<(Address, Option<[u8; 4]>)>) {
        let Some(children) = node.get("calls").and_then(|c| c.as_array()) else {
            return;
        };
        for c in children {
            let to: Address = c["to"].as_str().unwrap().parse().unwrap();
            let input = c["input"].as_str().unwrap_or("0x");
            let sel = input.strip_prefix("0x").and_then(|h| {
                if h.len() < 8 {
                    return None;
                }
                let mut b = [0u8; 4];
                for (i, slot) in b.iter_mut().enumerate() {
                    *slot = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
                }
                Some(b)
            });
            out.push((to, sel));
            walk(c, out);
        }
    }

    let mut out = Vec::new();
    walk(&tree, &mut out);
    out
}

// ═══════════════════════════ التحقق التفاضلي

/// **جوهر الملف.** كل مُحدِّد مشتقّ من الذاكرة يطابق `input` في `callTracer`.
///
/// المطابقة على **العنوان والمُحدِّد والترتيب** معًا — فلا تمرّ بمصادفة
/// إحصائية.
#[test]
fn every_selector_from_memory_matches_the_call_tracer_input() {
    let mine = calls(&with_memory());
    let theirs = call_tracer_frames();

    assert_eq!(mine.len(), EXPECTED_CALLS, "عدد النداءات من الذاكرة");
    assert_eq!(
        theirs.len(),
        EXPECTED_CALLS,
        "عدد الإطارات في callTracer — والمساواة هنا خاصية `0002` لا قاعدة"
    );

    for (i, ((to, sel), (their_to, their_sel))) in mine.iter().zip(theirs.iter()).enumerate() {
        assert_eq!(to, their_to, "النداء #{i}: عنوان الشفرة");
        match sel {
            SelectorEvidence::Known(bytes) => assert_eq!(
                Some(*bytes),
                *their_sel,
                "النداء #{i} إلى {to:?}: المُحدِّد يخالف callTracer"
            ),
            SelectorEvidence::NoCalldata => assert_eq!(
                None, *their_sel,
                "النداء #{i}: قلنا بلا بيانات، وcallTracer يحمل مُحدِّدًا"
            ),
            SelectorEvidence::Unavailable => {
                panic!("النداء #{i}: الذاكرة مفعّلة، فلا عذر لـUnavailable")
            }
        }
    }
}

/// وكلها `Known` على هذا الدليل — فالمطابقة أعلاه ليست فراغًا.
///
/// اختبارٌ يقارن عشرين `NoCalldata` بعشرين `None` يمرّ ولا يثبت شيئًا.
#[test]
fn all_twenty_selectors_are_actually_derived() {
    let derived = calls(&with_memory())
        .iter()
        .filter(|(_, s)| matches!(s, SelectorEvidence::Known(_)))
        .count();
    assert_eq!(derived, EXPECTED_CALLS, "كلها مشتقّة فعلًا");
}

// ═══════════════════════════ الضبط: الدليل بلا ذاكرة

/// **نصف الاختبار.** نفس المنتِج على `S6` يعطي `Unavailable` في كل نداء.
///
/// فلو كان المنتِج يخترع مُحدِّدًا، أو يقرؤه من مكان آخر، لظهر هنا.
#[test]
fn the_same_producer_reports_unavailable_without_memory() {
    let calls = calls(&without_memory());
    assert_eq!(calls.len(), EXPECTED_CALLS);
    for (i, (_, sel)) in calls.iter().enumerate() {
        assert_eq!(
            *sel,
            SelectorEvidence::Unavailable,
            "النداء #{i}: بلا ذاكرة لا يُشتقّ مُحدِّد"
        );
    }
}

/// **والذاكرة لا تغيّر النموذج** — تضيف معطًى ولا تعيد ترتيب شيء.
///
/// لو اختلف عدد النداءات أو ترتيب عناوينها بين الالتقاطين، لكان أحدهما يصف
/// تنفيذًا آخر — وسقط كل ما بُني على `S6` قبل اليوم.
#[test]
fn enabling_memory_changes_the_evidence_not_the_model() {
    let a: Vec<Address> = calls(&with_memory()).iter().map(|(t, _)| *t).collect();
    let b: Vec<Address> = calls(&without_memory()).iter().map(|(t, _)| *t).collect();
    assert_eq!(a, b, "تسلسل عناوين الشفرة متطابق في الالتقاطين");
}

// ═══════════════════════════ `NoCalldata` ليست `Unavailable`

/// **أهم اختبار في التمييز الثلاثي.**
///
/// `0003` بلا ذاكرة يعطي الحالتين **في تتبّع واحد**:
///
/// * نداءان بـ`argsLength = 0` ⇒ [`SelectorEvidence::NoCalldata`] — و`0`
///   حقيقة مقروءة من **المكدس**، تصحّ بذاكرة وبدونها.
/// * وثمانية وعشرون بـ`argsLength ≥ 4` ⇒ [`SelectorEvidence::Unavailable`] —
///   المُحدِّد موجود ولا نراه.
///
/// ولو انعكس ترتيب الفحصين في المنتِج لصار النداءان `Unavailable` — أي
/// «لا نعرف» بدل «لا يوجد»، وهو تحويلُ نقصِ دليل إلى حقيقة عن العالم.
///
/// و`argsLength = 0` ليس حالة هامشية: هو **شكل الـfallback** الذي تعود عبره
/// الـreentrancy الكلاسيكية. فمعاملته حاجزًا تُسقط أشهر أنماطها.
#[test]
fn zero_length_calldata_is_no_calldata_not_unavailable() {
    let raw = gunzip(
        root()
            .join("tests/fixtures/tx")
            .join(LARGE_FIXTURE)
            .join("sources/S6.raw.gz"),
    );
    let s1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root()
                .join("tests/fixtures/tx")
                .join(LARGE_FIXTURE)
                .join("sources/S1.raw"),
        )
        .unwrap(),
    )
    .unwrap();
    let to: Address = s1["to"].as_str().unwrap().parse().unwrap();

    let mut no_calldata = 0usize;
    let mut unavailable = 0usize;
    let mut known = 0usize;

    for event in timeline_from_struct_logs(&raw, to, STEP_LIMIT)
        .unwrap()
        .events
    {
        if let AccessKind::CallEnter { selector, .. } = event.kind {
            match selector {
                SelectorEvidence::NoCalldata => no_calldata += 1,
                SelectorEvidence::Unavailable => unavailable += 1,
                SelectorEvidence::Known(_) => known += 1,
            }
        }
    }

    assert_eq!(
        no_calldata, LARGE_NO_CALLDATA,
        "نداءان بلا بيانات — يُعرفان من المكدس وحده"
    );
    assert_eq!(
        unavailable,
        LARGE_FRAMES - LARGE_NO_CALLDATA,
        "والباقي مُحدِّده موجود ولا نراه"
    );
    assert_eq!(known, 0, "لا ذاكرة في S6، فلا مُحدِّد مشتقّ");
}

// ═══════════════════════════ سلامة الدليل الجانبي

/// **`S7` خارج `sources/`، فخارج `content_hash`.**
///
/// وحاجزه الوحيد ضد تبديل صامت هو `raw_sha256` في manifest-ه. واختبارٌ يقرأ
/// الملف بلا فحص هاشه يثق في القرص — وهي الثقة التي بُني المشروع على نزعها.
#[test]
fn the_side_layer_evidence_matches_its_recorded_hash() {
    let dir = root().join("tests/fixtures/memory-traces").join(FIXTURE);
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();

    let payload = with_memory();
    let digest = Sha256::digest(payload.as_bytes());
    let computed = format!("0x{digest:x}");

    assert_eq!(
        computed,
        manifest["raw_sha256"].as_str().unwrap(),
        "S7 على القرص يخالف الهاش المسجَّل"
    );
    assert_eq!(
        payload.len() as u64,
        manifest["payload_bytes"].as_u64().unwrap(),
        "طول الحمولة"
    );
}

// ═══════════════════════ التحقق التفاضلي على دليل الطبقة الجانبية

/// دليل `9103` — الذي يثبت أن سلسلة **تنجو** من تقييد `R1`/`R2`.
///
/// وقيمته كلها معلَّقة على مُحدِّداته: الزوج `Same` لا يقوم إلا بها. فتُتحقَّق
/// هنا بالمصدر المستقل نفسه — `input` في `callTracer` المُلتقَط معه.
const SURVIVING: &str = "9103-same-pair-surviving-chain";

/// إطار في `callTracer` **بلا نظير** في `structLogs` — وحيدٌ ومُفسَّر.
///
/// هدفه حساب بلا شفرة: `eth_getCode` عند بلوك المعاملة يعطي **صفر بايت**.
/// وgeth لا يرفع العمق لنداءٍ لا شفرة له، فلا يظهر في `structLogs`، بينما
/// `callTracer` يسجّله. فالفارق **خاصية أداتين**، لا نقصٌ في الدليل.
///
/// ولذلك يُثبَّت العدد: فارقٌ ثانٍ يعني شيئًا آخر، ويجب أن يُوقِف الاختبار.
const CODELESS_TARGET: &str = "0x396343362be2a4da1ce0c1c210945346fb82aa49";

fn side_dir(fixture: &str) -> PathBuf {
    root().join("tests/fixtures/memory-traces").join(fixture)
}

fn side_calls(fixture: &str) -> Vec<(Address, SelectorEvidence)> {
    let raw = gunzip(side_dir(fixture).join("S7.raw.gz"));
    let s1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(side_dir(fixture).join("S1.raw")).unwrap())
            .unwrap();
    let to: Address = s1["to"].as_str().unwrap().parse().unwrap();

    timeline_from_struct_logs(&raw, to, STEP_LIMIT)
        .unwrap()
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            AccessKind::CallEnter { code, selector, .. } => Some((*code, *selector)),
            _ => None,
        })
        .collect()
}

fn side_tracer_frames(fixture: &str) -> Vec<(Address, Option<[u8; 4]>)> {
    let tree: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(side_dir(fixture).join("S4.raw")).unwrap())
            .unwrap();

    fn walk(node: &serde_json::Value, out: &mut Vec<(Address, Option<[u8; 4]>)>) {
        let Some(children) = node.get("calls").and_then(|c| c.as_array()) else {
            return;
        };
        for c in children {
            let to: Address = c["to"].as_str().unwrap().parse().unwrap();
            let sel = c["input"]
                .as_str()
                .unwrap_or("0x")
                .strip_prefix("0x")
                .and_then(|h| {
                    if h.len() < 8 {
                        return None;
                    }
                    let mut b = [0u8; 4];
                    for (i, s) in b.iter_mut().enumerate() {
                        *s = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
                    }
                    Some(b)
                });
            out.push((to, sel));
            walk(c, out);
        }
    }
    let mut out = Vec::new();
    walk(&tree, &mut out);
    out
}

fn agrees(theirs: &(Address, Option<[u8; 4]>), mine: &(Address, SelectorEvidence)) -> bool {
    theirs.0 == mine.0
        && match mine.1 {
            SelectorEvidence::Known(b) => theirs.1 == Some(b),
            SelectorEvidence::NoCalldata => theirs.1.is_none(),
            SelectorEvidence::Unavailable => false,
        }
}

/// **مُحدِّدات `9103` تطابق `callTracer` الخاص بها، إطارًا إطارًا.**
///
/// والمحاذاة **تقدُّمية لا بالطول**: كل إطار من الذاكرة يجب أن يجد نظيره
/// بالترتيب، وما يُتخطّى يُحصى. فاختلافٌ حقيقي إما يفشل المطابقة وإما يرفع
/// عدد المُتخطَّى — ولا يمرّ بمصادفة.
#[test]
fn the_surviving_chain_fixture_agrees_with_its_own_call_tracer() {
    let mine = side_calls(SURVIVING);
    let theirs = side_tracer_frames(SURVIVING);

    assert!(!mine.is_empty(), "الدليل يحمل نداءات");

    let mut skipped = Vec::new();
    let mut i = 0usize;
    for m in &mine {
        while i < theirs.len() && !agrees(&theirs[i], m) {
            skipped.push(theirs[i]);
            i += 1;
        }
        assert!(
            i < theirs.len(),
            "إطار من الذاكرة بلا نظير في callTracer: {:?} {:?}",
            m.0,
            m.1
        );
        i += 1;
    }
    while i < theirs.len() {
        skipped.push(theirs[i]);
        i += 1;
    }

    assert_eq!(
        skipped.len(),
        1,
        "فارق واحد متوقَّع (نداء إلى حساب بلا شفرة)، وُجد {skipped:?}"
    );
    assert_eq!(skipped[0].0, CODELESS_TARGET.parse::<Address>().unwrap());
    assert_eq!(skipped[0].1, None, "النداء المتخطَّى بلا calldata");
}

/// وكلها مشتقّة فعلًا — فالمطابقة أعلاه ليست فراغًا.
#[test]
fn the_surviving_chain_fixture_has_real_selectors() {
    let calls = side_calls(SURVIVING);
    assert_eq!(
        calls
            .iter()
            .filter(|(_, s)| matches!(s, SelectorEvidence::Unavailable))
            .count(),
        0,
        "الذاكرة مفعّلة فلا عذر لـUnavailable"
    );
    assert!(
        calls
            .iter()
            .filter(|(_, s)| matches!(s, SelectorEvidence::Known(_)))
            .count()
            > 0,
        "ومنها مشتقّ فعلًا"
    );
}

/// **وكل دليل في الطبقة الجانبية يطابق هاشه** — لا `0002` وحده.
///
/// الطبقة خارج `content_hash`، فحاجزها الوحيد `raw_sha256`. ودليلٌ جديد بلا
/// هذا الفحص يدخل المستودع موثوقًا بلا سبب.
#[test]
fn every_side_layer_fixture_matches_its_recorded_hash() {
    let base = root().join("tests/fixtures/memory-traces");
    let mut checked = 0usize;

    for entry in std::fs::read_dir(&base).unwrap() {
        let dir = entry.unwrap().path();
        let manifest_path = dir.join("manifest.json");
        if !manifest_path.exists() {
            continue;
        }
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let payload = gunzip(dir.join(manifest["stored_as"].as_str().unwrap()));

        assert_eq!(
            format!("0x{:x}", Sha256::digest(payload.as_bytes())),
            manifest["raw_sha256"].as_str().unwrap(),
            "{} على القرص يخالف هاشه المسجَّل",
            dir.display()
        );
        assert_eq!(
            payload.len() as u64,
            manifest["payload_bytes"].as_u64().unwrap(),
            "{} طول الحمولة",
            dir.display()
        );
        checked += 1;
    }

    assert!(checked >= 4, "أربعة أدلة على الأقل، فُحص {checked}");
}

/// دليل `B-3` — `Uniswap V4`. وقيمته كلها معلَّقة على مُحدِّداته: الزوج
/// `Same` هو `swap` يعيد دخول `swap`، ولا يقوم ذلك إلا بها.
const V4: &str = "9105-v4-candidate";

/// إطارات `callTracer` بلا نظير في `structLogs`: **خمسة، كلها بلا شفرة**.
///
/// أربعةُ تحويلِ أثير إلى حسابات، وواحدٌ نداءُ **precompile** (`0x…01`).
/// وكلاهما لا يرفع العمق، فلا يظهر في `structLogs` — وهو ما نصّ عليه
/// `03 §5` قبل أن يُقاس هنا.
const V4_SKIPPED: usize = 5;

/// **مُحدِّدات `9105` تطابق `callTracer` الخاص بها، إطارًا إطارًا.**
///
/// أربعة وخمسون نداءً، **صفر خلاف**. وهذا شرطُ الثقة في `B-3`: لو انزلق
/// مُحدِّد واحد لانهار الزوج، ومعه الإشارة كلها.
#[test]
fn the_v4_candidate_selectors_agree_with_its_own_call_tracer() {
    let mine = side_calls(V4);
    let theirs = side_tracer_frames(V4);

    assert!(mine.len() >= 50, "دليل غنيّ فعلًا: {} نداءً", mine.len());

    let mut skipped = Vec::new();
    let mut i = 0usize;
    for m in &mine {
        while i < theirs.len() && !agrees(&theirs[i], m) {
            skipped.push(theirs[i]);
            i += 1;
        }
        assert!(
            i < theirs.len(),
            "إطار من الذاكرة بلا نظير: {:?} {:?}",
            m.0,
            m.1
        );
        i += 1;
    }
    while i < theirs.len() {
        skipped.push(theirs[i]);
        i += 1;
    }

    assert_eq!(
        skipped.len(),
        V4_SKIPPED,
        "خمسة فوارق متوقَّعة (بلا شفرة + precompile)، وُجد {skipped:?}"
    );
}

/// وكلها مشتقّة فعلًا — لا `Unavailable` واحد.
#[test]
fn the_v4_candidate_has_no_unavailable_selector() {
    assert_eq!(
        side_calls(V4)
            .iter()
            .filter(|(_, s)| matches!(s, SelectorEvidence::Unavailable))
            .count(),
        0
    );
}
