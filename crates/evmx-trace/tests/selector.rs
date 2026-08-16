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
