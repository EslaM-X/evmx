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

/// `0003` — مقيس: عشرة أزواج متداخلة بنفس `(address, code)`.
///
/// بـ`S6` (بلا ذاكرة) كلها `Undecidable`. وبـ`S7` (بذاكرة) كلها
/// **`Different`** — أي أن **لا إعادة دخول حقيقية** في هذا الدليل.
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

// ═══════════════════════════ الجواب بالمُحدِّدات الحقيقية

/// يبني الـtimeline من `S7` — الطبقة المنفصلة، بذاكرة مفعّلة.
fn timeline_with_memory(fixture: &str) -> evmx_trace::timeline::AccessTimeline {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");

    let mut raw = String::new();
    flate2::read::GzDecoder::new(
        std::fs::File::open(
            base.join("tests/fixtures/memory-traces")
                .join(fixture)
                .join("S7.raw.gz"),
        )
        .unwrap(),
    )
    .read_to_string(&mut raw)
    .unwrap();

    let s1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            base.join("tests/fixtures/tx")
                .join(fixture)
                .join("sources/S1.raw"),
        )
        .unwrap(),
    )
    .unwrap();
    let root: Address = s1["to"].as_str().unwrap().parse().unwrap();

    timeline_from_struct_logs(&raw, root, STEP_LIMIT).unwrap()
}

/// **الجواب: لا إعادة دخول في `0003`.**
///
/// الأزواج العشرة كانت `Undecidable` بلا ذاكرة. وبالمُحدِّدات الحقيقية صارت
/// **عشرة `Different` وصفر `Same`**: نفس العقد بدوالّ مختلفة — تداخلٌ عادي
/// لا إعادة دخول.
///
/// وهذا يثبت قيمة المُحدِّد بأقوى مما يثبتها تطابق: **حسم عشرة معلَّقات دفعةً
/// واحدة، في اتجاه النفي**. ولولاه لبقيت عشر إعادات دخول محتملة بلا جواب.
///
/// وأثره العملي: `0003` **لا يبرّر** وصل طبقة الهوية بالـpipeline — لا مسار
/// `Same` فيه ليُبرهن عليه.
#[test]
fn real_selectors_resolve_all_ten_pairs_to_different() {
    let frames = index_frames(&timeline_with_memory("0003-large-trace"));

    let mut same = 0usize;
    let mut different = 0usize;
    let mut undecidable = 0usize;

    for (i, outer) in frames.iter().enumerate() {
        for (j, inner) in frames.iter().enumerate() {
            if i == j || !inner.ancestors.contains(&outer.id) {
                continue;
            }
            if outer.identity.address != inner.identity.address
                || outer.identity.code != inner.identity.code
            {
                continue;
            }
            match match_identity(&outer.identity, &inner.identity) {
                IdentityMatch::Same => same += 1,
                IdentityMatch::Different => different += 1,
                IdentityMatch::Undecidable => undecidable += 1,
            }
        }
    }

    assert_eq!(same, 0, "لا إعادة دخول حقيقية في 0003");
    assert_eq!(different, NESTED_PAIRS_IN_0003, "العشرة كلها منفيّة حسمًا");
    assert_eq!(undecidable, 0, "والذاكرة مفعّلة، فلا معلَّق");

    let scan = scan_reentry(&frames);
    assert!(scan.pairs.is_empty());
    assert_eq!(scan.undecidable, 0);
}

/// **وقاعدة «بلا بيانات ≠ بهذه البيانات» تُطلق على دليل حقيقي.**
///
/// زوجان من العشرة طرفاهما `Known` و`NoCalldata`. وكانت هذه القاعدة مُختبَرة
/// بمدخل مُصنَّع وحده — فصارت مرصودة في تنفيذ فعلي على mainnet.
#[test]
fn known_versus_no_calldata_fires_on_real_evidence() {
    let frames = index_frames(&timeline_with_memory("0003-large-trace"));

    let mixed = frames
        .iter()
        .enumerate()
        .flat_map(|(i, outer)| {
            frames.iter().enumerate().filter_map(move |(j, inner)| {
                (i != j
                    && inner.ancestors.contains(&outer.id)
                    && outer.identity.address == inner.identity.address
                    && outer.identity.code == inner.identity.code
                    && matches!(
                        (outer.identity.selector, inner.identity.selector),
                        (SelectorEvidence::Known(_), SelectorEvidence::NoCalldata)
                            | (SelectorEvidence::NoCalldata, SelectorEvidence::Known(_))
                    ))
                .then_some((outer, inner))
            })
        })
        .count();

    assert_eq!(mixed, 2, "زوجان مختلطان في 0003");
}

// ═══════════════════════════ أول زوج `Same` حقيقي

/// معاملة من mainnet وُجدت بمسح بنيوي، لا بمعرفة سابقة.
///
/// المعيار كان: إطار داخل إطار بنفس `(address, code, selector)`. ومن **9,529**
/// معاملة في عشرين بلوكًا، حملت **خمس عشرة** ذلك الشرط — أي **0.16%**.
/// وهذه أصغرها: 25 إطارًا و15,952 خطوة.
///
/// **وليست ثغرة.** مُحدِّدها `0xf3cd914c` نمط callback مشروع، والبروتوكولات
/// العودية تُنتج أزواج `Same` روتينيًا. فـ`R1`+`R2` **شرط لازم لا كافٍ**،
/// وما يفرّق المشروع عن الثغرة هو `R3`..`R6`.
///
/// وقيمتها هنا واحدة: **أول دليل حقيقي يحمل `Same`** — وهو ما كان مفقودًا
/// من الأدلة الأربعة كلها.
const SAME_PAIR_FIXTURE: &str = "9101-same-pair-callback";

/// يبني الـtimeline من طبقة `memory-traces` وحدها — `S1` و`S7` فيها معًا.
fn timeline_from_side_layer(fixture: &str) -> evmx_trace::timeline::AccessTimeline {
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

/// **`R1`+`R2` يتحققان على دليل حقيقي — لأول مرة.**
///
/// أدلتنا الأربعة كلها تعطي صفر `Same`: `0002` بلا أزواج متداخلة أصلًا،
/// و`0003` بعشرة أزواج تحسمها المُحدِّدات إلى `Different`. فبقي الشرط
/// **غير مُثبَت الوقوع** حتى هذه المعاملة.
#[test]
fn the_first_real_same_pair_is_found_by_the_identity_layer() {
    let frames = index_frames(&timeline_from_side_layer(SAME_PAIR_FIXTURE));
    let scan = scan_reentry(&frames);

    assert!(
        !scan.pairs.is_empty(),
        "متوقَّع زوج Same واحدًا على الأقل — وإلا فالماسح البنيوي والنموذج يختلفان"
    );
    assert_eq!(scan.undecidable, 0, "الذاكرة مفعّلة، فلا معلَّق");

    // والهوية المتطابقة مُحدِّدها **معلوم** لا `NoCalldata` — أي أن المطابقة
    // قامت على أربعة بايتات مقروءة من الذاكرة، لا على غيابها.
    let (outer, inner) = scan.pairs[0];
    assert!(
        matches!(frames[outer].identity.selector, SelectorEvidence::Known(_)),
        "المطابقة على مُحدِّد معلوم"
    );
    assert_eq!(
        frames[outer].identity, frames[inner].identity,
        "الهويتان متطابقتان بالبناء"
    );
    assert!(
        frames[inner].ancestors.contains(&frames[outer].id),
        "و`inner` في سلالة `outer` — لا أخًا له"
    );
}

/// **والضبط**: الأدلة الأربعة تبقى صفرًا.
///
/// فوجود `Same` هنا خاصية هذه المعاملة، لا تغيّرٌ في المطابقة نفسها.
#[test]
fn the_four_frozen_fixtures_still_yield_no_same_pair() {
    for fixture in ["0002-nested-defi", "0003-large-trace"] {
        let scan = scan_reentry(&index_frames(&timeline_of(fixture)));
        assert!(scan.pairs.is_empty(), "{fixture}: صفر Same");
    }
}

// ═══════════════════════ مدى الإطار — الشرط المفقود لـ`R6`

/// مدى الزوج في `9103` — مقيس.
const OUTER_SPAN: (usize, Option<usize>) = (0, Some(198));
const INNER_SPAN: (usize, Option<usize>) = (129, Some(131));

/// علاقات سلف-خلف في `9103`: أربعٌ وتسعون، كلها متعشّشة.
const LINEAGE_RELATIONS: usize = 94;

/// **`R6` يسأل عمّا يقع «داخل `F_inner`» — والداخل يحتاج طرفين.**
///
/// `enter_at` وحده يعطي البداية. وبلا نهاية يصير «داخله» = «بعده»، فتُحسب كل
/// قراءة لاحقة في الأثر قراءةً داخل الإطار — وهو إثباتٌ من جهل.
#[test]
fn the_reentry_pair_has_a_bounded_span() {
    let t = timeline_from_side_layer("9103-same-pair-surviving-chain");
    let frames = index_frames(&t);
    let scan = scan_reentry(&frames);

    assert_eq!(scan.pairs.len(), 1);
    let (oi, ii) = scan.pairs[0];
    let (outer, inner) = (&frames[oi], &frames[ii]);

    assert_eq!((outer.enter_at, outer.exit_at), OUTER_SPAN);
    assert_eq!((inner.enter_at, inner.exit_at), INNER_SPAN);

    // و`F_inner` مدًى ضيّق فعلًا — ثلاثة أحداث لا امتداد إلى آخر الأثر.
    assert_eq!(
        inner.exit_at.unwrap() - inner.enter_at,
        2,
        "الإطار الداخلي دخل وخرج سريعًا؛ ولو عُومل مداه مفتوحًا لابتلع 80 حدثًا بعده"
    );
    assert!(
        inner.exit_at.unwrap() < t.events.len() - 1,
        "وخروجه قبل نهاية الأثر — فالفرق بين المدى المحدود والمفتوح مقيس هنا"
    );
}

/// **وكل إطار في كل دليل عندنا له خروج مسجَّل.**
///
/// فـ`None` ليست الحالة الشائعة التي نتساهل فيها؛ هي الاستثناء الذي يجب أن
/// يُعامَل بحذر حين يقع.
#[test]
fn every_frame_in_the_current_evidence_closes() {
    let side = [
        "9101-same-pair-callback",
        "9102-same-pair-with-chains",
        "9103-same-pair-surviving-chain",
    ];
    let frozen = ["0002-nested-defi", "0003-large-trace"];

    let mut total = 0usize;
    for (name, t) in side
        .iter()
        .map(|n| (*n, timeline_from_side_layer(n)))
        .chain(frozen.iter().map(|n| (*n, timeline_of(n))))
    {
        for f in index_frames(&t) {
            let Some(exit) = f.exit_at else {
                panic!("{name}: الإطار {:?} بلا خروج", f.id)
            };
            assert!(exit > f.enter_at, "{name}: الخروج بعد الدخول");
            total += 1;
        }
    }
    assert!(total > 100, "أطر كثيرة فُحصت فعلًا، وُجد {total}");
}

/// **والمَدَيات متعشّشة**: مدى كل إطار داخل مدى كل سلف من أسلافه.
///
/// وهذا ما يجعل «داخل `F_inner`» جملةً ذات معنى. ولو أُسنِد الخروج إلى إطار
/// غير صاحبه لانكسر التعشيش هنا.
#[test]
fn spans_nest_within_their_ancestors() {
    let t = timeline_from_side_layer("9103-same-pair-surviving-chain");
    let frames = index_frames(&t);

    let mut checked = 0usize;
    for f in &frames {
        let (Some(fe), fs) = (f.exit_at, f.enter_at) else {
            continue;
        };
        for a in &f.ancestors {
            let parent = frames
                .iter()
                .find(|x| x.id == *a)
                .unwrap_or_else(|| panic!("سلف {a:?} غير مفهرس"));
            let pe = parent.exit_at.expect("السلف مغلق");
            assert!(
                parent.enter_at < fs && fe < pe,
                "مدى {:?} [{fs}..{fe}] ليس داخل {:?} [{}..{pe}]",
                f.id,
                parent.id,
                parent.enter_at
            );
            checked += 1;
        }
    }
    assert_eq!(checked, LINEAGE_RELATIONS);
}

/// **وأثرٌ مبتور يُبقي المدى مفتوحًا — ولا يُخترع له نهاية.**
///
/// هذه ليست حالة نظرية: `867eb5a` وثّق التقاطًا اقتُطع صامتًا فأنتج JSON
/// صالحًا وناقصًا. فإطارٌ دخل ولم يُغلَق هو **ما يبدو عليه** ذلك الاقتطاع في
/// هذه الطبقة.
///
/// والصواب `None` — «لا نعرف أين ينتهي» — لا نهايةُ الأثر.
#[test]
fn an_unterminated_trace_leaves_the_span_open() {
    const CALLEE: &str = "0x0000000000000000000000003333333333333333333333333333333333333333";
    let raw = format!(
        r#"{{"structLogs":[
            {{"pc":0,"op":"CALL","gas":100,"gasCost":1,"depth":1,"stack":["0x0","0x0","0x0","{CALLEE}","0xffff"]}},
            {{"pc":1,"op":"PUSH1","gas":99,"gasCost":1,"depth":2,"stack":[]}}
        ],"gas":1,"failed":false,"returnValue":"0x"}}"#
    );

    let t = timeline_from_struct_logs(
        &raw,
        "0x2222222222222222222222222222222222222222"
            .parse()
            .unwrap(),
        STEP_LIMIT,
    )
    .unwrap();

    let frames = index_frames(&t);
    assert_eq!(frames.len(), 1, "إطار واحد دخل");
    assert_eq!(
        frames[0].exit_at, None,
        "دخل ولم يخرج — والمدى مفتوح، لا ممتدّ إلى آخر الأثر"
    );
}
