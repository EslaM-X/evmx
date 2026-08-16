//! `AccessTimeline` على الأدلة المجمَّدة — `F-a`.
//!
//! ## ما تثبته هذه الاختبارات
//!
//! أن الـtimeline المبني من `structLogs` **يتفق مع مصدرين خارجيين**: شجرة
//! `callTracer` في عدّ النداءات، و`prestateTracer` في الحسابات التي تغيّر
//! تخزينها. اتفاق مع مصدر خارجي أقوى من اتساق البناء مع نفسه.
//!
//! ## ما لا تثبته
//!
//! صحة الترتيب نفسه على mainnet: لا مصدر ثالث يشهد على أن `seq` يعكس الترتيب
//! الفعلي. ما نملكه أن الترتيب مأخوذ من موضع الخطوة في تقرير الـclient.

use evmx_core::Address;
use evmx_trace::timeline::{
    AccessKind, CallKind, Determination, ExitOutcome, TimelineError, TimelineProducer,
    timeline_from_struct_logs,
};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

const STEP_LIMIT: usize = 100_000;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx")
        .join(name)
}

/// الأدلة الضخمة مخزَّنة مضغوطة — 10 ميجابايت خامًا مقابل 400 كيلوبايت.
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

fn source(name: &str, file: &str) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(fixture(name).join("sources").join(file)).unwrap(),
    )
    .unwrap()
}

fn root_of(name: &str) -> Address {
    source(name, "S1.raw")["to"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn build(name: &str) -> evmx_trace::timeline::AccessTimeline {
    timeline_from_struct_logs(&struct_logs(name), root_of(name), STEP_LIMIT)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

// ═══════════════════════════════════════════════ أدلة حقيقية من mainnet

/// الأربع تُبنى، وعدد الخطوات يطابق المقيس في `docs/12 §T-1`.
#[test]
fn all_four_fixtures_build_with_measured_step_counts() {
    for (name, steps) in [
        ("0001-simple-transfer", 0usize),
        ("0002-nested-defi", 13_135),
        ("0003-large-trace", 27_491),
        ("0004-nested-revert", 1_125),
    ] {
        let t = build(name);
        assert_eq!(t.steps, steps, "{name}");
        assert_eq!(
            t.producer,
            TimelineProducer::StructLogs {
                step_limit: STEP_LIMIT
            }
        );
    }
}

/// **تقاطع أول**: عدد أحداث الدخول مقابل عمليات النداء في الشجرة.
///
/// `docs/12 §T-5`: الإطار الجذري نداء في الشجرة وليس opcode، فالفرق واحد
/// دائمًا. وهنا يُقاس من الطرفين: الشجرة من `S4`، والأحداث من بنائنا.
#[test]
fn call_enter_events_agree_with_the_call_tracer_tree() {
    for (name, tree_calls) in [
        ("0002-nested-defi", 21usize),
        ("0003-large-trace", 33),
        ("0004-nested-revert", 2),
    ] {
        let t = build(name);
        let enters = t
            .events
            .iter()
            .filter(|e| matches!(e.kind, AccessKind::CallEnter { .. }))
            .count();

        // الشجرة تُعدّ من المصدر لا من رقم محفوظ.
        let mut counted = 0usize;
        fn walk(frame: &serde_json::Value, n: &mut usize) {
            *n += 1;
            for child in frame["calls"].as_array().unwrap_or(&vec![]) {
                walk(child, n);
            }
        }
        walk(&source(name, "S4.raw"), &mut counted);
        assert_eq!(counted, tree_calls, "{name}: إطارات الشجرة");

        // إطارات لا تنشأ من opcode — precompile وتحويل ETH — تجعل الفرق ≥ 1.
        assert!(
            enters < counted,
            "{name}: أحداث الدخول {enters} يجب أن تقلّ عن إطارات الشجرة {counted}"
        );
    }
}

/// **تقاطع ثانٍ**: الحسابات التي كتبت تخزينًا، مقابل `prestateTracer.post`.
///
/// هذا هو الاختبار الذي يصدّق إعادة بناء سياق التخزين: لو أخطأ النموذج في
/// نسب `SSTORE` إلى عنوانه لاختلفت المجموعتان.
#[test]
fn sstore_addresses_agree_with_prestate_post() {
    // `0003` تكتب في حساب لا يظهر في `post` — كتابتان عديمتا الأثر
    // (`docs/12 §T-6`). فالتطابق مطلوب في `0002` و`0004`، وفي `0003`
    // يُشترط أن يكون الفارق في اتجاه واحد فقط.
    for name in ["0002-nested-defi", "0003-large-trace", "0004-nested-revert"] {
        let t = build(name);
        let from_timeline: BTreeSet<String> = t
            .events
            .iter()
            .filter_map(|e| match &e.kind {
                AccessKind::SStore { addr, .. } => Some(format!("{addr:?}")),
                _ => None,
            })
            .collect();

        let post = source(name, "S5.raw");
        let from_prestate: BTreeSet<String> = post["post"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter(|(_, v)| v.get("storage").is_some())
                    .map(|(k, _)| k.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        assert!(
            from_prestate.is_subset(&from_timeline),
            "{name}: كل حساب تغيّر تخزينه يجب أن يكون قد نفّذ SSTORE\n  \
             timeline: {from_timeline:?}\n  prestate: {from_prestate:?}"
        );
        if name != "0003-large-trace" {
            assert_eq!(from_timeline, from_prestate, "{name}: تطابق تام");
        }
    }
}

/// `docs/12 §T-6` — الفارق في `0003` حساب كتب مرتين بلا أثر.
#[test]
fn the_extra_writer_in_0003_is_an_ineffective_write() {
    let t = build("0003-large-trace");
    let target: Address = "0xb92fe925dc43a0ecde6c8b1a2709c170ec4fff4f"
        .parse()
        .unwrap();

    let writes: Vec<_> = t
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            AccessKind::SStore { addr, old, new, .. } if *addr == target => Some((*old, *new)),
            _ => None,
        })
        .collect();
    assert_eq!(writes.len(), 2, "كتابتان");

    // وغياب الحساب من prestate هو الشاهد على انعدام الأثر — لا حقل storage
    // في الخطوة، لأنه القيمة اللاحقة (`docs/12 §T-4`).
    let s5 = source("0003-large-trace", "S5.raw");
    let key = format!("{target:?}");
    assert!(s5["pre"].get(&key).is_none() && s5["post"].get(&key).is_none());
}

/// `docs/03 §5` عرّف `old` غير اختيارية — والقياس يكذّبه.
///
/// أربع كتابات من سبع وخمسين لا سابق معروف لها داخل التتبّع. لو كان النوع
/// `B256` لوجب اختراع قيمة لها.
#[test]
fn some_sstores_have_no_derivable_previous_value() {
    let mut total = 0usize;
    let mut unknown = 0usize;
    for name in ["0002-nested-defi", "0003-large-trace", "0004-nested-revert"] {
        for event in build(name).events {
            if let AccessKind::SStore { old, .. } = event.kind {
                total += 1;
                if old.is_none() {
                    unknown += 1;
                }
            }
        }
    }
    assert_eq!(total, 57, "مجموع الكتابات عبر الأدلة");
    assert_eq!(unknown, 4, "منها بلا سابق معروف");
}

/// `DELEGATECALL` يبقي صاحب التخزين ويبدّل الشفرة — ستة في `0002`.
#[test]
fn delegatecall_keeps_the_storage_owner_and_swaps_the_code() {
    let t = build("0002-nested-defi");
    let delegates: Vec<_> = t
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            AccessKind::CallEnter {
                from,
                to,
                code,
                kind: CallKind::DelegateCall,
                ..
            } => Some((*from, *to, *code)),
            _ => None,
        })
        .collect();

    assert_eq!(delegates.len(), 6, "ستة DELEGATECALL كما في الشجرة");
    for (from, to, code) in delegates {
        assert_ne!(to, code, "الشفرة من عنوان آخر");
        assert_eq!(from, to, "و`DELEGATECALL` يبقي صاحب التخزين كما هو");
    }
}

/// الترتيب تصاعدي، والخروج يُستنتَج من آخر opcode.
#[test]
fn events_are_ordered_and_exits_are_classified() {
    let t = build("0004-nested-revert");
    let seqs: Vec<u32> = t.events.iter().map(|e| e.seq).collect();
    assert!(seqs.windows(2).all(|w| w[0] <= w[1]), "seq تصاعدي");

    // `0004` معاملتها فاشلة بإطارين مرتدّين.
    let exits: Vec<_> = t
        .events
        .iter()
        .filter_map(|e| match e.kind {
            AccessKind::CallExit { outcome } => Some(outcome),
            _ => None,
        })
        .collect();
    assert!(
        exits.contains(&ExitOutcome::Reverted),
        "ارتداد مرصود، وُجد {exits:?}"
    );
}

// ═════════════════════════════════════════ حرّاس في حالة الإطلاق

fn synthetic(op: &str, stack: &str) -> String {
    format!(
        r#"{{"structLogs":[
            {{"pc":0,"op":"PUSH1","gas":100,"gasCost":3,"depth":1,"stack":[]}},
            {{"pc":2,"op":"{op}","gas":97,"gasCost":32000,"depth":1,"stack":[{stack}]}}
        ],"gas":1,"failed":false,"returnValue":"0x"}}"#
    )
}

fn any_address() -> Address {
    "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap()
}

/// `F-h` — `CREATE` توقف البناء ولا تُخمَّن.
#[test]
fn create_stops_the_build() {
    match timeline_from_struct_logs(
        &synthetic("CREATE", r#""0x0","0x0","0x0""#),
        any_address(),
        STEP_LIMIT,
    ) {
        Err(TimelineError::UnsupportedFrameOp { op, step }) => {
            assert_eq!(op, "CREATE");
            assert_eq!(step, 1);
        }
        other => panic!("متوقَّع توقفًا، وُجد {other:?}"),
    }
}

/// و`CREATE2` كذلك — فرع مستقل، لا استنتاج من الأول.
#[test]
fn create2_stops_the_build() {
    match timeline_from_struct_logs(
        &synthetic("CREATE2", r#""0x0","0x0","0x0","0xdeadbeef""#),
        any_address(),
        STEP_LIMIT,
    ) {
        Err(TimelineError::UnsupportedFrameOp { op, step }) => {
            assert_eq!(op, "CREATE2");
            assert_eq!(step, 1);
        }
        other => panic!("متوقَّع توقفًا، وُجد {other:?}"),
    }
}

/// و`SELFDESTRUCT` — صفر حالة في الأدلة، فلا نموذج بلا دليل.
#[test]
fn selfdestruct_stops_the_build() {
    assert!(matches!(
        timeline_from_struct_logs(
            &synthetic("SELFDESTRUCT", r#""0x1111""#),
            any_address(),
            STEP_LIMIT
        ),
        Err(TimelineError::SelfDestruct { step: 1 })
    ));
}

/// حدّ الخطوات يُطلق — `RISK-02` حدًّا لا عطلًا.
#[test]
fn step_limit_fires_on_the_largest_fixture() {
    match timeline_from_struct_logs(
        &struct_logs("0003-large-trace"),
        root_of("0003-large-trace"),
        1_000,
    ) {
        Err(TimelineError::StepLimitExceeded { steps, limit }) => {
            assert_eq!(steps, 27_491);
            assert_eq!(limit, 1_000);
        }
        other => panic!("متوقَّع تجاوز الحد، وُجد {other:?}"),
    }
}

/// مكدس أقصر مما تتطلبه العملية يُرفض ولا يُقرأ خارج حدوده.
#[test]
fn short_stack_is_rejected() {
    assert!(matches!(
        timeline_from_struct_logs(&synthetic("SSTORE", r#""0x1""#), any_address(), STEP_LIMIT),
        Err(TimelineError::StackTooShort { .. })
    ));
}

/// `F-i` — عنوان الجذر **مدخَل**، ويُنسب إليه ما يقع في الإطار الجذري.
///
/// المدخل مُصنَّع عمدًا: أول عملية تخزين في `0002` تقع داخل إطار متداخل، فلا
/// يغيّرها الجذر — ومحاولة إثبات `F-i` بها كانت ستفشل لسبب لا علاقة له به.
/// هنا `SLOAD` واحدة عند العمق 1، فالنسب إليها من الجذر مباشرةً.
#[test]
fn the_root_address_is_an_input_not_a_derivation() {
    const SLOT: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
    let raw = format!(
        r#"{{"structLogs":[{{"pc":0,"op":"SLOAD","gas":100,"gasCost":100,"depth":1,
            "stack":["{SLOT}"],"storage":{{"{SLOT}":"{SLOT}"}}}}],
            "gas":1,"failed":false,"returnValue":"0x"}}"#
    );

    let first_addr = |root: Address| {
        timeline_from_struct_logs(&raw, root, STEP_LIMIT)
            .unwrap()
            .events
            .iter()
            .find_map(|e| match &e.kind {
                AccessKind::SLoad { addr, .. } => Some(*addr),
                _ => None,
            })
            .expect("حدث قراءة واحد")
    };

    let a: Address = "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap();
    let b: Address = "0x9999999999999999999999999999999999999999"
        .parse()
        .unwrap();
    assert_eq!(first_addr(a), a, "النسب إلى الجذر الممرَّر");
    assert_eq!(first_addr(b), b);
    assert_ne!(first_addr(a), first_addr(b), "الجذر مدخَل حقيقي لا زينة");
}

/// **`F-b` و`F-c` — الجواب الثنائي مستحيل على أدلتنا، لا نظريًا.**
///
/// كل كتابة في الأدلة الثلاث ذات الخطوات، مصنَّفة بثلاث حالات. الأرقام قيست
/// قبل كتابة هذا الاختبار بسكربت مستقل، ثم أُعيد إنتاجها هنا.
#[test]
fn effective_change_is_three_valued_on_real_evidence() {
    let mut changed = 0usize;
    let mut unchanged = 0usize;
    let mut undetermined = 0usize;

    for name in ["0002-nested-defi", "0003-large-trace", "0004-nested-revert"] {
        for event in build(name).events {
            match event.kind.effective_change() {
                Some(Determination::Changed) => changed += 1,
                Some(Determination::Unchanged) => unchanged += 1,
                Some(Determination::Undetermined) => undetermined += 1,
                None => {}
            }
        }
    }

    assert_eq!(changed, 50, "تغيّرت فعلًا");
    assert_eq!(
        unchanged, 3,
        "كُتبت القيمة الموجودة — R5 البنيوي يتحقق بلا أثر"
    );
    assert_eq!(undetermined, 4, "لا سابق معروف — لا نفي ولا إثبات");
    assert_eq!(changed + unchanged + undetermined, 57);
}

/// ما ليس كتابةً لا جواب له — والدالة تقول ذلك بدل أن تخترع واحدًا.
#[test]
fn non_writes_have_no_effective_change() {
    let t = build("0002-nested-defi");
    let reads = t
        .events
        .iter()
        .filter(|e| matches!(e.kind, AccessKind::SLoad { .. }))
        .count();
    assert!(reads > 0, "قراءات مرصودة");
    assert!(
        t.events
            .iter()
            .filter(|e| !matches!(e.kind, AccessKind::SStore { .. }))
            .all(|e| e.kind.effective_change().is_none())
    );
}

/// **الحالة غير المحسومة تُحسم بمصدر ثانٍ، لا بترجيح داخل التتبّع.**
///
/// الحساب `0xb92fe925…` في `0003` يكتب مرتين في الـslot نفسه:
///
/// | الخطوة | السابقة | الجديدة | الحكم |
/// |---|---|---|---|
/// | 6754 | **غير معروفة** | `…c9f26e68…` | `Undetermined` |
/// | 25936 | `…c9f26e68…` | **صفر** | `Changed` |
///
/// وبينهما `SLOAD` عند 25924 يقرأ ما كُتب. أي أن الكتابتين **مؤثّرتان**،
/// وصافيهما عبر المعاملة صفر — ولذلك يغيب الحساب عن `pre` و`post` معًا.
///
/// التتبّع وحده لا يحسم الأولى؛ و`prestateTracer` يحسم **الصافي** ولا يحسم
/// كل كتابة على حدة. مصدران، وكلٌّ يجيب عن سؤال غير الذي يجيب عنه الآخر.
#[test]
fn undetermined_writes_are_resolved_by_a_second_source_not_by_guessing() {
    let t = build("0003-large-trace");
    let target: Address = "0xb92fe925dc43a0ecde6c8b1a2709c170ec4fff4f"
        .parse()
        .unwrap();

    let verdicts: Vec<_> = t
        .events
        .iter()
        .filter(|e| matches!(&e.kind, AccessKind::SStore { addr, .. } if *addr == target))
        .filter_map(|e| e.kind.effective_change())
        .collect();
    assert_eq!(
        verdicts,
        vec![Determination::Undetermined, Determination::Changed],
        "الأولى بلا سابق، والثانية تصفير معروف السابق"
    );

    // والثانية تكتب صفرًا — وهو ما يجعل الصافي صفرًا مع سابق مجهول.
    let last_new = t
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            AccessKind::SStore { addr, new, .. } if *addr == target => Some(*new),
            _ => None,
        })
        .next_back()
        .unwrap();
    assert!(last_new.is_zero(), "الكتابة الأخيرة تصفير");

    // والمصدر الثاني يحسم الصافي: الحساب غائب عن الجانبين.
    let s5 = source("0003-large-trace", "S5.raw");
    let key = format!("{target:?}");
    assert!(s5["pre"].get(&key).is_none() && s5["post"].get(&key).is_none());
}

// ═══════════════════════════════════════════ F-d — سياسة الحقول

/// **`F-d` على دليل حقيقي**: `0002` بلا حقل `refund` إطلاقًا، وتُبنى.
///
/// `docs/12 §T-2` قاس التباين: `refund` غائب تمامًا عن `0002`، وحاضر في كل
/// خطوات `0004`. قارئ يشترطه ينكسر على واحد منهما. الاختبار يتحقق من الغياب
/// **من المصدر** ثم يبني، فلا يمر لسبب آخر.
#[test]
fn optional_fields_are_optional_on_real_evidence() {
    let raw = struct_logs("0002-nested-defi");
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let with_refund = doc["structLogs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s.get("refund").is_some())
        .count();
    assert_eq!(with_refund, 0, "شرط الاختبار: 0002 بلا refund");

    let t = build("0002-nested-defi");
    assert_eq!(t.steps, 13_135, "وتُبنى رغم ذلك");

    // وفي 0004 الحقل حاضر في كل خطوة — والبناء لا يتأثر في الاتجاهين.
    let other: serde_json::Value =
        serde_json::from_str(&struct_logs("0004-nested-revert")).unwrap();
    let all = other["structLogs"].as_array().unwrap();
    assert_eq!(
        all.iter().filter(|s| s.get("refund").is_some()).count(),
        all.len(),
        "شرط الاختبار: 0004 كلها refund"
    );
    assert_eq!(build("0004-nested-revert").steps, 1_125);
}

/// وكل حقل إلزامي غائب يوقف القراءة **باسمه**، لا برسالة عامة.
#[test]
fn each_required_field_is_named_when_missing() {
    const FULL: [(&str, &str); 4] = [
        ("pc", r#""pc":0,"#),
        ("op", r#""op":"STOP","#),
        ("depth", r#""depth":1,"#),
        ("stack", r#""stack":[],"#),
    ];
    for (name, _) in FULL {
        let body: String = FULL
            .iter()
            .filter(|(k, _)| *k != name)
            .map(|(_, frag)| *frag)
            .collect();
        let raw = format!(
            r#"{{"structLogs":[{{{}"gas":1,"gasCost":1}}],"gas":1,"failed":false,"returnValue":"0x"}}"#,
            body
        );
        match timeline_from_struct_logs(&raw, any_address(), STEP_LIMIT) {
            Err(TimelineError::MalformedStep { field, step }) => {
                assert_eq!(field, name, "الحقل الغائب يُسمّى");
                assert_eq!(step, 0);
            }
            other => panic!("{name}: متوقَّع توقفًا مسمّى، وُجد {other:?}"),
        }
    }
}

/// وشكل غير مرصود لحقل مرصود يوقف القراءة كذلك — `depth` سلسلة لا عددًا.
#[test]
fn an_unobserved_field_shape_stops_the_read() {
    let raw = r#"{"structLogs":[{"pc":0,"op":"STOP","depth":"1","stack":[]}],
                  "gas":1,"failed":false,"returnValue":"0x"}"#;
    assert!(matches!(
        timeline_from_struct_logs(raw, any_address(), STEP_LIMIT),
        Err(TimelineError::MalformedStep { field: "depth", .. })
    ));
}

/// **لكن حقلًا زائدًا لا يوقفها.** الدالة تستخرج ما تحتاجه ولا تنمذج الخطوة،
/// فرفض المجهول يكسر القراءة على أول client يضيف حقلًا (`D-26`).
#[test]
fn an_unknown_extra_field_is_tolerated() {
    let raw = r#"{"structLogs":[{"pc":0,"op":"STOP","depth":1,"stack":[],
                  "someFutureField":{"a":1},"refund":7}],
                  "gas":1,"failed":false,"returnValue":"0x"}"#;
    let t = timeline_from_struct_logs(raw, any_address(), STEP_LIMIT).unwrap();
    assert_eq!(t.steps, 1);
}

/// و`storage` إلزامي **على عمليات التخزين وحدها**: قراءة بلا الحقل تُرفض.
#[test]
fn storage_is_required_only_where_it_was_measured() {
    const SLOT: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
    let without = format!(
        r#"{{"structLogs":[{{"pc":0,"op":"SLOAD","depth":1,"stack":["{SLOT}"]}}],
            "gas":1,"failed":false,"returnValue":"0x"}}"#
    );
    assert!(matches!(
        timeline_from_struct_logs(&without, any_address(), STEP_LIMIT),
        Err(TimelineError::MalformedStep {
            field: "storage",
            ..
        })
    ));

    // وعملية ليست تخزينًا لا تشترطه.
    let plain = r#"{"structLogs":[{"pc":0,"op":"ADD","depth":1,"stack":[]}],
                    "gas":1,"failed":false,"returnValue":"0x"}"#;
    assert!(timeline_from_struct_logs(plain, any_address(), STEP_LIMIT).is_ok());
}

// ═════════════════════════════════ F-e — إعادة إنتاج قياس T-7 بشفرة مُختبَرة

/// **`F-e`** — بنية «قراءة ← نداء خارجي ← كتابة» محسوبة من `AccessTimeline`.
///
/// `docs/12 §T-7` قاسها بسكربت مؤقت غير مُختبَر، وهو ضعف مسجَّل فيها. هذا
/// الاختبار يعيد إنتاجها **من الأحداث المُنمذَجة** لا بإعادة المرور على
/// الخطوات — مسار مختلف يمر بكامل إعادة بناء السياق. لو أخطأت `AccessTimeline`
/// في نسب عملية إلى عنوانها لاختلفت الأرقام.
///
/// وهي ليست دالة تُشحن: مستهلكها `evmx-detectors` وهي غير موجودة، وبناء واجهة
/// لمستهلك غير قائم هو ما رفضناه في `StorageSlot` و`AccessTimeline` نفسها.
#[test]
fn read_call_write_pattern_reproduces_the_t7_measurement() {
    /// `(قراءة ثم كتابة لنفس الـslot، ومنها ما تخلله نداء CALL من العنوان نفسه)`
    fn scan(t: &evmx_trace::timeline::AccessTimeline) -> (usize, usize) {
        let mut pairs = 0usize;
        let mut with_call = 0usize;
        for (a, read) in t.events.iter().enumerate() {
            let AccessKind::SLoad { addr, slot, .. } = &read.kind else {
                continue;
            };
            let write = t.events.iter().skip(a + 1).position(|e| {
                matches!(&e.kind, AccessKind::SStore { addr: w, slot: s, .. }
                         if w == addr && s == slot)
            });
            let Some(offset) = write else { continue };
            pairs += 1;
            let between = &t.events[a + 1..=a + offset];
            if between.iter().any(|e| {
                matches!(&e.kind, AccessKind::CallEnter { from, kind: CallKind::Call, .. }
                         if from == addr)
            }) {
                with_call += 1;
            }
        }
        (pairs, with_call)
    }

    for (name, expected) in [
        ("0002-nested-defi", (62usize, 2usize)),
        ("0003-large-trace", (31, 0)),
        ("0004-nested-revert", (0, 0)),
    ] {
        assert_eq!(scan(&build(name)), expected, "{name}");
    }
}

/// والحالتان في `0002` على العنوان نفسه وslotين مختلفين — كما قيس.
#[test]
fn the_two_candidates_in_0002_share_one_address() {
    let t = build("0002-nested-defi");
    let target: Address = "0xd227d3d4602f4037839fff79dc5fd80e9cc45b4e"
        .parse()
        .unwrap();

    let mut slots = BTreeSet::new();
    for (a, read) in t.events.iter().enumerate() {
        let AccessKind::SLoad { addr, slot, .. } = &read.kind else {
            continue;
        };
        if *addr != target {
            continue;
        }
        let Some(offset) = t.events.iter().skip(a + 1).position(|e| {
            matches!(&e.kind, AccessKind::SStore { addr: w, slot: s, .. } if w == addr && s == slot)
        }) else {
            continue;
        };
        if t.events[a + 1..=a + offset].iter().any(|e| {
            matches!(&e.kind, AccessKind::CallEnter { from, kind: CallKind::Call, .. } if from == addr)
        }) {
            slots.insert(*slot);
        }
    }
    assert_eq!(slots.len(), 2, "slotان مختلفان على العنوان نفسه");
}

/// **وهذا ترتيب بنيوي، لا إشارة.** `0002` مسجَّلة `detector_known_negative`.
///
/// الاختبار يثبّت الحدّ: وجود النمط في fixture سلبية يعني أن `R1..R6` وحدها
/// لا تكفي، وأن النفي (`R6` ومقارنة القيم وكشف الحارس) هو ما يحمل التمييز.
#[test]
fn the_pattern_appears_in_a_negative_fixture() {
    let meta: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture("0002-nested-defi").join("metadata.json")).unwrap(),
    )
    .unwrap();
    let roles = meta["roles"].as_array().unwrap();
    assert!(
        roles.iter().any(|r| r == "detector_known_negative"),
        "0002 مسجَّلة سلبية: {roles:?}"
    );
}
