//! الحدّ الفاصل بين المنتِج والحكم — **مُثبَت بالتشغيل، لا بالتوثيق**.
//!
//! # ما يثبته هذا الملف
//!
//! أن `reentrancy.classic` يحكم على [`AccessTimeline`] **لم يمرّ بـ
//! `structLogs` قط**: يُبنى هنا حدثًا حدثًا، ويُوسَم منتِجه
//! [`TimelineProducer::External`], ويُعطى `steps = 0`.
//!
//! فإن خرج منه `PATTERN_CANDIDATE` صحيحًا، فالحكم مستقلٌّ عن مصدر الأثر
//! **فعلًا** — لا دعوى في وثيقة.
//!
//! # ولماذا لزم أصلًا
//!
//! `19 §3.3` ادّعى أن «أي backend جديد يُنتج `AccessTimeline`». والقياس
//! أعطى ثلثين: الـdetector لا يقرأ `producer` ولا `steps` (مقيس)، لكن
//! `TimelineProducer` كان **مغلقًا بمتغيّر واحد** — فمنتِجٌ من خارج
//! `evmx-trace` لا يجد ما يضعه فيه. فكان الحدّ مغلقًا وإن بدا مفتوحًا.
//!
//! # و`seq` هنا ليست مواضع خطوات
//!
//! تُعطى `10, 20, 30, …` عمدًا. فلو اشتقّ أيُّ مستهلكٍ منها عددَ خطوات أو
//! موضعًا في مصدر، لظهر هنا. والعقد أنها **تُقارَن ولا تُفسَّر**.

use evmx_core::{Address, B256, U256};
use evmx_detectors::reentrancy::ReentrancyClassic;
use evmx_detectors::{Detector, Outcome};
use evmx_trace::timeline::{
    AccessEvent, AccessKind, AccessTimeline, CallKind, ExitOutcome, SelectorEvidence,
    TimelineFrameId, TimelineProducer,
};

const BACKEND: &str = "test-harness";

fn addr(byte: u8) -> Address {
    Address::from([byte; 20])
}

fn slot() -> B256 {
    B256::from([7u8; 32])
}

fn stale() -> B256 {
    B256::from([1u8; 32])
}

fn fresh() -> B256 {
    B256::from([2u8; 32])
}

fn ev(seq: u32, frame: u32, kind: AccessKind) -> AccessEvent {
    AccessEvent {
        seq,
        frame: TimelineFrameId(frame),
        pc: None,
        kind,
    }
}

fn enter(seq: u32, frame: u32, from: Address, to: Address, code: Address) -> AccessEvent {
    ev(
        seq,
        frame,
        AccessKind::CallEnter {
            from,
            to,
            code,
            kind: CallKind::Call,
            selector: SelectorEvidence::NoCalldata,
            value: Some(U256::ZERO),
        },
    )
}

/// إعادة دخول كاملة، مبنيّة حدثًا حدثًا:
///
/// ```text
/// ROOT ──► X            f1   دخول F_outer
///          SLOAD X.S         R4  (القيمة القديمة)
///          X ──► Y      f2   R3
///                Y ──► X f3  دخول F_inner (نفس الهوية)
///                SLOAD X.S   R6  — القراءة القديمة
///                exit f3
///          exit f2
///          SSTORE X.S        R5
/// ```
fn foreign_timeline() -> AccessTimeline {
    let (root, x, y) = (addr(0x11), addr(0x33), addr(0x44));

    AccessTimeline {
        producer: TimelineProducer::External { backend: BACKEND },
        // منتِجٌ بلا مفهوم «خطوة» أصلًا. ولو كان الحكم يقرؤه لسقط هنا.
        steps: 0,
        events: vec![
            enter(10, 1, root, x, x),
            ev(
                20,
                1,
                AccessKind::SLoad {
                    addr: x,
                    slot: slot(),
                    value: stale(),
                },
            ),
            enter(30, 2, x, y, y),
            enter(40, 3, y, x, x),
            ev(
                50,
                3,
                AccessKind::SLoad {
                    addr: x,
                    slot: slot(),
                    value: stale(),
                },
            ),
            ev(
                60,
                3,
                AccessKind::CallExit {
                    outcome: ExitOutcome::Returned,
                },
            ),
            ev(
                70,
                2,
                AccessKind::CallExit {
                    outcome: ExitOutcome::Returned,
                },
            ),
            ev(
                80,
                1,
                AccessKind::SStore {
                    addr: x,
                    slot: slot(),
                    old: Some(stale()),
                    new: fresh(),
                },
            ),
        ],
    }
}

/// **الحكم يعمل على أثرٍ لم يُنتِجه `structLogs`.**
#[test]
fn the_detector_judges_a_timeline_from_a_foreign_producer() {
    let t = foreign_timeline();
    assert_eq!(
        t.producer,
        TimelineProducer::External { backend: BACKEND },
        "منتِجٌ من خارج evmx-trace"
    );

    let Outcome::PatternCandidate(f) = ReentrancyClassic.run(&t) else {
        panic!("متوقَّع إشارة، وُجد {:?}", ReentrancyClassic.run(&t))
    };

    let (x, y) = (addr(0x33), addr(0x44));
    assert_eq!((f.e1.from, f.e1.to), (x, y));
    assert_eq!(f.e1.value, Some(U256::ZERO));
    assert_eq!((f.e2.addr, f.e2.slot, f.e2.value), (x, slot(), stale()));
    assert_eq!((f.e3.old, f.e3.new), (Some(stale()), fresh()));
    assert_eq!(f.e4.outer, TimelineFrameId(1));
    assert_eq!(f.e4.inner, TimelineFrameId(3));
    // السلالة **الكاملة** من الخارجي إلى الداخلي، بما بينهما (`03 §6`).
    assert_eq!(
        f.e4.lineage,
        vec![TimelineFrameId(1), TimelineFrameId(2), TimelineFrameId(3)]
    );
    assert_eq!(f.e5.frame, TimelineFrameId(3));
    assert_eq!(f.e5.stale_value, stale());
}

/// **و`steps = 0` لا يكسر شيئًا** — فالحكم لا يقرؤه.
///
/// وهذا نصف القياس الذي أعطى `19 §3.3` صحته: صفر إشارة إلى `producer` أو
/// `steps` في `evmx-detectors`. وهنا يُثبَت بالتشغيل لا بالبحث النصّي.
#[test]
fn neither_producer_nor_step_count_reaches_the_verdict() {
    let base = foreign_timeline();
    let verdict = ReentrancyClassic.run(&base);

    let mut relabelled = foreign_timeline();
    relabelled.producer = TimelineProducer::StructLogs { step_limit: 1 };
    relabelled.steps = 999_999;

    assert_eq!(
        ReentrancyClassic.run(&relabelled),
        verdict,
        "تبديل المنتِج وعدد الخطوات لا يغيّر الحكم"
    );
}

/// **و`seq` تُقارَن ولا تُفسَّر.**
///
/// القيم هنا `10..80` — ليست مواضع خطوات ولا متصلة. ومع ذلك يخرج الترتيب
/// `R4 → R3 → R6 → R5` صحيحًا في الأدلة، وتُنقَل القيم كما هي.
///
/// ولو ضُوعِفت كلها بقي الحكم واحدًا: الترتيب هو المعنى، لا العدد.
#[test]
fn seq_is_an_ordering_key_not_a_step_index() {
    let Outcome::PatternCandidate(f) = ReentrancyClassic.run(&foreign_timeline()) else {
        panic!("متوقَّع إشارة")
    };

    assert_eq!((f.e2.seq, f.e1.seq, f.e5.seq, f.e3.seq), (20, 30, 50, 80));
    assert!(f.e2.seq < f.e1.seq, "`R4` قبل `R3`");
    assert!(f.e1.seq < f.e5.seq, "و`R6` بعد النداء");
    assert!(f.e5.seq < f.e3.seq, "و`R5` بعدها");

    // مضاعفة المفاتيح: الترتيب محفوظ، فالحكم محفوظ.
    let mut scaled = foreign_timeline();
    for e in &mut scaled.events {
        e.seq *= 3;
    }
    let Outcome::PatternCandidate(g) = ReentrancyClassic.run(&scaled) else {
        panic!("متوقَّع إشارة بعد المضاعفة")
    };
    assert_eq!((g.e2.seq, g.e1.seq, g.e5.seq, g.e3.seq), (60, 90, 150, 240));
    assert_eq!(g.e4, f.e4, "والسلالة لا تتأثر بالمفاتيح");
}
