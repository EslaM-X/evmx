//! `reentrancy.classic` — الشروط الستة كما في `docs/03 §6`، حرفيًا.
//!
//! # ما يُقيَّم وما لا يُقيَّم
//!
//! | الشرط | الحال |
//! |---|---|
//! | `R3` نداء خارجي من الإطار نفسه | **يُقيَّم** |
//! | `R4` قراءة قبله | **يُقيَّم** |
//! | `R5` كتابة بعده لنفس `(العنوان, الـslot)` | **يُقيَّم** |
//! | `R1` · `R2` | **محجوبان** — يشترطان `selector` |
//! | `R6` | **محجوب** — نصّه «داخل `F_inner`»، و`F_inner` من `R2` |
//!
//! ولا يُضاف «ذكاء» من عندنا: مطابقة `F_inner` على `(address, code_address)`
//! بلا `selector` مطابقةٌ أضعف تنتج إطارًا قد لا يكون هو، فتُستبدل بحكم
//! `Inconclusive` (`G-a`).
//!
//! # وحالات النفي الصريح تعمل بلا `selector`
//!
//! لأن النفي يحتاج **شرطًا واحدًا يسقط**، والإشارة تحتاج الستة. فما يلي
//! مُقيَّم بالكامل: غياب الترتيب، وارتداد النداء، وكون المتخلل `STATICCALL`
//! وحده، ونمط الحارس.

use crate::{Detector, InconclusiveReason, NoFindingReason, Outcome};
use evmx_core::{Address, B256};
use evmx_trace::timeline::{AccessKind, AccessTimeline, CallKind, ExitOutcome, TimelineFrameId};

pub struct ReentrancyClassic;

impl Detector for ReentrancyClassic {
    fn id(&self) -> &'static str {
        "reentrancy.classic"
    }

    fn run(&self, timeline: &AccessTimeline) -> Outcome {
        let chains = collect_chains(timeline);
        if chains.is_empty() {
            return Outcome::NoFinding {
                reason: NoFindingReason::NoReadCallWriteStructure,
            };
        }

        let mut negated: Vec<NoFindingReason> = Vec::new();
        let mut surviving = 0usize;

        for chain in &chains {
            match negate(timeline, chain) {
                Some(reason) => negated.push(reason),
                None => surviving += 1,
            }
        }

        // سلسلة واحدة لم يسقط أمامها نفيٌ صريح تكفي لمنع ادعاء النفي:
        // بقيتها معلَّقة على `R1`·`R2`·`R6` المحجوبة.
        if surviving > 0 {
            return Outcome::Inconclusive {
                reason: InconclusiveReason::SelectorUnavailable {
                    surviving_chains: surviving,
                },
            };
        }

        Outcome::NoFinding {
            reason: negated
                .into_iter()
                .next()
                .expect("لا سلسلة صامدة ⇒ كلها منفيّة"),
        }
    }
}

/// سلسلة `R4 → R3 → R5` على `(عنوان, slot)` واحد.
#[derive(Debug, Clone)]
struct Chain {
    addr: Address,
    slot: B256,
    read: usize,
    call: usize,
    write: usize,
}

/// `R4` قراءة، ثم `R3` نداء **صادر من العنوان نفسه**، ثم `R5` كتابة لنفس
/// الـslot. الترتيب بـ`seq` كما تشترط `03 §6`.
fn collect_chains(t: &AccessTimeline) -> Vec<Chain> {
    let mut out = Vec::new();
    for (read, event) in t.events.iter().enumerate() {
        let AccessKind::SLoad { addr, slot, .. } = &event.kind else {
            continue;
        };
        let Some(write) = t.events.iter().skip(read + 1).position(|e| {
            matches!(&e.kind, AccessKind::SStore { addr: w, slot: s, .. } if w == addr && s == slot)
        }) else {
            continue;
        };
        let write = read + 1 + write;

        // `R3` — نداء بينهما صادر من العنوان نفسه.
        let call = t.events[read + 1..write]
            .iter()
            .position(|e| matches!(&e.kind, AccessKind::CallEnter { from, .. } if from == addr));
        let Some(call) = call else { continue };

        out.push(Chain {
            addr: *addr,
            slot: *slot,
            read,
            call: read + 1 + call,
            write,
        });
    }
    out
}

/// النفي الصريح — كل ما لا يحتاج `selector`.
fn negate(t: &AccessTimeline, chain: &Chain) -> Option<NoFindingReason> {
    let AccessKind::CallEnter { kind, .. } = &t.events[chain.call].kind else {
        unreachable!("الفهرس من `collect_chains`");
    };

    // «`F_inner` تحت `StaticCall` (لا يمكن أن يكتب)» — النداء المتخلل الوحيد
    // من نوع `STATICCALL` لا يفتح طريقًا للكتابة.
    if *kind == CallKind::StaticCall {
        let any_call = t.events[chain.read + 1..chain.write].iter().any(|e| {
            matches!(&e.kind, AccessKind::CallEnter { from, kind: CallKind::Call, .. }
                     if *from == chain.addr)
        });
        if !any_call {
            return Some(NoFindingReason::OnlyStaticCallsBetween);
        }
    }

    // «الـcall الخارجي فشل وردّ التنفيذ للخلف».
    // معرّف الإطار على **الحدث** لا على نوعه: `CallEnter.frame` هو المستدعى.
    let frame = t.events[chain.call].frame;
    if exited_reverted(t, frame, chain.call) {
        return Some(NoFindingReason::ExternalCallReverted { frame });
    }

    // «وجود حارس: نفس الـslot كُتب بقيمة non-zero قبل R3 وأُعيد بعده».
    if guard_detected(t, chain) {
        return Some(NoFindingReason::GuardDetected {
            addr: chain.addr,
            slot: chain.slot,
        });
    }

    None
}

/// هل خرج الإطار المُنشأ عند `enter_at` بارتداد؟
fn exited_reverted(t: &AccessTimeline, frame: TimelineFrameId, enter_at: usize) -> bool {
    t.events
        .iter()
        .skip(enter_at + 1)
        .find(|e| e.frame == frame && matches!(e.kind, AccessKind::CallExit { .. }))
        .is_some_and(|e| {
            matches!(
                e.kind,
                AccessKind::CallExit {
                    outcome: ExitOutcome::Reverted
                }
            )
        })
}

/// نمط mutex: كتابة غير صفرية للـslot **قبل** النداء، وتصفير **بعده**.
fn guard_detected(t: &AccessTimeline, chain: &Chain) -> bool {
    let set_before = t.events[..chain.call].iter().any(|e| {
        matches!(&e.kind, AccessKind::SStore { addr, slot, new, .. }
                 if *addr == chain.addr && *slot == chain.slot && !new.is_zero())
    });
    let cleared_after = t.events[chain.call..].iter().any(|e| {
        matches!(&e.kind, AccessKind::SStore { addr, slot, new, .. }
                 if *addr == chain.addr && *slot == chain.slot && new.is_zero())
    });
    set_before && cleared_after
}
