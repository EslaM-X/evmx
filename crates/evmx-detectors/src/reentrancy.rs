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
use evmx_trace::timeline::{
    AccessKind, AccessTimeline, CallKind, ExitOutcome, SelectorEvidence, TimelineFrameId,
};

pub struct ReentrancyClassic;

impl Detector for ReentrancyClassic {
    fn id(&self) -> &'static str {
        "reentrancy.classic"
    }

    fn run(&self, timeline: &AccessTimeline) -> Outcome {
        // `R1`+`R2` يعيّنان الإطارين. ووجودهما **يقيّد نطاق البحث** عن
        // السلسلة، ولا يحسم المخرَج: غيابهما يترك المسار القائم كما هو،
        // فلا حكم سابق يتغيّر لمجرد دخول هذه الطبقة.
        let chains = chains_in_scope(timeline);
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

/// هوية إطار كما يعرّفها `R1`: `(address, code_address, selector)`.
///
/// # طبقةٌ موصولة **تقييدَ نطاق**، لا بوابةَ خروج
///
/// [`Detector::run`] يستدعيها عبر [`chains_in_scope`]. والصيغة مقصودة: وضعُها
/// بوابةَ خروج مبكرة جعل مسارات النفي الصريح — `OnlyStaticCallsBetween`
/// و`ExternalCallReverted` و`GuardDetected` — **غير قابلة للوصول** على كل
/// مدخلاتنا، إذ لا تداخل بنفس الهوية في أيٍّ منها. فستة اختبارات قائمة صارت
/// تعطي حكمًا واحدًا. وذلك **إعادة تعريف لعقد الـdetector** لا إضافةَ شرط.
///
/// فالوصل القائم **يحصر أين يُبحَث** ولا يحسم مخرَجًا: غياب الزوج يترك المسار
/// كما كان، فلا حكم سابق يتغيّر لمجرد دخول هذه الطبقة.
///
/// وأثره مُثبَت في الاتجاهين على دليلين: `9102` يحصر `5 → 0`، و`9103` يحصر
/// **ويُبقي** `7 → 1`. والثاني وحده يفرّق الوصلَ العامل عن حاجزٍ معطَّل يرفض
/// كل شيء.
///
/// `03 §6` يعيّن `F_outer` بهذه الثلاثة، و`R2` يطلب إطارًا لاحقًا **بنفسها**.
/// فالهوية تُبنى أولًا، ثم يُبحث عن العلاقة — لا العكس.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameIdentity {
    /// صاحب التخزين. يبقى للمستدعي في `DELEGATECALL`/`CALLCODE`.
    pub address: Address,
    /// عنوان الشفرة المنفَّذة.
    pub code: Address,
    pub selector: SelectorEvidence,
}

/// نتيجة مقارنة هويتين — **ثلاثية**، كالمُحدِّد نفسه.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMatch {
    Same,
    Different,
    /// العنوان والشفرة يتطابقان، والمُحدِّد **غائب عن الدليل** في أحدهما.
    Undecidable,
}

/// # القاعدة الحاكمة
///
/// * `Known(x)` ↔ `Known(x)` ⇒ تطابق.
/// * `NoCalldata` ↔ `NoCalldata` ⇒ **تطابق** — هوية معلومة `(code, بلا
///   بيانات)`، وهي شكل الـreentrancy عبر `fallback`. ومعاملتها حاجزًا تُسقط
///   أشهر أنماطها.
/// * `Unavailable` طرفًا ⇒ **`Undecidable`** — لا تطابق ولا تخالف. وتحويلها
///   إلى أيٍّ منهما يخلط «لا نعرف» بـ«لا يوجد».
///
/// والعنوان والشفرة يُفحصان **أولًا**: اختلافهما يحسم `Different` بلا حاجة
/// إلى المُحدِّد إطلاقًا.
pub fn match_identity(a: &FrameIdentity, b: &FrameIdentity) -> IdentityMatch {
    if a.address != b.address || a.code != b.code {
        return IdentityMatch::Different;
    }
    match (a.selector, b.selector) {
        (SelectorEvidence::Unavailable, _) | (_, SelectorEvidence::Unavailable) => {
            IdentityMatch::Undecidable
        }
        (SelectorEvidence::NoCalldata, SelectorEvidence::NoCalldata) => IdentityMatch::Same,
        (SelectorEvidence::Known(x), SelectorEvidence::Known(y)) if x == y => IdentityMatch::Same,
        _ => IdentityMatch::Different,
    }
}

/// إطار دخل فعلًا، بهويته وسلالته.
#[derive(Debug, Clone)]
pub struct IndexedFrame {
    pub id: TimelineFrameId,
    pub identity: FrameIdentity,
    /// موضع حدث الدخول — يحدّ **مدى** السلسلة بين الإطارين.
    pub enter_at: usize,
    /// وموضع خروجه — **`Option` عمدًا**.
    ///
    /// `None` تعني أن الأثر **لا يسجّل** خروجًا لهذا الإطار: تتبّعٌ بُتِر عند
    /// حدّ الخطوات، أو إطارٌ لم يُغلَق. وهي «لا نعرف أين ينتهي»، لا «ينتهي
    /// عند الصفر» ولا «ينتهي بنهاية الأثر».
    ///
    /// والفرق حامل: `R6` يسأل عمّا يقع **داخل** `F_inner`. ومدًى مفتوحٌ
    /// يُعامَل كأنه ممتدّ إلى آخر الأثر يجعل كل قراءة لاحقة «داخله» — فيُنتج
    /// إثباتًا من جهل.
    pub exit_at: Option<usize>,
    /// أسلافه من الجذر إلى المُصدِر — يجيب «هل هذا داخل ذاك؟».
    pub ancestors: Vec<TimelineFrameId>,
}

/// يفهرس الإطارات بالمرور على الأحداث، وبناء مكدس السلالة من
/// `CallEnter`/`CallExit`.
///
/// السلالة لا تُشتق من `frame` وحده: حقلُ الحدث هو **المستدعى**، ولا يقول من
/// أصدره. والمكدس هو ما يعطي العلاقة.
pub fn index_frames(t: &AccessTimeline) -> Vec<IndexedFrame> {
    let mut out: Vec<IndexedFrame> = Vec::new();
    let mut stack: Vec<TimelineFrameId> = Vec::new();
    // فهارس الإطارات المفتوحة في `out` — بها يُسنَد الخروج إلى صاحبه،
    // مزاوجةً بنيوية بين الدخول والخروج.
    //
    // والبحث بالمعرّف **يكافئه اليوم**: `TimelineFrameId` يُزاد لكل إطار فلا
    // يتكرر، و`CallExit` يحمل معرّف الخارج. وهذا **مقيس**: طفرةٌ تستبدل
    // المكدس ببحثٍ بالمعرّف لا تُسقط اختبارًا واحدًا.
    //
    // فالاختيار هنا بنيوي لا تصحيحي، ولا تثبّته الاختبارات. وذُكر كي لا
    // يُقرأ المكدس حارسًا لخطأ لا يقع.
    let mut open: Vec<usize> = Vec::new();

    for (at, event) in t.events.iter().enumerate() {
        match &event.kind {
            AccessKind::CallEnter {
                to, code, selector, ..
            } => {
                open.push(out.len());
                out.push(IndexedFrame {
                    id: event.frame,
                    enter_at: at,
                    exit_at: None,
                    identity: FrameIdentity {
                        address: *to,
                        code: *code,
                        selector: *selector,
                    },
                    ancestors: stack.clone(),
                });
                stack.push(event.frame);
            }
            AccessKind::CallExit { .. } => {
                stack.pop();
                // خروجٌ بلا إطار مفتوح يُهمَل: الجذر لا يُسجَّل في `out`.
                if let Some(i) = open.pop() {
                    out[i].exit_at = Some(at);
                }
            }
            _ => {}
        }
    }
    out
}

/// حصيلة `R1`+`R2`.
pub struct ReentryScan {
    /// أزواج `(فهرس outer, فهرس inner)` تطابقت هويتاهما، و`inner` في سلالة
    /// `outer`.
    pub pairs: Vec<(usize, usize)>,
    /// أزواج مرشَّحة تعذّر حسمها لغياب المُحدِّد.
    pub undecidable: usize,
}

/// `R1` + `R2`: إطار لاحق **في سلالة** `F_outer` بنفس الهوية.
///
/// و«في السلالة» شرط لا تجميل: نداءان متتاليان لنفس العقد **إخوة**، ولا
/// إعادة دخول بينهما. الخلط بينهما مصدر false positive مباشر.
pub fn scan_reentry(frames: &[IndexedFrame]) -> ReentryScan {
    let mut pairs = Vec::new();
    let mut undecidable = 0usize;

    for (oi, outer) in frames.iter().enumerate() {
        for (ii, inner) in frames.iter().enumerate() {
            if oi == ii || !inner.ancestors.contains(&outer.id) {
                continue;
            }
            match match_identity(&outer.identity, &inner.identity) {
                IdentityMatch::Same => pairs.push((oi, ii)),
                IdentityMatch::Undecidable => undecidable += 1,
                IdentityMatch::Different => {}
            }
        }
    }
    ReentryScan { pairs, undecidable }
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

/// وقائع سلسلة `R4 → R3 → R5` كما بناها [`collect_chains`] — **للاختبار**.
///
/// [`Chain`] خاصّة عمدًا: لا يبني الحكمُ شيئًا على مواضع الأحداث. وهذه نسخة
/// للقراءة وحدها، تُخرِج ما يكفي للتحقق من **مضمون** `R3` لا من عدده.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainFacts {
    pub addr: Address,
    pub slot: B256,
    /// موضع `R4` — القراءة.
    pub read: usize,
    /// موضع `R3` — النداء الخارجي بين القراءة والكتابة.
    pub call: usize,
    /// موضع `R5` — الكتابة.
    pub write: usize,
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

/// السلاسل المعتبَرة — **المصدر الوحيد للتقييد**.
///
/// يستعملها [`Detector::run`] والعدّاد المكشوف للاختبار معًا. وتكرارُ المنطق
/// في الاثنين كان عيبًا حقيقيًا: طفرةٌ تُعطّل التقييد في `run` وحده لم تُسقط
/// اختبارًا واحدًا، لأن العدّاد يحسبه بنسخته الخاصة. فالحارس كان يحرس
/// دالةً مساعدة لا الوصل.
fn chains_in_scope(t: &AccessTimeline) -> Vec<Chain> {
    let frames = index_frames(t);
    let scan = scan_reentry(&frames);

    let mut chains = collect_chains(t);
    // `R1`+`R2` يعيّنان الإطارين، ووجودهما **يقيّد نطاق البحث** لا يحسم
    // المخرَج. وغيابهما يترك المسار القائم كما هو.
    if !scan.pairs.is_empty() {
        chains.retain(|c| within_reentry(c, &frames, &scan.pairs));
    }
    chains
}

impl ReentrancyClassic {
    /// عدد السلاسل **قبل** التقييد — للاختبار وحده.
    pub fn chain_count_unrestricted(&self, t: &AccessTimeline) -> usize {
        collect_chains(t).len()
    }

    /// وعددها **بعد** التقييد، **بالمسار نفسه الذي يستعمله `run`**.
    ///
    /// المرور بـ[`chains_in_scope`] لا بنسخة ثانية هو ما يجعل هذا العدّاد
    /// حارسًا للوصل، لا لدالة موازية.
    pub fn chain_count_within_pairs(&self, t: &AccessTimeline) -> usize {
        chains_in_scope(t).len()
    }

    /// ووقائعها — **بالمسار نفسه أيضًا**.
    ///
    /// العدّاد وحده لا يثبت `R3`: «سلسلة واحدة نجت» لا يقول إن النداء بينهما
    /// صادرٌ من صاحب التخزين، ولا أنه يقع بين القراءة والكتابة. وإعادةُ
    /// اشتقاق السلسلة داخل الاختبار هي عين العطب الذي أسقط هذا العدّاد نفسه
    /// من قبل: حارسٌ يحرس نسخته لا الشفرة.
    pub fn chains_in_scope_facts(&self, t: &AccessTimeline) -> Vec<ChainFacts> {
        chains_in_scope(t)
            .iter()
            .map(|c| ChainFacts {
                addr: c.addr,
                slot: c.slot,
                read: c.read,
                call: c.call,
                write: c.write,
            })
            .collect()
    }
}

/// هل تقع السلسلة **داخل** زوج إعادة دخول؟
///
/// `03 §6` يضع `R4` و`R3` و`R5` على تخزين `F_outer`، و`F_inner` داخل شجرة
/// `R3`. فالسلسلة المعتبَرة هي ما كان على **عنوان الزوج** وبين **دخول
/// الإطارين**.
///
/// وهذا **تقييد نطاق لا حكم**: لا يُسقط سلسلة إلى نفي، ولا يرفع أخرى إلى
/// إشارة. يحصر البحث حيث يعني `R1`+`R2` شيئًا.
fn within_reentry(chain: &Chain, frames: &[IndexedFrame], pairs: &[(usize, usize)]) -> bool {
    pairs.iter().any(|(oi, ii)| {
        let (outer, inner) = (&frames[*oi], &frames[*ii]);
        chain.addr == outer.identity.address
            && chain.read >= outer.enter_at
            && chain.call <= inner.enter_at
    })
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
