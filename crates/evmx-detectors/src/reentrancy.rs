//! `reentrancy.classic` — الشروط الستة كما في `docs/03 §6`، حرفيًا.
//!
//! # ما يُقيَّم وما لا يُقيَّم
//!
//! | الشرط | الحال |
//! |---|---|
//! | `R3` نداء خارجي من الإطار نفسه | **يُقيَّم** |
//! | `R4` قراءة قبله | **يُقيَّم** |
//! | `R5` كتابة بعده لنفس `(العنوان, الـslot)` | **يُقيَّم** |
//! | `R1` · `R2` | **يُقيَّمان حيث توفّر `selector`** |
//! | `R6` | **يُقيَّم حيث وُجد زوج** — نصّه «داخل `F_inner`»، و`F_inner` من `R2` |
//!
//! و«حيث وُجد زوج» قيدٌ لا تحفّظ: بلا `R1`/`R2` لا `F_inner`، وبلا `F_inner`
//! لا معنى لـ«داخله». فحيث لا زوج **لا يُقيَّم** `R6` — ولا يُعَدّ ساقطًا.
//! والفرق هو الفرق بين «لم تقع» و«لم نبحث».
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

use crate::{
    Detector, ExternalCall, Finding, InconclusiveReason, MissingStaleRead, NoFindingReason,
    Outcome, Reentry, StaleRead, StateReadBeforeCall, StateWriteAfterCall, UnknownStaleRead,
};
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
        evaluate(timeline, PairingRule::SameIdentity, self.id())
    }
}

/// إعادة الدخول **عبر دالة أخرى**: نفس `(العنوان, الشفرة)`، مُحدِّد مختلف.
///
/// # لماذا detector مستقل لا توسيعٌ لـ`classic`
///
/// توسيعُ `R1` ليقبل مُحدِّدًا مختلفًا يغيّر معنى `classic` نفسه، ويُدخل
/// أزواجًا لم يُقصَد بها. والفصل يُبقي كلَّ حدٍّ مقروءًا وحده.
///
/// # والصنف مقيس لا مفترَض
///
/// `B-5`: سبعٌ من اثنتي عشرة حادثة موثَّقة تقع هنا — منها `Lendf.Me`
/// (`0xf2b9fdb8` ⟶ `0x7dc0d1d0`)، إعادة الدخول المتقاطعة الكلاسيكية عبر
/// خُطّاف `ERC-777` (`docs/20 §4`).
///
/// # وما يشاركه مع `classic`
///
/// `R3`..`R6` و`E1`..`E5` **بلا تغيير حرف**. الفرق في `R1`/`R2` وحدهما،
/// ويُمرَّر [`PairingRule`] معاملًا.
pub struct ReentrancyCrossFunction;

impl Detector for ReentrancyCrossFunction {
    fn id(&self) -> &'static str {
        "reentrancy.cross_function"
    }

    fn run(&self, timeline: &AccessTimeline) -> Outcome {
        evaluate(timeline, PairingRule::CrossFunction, self.id())
    }
}

/// المسار المشترك: تقييدُ النطاق ثم `R3`..`R6` ثم `E1`..`E5`.
///
/// **مصدرٌ واحد للحُكمين.** ولو نُسخ لـdetector ثانٍ لتباعدت النسختان بصمت.
fn evaluate(timeline: &AccessTimeline, rule: PairingRule, detector: &'static str) -> Outcome {
    // `R1`+`R2` يعيّنان الإطارين. ووجودهما **يقيّد نطاق البحث** عن
    // السلسلة، ولا يحسم المخرَج: غيابهما يترك المسار القائم كما هو،
    // فلا حكم سابق يتغيّر لمجرد دخول هذه الطبقة.
    let (frames, scan, scoped) = scoped_chains(timeline, rule);
    if scoped.is_empty() {
        return Outcome::NoFinding {
            reason: NoFindingReason::NoReadCallWriteStructure,
        };
    }

    let mut negated: Vec<NoFindingReason> = Vec::new();
    let mut undetermined: Vec<InconclusiveReason> = Vec::new();
    let mut finding: Option<Finding> = None;
    // سلاسل صمدت **ولا زوج لها** — `R1`/`R2`/`R6` غير مُقيَّمة عليها.
    let mut unevaluated = 0usize;

    for Scoped { chain, pairs } in &scoped {
        if let Some(reason) = negate(timeline, chain) {
            negated.push(reason);
            continue;
        }
        let Some(covering) = pairs else {
            unevaluated += 1;
            continue;
        };
        let ((oi, ii), r6) = best_stale_read(timeline, chain, &frames, covering);
        let (outer_frame, inner_frame) = (&frames[oi], &frames[ii]);
        match r6 {
            // الشروط الستة كلها. و`E1`..`E5` كلها مقروءة من الأثر.
            StaleReadOutcome::Found { at, value } => {
                finding.get_or_insert_with(|| {
                    build_finding(
                        detector,
                        timeline,
                        chain,
                        outer_frame,
                        inner_frame,
                        at,
                        value,
                    )
                });
            }
            StaleReadOutcome::Absent(detail, _) => {
                negated.push(NoFindingReason::NoStaleReadInInner {
                    inner: inner_frame.id,
                    detail,
                });
            }
            StaleReadOutcome::Undetermined(detail) => {
                undetermined.push(InconclusiveReason::StaleReadUndetermined {
                    inner: inner_frame.id,
                    detail,
                });
            }
        }
    }

    // إشارةٌ بأدلتها الخمس. ولا تُبنى إلا هنا: `Finding` لا حقل اختياريًا
    // فيه إلا ما هو اختياريٌّ في الواقع (`E1.value` · `E3.old`)، فبناؤه
    // نفسه إنفاذٌ لـ`INV-1`.
    if let Some(f) = finding {
        return Outcome::PatternCandidate(Box::new(f));
    }

    // سلسلة واحدة لم يسقط أمامها نفيٌ صريح ولا زوج لها تكفي لمنع ادعاء
    // النفي: `R1`·`R2`·`R6` غير مُقيَّمة عليها.
    //
    // **والسبب يُسمّى بالدليل لا بالافتراض** (`B5-D1`): زوجٌ تعذّر حسمه
    // يعني مُحدِّدًا غائبًا؛ وصفرُ تعذّرٍ يعني أن المُحدِّدات كانت حاسمة
    // ولم تتطابق. والجملتان مختلفتان عن الدليل.
    if unevaluated > 0 {
        return Outcome::Inconclusive {
            reason: if scan.undecidable > 0 {
                InconclusiveReason::SelectorUnavailable {
                    surviving_chains: unevaluated,
                    undecidable_pairs: scan.undecidable,
                }
            } else {
                InconclusiveReason::NoReentryPair {
                    surviving_chains: unevaluated,
                }
            },
        };
    }

    // وتعذُّرُ حسم `R6` تعذُّرٌ، لا نفي.
    if let Some(reason) = undetermined.into_iter().next() {
        return Outcome::Inconclusive { reason };
    }

    Outcome::NoFinding {
        reason: negated
            .into_iter()
            .next()
            .expect("لا سلسلة صامدة ⇒ كلها منفيّة"),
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

/// **قاعدة الزوج** — ما يجعل إطارين زوجًا عند detector بعينه.
///
/// # لماذا معاملٌ لا نسختان
///
/// `R3`..`R6` واحدة في الحالتين، والفرق **في `R1`/`R2` وحدهما**. ونسخُ
/// المسار كله لـdetector ثانٍ يعيد عطب `6992e1a`: منطقٌ مكرَّر يتباعد بصمت،
/// وحارسٌ يحرس نسخته لا الشفرة (`INV-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingRule {
    /// الهوية الثلاثية كاملة — `reentrancy.classic`.
    SameIdentity,
    /// نفس `(العنوان, الشفرة)` و**مُحدِّد مختلف** — `reentrancy.cross_function`.
    ///
    /// وهذا صنفٌ مقيس لا مفترَض: سبعٌ من اثنتي عشرة حادثة موثَّقة في `B-5`
    /// منه (`docs/20 §4`).
    CrossFunction,
}

/// حكمُ القاعدة على إطارين — **ثلاثي**، كالهوية نفسها.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairVerdict {
    /// ينطبق شرط الزوج.
    Matches,
    /// لا ينطبق.
    DoesNotMatch,
    /// **لا يُحسم**: المُحدِّد غائب عن الدليل، فلا يُعرَف أهو نفسه أم غيره.
    Undecidable,
}

impl PairingRule {
    /// # المُحدِّد يُقارَن مرة واحدة
    ///
    /// تمرّ القاعدتان بـ[`match_identity`] نفسها، فلا تتكرر منطقُ الثلاثية
    /// ولا تتباعد نسختاها.
    ///
    /// و`Undecidable` **مشتركة**: غيابُ المُحدِّد يمنع الحسم في الاتجاهين —
    /// لا يُدَّعى تطابقٌ ولا اختلاف من نقصِ دليل.
    pub fn verdict(self, a: &FrameIdentity, b: &FrameIdentity) -> PairVerdict {
        match match_identity(a, b) {
            IdentityMatch::Undecidable => PairVerdict::Undecidable,
            IdentityMatch::Same => match self {
                PairingRule::SameIdentity => PairVerdict::Matches,
                PairingRule::CrossFunction => PairVerdict::DoesNotMatch,
            },
            // `Different` عند [`match_identity`] تشمل اختلاف العنوان أو
            // الشفرة. والتقاطع يشترط تطابقهما، فيُفحص هنا صراحةً.
            IdentityMatch::Different => match self {
                PairingRule::SameIdentity => PairVerdict::DoesNotMatch,
                PairingRule::CrossFunction => {
                    if a.address == b.address && a.code == b.code {
                        PairVerdict::Matches
                    } else {
                        PairVerdict::DoesNotMatch
                    }
                }
            },
        }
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
    scan_pairs(frames, PairingRule::SameIdentity)
}

/// و`R1'`+`R2'`: إطار لاحق في السلالة بنفس `(العنوان, الشفرة)` و**مُحدِّد
/// مختلف** — أساس `reentrancy.cross_function`.
pub fn scan_cross_function(frames: &[IndexedFrame]) -> ReentryScan {
    scan_pairs(frames, PairingRule::CrossFunction)
}

/// المسح بقاعدةٍ ما — **المصدر الوحيد** لكلتيهما.
fn scan_pairs(frames: &[IndexedFrame], rule: PairingRule) -> ReentryScan {
    let mut pairs = Vec::new();
    let mut undecidable = 0usize;

    for (oi, outer) in frames.iter().enumerate() {
        for (ii, inner) in frames.iter().enumerate() {
            if oi == ii || !inner.ancestors.contains(&outer.id) {
                continue;
            }
            match rule.verdict(&outer.identity, &inner.identity) {
                PairVerdict::Matches => pairs.push((oi, ii)),
                PairVerdict::Undecidable => undecidable += 1,
                PairVerdict::DoesNotMatch => {}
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
    scoped_chains(t, PairingRule::SameIdentity)
        .2
        .into_iter()
        .map(|s| s.chain)
        .collect()
}

/// السلاسل المعتبَرة، **ومع كلٍّ إطارها الداخلي** إن غطّاها زوج.
///
/// وهذا هو المصدر الوحيد: يستعمله [`Detector::run`] والعدّادات المكشوفة
/// للاختبار. و`None` تعني «لا زوج أصلًا» — أي أن `R1`/`R2`/`R6` غير مُقيَّمة،
/// لا أنها سقطت.
fn scoped_chains(
    t: &AccessTimeline,
    rule: PairingRule,
) -> (Vec<IndexedFrame>, ReentryScan, Vec<Scoped>) {
    let frames = index_frames(t);
    let scan = scan_pairs(&frames, rule);

    let mut out = Vec::new();
    for chain in collect_chains(t) {
        // `R1`+`R2` يعيّنان الإطارين، ووجودهما **يقيّد نطاق البحث** لا يحسم
        // المخرَج. وغيابهما يترك المسار القائم كما هو.
        if scan.pairs.is_empty() {
            out.push(Scoped { chain, pairs: None });
        } else {
            let covering = covering_pairs(&chain, &frames, &scan.pairs);
            if !covering.is_empty() {
                out.push(Scoped {
                    chain,
                    pairs: Some(covering),
                });
            }
        }
    }
    (frames, scan, out)
}

/// سلسلة معتبَرة، ومعها زوج `(F_outer, F_inner)` **إن** غطّاها.
///
/// و`None` تعني «لا زوج أصلًا» — أي أن `R1`/`R2`/`R6` **غير مُقيَّمة** على
/// هذه السلسلة، لا أنها سقطت عليها.
struct Scoped {
    chain: Chain,
    /// `None` = لا زوج في الأثر أصلًا ⇒ `R1`/`R2`/`R6` غير مُقيَّمة.
    /// و`Some` لا تكون فارغة أبدًا: السلسلة غير المغطّاة تُسقَط.
    pairs: Option<Vec<(usize, usize)>>,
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
    /// حصيلة `R6` لكل سلسلة معتبَرة — **بالمسار الذي يستعمله `run`**.
    ///
    /// `None` تعني «لا زوج يغطّيها»، أي أن `R6` **لم يُقيَّم** — لا أنه سقط.
    pub fn stale_reads_in_scope(
        &self,
        t: &AccessTimeline,
    ) -> Vec<(ChainFacts, Option<StaleReadOutcome>)> {
        let (frames, _, scoped) = scoped_chains(t, PairingRule::SameIdentity);
        scoped
            .iter()
            .map(|Scoped { chain, pairs }| {
                let facts = ChainFacts {
                    addr: chain.addr,
                    slot: chain.slot,
                    read: chain.read,
                    call: chain.call,
                    write: chain.write,
                };
                (
                    facts,
                    pairs
                        .as_ref()
                        .map(|c| best_stale_read(t, chain, &frames, c).1),
                )
            })
            .collect()
    }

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
fn covering_pairs(
    chain: &Chain,
    frames: &[IndexedFrame],
    pairs: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    pairs
        .iter()
        .filter(|(oi, ii)| {
            let (outer, inner) = (&frames[*oi], &frames[*ii]);
            chain.addr == outer.identity.address
                && chain.read >= outer.enter_at
                && chain.call <= inner.enter_at
        })
        .copied()
        .collect()
}

/// حصيلة `R6` على **كل** زوج مغطٍّ — ثم طيُّها بأولوية ثلاثية.
///
/// # لماذا كلُّها لا أوّلها — `B5-D2`
///
/// `03 §6` في `R2`: «إطار **لاحق** `F_inner` في سلالة `F_outer`». والصيغة
/// **وجودية**: يكفي أن يوجد إطارٌ كذلك. وكان الاختيار يقع على **أول** زوج
/// مغطٍّ، فيُحسم `R6` على إطارٍ قد لا يكون المقصود.
///
/// والقياس على `Lendf.Me`: عشرُ سلاسل لها زوجٌ مغطٍّ يقرأ الهدف، **وفي صفرٍ
/// منها كان الأولُ هو ذاك** (`docs/22 §4`). فليس تقريبًا بل تضييقٌ لا يسنده
/// النصّ.
///
/// # والطيّ ثلاثي لا ثنائي
///
/// `Found` يعلو، ثم `Undetermined`، ثم `Absent`. فزوجٌ لم يُحسم **يمنع**
/// ادعاء الغياب: نفيٌ مع بقاء احتمالٍ غير مفحوص نفيٌ بلا سند.
fn best_stale_read(
    t: &AccessTimeline,
    chain: &Chain,
    frames: &[IndexedFrame],
    covering: &[(usize, usize)],
) -> ((usize, usize), StaleReadOutcome) {
    let mut fallback: Option<((usize, usize), StaleReadOutcome)> = None;
    for pair in covering {
        let outcome = evaluate_r6(t, chain, &frames[pair.1]);
        match outcome {
            StaleReadOutcome::Found { .. } => return (*pair, outcome),
            StaleReadOutcome::Undetermined(_) => fallback = Some((*pair, outcome)),
            StaleReadOutcome::Absent(..) => {
                if fallback.is_none() {
                    fallback = Some((*pair, outcome));
                }
            }
        }
    }
    fallback.expect("لا تُستدعى على قائمة فارغة")
}

/// `E1`..`E5` من السلسلة وزوجها وقراءتها القديمة.
///
/// # لا حقل اختياريًا في المُدخل
///
/// كل ما تحتاجه هذه الدالة **مقروء من الأثر**: مواضع الأحداث الثلاثة من
/// [`Chain`]، والسلالة من [`IndexedFrame`]، والقراءة القديمة من `R6`. فلا
/// موضع لتخمين ولا لقيمة افتراضية.
fn build_finding(
    detector: &'static str,
    t: &AccessTimeline,
    chain: &Chain,
    outer: &IndexedFrame,
    inner: &IndexedFrame,
    stale_at: usize,
    stale_value: B256,
) -> Finding {
    let call_event = &t.events[chain.call];
    let AccessKind::CallEnter {
        from, to, value, ..
    } = &call_event.kind
    else {
        unreachable!("الفهرس من `collect_chains`");
    };
    let AccessKind::SLoad {
        value: read_value, ..
    } = &t.events[chain.read].kind
    else {
        unreachable!("الفهرس من `collect_chains`");
    };
    let AccessKind::SStore { old, new, .. } = &t.events[chain.write].kind else {
        unreachable!("الفهرس من `collect_chains`");
    };

    // السلالة من `F_outer` إلى `F_inner` — لا من الجذر.
    let lineage = {
        let start = inner
            .ancestors
            .iter()
            .position(|f| *f == outer.id)
            .expect("`F_inner` في سلالة `F_outer` بحكم `R2`");
        let mut path: Vec<TimelineFrameId> = inner.ancestors[start..].to_vec();
        path.push(inner.id);
        path
    };

    Finding {
        detector,
        e1: ExternalCall {
            frame: call_event.frame,
            seq: call_event.seq,
            from: *from,
            to: *to,
            value: *value,
        },
        e2: StateReadBeforeCall {
            addr: chain.addr,
            slot: chain.slot,
            value: *read_value,
            seq: t.events[chain.read].seq,
        },
        e3: StateWriteAfterCall {
            addr: chain.addr,
            slot: chain.slot,
            old: *old,
            new: *new,
            seq: t.events[chain.write].seq,
        },
        e4: Reentry {
            outer: outer.id,
            inner: inner.id,
            lineage,
        },
        e5: StaleRead {
            frame: inner.id,
            addr: chain.addr,
            slot: chain.slot,
            stale_value,
            seq: t.events[stale_at].seq,
        },
    }
}

// ═══════════════════════════════════════════════════════ `R6`

/// حصيلة `R6` — **ثلاثية**، كسائر ما في هذا المشروع.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleReadOutcome {
    /// قراءة على `(addr, S)` داخل `F_inner`، **قبل أي كتابة**، بقيمة ما قبل
    /// `R5`. أي أن الإطار المُعيد للدخول رأى الحالة **القديمة**.
    Found { at: usize, value: B256 },
    /// الواقعة **لم تقع** — نفيٌ مسنود بدليل كامل.
    Absent(MissingStaleRead, Option<usize>),
    /// الدليل **لا يحسم**.
    Undetermined(UnknownStaleRead),
}

/// `R6`: «داخل `F_inner`: `SLoad(addr, S)` قبل أي `SStore(addr, S)`، وبقيمة
/// تساوي ما قبل `R5`» — `03 §6` حرفيًا.
///
/// # «داخل» تعني المدى، لا الإطار وحده
///
/// المسح على `[enter_at, exit_at]` — أي شجرة تنفيذ `F_inner` كاملة، بما فيها
/// ما استدعاه. والتصفية على `addr` تُبقي أحداث صاحب التخزين وحده، فيشمل ذلك
/// `DELEGATECALL` الذي يبقي المخزن للمُستدعِي.
///
/// # ولا يُحسم ما لا دليل عليه
///
/// مدًى مفتوح أو قيمةٌ سابقة مجهولة ⇒ [`StaleReadOutcome::Undetermined`]. ولو
/// عوملت أيٌّ منهما «غيابًا» لصار نقصُ الدليل نفيًا.
fn evaluate_r6(t: &AccessTimeline, chain: &Chain, inner: &IndexedFrame) -> StaleReadOutcome {
    let AccessKind::SStore { old, .. } = &t.events[chain.write].kind else {
        unreachable!("الفهرس من `collect_chains`");
    };
    let Some(prior) = old else {
        return StaleReadOutcome::Undetermined(UnknownStaleRead::PriorValueUnknown);
    };
    let Some(end) = inner.exit_at else {
        return StaleReadOutcome::Undetermined(UnknownStaleRead::InnerSpanOpen);
    };

    for (at, event) in t
        .events
        .iter()
        .enumerate()
        .take(end + 1)
        .skip(inner.enter_at)
    {
        match &event.kind {
            // كتابةٌ سبقت القراءة ⇒ ما بعدها ليس «قديمًا».
            AccessKind::SStore { addr, slot, .. } if *addr == chain.addr && *slot == chain.slot => {
                return StaleReadOutcome::Absent(MissingStaleRead::WrittenBeforeRead, Some(at));
            }
            AccessKind::SLoad { addr, slot, value }
                if *addr == chain.addr && *slot == chain.slot =>
            {
                return if value == prior {
                    StaleReadOutcome::Found { at, value: *value }
                } else {
                    StaleReadOutcome::Absent(MissingStaleRead::ValueDiffers, Some(at))
                };
            }
            _ => {}
        }
    }
    StaleReadOutcome::Absent(MissingStaleRead::NoReadOfTarget, None)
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
