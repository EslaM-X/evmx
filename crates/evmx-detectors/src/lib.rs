//! # evmx-detectors
//!
//! `Detector` trait + `reentrancy.classic` — أول مستهلك حقيقي لـ`AccessTimeline`.
//!
//! ## دالة نقية: IR → حكم
//!
//! `docs/03 §2`: هذه الـcrate ممنوعة من **كل** I/O. لا شبكة، ولا ملفات، ولا
//! ساعة. مدخلها timeline مبنية، ومخرجها حكم — فيكون الحكم دالةً في الدليل
//! وحده، ويُعاد إنتاجه بإعادة تمرير المدخل نفسه.
//!
//! ## المخرَج ثلاثي، لا ثنائي
//!
//! [`Outcome`] بثلاث حالات (`D-42` · `G-a`). إجبارها على اثنتين يحوّل نقص
//! الدليل إلى **نفي كاذب**، وهو ما يمنعه `F-b` حرفيًا.
//!
//! ## وثلاثة من ستة شروط محجوبة اليوم
//!
//! `R1` و`R2` يشترطان `selector`، وهو غير مشتق من `structLogs` الملتقطة
//! بـ`disableMemory` — صفر ظهور لحقل `memory` في 41,751 خطوة. و`R6` معلَّق
//! على `R2` بنصّه («داخل `F_inner`»). راجع `docs/13`.
//!
//! فالنتيجة القصوى الممكنة على أدلتنا اليوم هي [`Outcome::Inconclusive`]،
//! و[`Outcome::PatternCandidate`] **غير قابل للإنتاج**. هذا وصف حالة الدليل،
//! لا نقص في هذه الشفرة.

#![forbid(unsafe_code)]

pub mod reentrancy;

use evmx_core::{Address, B256, U256};
use evmx_trace::timeline::{AccessTimeline, TimelineFrameId};

/// عقد كل detector: دالة من الدليل إلى حكم، بلا حالة وبلا I/O.
pub trait Detector {
    /// معرّف مستقر يظهر في الـproof لاحقًا.
    fn id(&self) -> &'static str;

    fn run(&self, timeline: &AccessTimeline) -> Outcome;
}

/// حكم الـdetector — **ثلاثي**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// إشارة بأدلة كاملة. لا ادعاء أقوى (`06 v0.4`).
    ///
    /// مُغلَّفة في `Box` لأن `Finding` يحمل `E1..E5` كاملة (432 بايت)، وحمل
    /// ذلك في كل `Outcome` — وأغلبها نفي أو تعذّر — إهدار بلا مقابل.
    PatternCandidate(Box<Finding>),
    /// **نفي مسنود**: شرط سقط، والسبب مسمّى.
    NoFinding { reason: NoFindingReason },
    /// **الدليل لا يحسم.** ليست نفيًا ولا إثباتًا.
    Inconclusive { reason: InconclusiveReason },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoFindingReason {
    /// لا ترتيب «قراءة ← نداء ← كتابة» على أي `(عنوان, slot)`.
    NoReadCallWriteStructure,
    /// النداء الخارجي ارتدّ، فالتنفيذ رجع للخلف.
    ExternalCallReverted { frame: TimelineFrameId },
    /// النداءات المتخللة كلها `STATICCALL` — لا يمكن الكتابة عبرها.
    OnlyStaticCallsBetween,
    /// نمط mutex: الـslot ضُبط بقيمة غير صفرية قبل النداء وأُعيد بعده.
    GuardDetected { addr: Address, slot: B256 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InconclusiveReason {
    /// `R1`·`R2`·`R6` تحتاج `selector` وهو غير موجود في الدليل.
    ///
    /// يحمل ما **أمكن** إثباته، فلا يضيع العمل ولا يُقرأ الحكم فراغًا.
    SelectorUnavailable {
        /// عدد سلاسل `R4→R3→R5` التي صمدت أمام النفي الصريح.
        surviving_chains: usize,
    },
}

// ─────────────────────────────────────────────── E1..E5

/// `E1` — النداء الخارجي.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCall {
    pub frame: TimelineFrameId,
    pub seq: u32,
    pub from: Address,
    pub to: Address,
    pub value: U256,
}

/// `E2` — القراءة قبل النداء.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateReadBeforeCall {
    pub addr: Address,
    pub slot: B256,
    pub value: B256,
    pub seq: u32,
}

/// `E3` — الكتابة بعد النداء.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateWriteAfterCall {
    pub addr: Address,
    pub slot: B256,
    pub old: Option<B256>,
    pub new: B256,
    pub seq: u32,
}

/// `E4` — إعادة الدخول: السلالة من `F_outer` إلى `F_inner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reentry {
    pub outer: TimelineFrameId,
    pub inner: TimelineFrameId,
    pub lineage: Vec<TimelineFrameId>,
}

/// `E5` — القراءة القديمة داخل `F_inner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleRead {
    pub frame: TimelineFrameId,
    pub addr: Address,
    pub slot: B256,
    pub stale_value: B256,
    pub seq: u32,
}

/// إشارة بأدلتها الخمس.
///
/// # لماذا الحقول الخمسة إلزامية
///
/// `03 §6`: «`Finding` ناقص أي عنصر من `E1..E5` **غير صالح بنيويًا**». وهذا
/// النوع ينفّذ ذلك **على مستوى الأنواع** لا بفحص وقت التشغيل: لا حقل
/// اختياريًا، فلا سبيل لبناء `Finding` ناقص أصلًا (`INV-1` · `G-d`).
///
/// وأثره اليوم مباشر: `E4` و`E5` يحتاجان `F_inner`، و`F_inner` محجوب — فلا
/// `Finding` يُبنى على أدلتنا. **الحاجز في الدليل، والنوع يعكسه بأمانة.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub detector: &'static str,
    pub e1: ExternalCall,
    pub e2: StateReadBeforeCall,
    pub e3: StateWriteAfterCall,
    pub e4: Reentry,
    pub e5: StaleRead,
}
