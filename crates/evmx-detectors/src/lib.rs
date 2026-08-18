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
//! ## الشروط الستة — والحاجز الباقي
//!
//! `R1`·`R2` يشترطان `selector`، وهو **متاح** على أدلة الطبقة الجانبية
//! الملتقطة بـ`enableMemory`، وغائب عن الأدلة الأربع المجمَّدة. و`R6` معلَّق
//! على `R2` بنصّه («داخل `F_inner`») — فيُقيَّم حيث وُجد زوج، ولا يُقيَّم حيث
//! لم يوجد.
//!
//! فحيث لا زوج، تبقى النتيجة القصوى [`Outcome::Inconclusive`] بسبب
//! `SelectorUnavailable` كما كانت.
//!
//! ## و[`Outcome::PatternCandidate`] صار قابلًا للإنتاج
//!
//! باكتمال `E1`..`E5` يُبنى [`Finding`] متى تحققت الشروط الستة. والمسار
//! مُثبَت على دليل **مُصنَّع**.
//!
//! **ولا يعني ذلك أن الأداة كشفت ثغرة.** يعني أن المسار
//! `E1→E5 → Finding → PATTERN_CANDIDATE` قابل للتنفيذ حين يتوفر الدليل.
//! و`detector_known_positive` **لا يزال صفرًا**: لا معاملة حقيقية واحدة في
//! أدلتنا تستوفي الشروط الستة. والفرق بين الأمرين هو الفرق بين «المسار يعمل»
//! و«الأداة تكتشف».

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
    /// `R6` سقط: `F_inner` دخل، ولم تقع فيه القراءة القديمة.
    ///
    /// **نفيٌ مسنود لا تعذّر.** الشرط مُقيَّم بدليل كامل: مدى `F_inner`
    /// محدود (`exit_at`)، وأحداث التخزين داخله مقروءة، والقيمة السابقة
    /// معروفة. فالواقعة التي يطلبها `R6` **لم تقع**.
    NoStaleReadInInner {
        inner: TimelineFrameId,
        detail: MissingStaleRead,
    },
}

/// لماذا سقط `R6` — **واقعة مقيسة، لا تفسير**.
///
/// ولا تقول أيٌّ منها «العقد آمن». تقول ما لم يُرصد داخل `F_inner`، لا أكثر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingStaleRead {
    /// لا قراءة على `(addr, S)` داخل `F_inner` إطلاقًا.
    NoReadOfTarget,
    /// كُتب الـslot داخل `F_inner` **قبل** أن يُقرأ — فالقراءة ليست قديمة.
    WrittenBeforeRead,
    /// قُرئ، وقيمته **تخالف** ما قبل `R5`.
    ValueDiffers,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InconclusiveReason {
    /// `R1`·`R2` **تعذّر حسمهما**: زوجٌ مرشَّح تطابق عنوانًا وشفرةً،
    /// ومُحدِّده غائب عن الدليل.
    ///
    /// يحمل ما **أمكن** إثباته، فلا يضيع العمل ولا يُقرأ الحكم فراغًا.
    SelectorUnavailable {
        /// عدد سلاسل `R4→R3→R5` التي صمدت أمام النفي الصريح.
        surviving_chains: usize,
        /// وعدد الأزواج التي تعذّر حسمها — **سندُ التسمية**.
        undecidable_pairs: usize,
    },
    /// و`R1`·`R2` **حُسما**، ولا زوج. فـ`R6` غير مُقيَّم.
    ///
    /// # ولماذا سببٌ مستقل
    ///
    /// كان هذا يُبلَّغ `SelectorUnavailable` — وهو **وصفٌ كاذب** حين تكون
    /// المُحدِّدات متاحة وحاسمة. ورُصد على سبعة أدلة حقيقية في `B-5`،
    /// صفرُ `Unavailable` في كل نداء منها (`docs/20 §5` · `B5-D1`).
    ///
    /// واسمُ السبب جملةٌ عن الدليل. فخلطُ «لا نعرف الهوية» بـ«الهوية معلومة
    /// ولا تطابق» هو الخلطُ نفسه الذي بُني المشروع على رفضه.
    NoReentryPair {
        /// السلاسل الصامدة التي لم يُقيَّم عليها `R1`/`R2`/`R6`.
        surviving_chains: usize,
    },
    /// `R6` **لا يُحسم** من الأثر — ليس سقوطًا للشرط.
    ///
    /// والفرق هو الفرق نفسه الذي بُني عليه المشروع: «لم تقع» جملةٌ عن
    /// التنفيذ، و«لا نعرف» جملةٌ عن دليلنا.
    StaleReadUndetermined {
        inner: TimelineFrameId,
        detail: UnknownStaleRead,
    },
}

/// لماذا تعذّر حسم `R6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownStaleRead {
    /// مدى `F_inner` **مفتوح**: الأثر لا يسجّل خروجه.
    ///
    /// ولا يُفترض أنه يمتد إلى آخر الأثر — فذلك يجعل كل قراءة لاحقة «داخله».
    InnerSpanOpen,
    /// قيمة ما قبل `R5` غير معروفة (`SStore.old = None`).
    ///
    /// و`old` اختيارية بقياس: أربع كتابات من سبع وخمسين لا سابق معروف لها
    /// داخل التتبّع (`docs/12 §T-4`). فبلا قيمة سابقة لا تُجرى المقارنة.
    PriorValueUnknown,
}

// ─────────────────────────────────────────────── E1..E5

/// `E1` — النداء الخارجي.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCall {
    pub frame: TimelineFrameId,
    pub seq: u32,
    pub from: Address,
    pub to: Address,
    /// معامل القيمة — `None` حين **لا تحمله العملية** (`DELEGATECALL`
    /// و`STATICCALL`).
    ///
    /// # ولماذا `None` هنا دليلٌ تامّ لا ناقص
    ///
    /// `03 §6` يجعل `Finding` ناقص أي عنصر **غير صالح بنيويًا**. و`None`
    /// ليست نقصًا: هي الجواب الكامل عن سؤال «كم حمل هذا النداء؟» حين تكون
    /// العملية بلا معامل قيمة أصلًا.
    ///
    /// والنقص الحقيقي — تعذُّر القراءة — **لا يبلغ هذا النوع**: يوقف بناء
    /// الـtimeline بخطأ.
    pub value: Option<U256>,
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
