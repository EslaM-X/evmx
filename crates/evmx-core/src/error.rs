//! أخطاء الـdomain المشتركة.
//!
//! قاعدة docs/03 §8: المكتبات تستخدم `thiserror` ولا تستخدم `anyhow` إطلاقًا.
//! كل خطأ يحمل ما يكفي لتشخيصه بلا تخمين — رسالة عامة تعني تحقيقًا يدويًا لاحقًا.

use thiserror::Error;

/// خطأ في قراءة JSON بالقواعد الصارمة في `docs/05 §3`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CanonError {
    /// `docs/05 C-4` — تكرار المفاتيح يُرفض ولا يُطبَّق "آخر واحد يكسب".
    #[error("مفتاح مكرر في نفس الكائن: {key}")]
    DuplicateKey { key: String },

    /// `docs/05 C-6` — الأعداد العشرية والأسّية ممنوعة.
    #[error("عدد غير صحيح (عشري أو أسّي): {token}")]
    FloatNumber { token: String },

    /// تعشيش أعمق من الحد. يُفحص **قبل** أي عمل تعاودي، فلا يصل المدخل
    /// الخبيث إلى مسار يمكنه إسقاط المكدس (`docs/07 T-08` و`T-09`).
    #[error("تعشيش JSON أعمق من الحد: {depth} > {limit}")]
    NestingTooDeep { depth: usize, limit: usize },

    #[error("JSON غير صالح: {0}")]
    Malformed(String),
}

/// خطأ في قراءة ترميز ABI.
///
/// كل حالة تحمل الأرقام التي تسمح بتشخيصها بلا إعادة تشغيل.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("بيانات مقتطعة: مطلوب {need} بايت والمتاح {have}")]
    Truncated { need: usize, have: usize },

    #[error("إزاحة غير محاذية لحدود الكلمة: {offset}")]
    UnalignedOffset { offset: usize },

    /// بيانات صغيرة تدّعي طولًا هائلًا — تُرفض ولا تُقصَّ (`docs/07 T-09`).
    #[error("إزاحة أو طول يتجاوز حدود العنونة: {value}")]
    OffsetTooLarge { value: String },

    #[error("نص ليس UTF-8 صالحًا عند البايت {at}")]
    InvalidUtf8 { at: usize },
}

/// خطأ في بناء شجرة التنفيذ من استجابة `callTracer`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TraceError {
    #[error("الحقل المطلوب غائب: {field} (عند الإطار {frame})")]
    MissingField { field: &'static str, frame: String },

    #[error("نوع إطار غير معروف: {kind:?}. الـparser لا يخمّن — أضِف النوع صراحة")]
    UnknownFrameKind { kind: String },

    #[error("قيمة غير صالحة للحقل {field}: {value}")]
    InvalidValue { field: &'static str, value: String },

    #[error("عمق الشجرة تجاوز الحد {limit} — يُعامَل كحد لا كعطل (docs/07 T-08)")]
    DepthExceeded { limit: u16 },

    #[error(transparent)]
    Canon(#[from] CanonError),
}
