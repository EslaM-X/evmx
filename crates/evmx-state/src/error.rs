//! أخطاء `evmx-state`.
//!
//! كلها **صريحة**: أي شكل لم نره في الأدلة المجمَّدة يُرفض برسالة تسمّي الحقل
//! والشكل الموجود والشكل المتوقَّع. لا ابتلاع صامت ولا قيمة افتراضية.
//! شكل غير متوقَّع من client آخر يجب أن يظهر كاكتشاف (`RISK-03`)، لا أن يمرّ.

use evmx_core::CanonError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StateError {
    #[error(transparent)]
    Canon(#[from] CanonError),

    #[error("{at}: متوقَّع كائن JSON")]
    NotAnObject { at: String },

    /// مفتاح خارج المجموعة المرصودة. **ليس عطلًا بالضرورة** — قد يكون client
    /// يعطي أكثر مما رأينا. لكنه يوقف القراءة حتى يُفحص، لأن تجاهله يعني
    /// بناء استنتاج على دليل قرأناه جزئيًا.
    #[error("مفتاح غير مرصود {key:?} في {at} — أشكالنا المقيسة: {known}")]
    UnknownField {
        at: String,
        key: String,
        known: &'static str,
    },

    /// `docs/10 §S-3`: `nonce` عدد JSON و`balance` سلسلة hex في الكائن نفسه.
    /// من يفترض تماثل الترميز ينكسر هنا — والانكسار مقصود.
    #[error("{at}.{field}: وُجد {found} والمرصود {expected}")]
    UnexpectedFieldForm {
        at: String,
        field: &'static str,
        found: &'static str,
        expected: &'static str,
    },

    /// الشكل صحيح لكن القيمة خارج المجموعة المرصودة — `status` مثلًا.
    #[error("{at}.{field}: القيمة {value:?} خارج المرصود ({expected})")]
    UnexpectedValue {
        at: String,
        field: &'static str,
        value: String,
        expected: &'static str,
    },

    #[error("{at}.{field}: hex غير صالح {value:?}")]
    InvalidHex {
        at: String,
        field: String,
        value: String,
    },

    #[error("{at}.{field}: {value:?} أوسع من 32 بايت")]
    ValueTooWide {
        at: String,
        field: String,
        value: String,
    },

    #[error("{at}.{field}: عدد خارج مدى u64: {value}")]
    NumberOutOfRange {
        at: String,
        field: &'static str,
        value: String,
    },

    #[error("عنوان غير صالح: {value:?}")]
    InvalidAddress { value: String },

    /// الدليل لا يحمل رصيد المُرسِل، فالتقاطع **غير قابل للتنفيذ**.
    ///
    /// ليست نتيجة فحص فاشل: الفحص لم يجرِ أصلًا. عدم إغلاق المعادلة له
    /// مخرَج خاص (`BalanceOutcome::UnexplainedDelta`) ولا نظير له هنا —
    /// وهذا الفصل هو `D-23` بعينه.
    #[error("رصيد المُرسِل {sender} غائب عن الدليل — التقاطع غير قابل للتنفيذ")]
    SenderBalanceMissing { sender: String },

    /// `gasUsed × effectiveGasPrice` تجاوز 256 بت. مستحيل ببيانات حقيقية،
    /// ولا يُلتَف عليه بحساب دائري.
    #[error("حساب الرسوم تجاوز 256 بت")]
    FeeOverflow,

    /// مفتاحان **مختلفان نصًا** ينهاران إلى مفتاح واحد بعد التطبيع — عنوانان
    /// بصور حروف مختلفة، أو slotان أحدهما مختصر والآخر مبطَّن.
    ///
    /// حالة منفصلة عن [`CanonError::DuplicateKey`] عمدًا: تلك تُطلق على تكرار
    /// **حرفي** يرصده قارئ JSON، وهذه على تصادم لا يراه قارئ JSON إطلاقًا لأن
    /// المفتاحين مختلفان فعلًا. لو اشتركا في نوع خطأ واحد لصار اختبار أحد
    /// المسارين يمر بفضل الآخر — والاختبار الذي يمر لسبب غير سببه لا يثبت شيئًا.
    #[error("{at}: مفتاحان مختلفان نصًا ({first:?} و{second:?}) ينهاران إلى {canonical}")]
    CanonicalKeyCollision {
        at: String,
        first: String,
        second: String,
        canonical: String,
    },
}
