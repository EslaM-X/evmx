//! قراءة `QUANTITY` من مصادر JSON-RPC (`docs/05 §3.2`).
//!
//! ## الترميز يتباين بين المصادر — وهذا مقيس لا مفترَض
//!
//! نونس المعاملة نفسه يصل بترميزين مختلفين حسب المصدر:
//!
//! | المصدر | الحقل | الشكل |
//! |---|---|---|
//! | `S1` معاملة | `nonce` | **سلسلة hex** — `"0xa79bc"` |
//! | `S5` prestate | `nonce` | **عدد JSON** — `686524` |
//!
//! نفس القيمة، ترميزان. من يكتب قارئًا واحدًا للاثنين ينكسر، ومن يفترض
//! التماثل يقرأ أحدهما خطأً. لذلك القراءتان منفصلتان بالاسم: هذه للسلاسل،
//! و`diff.rs` يقرأ العدد.
//!
//! ## التساهل عند القراءة، الصرامة عند الكتابة
//!
//! `CV-01..CV-04` قواعد **إخراج**: الشكل الـcanonical أدنى ما يمكن (`0x01`
//! تُكتب `0x1`). عند القراءة نقبل الصور غير الأدنى — المصدر ليس ملزمًا
//! بقواعدنا. المرفوض هو ما لا معنى له: `CV-05` سلسلة `0x` فارغة ككمية.

use crate::error::StateError;
use evmx_core::U256;

/// يقرأ `QUANTITY` بصيغة `0x…` إلى [`U256`].
pub fn parse_quantity_u256(text: &str, at: &str, field: &str) -> Result<U256, StateError> {
    let body = check_prefix(text, at, field)?;
    U256::from_str_radix(body, 16).map_err(|_| StateError::InvalidHex {
        at: at.to_owned(),
        field: field.to_owned(),
        value: text.to_owned(),
    })
}

/// نفسه بحدّ [`u64`] — للنونس وأرقام الـblocks.
pub fn parse_quantity_u64(text: &str, at: &str, field: &str) -> Result<u64, StateError> {
    let body = check_prefix(text, at, field)?;
    u64::from_str_radix(body, 16).map_err(|_| StateError::NumberOutOfRange {
        at: at.to_owned(),
        field: "quantity",
        value: text.to_owned(),
    })
}

/// `CV-05` — `"0x"` ككمية خطأ، لا صفر. الصفر يُكتب `0x0`.
fn check_prefix<'a>(text: &'a str, at: &str, field: &str) -> Result<&'a str, StateError> {
    let err = || StateError::InvalidHex {
        at: at.to_owned(),
        field: field.to_owned(),
        value: text.to_owned(),
    };
    let body = text.strip_prefix("0x").ok_or_else(err)?;
    if body.is_empty() {
        return Err(err());
    }
    Ok(body)
}
