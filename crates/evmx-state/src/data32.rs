//! تطبيع `DATA32` (`docs/05 §3.2`).
//!
//! ## حالة التحقق — تُقرأ قبل الاعتماد عليه
//!
//! 51 مفتاح وقيمة storage عبر الـfixtures الأربع، **كلها مبطّنة 32 بايت
//! أصلًا** (`docs/10 §S-6`). أي أن هذه الدالة على بياناتنا الحقيقية **دالة
//! هوية**، وكل اختباراتها على الصور المختصرة تجري على مدخلات **مُصنَّعة**.
//!
//! `structural behavior only; no real fixture validation yet` — بالضبط كما
//! لـ`CALLCODE` و`CREATE2`. الاحتفاظ بها دفاع مشروع؛ وصفها بأنها مُتحقَّقة
//! على mainnet ليس كذلك.
//!
//! ## لماذا هنا لا في `evmx-core`
//!
//! `evmx-core` تحمل ما تستخدمه crateان أو أكثر فعلًا (`docs/03 §2`). حاليًا
//! المستخدِم واحد. تُنقل عندما تحتاجها `evmx-proof`، لا قبل.

use crate::error::StateError;
use evmx_core::B256;

/// يقرأ سلسلة hex بأي طول ≤ 32 بايت ويحاذيها إلى اليمين في 32 بايت.
///
/// `0x4` و`0x04` و`0x00…04` تعطي القيمة نفسها — وهو بالضبط معيار `v0.3-5`.
///
/// # الطول الفردي مقبول هنا ومرفوض في [`decode_hex_bytes`]
///
/// التفرقة منصوصة في `docs/05 §3.2` ومثبَّتة في متجهين متقابلين:
///
/// | المتجه | المدخل | النوع | المتوقَّع |
/// |---|---|---|---|
/// | `CV-06` | `0x4` | `DATA32` (slot) | `0x0000…0004` — **يُقبل ويُبطَّن** |
/// | `CV-07` | `0x` | `DATA32` (قيمة) | 64 صفرًا |
/// | `CV-10` | `0xabc` | `DATA` | **خطأ** `E_CANON_ODD_LENGTH` |
///
/// أي أن الطول الفردي ليس خطأً في ذاته: هو مشروع في `DATA32` لأن القيمة
/// **كمية محاذاة يمينًا** تقبل الصور المختصرة، وخطأ في `DATA` لأن الأخير
/// **تسلسل بايتات** ونصف بايت فيه اقتطاعٌ لا اختصار. الدالتان تنفّذان
/// المتجهين، والاختبارات تسمّيهما بأرقامهما.
pub fn normalize_data32(value: &str, at: &str, field: &str) -> Result<B256, StateError> {
    let body = value
        .strip_prefix("0x")
        .ok_or_else(|| StateError::InvalidHex {
            at: at.to_owned(),
            field: field.to_owned(),
            value: value.to_owned(),
        })?;

    if body.len() > 64 {
        return Err(StateError::ValueTooWide {
            at: at.to_owned(),
            field: field.to_owned(),
            value: value.to_owned(),
        });
    }

    let mut out = [0u8; 32];
    // من اليمين إلى اليسار: كل رمز hex نصف بايت، والمحاذاة يمينية.
    for (i, ch) in body.chars().rev().enumerate() {
        let nib = ch.to_digit(16).ok_or_else(|| StateError::InvalidHex {
            at: at.to_owned(),
            field: field.to_owned(),
            value: value.to_owned(),
        })? as u8;
        let byte = &mut out[31 - i / 2];
        if i % 2 == 0 {
            *byte |= nib;
        } else {
            *byte |= nib << 4;
        }
    }
    Ok(B256::from(out))
}

/// يقرأ سلسلة hex ذات طول زوجي إلى بايتات — للـ`code` الذي لا حدّ لطوله.
///
/// الطول الفردي مرفوض هنا عمدًا: `code` تسلسل بايتات لا كمية عددية، ونصف
/// بايت فيه يعني مصدرًا مقتطعًا لا صورة مختصرة.
pub fn decode_hex_bytes(value: &str, at: &str, field: &str) -> Result<Vec<u8>, StateError> {
    let err = || StateError::InvalidHex {
        at: at.to_owned(),
        field: field.to_owned(),
        value: value.to_owned(),
    };
    let body = value.strip_prefix("0x").ok_or_else(err)?;
    if !body.len().is_multiple_of(2) {
        return Err(err());
    }
    let bytes = body.as_bytes();
    let mut out = Vec::with_capacity(body.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or_else(err)? as u8;
        let lo = (pair[1] as char).to_digit(16).ok_or_else(err)? as u8;
        out.push(hi << 4 | lo);
    }
    Ok(out)
}
