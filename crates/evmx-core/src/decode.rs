//! أوليات قراءة ترميز ABI.
//!
//! هذه بنية تحتية للفك، لا تفسير. تقرأ كلمات 32 بايت وسلاسل ديناميكية حسب
//! ترميز ABI وتتوقف عند أول مخالفة. من يبني فوقها (فك `Error(string)` و
//! `Panic(uint256)`) مسؤول عن المعنى.
//!
//! **لا تخمين.** بيانات لا تطابق الترميز تُرجع خطأً ولا تُرمَّم ولا تُقتطع
//! لتبدو صالحة — الترميم الصامت فبركة (`docs/07 T-02`).

use crate::error::DecodeError;
use alloy_primitives::U256;

/// طول كلمة ABI بالبايت.
pub const WORD: usize = 32;

/// يقرأ الكلمة رقم `index` (بترقيم الكلمات لا البايتات).
#[must_use]
pub fn word_at(data: &[u8], index: usize) -> Option<&[u8; WORD]> {
    let start = index.checked_mul(WORD)?;
    let end = start.checked_add(WORD)?;
    data.get(start..end)?.try_into().ok()
}

/// يقرأ كلمة كعدد 256-بت.
pub fn u256_at(data: &[u8], index: usize) -> Result<U256, DecodeError> {
    let w = word_at(data, index).ok_or(DecodeError::Truncated {
        need: (index + 1) * WORD,
        have: data.len(),
    })?;
    Ok(U256::from_be_bytes(*w))
}

/// يقرأ كلمة كإزاحة/طول قابل للاستخدام كفهرس.
///
/// قيمة أكبر من `usize` ليست خطأ ترميز بل **إفراط**: بيانات صغيرة تدّعي طولًا
/// هائلًا. تُرفض صراحة بدل أن تُقصَّ (`docs/07 T-09`).
pub fn offset_at(data: &[u8], index: usize) -> Result<usize, DecodeError> {
    let v = u256_at(data, index)?;
    usize::try_from(v).map_err(|_| DecodeError::OffsetTooLarge {
        value: v.to_string(),
    })
}

/// يفك سلسلة ديناميكية يشير إليها رأس عند الكلمة `head_index`.
///
/// التخطيط: الرأس إزاحة بالبايتات من بداية `data`، وعندها كلمة طول ثم البايتات.
pub fn dynamic_bytes(data: &[u8], head_index: usize) -> Result<&[u8], DecodeError> {
    let offset = offset_at(data, head_index)?;
    if offset % WORD != 0 {
        return Err(DecodeError::UnalignedOffset { offset });
    }
    let len_word_index = offset / WORD;
    let len = offset_at(data, len_word_index)?;
    let start = offset
        .checked_add(WORD)
        .ok_or(DecodeError::OffsetTooLarge {
            value: "overflow".into(),
        })?;
    let end = start.checked_add(len).ok_or(DecodeError::OffsetTooLarge {
        value: "overflow".into(),
    })?;
    data.get(start..end).ok_or(DecodeError::Truncated {
        need: end,
        have: data.len(),
    })
}

/// نفس `dynamic_bytes` مع اشتراط UTF-8 صالح.
///
/// نص غير صالح لا يُبدَّل بمحارف بديلة: البديل يُنتج نصًا لم يرسله أحد.
pub fn dynamic_string(data: &[u8], head_index: usize) -> Result<&str, DecodeError> {
    let raw = dynamic_bytes(data, head_index)?;
    core::str::from_utf8(raw).map_err(|e| DecodeError::InvalidUtf8 {
        at: e.valid_up_to(),
    })
}

/// أول أربعة بايتات — مُعرِّف الدالة أو الخطأ.
#[must_use]
pub fn selector(data: &[u8]) -> Option<[u8; 4]> {
    data.get(..4)?.try_into().ok()
}

/// `Error(string)` — `keccak256("Error(string)")[..4]`.
pub const ERROR_STRING: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
/// `Panic(uint256)` — `keccak256("Panic(uint256)")[..4]`.
pub const PANIC_UINT256: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];

/// محتوى بيانات الـrevert بعد الفك.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertData {
    /// لا بيانات — `revert()` بلا حمولة، أو نفاد غاز.
    Empty,
    /// `Error(string)` القياسي.
    Error(String),
    /// `Panic(uint256)` القياسي. **الرقم الخام بلا تسمية.**
    /// ربط الرقم باسم («تجاوز حسابي» مثلًا) label، ومكانه الخطوة 3 موسومًا
    /// `UNTRUSTED_LABEL`، لا هنا.
    Panic(U256),
    /// خطأ مخصص أو حمولة غير معروفة. **لا تخمين ولا تفسير.**
    /// نحتفظ بالـselector والطول ليقرر مستوى أعلى ماذا يفعل بهما.
    Unknown {
        selector: Option<[u8; 4]>,
        len: usize,
    },
}

/// نتيجة محاولة الفك — الفشل يُسجَّل ولا يُبتلع ولا يتحول إلى `Unknown`.
///
/// حمولة `Error(string)` مشوَّهة ليست «خطأً غير معروف»؛ هي بيانات تدّعي شكلًا
/// ولا تحققه، وطمسها في `Unknown` يخفي تناقضًا حقيقيًا.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertDecode {
    Decoded(RevertData),
    Failed(DecodeError),
}

/// يفك بيانات الـrevert من `output` الإطار.
///
/// selector غير معروف ⇒ [`RevertData::Unknown`] وليس خطأً: الأخطاء المخصصة
/// شائعة ومشروعة. أما selector معروف بحمولة مكسورة ⇒ خطأ صريح.
#[must_use]
pub fn decode_revert(output: &[u8]) -> RevertDecode {
    if output.is_empty() {
        return RevertDecode::Decoded(RevertData::Empty);
    }
    let Some(sel) = selector(output) else {
        return RevertDecode::Decoded(RevertData::Unknown {
            selector: None,
            len: output.len(),
        });
    };
    let body = &output[4..];
    match sel {
        ERROR_STRING => match dynamic_string(body, 0) {
            Ok(s) => RevertDecode::Decoded(RevertData::Error(s.to_owned())),
            Err(e) => RevertDecode::Failed(e),
        },
        PANIC_UINT256 => match u256_at(body, 0) {
            Ok(code) => RevertDecode::Decoded(RevertData::Panic(code)),
            Err(e) => RevertDecode::Failed(e),
        },
        _ => RevertDecode::Decoded(RevertData::Unknown {
            selector: Some(sel),
            len: output.len(),
        }),
    }
}

/// نتيجة مقارنة فكّنا بما أبلغ عنه الـclient.
///
/// **لا أحدهما مرجع للآخر.** `revertReason` من geth دليل مستقل: هو أيضًا نتيجة
/// فكّ، لكن بتنفيذ آخر. التطابق يقوّي الثقة، والاختلاف اكتشاف يستحق التوقف —
/// لا يُصحَّح أحدهما بالآخر (نفس منطق v0.8 مطبَّقًا على مصدرين متاحين الآن).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertAgreement {
    /// الاثنان فكّا نفس النص.
    Agree,
    /// الـclient أبلغ ونحن لم نستطع الفك.
    ClientOnly { client: String },
    /// نحن فككنا والـclient صامت.
    EvmxOnly { evmx: String },
    /// لا أحد منهما أعطى نصًا.
    Neither,
    /// **اكتشاف**: الاثنان أعطيا نصًا مختلفًا.
    Diverge { evmx: String, client: String },
}

/// يقارن نصًا فككناه بنص أبلغ عنه الـclient.
#[must_use]
pub fn compare_revert_reason(
    decoded: Option<&RevertData>,
    client_reported: Option<&str>,
) -> RevertAgreement {
    let ours = match decoded {
        Some(RevertData::Error(s)) => Some(s.as_str()),
        _ => None,
    };
    match (ours, client_reported) {
        (Some(a), Some(b)) if a == b => RevertAgreement::Agree,
        (Some(a), Some(b)) => RevertAgreement::Diverge {
            evmx: a.to_owned(),
            client: b.to_owned(),
        },
        (Some(a), None) => RevertAgreement::EvmxOnly { evmx: a.to_owned() },
        (None, Some(b)) => RevertAgreement::ClientOnly {
            client: b.to_owned(),
        },
        (None, None) => RevertAgreement::Neither,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ترميز `Error("boom")` كما يظهر في `output` عند revert.
    fn error_boom() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&[0x08, 0xc3, 0x79, 0xa0]); // selector Error(string)
        v.extend_from_slice(&U256::from(0x20).to_be_bytes::<32>()); // إزاحة
        v.extend_from_slice(&U256::from(4).to_be_bytes::<32>()); // طول
        let mut word = [0u8; 32];
        word[..4].copy_from_slice(b"boom");
        v.extend_from_slice(&word);
        v
    }

    #[test]
    fn reads_selector() {
        assert_eq!(selector(&error_boom()), Some([0x08, 0xc3, 0x79, 0xa0]));
        assert_eq!(selector(&[1, 2, 3]), None);
    }

    #[test]
    fn decodes_dynamic_string_after_selector() {
        let data = error_boom();
        assert_eq!(dynamic_string(&data[4..], 0).unwrap(), "boom");
    }

    #[test]
    fn reads_u256_word() {
        let data = U256::from(0x1234_u64).to_be_bytes::<32>();
        assert_eq!(u256_at(&data, 0).unwrap(), U256::from(0x1234_u64));
    }

    #[test]
    fn rejects_truncated_word() {
        assert!(matches!(
            u256_at(&[0u8; 10], 0),
            Err(DecodeError::Truncated { .. })
        ));
    }

    #[test]
    fn rejects_unaligned_offset() {
        let mut data = U256::from(0x21_u64).to_be_bytes::<32>().to_vec(); // 33 غير محاذية
        data.extend_from_slice(&[0u8; 64]);
        assert!(matches!(
            dynamic_bytes(&data, 0),
            Err(DecodeError::UnalignedOffset { offset: 0x21 })
        ));
    }

    #[test]
    fn rejects_absurd_length_instead_of_clamping() {
        // طول هائل على بيانات صغيرة — يُرفض ولا يُقصَّ (docs/07 T-09)
        let mut data = U256::from(0x20_u64).to_be_bytes::<32>().to_vec();
        data.extend_from_slice(&U256::MAX.to_be_bytes::<32>());
        assert!(dynamic_bytes(&data, 0).is_err());
    }

    #[test]
    fn rejects_invalid_utf8() {
        let mut v = U256::from(0x20_u64).to_be_bytes::<32>().to_vec();
        v.extend_from_slice(&U256::from(2).to_be_bytes::<32>());
        let mut word = [0u8; 32];
        word[..2].copy_from_slice(&[0xff, 0xfe]);
        v.extend_from_slice(&word);
        assert!(matches!(
            dynamic_string(&v, 0),
            Err(DecodeError::InvalidUtf8 { .. })
        ));
    }

    #[test]
    fn empty_string_is_valid() {
        let mut v = U256::from(0x20_u64).to_be_bytes::<32>().to_vec();
        v.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
        assert_eq!(dynamic_string(&v, 0).unwrap(), "");
    }
}
