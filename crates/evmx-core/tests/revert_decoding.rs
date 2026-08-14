//! v0.2 خطوة 2 — فك `Error(string)` و`Panic(uint256)`.
//!
//! ## القاعدة الحاكمة
//!
//! `revertReason` القادم من الـclient **دليل مستقل، لا مخرج متوقَّع**. هو أيضًا
//! نتيجة فكّ لكن بتنفيذ آخر (geth يفكّه بنفسه في `call.go`). عند الاختلاف
//! **يتوقف الاختبار ويكشف الاختلاف**، ولا يُصحَّح أحدهما بالآخر.
//!
//! ## ما لم تُختبَر عليه هذه الشفرة
//!
//! الـfixtures المجمَّدة الثلاث كلها ناجحة (`status = 0x1`، صفر إطار فاشل).
//! أي أن **لا بيانات revert حقيقية من mainnet** حتى الآن، ومسار المقارنة مع
//! `revertReason` مغطّى ببيانات مُصنَّعة فقط. تسجيلًا صريحًا:
//! `structural behavior only; no real fixture validation yet`.

use evmx_core::{
    DecodeError, RevertAgreement, RevertData, RevertDecode, U256, compare_revert_reason,
    decode_revert,
};

/// يبني حمولة `Error(string)` صحيحة.
fn error_payload(text: &str) -> Vec<u8> {
    let mut v = vec![0x08, 0xc3, 0x79, 0xa0];
    v.extend_from_slice(&U256::from(0x20).to_be_bytes::<32>());
    v.extend_from_slice(&U256::from(text.len()).to_be_bytes::<32>());
    let mut padded = text.as_bytes().to_vec();
    padded.resize(text.len().div_ceil(32) * 32, 0);
    v.extend_from_slice(&padded);
    v
}

fn panic_payload(code: u64) -> Vec<u8> {
    let mut v = vec![0x4e, 0x48, 0x7b, 0x71];
    v.extend_from_slice(&U256::from(code).to_be_bytes::<32>());
    v
}

fn decoded(out: &[u8]) -> RevertData {
    match decode_revert(out) {
        RevertDecode::Decoded(d) => d,
        RevertDecode::Failed(e) => panic!("كان متوقَّعًا الفك، وجاء خطأ: {e}"),
    }
}

fn failure(out: &[u8]) -> DecodeError {
    match decode_revert(out) {
        RevertDecode::Failed(e) => e,
        RevertDecode::Decoded(d) => panic!("كان متوقَّعًا الفشل، وجاء: {d:?}"),
    }
}

// ── 1. الحالات الصحيحة ───────────────────────────────────────────────────────

#[test]
fn decodes_error_string() {
    assert_eq!(
        decoded(&error_payload("insufficient balance")),
        RevertData::Error("insufficient balance".into())
    );
}

#[test]
fn decodes_error_string_across_word_boundaries() {
    // نص أطول من كلمة واحدة — يكشف أخطاء الحشو
    let long = "a".repeat(100);
    assert_eq!(decoded(&error_payload(&long)), RevertData::Error(long));
}

#[test]
fn decodes_empty_error_string() {
    assert_eq!(
        decoded(&error_payload("")),
        RevertData::Error(String::new())
    );
}

#[test]
fn decodes_panic_uint256() {
    // 0x11 هو رمز التجاوز الحسابي في Solidity — نحتفظ بالرقم الخام بلا تسمية.
    assert_eq!(
        decoded(&panic_payload(0x11)),
        RevertData::Panic(U256::from(0x11))
    );
}

#[test]
fn panic_keeps_raw_code_without_labelling() {
    for code in [0x01_u64, 0x11, 0x12, 0x21, 0x32, 0x51, 0xdead_beef] {
        assert_eq!(
            decoded(&panic_payload(code)),
            RevertData::Panic(U256::from(code))
        );
    }
}

#[test]
fn empty_output_is_empty_not_unknown() {
    assert_eq!(decoded(&[]), RevertData::Empty);
}

// ── 2. لا تخمين ──────────────────────────────────────────────────────────────

#[test]
fn unknown_selector_is_not_guessed() {
    let mut custom = vec![0xde, 0xad, 0xbe, 0xef];
    custom.extend_from_slice(&U256::from(1).to_be_bytes::<32>());
    assert_eq!(
        decoded(&custom),
        RevertData::Unknown {
            selector: Some([0xde, 0xad, 0xbe, 0xef]),
            len: 36
        }
    );
}

#[test]
fn short_payload_without_full_selector_is_unknown_not_error() {
    assert_eq!(
        decoded(&[0x08, 0xc3]),
        RevertData::Unknown {
            selector: None,
            len: 2
        }
    );
}

// ── 3. الحمولات المكسورة تفشل صراحة، ولا تصبح Unknown ────────────────────────

#[test]
fn truncated_error_payload_fails() {
    let full = error_payload("boom");
    // نقطع كلمة الطول
    assert!(matches!(
        failure(&full[..full.len() - 40]),
        DecodeError::Truncated { .. }
    ));
}

#[test]
fn error_selector_without_body_fails() {
    assert!(matches!(
        failure(&[0x08, 0xc3, 0x79, 0xa0]),
        DecodeError::Truncated { .. }
    ));
}

#[test]
fn unaligned_offset_fails() {
    let mut v = vec![0x08, 0xc3, 0x79, 0xa0];
    v.extend_from_slice(&U256::from(0x21).to_be_bytes::<32>()); // غير محاذية
    v.extend_from_slice(&[0u8; 64]);
    assert!(matches!(
        failure(&v),
        DecodeError::UnalignedOffset { offset: 0x21 }
    ));
}

#[test]
fn misleading_huge_length_is_rejected_not_clamped() {
    let mut v = vec![0x08, 0xc3, 0x79, 0xa0];
    v.extend_from_slice(&U256::from(0x20).to_be_bytes::<32>());
    v.extend_from_slice(&U256::MAX.to_be_bytes::<32>()); // طول خيالي
    v.extend_from_slice(&[b'x'; 32]);
    // المهم أنه يفشل ولا يُرجع 32 بايت كأنها النص كاملًا
    let _ = failure(&v);
}

#[test]
fn huge_offset_is_rejected() {
    let mut v = vec![0x08, 0xc3, 0x79, 0xa0];
    v.extend_from_slice(&U256::MAX.to_be_bytes::<32>());
    assert!(matches!(failure(&v), DecodeError::OffsetTooLarge { .. }));
}

#[test]
fn invalid_utf8_is_rejected_without_replacement() {
    let mut v = vec![0x08, 0xc3, 0x79, 0xa0];
    v.extend_from_slice(&U256::from(0x20).to_be_bytes::<32>());
    v.extend_from_slice(&U256::from(3).to_be_bytes::<32>());
    let mut word = [0u8; 32];
    word[..3].copy_from_slice(&[0xff, 0xfe, 0xfd]);
    v.extend_from_slice(&word);
    let err = failure(&v);
    assert!(matches!(err, DecodeError::InvalidUtf8 { .. }));
    // ولا يوجد أي مسار يُنتج U+FFFD — المحرف البديل يخترع نصًا لم يرسله أحد
}

#[test]
fn truncated_panic_payload_fails() {
    assert!(matches!(
        failure(&[0x4e, 0x48, 0x7b, 0x71, 0x00]),
        DecodeError::Truncated { .. }
    ));
}

// ── 4. المقارنة مع الـclient: دليلان مستقلان ─────────────────────────────────

#[test]
fn agreement_when_both_decode_the_same_text() {
    let d = decoded(&error_payload("nope"));
    assert_eq!(
        compare_revert_reason(Some(&d), Some("nope")),
        RevertAgreement::Agree
    );
}

#[test]
fn divergence_is_surfaced_not_resolved() {
    let d = decoded(&error_payload("ours"));
    let cmp = compare_revert_reason(Some(&d), Some("theirs"));
    // لا اختيار ولا ترجيح — الاختلاف نفسه هو المخرج
    assert_eq!(
        cmp,
        RevertAgreement::Diverge {
            evmx: "ours".into(),
            client: "theirs".into()
        }
    );
}

#[test]
fn client_only_when_we_cannot_decode() {
    let d = decoded(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        compare_revert_reason(Some(&d), Some("client says")),
        RevertAgreement::ClientOnly {
            client: "client says".into()
        }
    );
}

#[test]
fn evmx_only_when_client_is_silent() {
    let d = decoded(&error_payload("only us"));
    assert_eq!(
        compare_revert_reason(Some(&d), None),
        RevertAgreement::EvmxOnly {
            evmx: "only us".into()
        }
    );
}

#[test]
fn panic_is_not_compared_against_a_text_reason() {
    // Panic رقم لا نص؛ مقارنته بنص الـclient خلط بين نوعين
    let d = decoded(&panic_payload(0x11));
    assert_eq!(
        compare_revert_reason(Some(&d), Some("0x11")),
        RevertAgreement::ClientOnly {
            client: "0x11".into()
        }
    );
}

#[test]
fn neither_side_reports() {
    assert_eq!(
        compare_revert_reason(Some(&RevertData::Empty), None),
        RevertAgreement::Neither
    );
}
