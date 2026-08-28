//! **هويّة الشبكة — منطقٌ خالص، بلا شبكة وبلا `ureq`.**
//!
//! # لماذا خارج بوابة `live`
//!
//! الحارس الذي يمنع إحضار معاملةٍ من الشبكة الخطأ **لا يحتاج HTTP**؛ يحتاج
//! مقارنةَ رقمين وتحليلَ `QUANTITY`. ووقوعُه سابقًا داخل الوحدة الحيّة كان
//! عرَضًا من موضع الملف لا من طبيعته، وأثرُه أن `cargo test --workspace`
//! يبقى أخضر **ولو كُسر الحارس كسرًا تامًّا** — لأن الشفرة لا تُجمَّع أصلًا.
//!
//! فالقرار هنا، وتُغطّيه الدورة الافتراضية. ويبقى خلف `live` ما يحتاجها
//! فعلًا: المقبس والنداء والمهلة.
//!
//! ```text
//! eth_chainId ──► طابقت      ⟶ Ok(ChainId)
//!             ──► خالفت      ⟶ ChainMismatch
//!             ──► لم تُفهَم   ⟶ ChainUnverifiable
//! ```

use crate::{ChainId, ProviderError};

/// **القرار الثلاثي** — دالةٌ نقيّة، فتُختبَر بلا فتح مقبس.
///
/// وهي عين ما فُعل بـ`respond` في `evmx-api`: يُفصَل القرار عن الشبكة، فيبقى
/// المسار الحيّ غلافًا رقيقًا فوق منطقٍ مُغطّى بالكامل.
///
/// والحالات ثلاث لا اثنتان (`INV-2`): عقدةٌ لا تجيب عن شبكتها إجابةً مفهومة
/// **ليست مطابِقة ولا مخالِفة** — هي مجهولة، وتُرفض بسببٍ يسمّي ما جُهل بدل
/// أن يُفترض التطابق صمتًا.
pub(crate) fn chain_verdict(
    declared: ChainId,
    slice: &str,
    host: &str,
) -> Result<ChainId, ProviderError> {
    let Some(actual) = parse_chain_id(slice) else {
        return Err(ProviderError::ChainUnverifiable {
            host: host.to_owned(),
            detail: format!("ردٌّ غير مفهوم على eth_chainId: {slice}"),
        });
    };
    if actual != declared {
        return Err(ProviderError::ChainMismatch {
            host: host.to_owned(),
            declared: declared.0,
            actual: actual.0,
        });
    }
    Ok(actual)
}

/// `eth_chainId` يردّ `QUANTITY` — سلسلةً بين علامتَي اقتباس مثل `"0x1"`.
///
/// و`None` تعني **لم نفهم**، لا «صفر»: رقمُ شبكةٍ مُخترَع أسوأ من الاعتراف
/// بالجهل، إذ يوسم دليلًا بشبكةٍ لم تُقَس.
pub(crate) fn parse_chain_id(slice: &str) -> Option<ChainId> {
    let text = slice.trim().trim_matches('"').trim();
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))?;
    (!digits.is_empty())
        .then(|| u64::from_str_radix(digits, 16).ok())
        .flatten()
        .map(ChainId)
}

// ═══════════════════════ القرار الثلاثي — في الدورة الافتراضية

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "node.test";

    /// **الردّ المطابق يمرّ، والرقم المُعاد هو المقيس لا المُعلَن.**
    #[test]
    fn a_matching_chain_passes() {
        assert_eq!(
            chain_verdict(ChainId::ETHEREUM, "\"0x1\"", HOST).unwrap(),
            ChainId::ETHEREUM
        );
        // وبمسافات، وبـ`0X`، وبرقمٍ متعدد الخانات.
        assert_eq!(
            chain_verdict(ChainId(137), " \"0x89\" ", HOST).unwrap(),
            ChainId(137)
        );
        assert_eq!(
            chain_verdict(ChainId(42161), "\"0XA4B1\"", HOST).unwrap(),
            ChainId(42161)
        );
    }

    /// **والمخالف يُرفض — والرقمان معًا في الخطأ.**
    ///
    /// وهذا الحارس هو كل الغرض: بدونه يمرّ طلبُ إيثيريوم على عقدة Polygon.
    #[test]
    fn a_different_chain_is_refused_and_both_numbers_are_named() {
        match chain_verdict(ChainId::ETHEREUM, "\"0x89\"", HOST) {
            Err(ProviderError::ChainMismatch {
                host,
                declared,
                actual,
            }) => {
                assert_eq!(host, HOST);
                assert_eq!(declared, 1);
                assert_eq!(actual, 137);
            }
            other => panic!("متوقَّع ChainMismatch، وُجد {other:?}"),
        }
    }

    /// **وما لا يُفهَم ليس مخالفًا — هو مجهول** (`INV-2`).
    ///
    /// فلو طُويت هذه الحالة في `ChainMismatch` لادُّعي قياسٌ لم يقع؛ ولو
    /// طُويت في النجاح لمرّت عقدةٌ لا نعرف شبكتها.
    #[test]
    fn an_unreadable_answer_is_unverifiable_not_mismatched() {
        for bad in [
            "\"\"",     // فارغ
            "\"0x\"",   // بادئة بلا خانات
            "\"1\"",    // بلا `0x` — ولا يُخمَّن أنه عشري
            "\"0xzz\"", // ليست خانات ستّ عشرية
            "null",     // لا قيمة
            "\"0x1g\"", // خانة غير صالحة
        ] {
            match chain_verdict(ChainId::ETHEREUM, bad, HOST) {
                Err(ProviderError::ChainUnverifiable { host, detail }) => {
                    assert_eq!(host, HOST);
                    assert!(detail.contains("eth_chainId"));
                }
                other => panic!("`{bad}` متوقَّع ChainUnverifiable، وُجد {other:?}"),
            }
        }
    }

    /// **ولا يحمل أيّ خطأٍ غيرَ المضيف** — لا رابطًا ولا مفتاحًا.
    ///
    /// فالمضيف هو كل ما يُنشر عن نقطة النهاية، والخطأ قناةٌ يسهل أن يتسرّب
    /// منها ما حُجب في `Debug`.
    #[test]
    fn neither_error_carries_more_than_the_host() {
        let host = "node.test";
        for e in [
            chain_verdict(ChainId::ETHEREUM, "\"0x89\"", host).unwrap_err(),
            chain_verdict(ChainId::ETHEREUM, "null", host).unwrap_err(),
        ] {
            let shown = format!("{e:?} {e}");
            for leak in ["s3cr3t", "APIKEY", "://", "user:"] {
                assert!(!shown.contains(leak), "تسرّب `{leak}` في: {shown}");
            }
            assert!(shown.contains(host));
        }
    }

    /// وتحليل الرقم وحده — حدودٌ لا تمرّ عبر القرار.
    #[test]
    fn the_quantity_parser_is_strict() {
        assert_eq!(parse_chain_id("\"0x0\""), Some(ChainId(0)));
        assert_eq!(
            parse_chain_id("\"0xffffffffffffffff\""),
            Some(ChainId(u64::MAX))
        );
        // تجاوز 64 بتًّا لا يُقتطع — يُرفض.
        assert_eq!(parse_chain_id("\"0x10000000000000000\""), None);
    }
}
