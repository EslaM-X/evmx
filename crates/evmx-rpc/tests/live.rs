//! المزوّد الحيّ — **اختياريّ، ولا تعتمد عليه دورة الاختبار**.
//!
//! # لماذا `#[ignore]`
//!
//! `INV-6`: الأدلة مجمَّدة و`cargo test` يعمل بلا شبكة. واختبارٌ يضرب RPC
//! حيًّا يجعل نجاحَه دالةً في حالة الشبكة يوم التشغيل، لا في الشفرة.
//!
//! **والتغطية الفعلية للمسار الحيّ ليست هنا**: شفرةُ الاستخراج نفسها
//! (`result_slice`) مُختبَرة في `envelope.rs` على **سبعة عشر** دليلًا حقيقيًا،
//! بايتًا ببايت. فما يبقى لهذا الملف هو الاتصال وحده.
//!
//! # التشغيل
//!
//! ```bash
//! EVMX_RPC_URL=https://… cargo test -p evmx-rpc --features live -- --ignored
//! ```
//!
//! والرابط **من البيئة لا من الشفرة**: قد يحمل مفتاحًا، ولا يُكتب في مستودع
//! ولا يظهر في مخرَج.

#![cfg(feature = "live")]

use evmx_core::B256;
use evmx_rpc::{ChainId, LiveEndpoint, ProviderError, TraceProvider};

/// `0004` — أصغر دليل عندنا (1,125 خطوة)، فأخفّ ما يُطلب حيًّا.
const SMALL_TX: &str = "0x96cf3d8654c616b56707f755157c765d393ff7043c6375dbb3306fa40aaa9aab";

fn endpoint() -> Option<String> {
    std::env::var("EVMX_RPC_URL").ok().filter(|s| !s.is_empty())
}

/// **الرابط لا يتسرّب — ولا في `Debug`.**
///
/// وهذا الاختبار **لا يحتاج شبكة**: يبني المزوّد ولا يستعمله. فالحرص على
/// المفتاح مفحوصٌ في كل دورة، لا عند التشغيل اليدوي وحده.
#[test]
fn the_endpoint_never_leaks_not_even_in_debug() {
    let secret = "https://user:s3cr3t@node.example.test/v1/APIKEY123?token=XYZ";
    let p = LiveEndpoint::new(secret).expect("نقطة نهاية");

    assert_eq!(p.host(), "node.example.test", "المضيف وحده");

    let printed = format!("{p:?}");
    for leak in ["s3cr3t", "APIKEY123", "XYZ", "user:", "/v1/"] {
        assert!(!printed.contains(leak), "تسرّب `{leak}` في Debug: {printed}");
    }
    assert!(printed.contains("<REDACTED>"));
}

/// ورابطٌ بلا مضيف يُرفض — ولا تُخمَّن عقدة. وبلا شبكة كذلك.
#[test]
fn a_url_without_a_host_is_refused() {
    match LiveEndpoint::new("") {
        Err(ProviderError::Malformed { host, detail }) => {
            assert_eq!(host, "<REDACTED>", "ولا يُعاد الرابط في الرسالة");
            assert!(detail.contains("مضيف"));
        }
        other => panic!("متوقَّع رفضًا، وُجد {other:?}"),
    }
}

// ═══════════════════════ ما يحتاج شبكة

/// **إحضارٌ حيّ حقيقي.**
///
/// يُثبت أن المزوّد يصل إلى عقدة، ويستخرج الحمولة، ويسجّل المنشأ صحيحًا.
#[test]
#[ignore = "يحتاج شبكة — EVMX_RPC_URL"]
fn a_live_fetch_returns_evidence_with_correct_provenance() {
    let Some(url) = endpoint() else {
        panic!("EVMX_RPC_URL غير مضبوط")
    };
    let p = LiveEndpoint::new(&url)
        .expect("نقطة نهاية")
        .verify(ChainId::ETHEREUM)
        .expect("تحقّق الشبكة");
    let tx: B256 = SMALL_TX.parse().unwrap();

    let raw = p.fetch(tx).expect("إحضار حيّ");

    assert_eq!(raw.tx, tx);
    assert!(raw.payload.starts_with('{'), "حمولة `result` بلا غلاف");
    assert!(raw.payload.contains("structLogs"));
    assert!(raw.transaction.contains("\"to\""));

    assert!(!raw.provenance.recorded, "حيّ لا مسجَّل");
    assert_eq!(raw.provenance.chain, ChainId::ETHEREUM);
    assert_eq!(raw.provenance.endpoint_host, p.host());
    assert!(!raw.provenance.endpoint_host.contains("://"));
}

/// **وحدُّ الحجم يوقف القراءة حيًّا** — ولا يقتطع.
#[test]
#[ignore = "يحتاج شبكة — EVMX_RPC_URL"]
fn the_live_limit_stops_the_read_rather_than_truncating() {
    let Some(url) = endpoint() else {
        panic!("EVMX_RPC_URL غير مضبوط")
    };
    let p = LiveEndpoint::new(&url)
        .expect("نقطة نهاية")
        .with_max_payload_bytes(4096)
        .verify(ChainId::ETHEREUM)
        .expect("تحقّق الشبكة");

    match p.fetch(SMALL_TX.parse().unwrap()) {
        Err(ProviderError::TooLarge { bytes, limit }) => {
            assert!(limit <= 4096);
            // والحجم **غير مقيس**: القراءة توقّفت عند الحدّ.
            assert!(bytes.is_none() || bytes.unwrap() >= limit);
        }
        other => panic!("متوقَّع `TooLarge`، وُجد {other:?}"),
    }
}

/// **وحارس الشبكة يُطلِق على عقدةٍ حقيقية.**
///
/// شاهدٌ موجب: نُعلن رقمًا لا تخدمه العقدة، فيجب أن تُرفض بـ`ChainMismatch`
/// **لا** أن تُبنى. فبدون هذا يبقى الحارس فرعًا لم يُثبت أنه يعمل حيًّا.
#[test]
#[ignore = "يحتاج شبكة — EVMX_RPC_URL"]
fn the_chain_guard_fires_against_a_real_node() {
    let Some(url) = endpoint() else {
        panic!("EVMX_RPC_URL غير مضبوط")
    };
    // 137 = Polygon. والرابط المضبوط لإيثيريوم لا يخدمها.
    match LiveEndpoint::new(&url).expect("نقطة نهاية").verify(ChainId(137)) {
        Err(ProviderError::ChainMismatch {
            host,
            declared,
            actual,
        }) => {
            assert_eq!(declared, 137);
            assert_ne!(actual, 137, "العقدة تخدم شبكةً أخرى — وهو المقصود");
            assert!(!host.contains("://"), "المضيف وحده");
        }
        other => panic!("متوقَّع ChainMismatch، وُجد {other:?}"),
    }
}
