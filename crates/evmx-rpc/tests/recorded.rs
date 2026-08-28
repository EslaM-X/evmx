//! `RecordedProvider` — الإحضار والتصنيف، بلا شبكة.
//!
//! ## ما تثبته هذه الاختبارات
//!
//! أن طبقة الإحضار **تصنّف** ما يقع لها بدل طيّه إلى خطأ واحد، وأنها ترفض
//! ما لا يطابق ما سُجِّل.
//!
//! ولا تتصل بشبكة: `INV-6` قائم.

use evmx_core::B256;
use evmx_rpc::{ChainId, ProviderError, RecordedProvider, TraceProvider};
use std::path::PathBuf;

/// `9103` — دليل صغير ومعروف الأرقام (`docs/19 §4`).
const KNOWN_TX: &str = "0xaad105e326a997b5edfe93b825e04c89c7f2df325b157d62bacbca8b2584f908";
const KNOWN_PAYLOAD_BYTES: usize = 13_217_640;

/// أدلة الطبقة الجانبية التي تحمل `tx_hash` في manifest-ها.
///
/// وأقدمُ دليلين (`0002` و`0003`) التُقطا قبل أن يسجّله المُلتقِط، فهما خارج
/// الفهرسة **بحكم الدليل لا بحكم عطب**.
const INDEXED: usize = 17;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces")
}

fn provider() -> RecordedProvider {
    RecordedProvider::open(fixtures(), ChainId::ETHEREUM).expect("مجلد الأدلة")
}

/// **الفهرسة تتخطّى ما لا هاش له، ولا تفشل به.**
#[test]
fn the_index_covers_every_fixture_that_records_its_transaction() {
    let p = provider();
    assert_eq!(p.indexed().count(), INDEXED);
    assert!(p.indexed().any(|t| *t == KNOWN_TX.parse::<B256>().unwrap()));
}

/// **الإحضار يعطي الحمولة وكائن المعاملة معًا** — لا نصفَ دليل.
#[test]
fn fetching_returns_the_payload_and_the_transaction_together() {
    let raw = provider().fetch(KNOWN_TX.parse().unwrap()).expect("إحضار");

    assert_eq!(raw.payload.len(), KNOWN_PAYLOAD_BYTES);
    assert!(raw.payload.starts_with('{'), "حمولة `result` بلا غلاف");
    assert!(
        raw.transaction.contains("\"to\""),
        "كائن المعاملة يحمل `to` الذي يحتاجه بانِي الـIR"
    );
}

/// **والمنشأ يحمل المضيف وحده** — لا رابطًا ولا مفتاحًا.
///
/// قيدٌ قائم منذ `docs/14`، ومنفَّذٌ هنا **بالنوع**: لا حقل يقبل رابطًا كاملًا.
#[test]
fn provenance_carries_the_host_only() {
    let raw = provider().fetch(KNOWN_TX.parse().unwrap()).expect("إحضار");
    let host = &raw.provenance.endpoint_host;

    assert!(!host.is_empty());
    assert!(!host.contains("://"), "مضيف لا رابط: {host}");
    assert!(!host.contains('/'), "ولا مسار: {host}");
    assert!(!host.contains('?'), "ولا استعلام — هناك تُخبَّأ المفاتيح");
    assert!(raw.provenance.recorded, "ويُعلَن أنه مسجَّل لا حيّ");
}

/// **ومعاملةٌ غير مفهرسة تُصنَّف، لا تُطوى إلى خطأ عام.**
#[test]
fn an_unknown_transaction_is_classified_not_generic() {
    let missing: B256 = "0x00000000000000000000000000000000000000000000000000000000000000ff"
        .parse()
        .unwrap();
    match provider().fetch(missing) {
        Err(ProviderError::TransactionNotFound { tx }) => assert_eq!(tx, missing),
        other => panic!("متوقَّع `TransactionNotFound`، وُجد {other:?}"),
    }
}

/// **والحدّ يرفض بصوت — ولا يقتطع.**
///
/// `867eb5a` وثّق التقاطًا اقتُطع صامتًا فأنتج JSON صالحًا وناقصًا مرّ كل
/// فحص شكلي. فالرفض الصريح شرطٌ لا تحسين.
///
/// ويُفحص الحدّ **من الـmanifest قبل القراءة**: فحصٌ بعد التحميل يكون قد
/// حمّل ما يريد الحدّ منعه.
#[test]
fn an_oversized_payload_is_refused_never_truncated() {
    let p = provider().with_max_payload_bytes(1024);
    match p.fetch(KNOWN_TX.parse().unwrap()) {
        Err(ProviderError::TooLarge { bytes, limit }) => {
            assert_eq!(bytes, Some(KNOWN_PAYLOAD_BYTES), "المسجَّل يعرف حجمه");
            assert_eq!(limit, 1024);
        }
        other => panic!("متوقَّع `TooLarge`، وُجد {other:?}"),
    }
}

/// **والحدّ الافتراضي فوق أكبر دليل عندنا** — فلا يرفض ما سجّلناه.
///
/// أكبر حمولة `202.3` ميجابايت (`9212-hypebears`). والافتراضي `256`.
#[test]
fn the_default_limit_admits_every_recorded_fixture() {
    let p = provider();
    let mut checked = 0usize;
    for tx in p.indexed().copied().collect::<Vec<_>>() {
        match p.fetch(tx) {
            Ok(_) => checked += 1,
            Err(ProviderError::TooLarge { bytes, limit }) => {
                panic!("دليل مسجَّل يتجاوز الافتراضي: {bytes:?} > {limit}")
            }
            Err(e) => panic!("{tx}: {e}"),
        }
    }
    assert_eq!(checked, INDEXED);
}

// ═══════════════════════ الضبط الموجب: دليلٌ مُبدَّل يُرفض

/// **وهاشٌ لا يطابق ⇒ رفض.**
///
/// وهذا هو معنى «مسجَّل»: لولا الفحص لَأنتج تعديلٌ صامتٌ في دليل حكمًا
/// مختلفًا بصمت — وهو نقيض إعادة الإنتاج التي بُنيت الطبقة لأجلها.
#[test]
fn evidence_that_does_not_match_its_recorded_hash_is_refused() {
    let dir = std::env::temp_dir().join("evmx-rpc-tamper-test/case");
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    std::fs::create_dir_all(&dir).unwrap();

    let payload = "{\"structLogs\":[]}";
    std::fs::write(dir.join("S7.raw"), payload).unwrap();
    std::fs::write(dir.join("S1.raw"), "{\"to\":\"0x00\"}").unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        format!(
            r#"{{"chain":1,"tx_hash":"0x{tx}","stored_as":"S7.raw","source_host":"example.test",
                 "payload_bytes":{len},"raw_sha256":"0x{wrong}"}}"#,
            tx = "11".repeat(32),
            len = payload.len(),
            wrong = "00".repeat(32),
        ),
    )
    .unwrap();

    let p = RecordedProvider::open(dir.parent().unwrap(), ChainId::ETHEREUM).unwrap();
    let tx: B256 = format!("0x{}", "11".repeat(32)).parse().unwrap();

    match p.fetch(tx) {
        Err(ProviderError::Malformed { detail, .. }) => {
            assert!(detail.contains("الهاش"), "السبب مسمّى: {detail}")
        }
        other => panic!("متوقَّع رفضًا للهاش، وُجد {other:?}"),
    }

    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}
