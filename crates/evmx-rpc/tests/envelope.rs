//! اقتطاعُ الحمولة من غلاف `JSON-RPC` — **بايتًا ببايت**.
//!
//! هذه الشفرة يتشاركها المزوّد الحيّ والمُعاد. فما يُثبَت هنا على ردودٍ
//! مُصاغة من أدلةٍ حقيقية يسري على المسار الحيّ نفسه.

use evmx_core::B256;
use evmx_rpc::{
    ChainId, ProviderError, RecordedProvider, ReplayProvider, RpcFailure, TraceProvider,
    result_slice,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const LENDF_ME: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";

fn recorded() -> RecordedProvider {
    RecordedProvider::open(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces"),
        ChainId::ETHEREUM,
    )
    .expect("مجلد الأدلة")
}

fn envelope(payload: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"result":{payload}}}"#)
}

fn sha(text: &str) -> String {
    format!("0x{:x}", Sha256::digest(text.as_bytes()))
}

// ═══════════════════════ الدورة على أدلة حقيقية

/// **الحمولة تخرج من الغلاف كما دخلت — بايتًا ببايت، على كل دليل.**
///
/// وهذا هو معنى «خام»: لا إعادة تسلسل، ولا ترتيبَ مفاتيح، ولا تطبيعَ أرقام.
/// فلو مرّ الردّ بـ`serde_json::Value` ثم أُعيدت كتابته لَاختلفت البايتات
/// ولانهار الهاش — وانهارت إعادة الإنتاج معه.
#[test]
fn every_recorded_payload_survives_the_envelope_byte_for_byte() {
    let p = recorded();
    let mut checked = 0usize;
    for tx in p.indexed().copied().collect::<Vec<_>>() {
        let raw = p.fetch(tx).expect("إحضار");
        let wrapped = envelope(&raw.payload);

        let extracted = result_slice(&wrapped).expect("اقتطاع");
        assert_eq!(extracted, raw.payload, "{tx}: البايتات");
        assert_eq!(sha(extracted), sha(&raw.payload), "{tx}: الهاش");
        checked += 1;
    }
    assert_eq!(checked, 17, "كل الأدلة المفهرسة");
}

// ═══════════════════════ ما يجب أن يُرفض

/// **ردٌّ مبتور يُرفض — ولا يُقتطع منه شيء.**
///
/// وهذا درسُ `867eb5a` حرفيًا: أداةٌ اقتطعت بتوازن الأقواس وحده فأنتجت من
/// ردٍّ مبتور JSON صالحًا وناقصًا مرّ كل فحص شكلي.
///
/// فالتحليل الكامل يسبق الاقتطاع، ويسقط البترُ عنده.
#[test]
fn a_truncated_response_is_refused_never_sliced() {
    let full = envelope(r#"{"gas":1,"structLogs":[{"op":"PUSH1"},{"op":"STOP"}]}"#);
    for cut in [10, 30, full.len() - 20, full.len() - 1] {
        match result_slice(&full[..cut]) {
            Err(RpcFailure::NotJson(_)) => {}
            other => panic!("قطعٌ عند {cut}: متوقَّع رفضًا، وُجد {other:?}"),
        }
    }
}

/// **وخطأ `JSON-RPC` يُصنَّف، لا يُقرأ حمولةً فارغة.**
#[test]
fn an_rpc_error_is_classified() {
    let body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#;
    match result_slice(body) {
        Err(RpcFailure::RpcError { code, message }) => {
            assert_eq!(code, -32601);
            assert!(message.contains("not found"));
        }
        other => panic!("متوقَّع خطأ RPC، وُجد {other:?}"),
    }
}

/// وردٌّ صالحٌ بلا `result` كذلك.
#[test]
fn a_response_without_a_result_is_classified() {
    for body in [
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
    ] {
        assert_eq!(result_slice(body), Err(RpcFailure::NoResult), "{body}");
    }
}

// ═══════════════════════ حالات المُقتطِع الحرجة

/// **والمُقتطِع واعٍ بالنصوص** — قوسٌ داخل نصٍّ لا يُنهي القيمة.
#[test]
fn braces_inside_strings_do_not_end_the_value() {
    let payload = r#"{"returnValue":"0x7d}]{\" tricky","gas":3}"#;
    let wrapped = envelope(payload);
    let extracted = result_slice(&wrapped).expect("اقتطاع");
    assert_eq!(extracted, payload);
}

/// **ويفرّق بين المفتاح والقيمة.**
///
/// قيمةٌ نصّية تساوي `result` لا يليها `:` بل `,` — فلا تُقرأ مفتاحًا.
#[test]
fn a_string_value_equal_to_the_key_is_not_mistaken_for_it() {
    let body = r#"{"jsonrpc":"result","id":1,"result":{"gas":7}}"#;
    assert_eq!(result_slice(body).expect("اقتطاع"), r#"{"gas":7}"#);
}

/// وحمولةٌ ليست كائنًا تُقتطع كذلك — نصًّا كانت أو عددًا.
#[test]
fn non_object_results_are_sliced_too() {
    for (body, want) in [
        (r#"{"result":"0x1234"}"#, r#""0x1234""#),
        (r#"{"result":42}"#, "42"),
        (r#"{"result":[1,2,3],"id":1}"#, "[1,2,3]"),
    ] {
        assert_eq!(result_slice(body).expect("اقتطاع"), want, "{body}");
    }
}

// ═══════════════════════ المزوّد المُعاد

/// **`ReplayProvider` يعطي ما يعطيه المسجَّل — من الغلاف الكامل.**
#[test]
fn replaying_an_envelope_yields_the_recorded_evidence() {
    let tx: B256 = LENDF_ME.parse().unwrap();
    let from_store = recorded().fetch(tx).expect("إحضار");

    let mut replay = ReplayProvider::new(ChainId::ETHEREUM, "example.test");
    replay.insert(
        tx,
        envelope(&from_store.transaction),
        envelope(&from_store.payload),
    );

    let replayed = replay.fetch(tx).expect("إعادة");
    assert_eq!(replayed.payload, from_store.payload, "البايتات");
    assert_eq!(replayed.transaction, from_store.transaction);
    assert_eq!(sha(&replayed.payload), sha(&from_store.payload), "الهاش");
    assert!(replayed.provenance.recorded, "ويُعلَن أنه مُعاد لا حيّ");
    assert_eq!(replayed.provenance.chain, ChainId::ETHEREUM);
}

/// ومعاملةٌ غير مسجَّلة تُصنَّف كما في سائر المزوّدين.
#[test]
fn an_unknown_transaction_is_classified_in_replay_too() {
    let replay = ReplayProvider::new(ChainId::ETHEREUM, "example.test");
    let missing: B256 = format!("0x{}", "ff".repeat(32)).parse().unwrap();
    match replay.fetch(missing) {
        Err(ProviderError::TransactionNotFound { tx }) => assert_eq!(tx, missing),
        other => panic!("متوقَّع `TransactionNotFound`، وُجد {other:?}"),
    }
}

/// **وغلافٌ مبتور في الإعادة يُرفض** — بنفس الشفرة التي تحرس الحيّ.
#[test]
fn a_truncated_envelope_is_refused_in_replay() {
    let tx: B256 = LENDF_ME.parse().unwrap();
    let good = envelope(r#"{"gas":1,"structLogs":[]}"#);

    let mut replay = ReplayProvider::new(ChainId::ETHEREUM, "example.test");
    replay.insert(tx, good.clone(), good[..good.len() - 5].to_owned());

    match replay.fetch(tx) {
        Err(ProviderError::Malformed { detail, .. }) => {
            assert!(detail.contains("مبتور"), "السبب مسمّى: {detail}")
        }
        other => panic!("متوقَّع رفضًا، وُجد {other:?}"),
    }
}
