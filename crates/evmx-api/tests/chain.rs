//! السلسلة كاملة — **ومسارَان مستقلان يجب أن يتفقا**.
//!
//! ```text
//! ردٌّ مسجَّل بغلافه ──► ReplayProvider ──► evmx-rpc
//!                                   ──► evmx-trace   (AccessTimeline)
//!                                   ──► evmx-detectors (R1..R6)
//!                                   ──► evmx-analysis
//!                                   ──► POST /v1/analyze
//! ```
//!
//! والادعاء المُثبَت ليس «الـJSON صالح»، بل: **الأحكام والأدلة الخارجة من
//! الـAPI هي عينها الخارجة من التحليل المباشر**. فاتفاقُ مسارين بُنيا
//! مستقلَّين أقوى من صحة شكلٍ واحد.
//!
//! وهذا إغلاقُ البند السادس الذي كان `PARTIAL` في checkpoint النواة:
//! `RPC → trace → detector → verdict`، بلا شبكة.

use evmx_analysis::analyze;
use evmx_api::{ANALYZE_PATH, respond, serve_once};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider, ReplayProvider, TraceProvider};
use std::io::{Read, Write};
use std::path::PathBuf;

/// `9206` — `Lendf.Me`. يرصده `cross_function` ولا يحسمه `classic`.
const LENDF_ME: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";
const HOST: &str = "replay.test";

fn recorded() -> RecordedProvider {
    RecordedProvider::open(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces"),
        ChainId::ETHEREUM,
    )
    .expect("مجلد الأدلة")
}

/// يبني مزوّدًا مُعادًا من ردودٍ **بأغلفتها**، كما تصل من الشبكة.
fn replay_of(tx: B256) -> ReplayProvider {
    let raw = recorded().fetch(tx).expect("إحضار");
    let wrap = |p: &str| format!(r#"{{"jsonrpc":"2.0","id":1,"result":{p}}}"#);

    let mut replay = ReplayProvider::new(ChainId::ETHEREUM, HOST);
    replay.insert(tx, wrap(&raw.transaction), wrap(&raw.payload));
    replay
}

fn request_body(tx: &str) -> String {
    format!(r#"{{"chain":"ethereum","tx_hash":"{tx}"}}"#)
}

// ═══════════════════════ اتفاق المسارين

/// **الأحكام والأدلة من الـAPI هي عينها من التحليل المباشر.**
///
/// والمقارنة على ما **يجب** أن يتطابق: الحالة، والمعاملة، والأحكام،
/// والإحصاء، وأرقام الدليل. ويُستثنى المنشأ وحده — فمضيفه يختلف بحكم أن
/// المزوّدين مختلفان، وذلك هو المقصود.
#[test]
fn the_api_and_the_direct_analysis_agree_on_every_verdict() {
    let tx: B256 = LENDF_ME.parse().unwrap();

    let (code, _ct, body) = respond(
        &replay_of(tx),
        "POST",
        ANALYZE_PATH,
        &request_body(LENDF_ME),
    );
    assert_eq!(code, 200);
    let over_wire: serde_json::Value = serde_json::from_str(&body).expect("ردٌّ مقروء");

    let direct = serde_json::to_value(analyze(&recorded(), tx)).expect("تحليل مباشر");

    for key in ["status", "tx", "verdicts", "summary", "evidence"] {
        assert_eq!(over_wire[key], direct[key], "اختلافٌ في `{key}`");
    }

    // والمنشأ يختلف في المضيف وحده — وذلك مقصود.
    assert_eq!(
        over_wire["source"]["chain_id"],
        direct["source"]["chain_id"]
    );
    assert_eq!(
        over_wire["source"]["recorded"],
        direct["source"]["recorded"]
    );
    assert_eq!(over_wire["source"]["endpoint_host"], HOST);
}

/// **والأحكام ليست فارغة** — وإلا لتطابق المساران على لا شيء.
///
/// فبلا هذا يمرّ الاختبار أعلاه على تقريرين خاليين.
#[test]
fn the_agreement_is_not_vacuous() {
    let tx: B256 = LENDF_ME.parse().unwrap();
    let (_, _ct, body) = respond(
        &replay_of(tx),
        "POST",
        ANALYZE_PATH,
        &request_body(LENDF_ME),
    );
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();

    let verdicts = json["verdicts"].as_array().expect("أحكام");
    assert_eq!(verdicts.len(), 2);

    let cross = verdicts
        .iter()
        .find(|v| v["detector"] == "reentrancy.cross_function")
        .expect("حكم التقاطع");
    assert_eq!(cross["status"], "PATTERN_CANDIDATE");

    // والأدلة الخمس حاضرة، ومرتّبة `R4 → R3 → R6 → R5`.
    let e = &cross["evidence"];
    let seq = |k: &str, f: &str| e[k][f].as_u64().unwrap();
    assert!(seq("e2_state_read_before_call", "seq") < seq("e1_external_call", "seq"));
    assert!(seq("e1_external_call", "seq") < seq("e5_stale_read", "seq"));
    assert!(seq("e5_stale_read", "seq") < seq("e3_state_write_after_call", "seq"));
    assert_eq!(
        e["e5_stale_read"]["stale_value"], e["e2_state_read_before_call"]["value"],
        "القراءة القديمة هي ما قُرئ قبل النداء"
    );
}

// ═══════════════════════ عقد السلك

/// الطلب الباطل ⇒ `400`، وما عداه ⇒ `200` وحصيلةٌ مصنَّفة في الجسم.
#[test]
fn the_status_code_describes_the_request_not_the_verdict() {
    let tx: B256 = LENDF_ME.parse().unwrap();
    let p = replay_of(tx);
    let missing = format!("0x{}", "ff".repeat(32));

    let cases = [
        (request_body(LENDF_ME), 200, "COMPLETED"),
        (request_body(&missing), 200, "EVIDENCE_UNAVAILABLE"),
        (
            r#"{"chain":"solana","tx_hash":"0x00"}"#.to_owned(),
            400,
            "INVALID_REQUEST",
        ),
        ("{".to_owned(), 400, "INVALID_REQUEST"),
    ];
    for (body, want_code, want_status) in cases {
        let (code, _ct, out) = respond(&p, "POST", ANALYZE_PATH, &body);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(code, want_code, "{body}");
        assert_eq!(json["status"], want_status, "{body}");
    }
}

/// ومسارٌ أو طريقةٌ خاطئة تُردّ بنفس شكل الجسم — لا شكلَ ثانيًا.
#[test]
fn routing_errors_share_the_response_shape() {
    let tx: B256 = LENDF_ME.parse().unwrap();
    let p = replay_of(tx);

    for (method, path, want) in [
        ("GET", ANALYZE_PATH, 405u16),
        ("POST", "/v1/nope", 404),
        ("POST", "/", 404),
    ] {
        let (code, _ct, body) = respond(&p, method, path, "");
        assert_eq!(code, want, "{method} {path}");
        let json: serde_json::Value = serde_json::from_str(&body).expect("جسمٌ مقروء");
        assert_eq!(json["status"], "INVALID_REQUEST");
    }
}

// ═══════════════════════ مقبسٌ حقيقي، طلبٌ واحد

/// **وعقدُ السلك يصمد على مقبسٍ فعلي.**
///
/// اختبارٌ واحد رفيع: يُثبت أن الطلب يمرّ عبر HTTP فعلًا — لا أن يعيد
/// اختبار الـdetectors. فذلك مُثبَتٌ أعلاه بلا منفذ.
#[test]
fn one_request_travels_over_a_real_socket() {
    let tx: B256 = LENDF_ME.parse().unwrap();
    let server = tiny_http::Server::http("127.0.0.1:0").expect("منفذ عابر");
    let addr = server.server_addr().to_ip().expect("عنوان");

    let handle = std::thread::spawn(move || {
        let p = replay_of(tx);
        serve_once(&p, &server)
    });

    let body = request_body(LENDF_ME);
    let mut sock = std::net::TcpStream::connect(addr).expect("اتصال");
    write!(
        sock,
        "POST {ANALYZE_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("إرسال");

    let mut raw = String::new();
    sock.read_to_string(&mut raw).expect("قراءة");
    handle.join().expect("الخيط").expect("خدمة");

    assert!(
        raw.starts_with("HTTP/1.1 200"),
        "أول سطر: {}",
        &raw[..20.min(raw.len())]
    );
    assert!(raw.contains("application/json"));

    let json_start = raw.find("\r\n\r\n").expect("فاصل الترويسات") + 4;
    let json: serde_json::Value = serde_json::from_str(raw[json_start..].trim()).expect("جسم");
    assert_eq!(json["status"], "COMPLETED");
    assert_eq!(json["tx"], LENDF_ME);
    assert_eq!(json["verdicts"].as_array().unwrap().len(), 2);
}
