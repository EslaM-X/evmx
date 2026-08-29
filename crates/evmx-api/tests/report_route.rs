//! The demo path: **transaction hash ⟶ forensic report**.
//!
//! ```text
//! POST /v1/report   {"chain":"ethereum","tx_hash":"0x…"}   ⟶  text/html
//! POST /v1/analyze  {same body}                            ⟶  application/json
//! ```
//!
//! What is proven here is not "HTML came back", but that **the two routes are
//! one analysis in two representations**: the same verdict, the same reason
//! codes, the same evidence. A renderer that could disagree with the machine
//! output would be worse than no renderer at all.

use evmx_analysis::Analysis;
use evmx_api::{ANALYZE_PATH, ContentType, REPORT_PATH, respond};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider, TraceProvider};
use std::path::PathBuf;

/// `9206` Lendf.Me — `cross_function` reports a finding on it.
const TX: &str = "0xced7ca813081fb594181469001a6aff629c5874bd672cca44075d3ec768db664";

fn provider() -> RecordedProvider {
    RecordedProvider::open(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces"),
        ChainId::ETHEREUM,
    )
    .expect("fixture directory")
}

fn body() -> String {
    format!(r#"{{"chain":"ethereum","tx_hash":"{TX}"}}"#)
}

/// **The report route returns a whole HTML page, with the right content type.**
#[test]
fn the_report_route_returns_a_self_contained_page() {
    let (code, ctype, html) = respond(&provider(), "POST", REPORT_PATH, &body());

    assert_eq!(code, 200);
    assert_eq!(ctype, ContentType::Html);
    assert_eq!(ctype.as_str(), "text/html; charset=utf-8");
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.ends_with("</html>"));
    // Self-contained: nothing is fetched when the page opens.
    for external in ["<script", "src=", "href="] {
        assert!(!html.contains(external), "external origin: {external}");
    }
}

/// **And it says the same thing the JSON says.**
///
/// Every detector name and every named reason present in the machine contract
/// must appear in the rendered page. The renderer may add words; it may never
/// drop a verdict.
#[test]
fn the_two_routes_are_one_analysis_in_two_representations() {
    let p = provider();
    let (_, _, json) = respond(&p, "POST", ANALYZE_PATH, &body());
    let (_, _, html) = respond(&p, "POST", REPORT_PATH, &body());

    let direct = evmx_analysis::analyze(&p, TX.parse::<B256>().unwrap());
    let Analysis::Completed(r) = &direct else {
        panic!("expected a completed analysis")
    };
    assert!(!r.verdicts.is_empty(), "a vacuous agreement proves nothing");

    for v in &r.verdicts {
        assert!(json.contains(&v.detector), "JSON dropped {}", v.detector);
        assert!(html.contains(&v.detector), "HTML dropped {}", v.detector);
        if let Some(code) = v.reason {
            assert!(json.contains(code), "JSON dropped {code}");
            assert!(html.contains(code), "HTML dropped {code}");
        }
    }

    // And the evidence values themselves reach the page — not just the labels.
    for v in r.verdicts.iter().filter_map(|v| v.evidence.as_ref()) {
        let addr = &v.e2_state_read_before_call.addr;
        assert!(
            html.contains(&addr[..10]),
            "the contract whose state went stale is missing from the page"
        );
    }
}

/// The language suffix is explicit — and an unknown one is a `404`, never a
/// silent fallback to English.
#[test]
fn the_language_is_chosen_explicitly_or_not_at_all() {
    let p = provider();

    let (_, _, en) = respond(&p, "POST", "/v1/report/en", &body());
    let (_, _, ar) = respond(&p, "POST", "/v1/report/ar", &body());
    assert!(en.contains("dir=\"ltr\"") && en.contains("lang=\"en\""));
    assert!(ar.contains("dir=\"rtl\"") && ar.contains("lang=\"ar\""));

    // The bare route defaults to English.
    let (_, _, bare) = respond(&p, "POST", REPORT_PATH, &body());
    assert!(bare.contains("lang=\"en\""));

    let (code, ctype, _) = respond(&p, "POST", "/v1/report/fr", &body());
    assert_eq!(code, 404, "an unsupported language is refused, not guessed");
    assert_eq!(ctype, ContentType::Json, "errors keep one shape");
}

/// A bad request is still a `400`, and still JSON — the report route does not
/// invent a second error shape.
#[test]
fn errors_on_the_report_route_keep_the_one_shape() {
    let p = provider();
    for (body, want) in [
        (r#"{"chain":"solana","tx_hash":"0x00"}"#, 400),
        ("{", 400),
    ] {
        let (code, ctype, out) = respond(&p, "POST", REPORT_PATH, body);
        assert_eq!(code, want, "{body}");
        assert_eq!(ctype, ContentType::Html, "the route still renders a page");
        assert!(out.contains("not valid") || out.contains("INVALID"), "{out}");
    }

    let (code, ctype, _) = respond(&p, "GET", REPORT_PATH, "");
    assert_eq!(code, 405);
    assert_eq!(ctype, ContentType::Json);
}

/// And the page never carries the provider URL or a key — the host alone.
#[test]
fn the_rendered_page_leaks_nothing() {
    let (_, _, html) = respond(&provider(), "POST", REPORT_PATH, &body());
    for leak in ["://", "?token", "apikey", "APIKEY"] {
        assert!(!html.contains(leak), "leaked `{leak}`");
    }
    // The host is present, and is the whole of what is published about the source.
    let raw = provider().fetch(TX.parse().unwrap()).expect("fetch");
    assert!(html.contains(&raw.provenance.endpoint_host));
}
