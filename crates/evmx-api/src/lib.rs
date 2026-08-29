//! # evmx-api
//!
//! An HTTP adapter over [`evmx_analysis`] — **and nothing more**.
//!
//! ```text
//! HTTP request ──► parse ──► existing handler ──► JSON  (/v1/analyze)
//!                                             ──► HTML  (/v1/report)
//! ```
//!
//! No detection logic, no RPC logic. Whatever can be tested belongs in the
//! library (`docs/03 §2`); this layer only carries.
//!
//! ## Routing is separate from the socket
//!
//! [`respond`] is a pure function: method, path and body in — status, content
//! type and text out. The wire contract is therefore testable **without opening
//! a port**, and [`serve`] stays a thin wrapper over it.
//!
//! ## Two representations of one analysis
//!
//! `/v1/analyze` returns the machine contract. `/v1/report` returns the same
//! analysis rendered for a human. They are **the same call and the same
//! verdict** — only the presentation differs, so the two can never disagree.

#![forbid(unsafe_code)]

use evmx_analysis::Analysis;
use evmx_analysis::api::handle_json;
use evmx_report::{Lang, render_html};
use evmx_rpc::TraceProvider;

/// The machine-readable route.
pub const ANALYZE_PATH: &str = "/v1/analyze";
/// The human-readable route — the same analysis, rendered.
pub const REPORT_PATH: &str = "/v1/report";

/// MIME type of a response. Kept explicit so the socket layer never guesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Json,
    Html,
}

impl ContentType {
    pub fn as_str(self) -> &'static str {
        match self {
            ContentType::Json => "application/json",
            ContentType::Html => "text/html; charset=utf-8",
        }
    }
}

/// Routes the request and produces the response — **without a socket**.
///
/// # The HTTP status describes the request, not the verdict
///
/// | Case | Code |
/// |---|---|
/// | `INVALID_REQUEST` | `400` — the request itself is wrong |
/// | anything else | `200` — the analysis ran, and its outcome is **classified in the body** |
///
/// `EVIDENCE_UNAVAILABLE` is not a `404`: the analysis ran and answered. Giving
/// it another status would force consumers to read two channels to learn what
/// happened, and would invite treating absence of evidence as absence of a
/// problem.
pub fn respond<P: TraceProvider>(
    provider: &P,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, ContentType, String) {
    let (route, lang) = match path {
        ANALYZE_PATH => (ContentType::Json, Lang::En),
        REPORT_PATH => (ContentType::Html, Lang::En),
        // The report route accepts a language suffix. English stays the default:
        // an unrecognised suffix is a 404, never a silent fallback.
        "/v1/report/ar" => (ContentType::Html, Lang::Ar),
        "/v1/report/en" => (ContentType::Html, Lang::En),
        _ => return (404, ContentType::Json, error_body("no such path")),
    };

    if method != "POST" {
        return (
            405,
            ContentType::Json,
            error_body("method not allowed — use POST"),
        );
    }

    let outcome = handle_json(provider, body);
    let code = match outcome {
        Analysis::InvalidRequest { .. } => 400,
        _ => 200,
    };

    match route {
        ContentType::Json => {
            let json = serde_json::to_string(&outcome)
                .unwrap_or_else(|e| error_body(&format!("could not serialise response: {e}")));
            (code, ContentType::Json, json)
        }
        ContentType::Html => (code, ContentType::Html, render_html(&outcome, lang)),
    }
}

/// An error in the same shape as every other response — never a second shape
/// for the consumer to learn.
fn error_body(reason: &str) -> String {
    serde_json::json!({ "status": "INVALID_REQUEST", "reason": reason }).to_string()
}

/// Serves **one** request from an existing server.
///
/// This is the path every request actually travels. Exposing it alone makes the
/// wire contract testable against a real socket **without an endless loop**.
pub fn serve_once<P: TraceProvider>(
    provider: &P,
    server: &tiny_http::Server,
) -> std::io::Result<()> {
    let mut request = server.recv()?;

    let mut body = String::new();
    // An unreadable body is treated as an empty one — the handler rejects it,
    // classified.
    let _ = std::io::Read::read_to_string(request.as_reader(), &mut body);

    let (code, ctype, text) = respond(
        provider,
        request.method().as_str(),
        request.url().split('?').next().unwrap_or(""),
        &body,
    );

    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], ctype.as_str().as_bytes())
        .expect("static header");
    request.respond(
        tiny_http::Response::from_string(text)
            .with_status_code(code)
            .with_header(header),
    )
}

/// Runs the server on `addr` until interrupted.
///
/// A **loop over [`serve_once`]** — so nothing is testable here that is not
/// testable there.
pub fn serve<P: TraceProvider>(provider: &P, addr: &str) -> std::io::Result<()> {
    let server = tiny_http::Server::http(addr).map_err(|e| std::io::Error::other(e.to_string()))?;
    loop {
        serve_once(provider, &server)?;
    }
}
