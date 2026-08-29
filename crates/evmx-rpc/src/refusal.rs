//! **Why the node refused — classified, not lumped together.**
//!
//! # The distinction a paying consumer needs
//!
//! "We could not fetch the trace" is four different situations, and they call
//! for four different actions:
//!
//! | Situation | What the consumer should do |
//! |---|---|
//! | the node does not serve this method | use a node that does |
//! | it serves it; this key may not call it | upgrade the plan, or change key |
//! | it serves it; this tracer is refused | this provider cannot serve us at all |
//! | the response is genuinely unreadable | report a bug |
//!
//! Collapsing them into "malformed response" makes the consumer guess, and
//! guessing is what the [`ProviderError`] taxonomy exists to prevent
//! (`INV-2`, in the fetch layer).
//!
//! # And classification reads the message, not only the code
//!
//! A decision the project already reached under measurement: a provider once
//! sent `-32600` (*Invalid Request*) where it meant `-32601` (*method not
//! found*), and only the message told the truth. `PROJECT_MAP` recorded the
//! rule as **`error classification = f(code, message)`**. This module is where
//! that rule finally lives.
//!
//! Every string in the tests below was returned by a real endpoint during
//! Base and zkEVM discovery — this is calibration data, not invention.

/// What the node's refusal actually meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It does not serve this method at all.
    MethodUnavailable,
    /// It serves the method; this key or plan may not call it.
    AccessDenied,
    /// It serves the method; the tracer or trace options are refused.
    ///
    /// Distinct from [`Refusal::AccessDenied`] because no plan change fixes it:
    /// the provider will not run the struct logger for anyone.
    TracerUnsupported,
    /// Readable, and we decline to place it. **Not a synonym for "malformed"**:
    /// the response parsed fine, we simply do not recognise the refusal.
    Unclassified,
}

impl Refusal {
    /// A stable, named code for the wire and for reports.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::MethodUnavailable => "METHOD_UNAVAILABLE",
            Refusal::AccessDenied => "ACCESS_DENIED",
            Refusal::TracerUnsupported => "TRACER_UNSUPPORTED",
            Refusal::Unclassified => "UNCLASSIFIED_RPC_ERROR",
        }
    }
}

/// Classifies a JSON-RPC error into one of the four situations.
///
/// **Pure — so it is tested in the default build, with no socket and no
/// feature flag.** Every branch below is anchored to a string a real endpoint
/// returned; see the tests.
pub fn classify(code: i64, message: &str) -> Refusal {
    let m = message.to_ascii_lowercase();

    // Tracer refusals are checked first: they are the most specific, and
    // several providers report them under generic codes (`-32602`, or even a
    // custom one). Matching on the code alone would misfile them.
    if m.contains("tracer") {
        return Refusal::TracerUnsupported;
    }

    // "Not allowed" is an access decision even when the code is a generic
    // -32600. `1rpc.io` returns exactly that.
    if m.contains("not allowed")
        || m.contains("not authorized")
        || m.contains("unauthorized")
        || m.contains("forbidden")
        || m.contains("api key")
        || m.contains("upgrade")
        || m.contains("subscription")
        || m.contains("plan")
    {
        return Refusal::AccessDenied;
    }

    // And the plain "there is no such method" family.
    if m.contains("does not exist")
        || m.contains("not available")
        || m.contains("unsupported")
        || m.contains("not supported")
        || m.contains("method not found")
    {
        return Refusal::MethodUnavailable;
    }

    // Only then does the code get a vote, and only where it is unambiguous.
    match code {
        -32601 => Refusal::MethodUnavailable,
        _ => Refusal::Unclassified,
    }
}

/// Keeps a provider's own words out of anything that could carry a URL.
///
/// Provider messages are **their** text, and we publish them in reports. If one
/// echoes the request URL — which carries the API key in the path for most
/// providers — republishing it verbatim would leak the key into every report.
/// So any whitespace-delimited token that looks like a URL is replaced.
pub fn sanitize(message: &str) -> String {
    message
        .split_whitespace()
        .map(|w| {
            if w.contains("://") || w.contains("@") {
                "<REDACTED>"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ═══════════════════════ Calibrated on real endpoints

#[cfg(test)]
mod tests {
    use super::*;

    /// **Every one of these strings came back from a live endpoint.**
    ///
    /// Recorded during Base and zkEVM discovery across thirteen free public
    /// endpoints on six networks. They are the reason this module exists.
    const MEASURED: [(i64, &str, Refusal); 9] = [
        // Base — official public node, and PublicNode / meowRPC
        (-32601, "rpc method is unsupported", Refusal::MethodUnavailable),
        (
            -32601,
            "the method debug_traceTransaction does not exist/is not available",
            Refusal::MethodUnavailable,
        ),
        // Base — Ankr, on a free key
        (
            -32053,
            "API key is not allowed to access method",
            Refusal::AccessDenied,
        ),
        // Base — 1RPC. Note the code says *Invalid Request*; only the message is true.
        (
            -32600,
            "Method debug_traceTransaction not allowed",
            Refusal::AccessDenied,
        ),
        // Base — dRPC, and zkSync Era
        (
            -32602,
            "Tracer object with 'tracer' param is required for debug_traceTransaction",
            Refusal::TracerUnsupported,
        ),
        (
            -32602,
            "Invalid params: missing field `tracer`",
            Refusal::TracerUnsupported,
        ),
        // Linea — two different phrasings, both a tracer refusal
        (-32602, "custom tracers are not allowed", Refusal::TracerUnsupported),
        (
            -32602,
            "default tracer is not supported. Please use \"callTracer\" \"prestateTracer\", or \"flatCallTracer\"",
            Refusal::TracerUnsupported,
        ),
        // Arbitrum / Linea — the method ran; the transaction simply is not there.
        (-32000, "transaction not found", Refusal::Unclassified),
    ];

    /// **The classifier reproduces every measured refusal.**
    #[test]
    fn it_classifies_every_string_a_real_endpoint_returned() {
        for (code, message, want) in MEASURED {
            assert_eq!(
                classify(code, message),
                want,
                "code {code}: {message}"
            );
        }
    }

    /// **A tracer refusal is not an access problem** — and the difference is
    /// what the consumer is told to do about it.
    ///
    /// `-32602 "custom tracers are not allowed"` contains "not allowed", which
    /// would read as an access denial if the checks ran in the other order.
    /// Tracer detection therefore comes first, and this pins that ordering.
    #[test]
    fn a_tracer_refusal_outranks_the_words_not_allowed() {
        assert_eq!(
            classify(-32602, "custom tracers are not allowed"),
            Refusal::TracerUnsupported
        );
        assert_eq!(
            classify(-32000, "not allowed"),
            Refusal::AccessDenied,
            "and without the word tracer it is an access decision"
        );
    }

    /// **What we cannot place stays unplaced** (`INV-2`).
    ///
    /// Not folded into any of the three: an unrecognised refusal is a gap in
    /// this table, and calling it "method unavailable" would state a fact we
    /// did not establish.
    #[test]
    fn an_unrecognised_refusal_is_not_guessed() {
        for (code, msg) in [(-32000, "execution reverted"), (-1, ""), (7, "boom")] {
            assert_eq!(classify(code, msg), Refusal::Unclassified, "{code}: {msg}");
        }
    }

    /// And the four codes are distinct and stable.
    #[test]
    fn the_codes_are_distinct() {
        let all = [
            Refusal::MethodUnavailable,
            Refusal::AccessDenied,
            Refusal::TracerUnsupported,
            Refusal::Unclassified,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for r in all {
            assert!(seen.insert(r.code()), "duplicate code: {}", r.code());
        }
    }

    /// **A provider's own words never carry a URL into our output.**
    ///
    /// Most provider URLs hold the API key in the path. A message echoing the
    /// request would otherwise put that key in every report we render.
    #[test]
    fn a_url_in_a_provider_message_is_redacted() {
        let leaky = "cannot reach https://node.example/v1/SECRETKEY123 right now";
        let clean = sanitize(leaky);
        assert!(!clean.contains("SECRETKEY123"), "{clean}");
        assert!(!clean.contains("://"), "{clean}");
        assert!(clean.contains("<REDACTED>"));
        // And ordinary text survives untouched.
        assert_eq!(sanitize("method not found"), "method not found");
    }
}
