//! Rendering the report over real evidence — in all three tones, in both languages.

use evmx_analysis::{Analysis, analyze};
use evmx_core::B256;
use evmx_report::{Lang, Tone, overall, render_html};
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::PathBuf;

/// `9208` Revest — a finding carrying all five pieces of evidence.
const FLAGGED: &str = "0xe0b0c2672b760bef4e2851e91c69c8c0ad135c6987bbf1f43f5846d89e691428";
/// `9301` Arbitrum — a baseline fixture; undetermined.
const ARB: &str = "0x138623623974647775a90ee4a7e1a9a257d030b76faeb0db9c6b460d3edc0a06";

fn traces() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces")
}

fn analysis(tx: &str, chain: ChainId) -> Analysis {
    let p = RecordedProvider::open(traces(), chain).expect("fixture directory");
    analyze(&p, tx.parse::<B256>().expect("transaction hash"))
}

const BOTH: [Lang; 2] = [Lang::En, Lang::Ar];

// ═══════════════════════ What must never appear

/// **No URL and no key in the report — the host name alone.**
///
/// Checked against the *rendered page*, not the type: leakage happens where
/// fields are printed, not where they are declared.
#[test]
fn the_page_never_carries_a_url_or_a_key() {
    for lang in BOTH {
        for (tx, chain) in [(FLAGGED, ChainId::ETHEREUM), (ARB, ChainId::ARBITRUM_ONE)] {
            let html = render_html(&analysis(tx, chain), lang);
            for leak in ["://", "quiknode.pro/", "?token", "apikey", "APIKEY"] {
                assert!(
                    !html.contains(leak),
                    "leaked `{leak}` in {lang:?} report for {}",
                    &tx[..10]
                );
            }
        }
    }
}

/// And every datum is escaped: no markup enters from data.
#[test]
fn every_datum_is_escaped() {
    let a = Analysis::InvalidRequest {
        reason: "<script>alert(1)</script> & \"quoted\"".to_owned(),
    };
    for lang in BOTH {
        let html = render_html(&a, lang);
        assert!(!html.contains("<script>"), "raw markup passed through");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&amp;"));
    }
}

// ═══════════════════════ The three tones

/// **A finding is shown as its five-step chain, in the order it occurred.**
#[test]
fn a_flagged_report_shows_the_five_step_chain() {
    let a = analysis(FLAGGED, ChainId::ETHEREUM);
    let Analysis::Completed(r) = &a else {
        panic!("expected a completed analysis")
    };
    assert!(
        r.verdicts.iter().any(|v| v.evidence.is_some()),
        "expected a finding with evidence"
    );

    let html = render_html(&a, Lang::En);
    assert_eq!(overall(&a, Lang::En).tone, Tone::Flagged);
    for part in [
        "Read before the call",
        "External call",
        "Re-entry",
        "Stale read",
        "Write after the call",
        "Evidence chain",
    ] {
        assert!(html.contains(part), "missing: {part}");
    }
    // And the real values are present — narrative without numbers is not evidence.
    assert!(html.contains("0xe952bda8"), "the affected contract address");
}

/// **An undetermined verdict states the limit and what would lift it.**
///
/// This is the difference between this report and an output that prints
/// `INCONCLUSIVE` and stops.
#[test]
fn an_undecided_report_states_the_limit_and_what_would_lift_it() {
    let a = analysis(ARB, ChainId::ARBITRUM_ONE);
    assert_eq!(overall(&a, Lang::En).tone, Tone::Unknown);

    let html = render_html(&a, Lang::En);
    assert!(html.contains("Undetermined"));
    assert!(
        html.contains("is not &quot;there is nothing&quot;"),
        "the ambiguity is denied explicitly"
    );
    assert!(
        html.contains("NO_REENTRY_PAIR"),
        "the named reason stays visible"
    );
}

/// **"Pattern not present" is never rendered as a clean bill of health.**
#[test]
fn a_clear_verdict_is_never_shown_as_safe() {
    use evmx_analysis::report::{Status, Verdict};
    let v = Verdict {
        detector: "reentrancy.classic".to_owned(),
        status: Status::NoFinding,
        reason: Some("GUARD_DETECTED"),
        detail: None,
        evidence: None,
    };
    for lang in BOTH {
        let p = evmx_report::of_verdict(&v, lang);
        assert_eq!(p.tone, Tone::Clear);
        let low = p.title.to_lowercase();
        for forbidden in ["safe", "secure", "clean", "no vulnerability"] {
            assert!(!low.contains(forbidden), "title claims too much: {}", p.title);
        }
    }
    let en = evmx_report::of_verdict(&v, Lang::En);
    assert!(en.body.contains("clean bill of health"), "{}", en.body);
    let ar = evmx_report::of_verdict(&v, Lang::Ar);
    assert!(ar.body.contains("شهادةَ سلامة"), "{}", ar.body);
}

// ═══════════════════════ The two languages must not drift

/// **Both languages carry the same verdict, the same tone, and the same codes.**
///
/// A translation that silently softens a verdict is worse than no translation.
/// So the machine-readable parts — reason codes, detector names, direction —
/// are asserted identical, and only the prose may differ.
#[test]
fn the_two_languages_never_disagree() {
    for (tx, chain) in [(FLAGGED, ChainId::ETHEREUM), (ARB, ChainId::ARBITRUM_ONE)] {
        let a = analysis(tx, chain);
        assert_eq!(
            overall(&a, Lang::En).tone,
            overall(&a, Lang::Ar).tone,
            "tone differs between languages for {}",
            &tx[..10]
        );

        let (en, ar) = (render_html(&a, Lang::En), render_html(&a, Lang::Ar));
        assert!(en.contains("dir=\"ltr\"") && ar.contains("dir=\"rtl\""));
        assert!(en.contains("lang=\"en\"") && ar.contains("lang=\"ar\""));

        let Analysis::Completed(r) = &a else { continue };
        for v in &r.verdicts {
            if let Some(code) = v.reason {
                assert!(en.contains(code) && ar.contains(code), "code {code} dropped");
            }
            assert!(en.contains(&v.detector) && ar.contains(&v.detector));
        }
    }
}

// ═══════════════════════ Incomplete root states

/// Every root state renders a whole page — none is silently dropped.
#[test]
fn every_root_state_renders_a_whole_page() {
    let missing = format!("0x{}", "ff".repeat(32));
    let states = [
        analysis(&missing, ChainId::ETHEREUM),
        Analysis::InvalidRequest {
            reason: "unknown chain: solana".to_owned(),
        },
    ];
    for a in states {
        for lang in BOTH {
            let html = render_html(&a, lang);
            assert!(html.starts_with("<!doctype html>"));
            assert!(html.ends_with("</html>"));
            assert!(html.contains("</main>"));
            // And all of them carry the "undetermined" tone — never read as a negative.
            assert_eq!(overall(&a, lang).tone, Tone::Unknown);
        }
    }
}

/// A self-contained page: no external origin.
#[test]
fn the_page_is_self_contained() {
    for lang in BOTH {
        let html = render_html(&analysis(FLAGGED, ChainId::ETHEREUM), lang);
        for external in ["<script", "src=", "href=", "@import", "fonts.googleapis"] {
            assert!(!html.contains(external), "external origin: {external}");
        }
    }
}

/// Writes a sample report to disk when asked — for demos, not for testing.
#[test]
fn write_sample_when_asked() {
    let Ok(path) = std::env::var("EVMX_REPORT_OUT") else {
        return;
    };
    let which = std::env::var("EVMX_REPORT_TX").unwrap_or_else(|_| FLAGGED.to_owned());
    let lang = match std::env::var("EVMX_REPORT_LANG").as_deref() {
        Ok("ar") => Lang::Ar,
        _ => Lang::En,
    };
    let chain = if which == ARB {
        ChainId::ARBITRUM_ONE
    } else {
        ChainId::ETHEREUM
    };
    std::fs::write(&path, render_html(&analysis(&which, chain), lang)).expect("write");
    println!("wrote: {path}");
}
