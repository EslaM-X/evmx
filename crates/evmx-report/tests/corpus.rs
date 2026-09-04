//! **The report, held to an acceptance standard across the whole corpus.**
//!
//! Not one showcase transaction. Every recorded fixture, every detector, every
//! tone — because a report that reads well on the flagship finding and badly on
//! an undetermined one is a demo, not a product.
//!
//! The standard, stated once and enforced below:
//!
//! 1. Every fixture renders a whole page, in both languages.
//! 2. No page ever carries a URL or a key.
//! 3. No page ever claims safety, security, or a guarantee.
//! 4. Every verdict is anchored to something auditable — evidence, or a named
//!    reason.
//! 5. Every undetermined verdict says what would lift it, or says plainly that
//!    nothing would.
//! 6. The corpus exercises all three tones, so none of the above is vacuous.

use evmx_analysis::report::Status;
use evmx_analysis::{Analysis, analyze};
use evmx_core::B256;
use evmx_report::{Lang, Tone, of_verdict, overall, render_html};
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::PathBuf;
use std::sync::OnceLock;

fn traces() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces")
}

/// Every recorded transaction, with the chain it belongs to.
fn corpus() -> Vec<(String, ChainId)> {
    let mut out = Vec::new();
    for chain in [ChainId::ETHEREUM, ChainId::ARBITRUM_ONE, ChainId::BASE_MAINNET] {
        let Ok(dir) = std::fs::read_dir(traces()) else {
            continue;
        };
        for entry in dir.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path().join("manifest.json")) else {
                continue;
            };
            let Ok(j) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            if j["chain"].as_u64() != Some(chain.0) {
                continue;
            }
            if let Some(tx) = j["tx_hash"].as_str() {
                out.push((tx.to_owned(), chain));
            }
        }
    }
    out
}

/// Analyses every fixture **once**, and shares the result across all the
/// checks below.
///
/// Not premature tidying: eight tests each re-analysing eighteen traces meant
/// decompressing ~49 MB eighteen times over, eight times — four minutes of
/// wall clock for work whose answer never changes. A suite slow enough to
/// avoid running is a suite that stops catching things.
fn analysed() -> &'static [(String, ChainId, Analysis)] {
    static CACHE: OnceLock<Vec<(String, ChainId, Analysis)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut out = Vec::new();
        for chain in [ChainId::ETHEREUM, ChainId::ARBITRUM_ONE, ChainId::BASE_MAINNET] {
            let Ok(p) = RecordedProvider::open(traces(), chain) else {
                continue;
            };
            for (tx, c) in corpus().into_iter().filter(|(_, c)| *c == chain) {
                let a = analyze(&p, tx.parse::<B256>().expect("hash"));
                out.push((tx, c, a));
            }
        }
        out
    })
}

const BOTH: [Lang; 2] = [Lang::En, Lang::Ar];

/// **The corpus exercises all three tones.**
///
/// Every check below would pass vacuously on a corpus that only ever produced
/// findings. This one measures the distribution and fails if any tone is
/// missing — so the standard is being applied to something.
#[test]
fn the_corpus_covers_all_three_tones() {
    let (mut flagged, mut clear, mut unknown) = (0, 0, 0);
    let mut fixtures = 0;

    for (tx, _, a) in analysed() {
        let Analysis::Completed(r) = a else { continue };
        let _ = tx;
        fixtures += 1;
        for v in &r.verdicts {
            match Tone::of(v.status) {
                Tone::Flagged => flagged += 1,
                Tone::Clear => clear += 1,
                Tone::Unknown => unknown += 1,
            }
        }
    }

    println!("fixtures={fixtures} flagged={flagged} clear={clear} unknown={unknown}");
    assert!(fixtures >= 15, "the corpus shrank: {fixtures}");
    assert!(flagged > 0, "no finding in the corpus — checks would be vacuous");
    assert!(unknown > 0, "no undetermined verdict in the corpus");
    assert!(clear > 0, "no reasoned negative in the corpus");
}

/// **Every fixture renders a whole page, in both languages.**
#[test]
fn every_fixture_renders_in_both_languages() {
    for (tx, _, a) in analysed() {
        for lang in BOTH {
            let html = render_html(a, lang);
            assert!(html.starts_with("<!doctype html>"), "{tx} {lang:?}");
            assert!(html.ends_with("</html>"), "{tx} {lang:?}");
            assert!(html.contains("</main>"), "{tx} {lang:?}");
            assert!(html.len() > 2_000, "suspiciously thin page for {tx}");
        }
    }
}

/// **No page, anywhere in the corpus, carries a URL or a key.**
///
/// The single check most worth running over everything: one fixture with a
/// different provenance shape is all it takes.
#[test]
fn no_page_in_the_corpus_leaks() {
    for (tx, _, a) in analysed() {
        for lang in BOTH {
            let html = render_html(a, lang);
            for leak in ["://", "?token", "apikey", "APIKEY", "Bearer "] {
                assert!(!html.contains(leak), "{tx} {lang:?} leaked `{leak}`");
            }
        }
    }
}

/// **No page claims safety, security, or a guarantee.**
///
/// The engine reports structure. Words that promise more are how a security
/// tool acquires liability it cannot support — and the corpus is where such a
/// phrase would slip in unnoticed.
#[test]
fn no_page_ever_claims_safety() {
    // Checked as whole words so "unsafe" or "insecure" in a legitimate
    // sentence is not caught, but a bare claim is.
    const FORBIDDEN: [&str; 7] = [
        " is safe",
        " is secure",
        "no vulnerabilities",
        "not vulnerable",
        "guaranteed",
        "certified",
        "fully audited",
    ];
    for (tx, _, a) in analysed() {
        let html = render_html(a, Lang::En).to_lowercase();
        for claim in FORBIDDEN {
            assert!(!html.contains(claim), "{tx} claims `{claim}`");
        }
    }
}

/// **Every verdict is anchored to something a reader can audit.**
///
/// A finding carries its five pieces of evidence; anything else carries a named
/// reason. A verdict with neither is an opinion, and this engine does not
/// produce opinions.
#[test]
fn every_verdict_is_anchored() {
    for (tx, _, a) in analysed() {
        let Analysis::Completed(r) = a else { continue };
        for v in &r.verdicts {
            match v.status {
                Status::PatternCandidate => assert!(
                    v.evidence.is_some(),
                    "{tx} {}: a finding without evidence",
                    v.detector
                ),
                _ => assert!(
                    v.reason.is_some(),
                    "{tx} {}: a verdict without a named reason",
                    v.detector
                ),
            }
        }
    }
}

/// **Every undetermined verdict says what would lift it — or that nothing
/// would.**
///
/// This is the product promise. A limit stated without an exit leaves the
/// reader exactly where they started; the whole reason `INCONCLUSIVE` is worth
/// shipping is that it comes with a next step.
#[test]
fn every_undetermined_verdict_offers_a_way_forward() {
    let mut checked = 0;
    for (tx, _, a) in analysed() {
        let Analysis::Completed(r) = a else { continue };
        for v in r.verdicts.iter().filter(|v| v.status == Status::Inconclusive) {
            checked += 1;
            let p = of_verdict(v, Lang::En);
            assert!(
                p.body.contains("What it would take:")
                    || p.body.contains("Re-capturing will not change this"),
                "{tx} {} ({:?}): no way forward — {}",
                v.detector,
                v.reason,
                p.body
            );
            // And the ambiguity is denied every time, not just sometimes.
            assert!(
                p.body.contains("is not \"there is nothing\""),
                "{tx} {}: undetermined not distinguished from negative",
                v.detector
            );
        }
    }
    assert!(checked > 0, "nothing undetermined was checked");
    println!("undetermined verdicts checked: {checked}");
}

/// **And every reasoned negative refuses to read as a clean bill of health.**
#[test]
fn every_reasoned_negative_states_its_limit() {
    let mut checked = 0;
    for (tx, _, a) in analysed() {
        let Analysis::Completed(r) = a else { continue };
        for v in r.verdicts.iter().filter(|v| v.status == Status::NoFinding) {
            checked += 1;
            let p = of_verdict(v, Lang::En);
            assert!(
                p.body.contains("clean bill of health"),
                "{tx} {}: negative without its caveat",
                v.detector
            );
        }
    }
    assert!(checked > 0, "no reasoned negative was checked");
    println!("reasoned negatives checked: {checked}");
}

/// **The headline never contradicts the verdicts underneath it.**
///
/// A reader who reads only the first line must not be misled. If any detector
/// found a structure, the headline says so; if none did but something was
/// undetermined, the headline says undetermined — never "clear".
#[test]
fn the_headline_never_overstates_what_is_below_it() {
    for (tx, _, a) in analysed() {
        let Analysis::Completed(r) = a else { continue };

        let any_flagged = r
            .verdicts
            .iter()
            .any(|v| v.status == Status::PatternCandidate);
        let any_unknown = r.verdicts.iter().any(|v| v.status == Status::Inconclusive);
        let head = overall(a, Lang::En).tone;

        if any_flagged {
            assert_eq!(head, Tone::Flagged, "{tx}: a finding was not surfaced");
        } else if any_unknown {
            assert_eq!(head, Tone::Unknown, "{tx}: undetermined read as settled");
        } else {
            assert_eq!(head, Tone::Clear, "{tx}");
        }
    }
}

/// **Even a report that finds nothing tells you what the transaction did.**
///
/// The measured shape — frames, depth, contracts, storage access — is on every
/// page regardless of verdict. Without it, an undetermined report is an
/// apology; with it, a reader has something to work from.
#[test]
fn every_page_carries_the_measured_shape_of_the_transaction() {
    let mut undetermined_pages = 0;
    for (tx, _, a) in analysed() {
        let Analysis::Completed(r) = a else { continue };
        let html = render_html(a, Lang::En);

        assert!(html.contains("Call structure"), "{tx}: no call structure");
        assert!(html.contains("State access"), "{tx}: no state access");
        assert!(
            html.contains(&format!("{} frames", r.evidence.frames)),
            "{tx}: frame count missing"
        );
        assert!(
            html.contains(&format!("{} storage reads", r.evidence.storage_reads)),
            "{tx}: storage reads missing"
        );

        // The facts are facts, not derived from any verdict.
        assert!(r.evidence.frames > 0, "{tx}: a trace with no frames");
        assert!(r.evidence.contracts > 0, "{tx}: a trace touching no contract");
        assert!(r.evidence.max_depth > 0, "{tx}: zero depth");

        if r.verdicts.iter().all(|v| v.status != Status::PatternCandidate) {
            undetermined_pages += 1;
        }
    }
    assert!(
        undetermined_pages > 0,
        "no verdict-free page was checked — the point of this test"
    );
    println!("pages with no finding, still informative: {undetermined_pages}");
}
