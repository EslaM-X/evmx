//! `evmx-demo` — the engine, runnable in one command, with no credentials.
//!
//! ```bash
//! cargo run -p evmx-api --features demo --bin evmx-demo
//! # then open http://127.0.0.1:8080
//! ```
//!
//! # Why it runs on recorded evidence, not a live node
//!
//! Not a shortcut — a measurement. Across thirteen free public endpoints on six
//! networks, **none** served the per-step struct logs this engine consumes;
//! they offer `callTracer` and `prestateTracer` instead. A demo that needed a
//! live tracing endpoint would need a paid key before anyone could see anything.
//!
//! So the demo ships the evidence: real mainnet transactions, hash-verified,
//! with their provenance recorded. It runs offline, instantly, and shows real
//! incidents rather than a contrived example. The constraint became the feature.

use evmx_analysis::report::Status;
use evmx_analysis::{Analysis, analyze};
use evmx_api::{ContentType, respond};
use evmx_core::B256;
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::{Path, PathBuf};

const ADDR: &str = "127.0.0.1:8080";

/// One row on the landing page: a transaction the visitor can analyse.
struct Sample {
    tx: String,
    name: String,
    steps: u64,
    /// What the engine actually says about it — **measured at startup**.
    ///
    /// Without this the list reads as eighteen exploits, which is false: most
    /// of the corpus is negative or undetermined. Showing the real outcome per
    /// row is the difference between a sample set and a highlight reel.
    outcome: Outcome,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Flagged,
    Clear,
    Unknown,
}

impl Outcome {
    fn css(self) -> &'static str {
        match self {
            Outcome::Flagged => "flagged",
            Outcome::Clear => "clear",
            Outcome::Unknown => "unknown",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Outcome::Flagged => "structure found",
            Outcome::Clear => "pattern absent",
            Outcome::Unknown => "undetermined",
        }
    }
}

fn main() -> std::io::Result<()> {
    let root = fixtures();
    let chain = match std::env::args().nth(1).as_deref() {
        Some("arbitrum-one") => ChainId::ARBITRUM_ONE,
        Some(other) if other != "ethereum" => {
            eprintln!("unknown chain: {other} (try `ethereum` or `arbitrum-one`)");
            std::process::exit(2);
        }
        _ => ChainId::ETHEREUM,
    };

    let provider = match RecordedProvider::open(&root, chain) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("could not open recorded evidence at {}: {e}", root.display());
            std::process::exit(1);
        }
    };
    // Analysed once at startup. A demo that lists transactions without saying
    // what the engine concludes about them is advertising, not evidence.
    print!("analysing recorded evidence… ");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let samples = samples(&root, chain, &provider);
    println!("{} transactions", samples.len());

    let index = landing(&samples, chain);

    let server = tiny_http::Server::http(ADDR)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    println!("EVMX demo · chain {} · {} sample transactions", chain.0, samples.len());
    println!("open http://{ADDR}");

    loop {
        let mut request = server.recv()?;
        let path = request.url().split('?').next().unwrap_or("").to_owned();
        let method = request.method().as_str().to_owned();

        let (code, ctype, text) = if method == "GET" && (path == "/" || path.is_empty()) {
            (200, ContentType::Html, index.clone())
        } else {
            let mut body = String::new();
            let _ = std::io::Read::read_to_string(request.as_reader(), &mut body);
            respond(&provider, &method, &path, &body)
        };

        let header =
            tiny_http::Header::from_bytes(&b"Content-Type"[..], ctype.as_str().as_bytes())
                .expect("static header");
        request.respond(
            tiny_http::Response::from_string(text)
                .with_status_code(code)
                .with_header(header),
        )?;
    }
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/memory-traces")
}

/// Reads the manifests directly. The demo owns its own chrome, so the
/// `TraceProvider` contract stays free of a listing method it does not need.
fn samples(root: &Path, chain: ChainId, provider: &RecordedProvider) -> Vec<Sample> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in dir.flatten() {
        let manifest = entry.path().join("manifest.json");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if json["chain"].as_u64() != Some(chain.0) {
            continue;
        }
        let (Some(tx), Some(name)) = (json["tx_hash"].as_str(), json["fixture"].as_str()) else {
            continue;
        };
        let outcome = match tx.parse::<B256>().map(|h| analyze(provider, h)) {
            Ok(Analysis::Completed(r)) => {
                if r.verdicts.iter().any(|v| v.status == Status::PatternCandidate) {
                    Outcome::Flagged
                } else if r.verdicts.iter().any(|v| v.status == Status::Inconclusive) {
                    Outcome::Unknown
                } else {
                    Outcome::Clear
                }
            }
            _ => Outcome::Unknown,
        };
        out.push(Sample {
            tx: tx.to_owned(),
            name: name.to_owned(),
            steps: json["steps"].as_u64().unwrap_or(0),
            outcome,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The landing page. Deliberately plain: the report is the product, and this
/// is the shortest path to one.
fn landing(samples: &[Sample], chain: ChainId) -> String {
    let rows: String = samples
        .iter()
        .map(|s| {
            format!(
                r#"<li>
  <button data-tx="{tx}">{name}</button>
  <span class="tag {css}">{label}</span>
  <span class="dim">{steps} steps</span>
  <button class="json" data-json="{tx}">JSON</button>
</li>"#,
                tx = esc(&s.tx),
                name = esc(&pretty(&s.name)),
                css = s.outcome.css(),
                label = s.outcome.label(),
                steps = s.steps
            )
        })
        .collect();

    let (flagged, clear, unknown) = samples.iter().fold((0, 0, 0), |(f, c, u), s| {
        match s.outcome {
            Outcome::Flagged => (f + 1, c, u),
            Outcome::Clear => (f, c + 1, u),
            Outcome::Unknown => (f, c, u + 1),
        }
    });

    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EVMX — evidence-backed transaction analysis</title>
<style>{CSS}</style></head>
<body><main>
<h1>EVMX</h1>
<p class="lede">Evidence-backed EVM transaction security analysis, with honest
uncertainty. Pick a transaction — every one below is a real mainnet transaction
whose trace is stored and hash-verified, so this runs offline with no RPC key.</p>

<form id="f">
  <input id="tx" placeholder="0x… transaction hash" spellcheck="false">
  <button type="submit">Analyse</button>
</form>
<p class="note">Chain <b>{chain}</b>. Only the transactions listed below are
available offline; anything else needs a tracing provider.</p>

<h2>Recorded transactions</h2>
<div class="dist">
  <span class="tag flagged">{flagged} structure found</span>
  <span class="tag clear">{clear} pattern absent</span>
  <span class="tag unknown">{unknown} undetermined</span>
</div>
<p class="note">These are the engine's actual verdicts, computed at startup —
not a curated list of exploits. Most of this corpus is <em>not</em> a finding,
and that is the point: a detector that flags everything is worthless.</p>

<ul class="samples">{rows}</ul>

<p class="note">The name opens <code>POST /v1/report</code> — a report for a
human. <b>JSON</b> opens <code>POST /v1/analyze</code> — the same analysis as a
machine contract, for a pipeline. Neither is derived from the other; they are
one analysis in two representations.</p>
</main>
<script>
// A plain fetch, then hand the rendered page to a new tab. No form-encoding
// tricks: the API speaks JSON, so the page speaks JSON to it.
const post = async (tx, path = '/v1/report') => {{
  const w = window.open('', '_blank');
  const r = await fetch(path, {{
    method: 'POST',
    headers: {{ 'content-type': 'application/json' }},
    body: JSON.stringify({{ chain: "{name}", tx_hash: tx }})
  }});
  const body = await r.text();
  if (path === '/v1/analyze') {{
    const pre = w.document.createElement('pre');
    pre.textContent = JSON.stringify(JSON.parse(body), null, 2);
    pre.style.cssText = 'font:13px/1.6 ui-monospace,Consolas,monospace;padding:1.5rem';
    w.document.body.appendChild(pre);
  }} else {{
    w.document.write(body);
    w.document.close();
  }}
}};
document.querySelectorAll('button[data-tx]').forEach(b =>
  b.onclick = () => post(b.dataset.tx));
document.querySelectorAll('button[data-json]').forEach(a =>
  a.onclick = () => post(a.dataset.json, '/v1/analyze'));
document.getElementById('f').onsubmit = (e) => {{
  e.preventDefault();
  const v = document.getElementById('tx').value.trim();
  if (v) post(v);
}};
</script>
</body></html>"#,
        CSS = CSS,
        chain = chain.name().unwrap_or("—"),
        name = chain.name().unwrap_or("ethereum"),
        rows = rows,
        flagged = flagged,
        clear = clear,
        unknown = unknown,
    )
}

/// `9208-revest` ⟶ `9208 · revest`
fn pretty(name: &str) -> String {
    match name.split_once('-') {
        Some((id, rest)) => format!("{id} · {}", rest.replace('-', " ")),
        None => name.to_owned(),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const CSS: &str = r#"
:root{--bg:#fbfaf8;--fg:#1a1917;--dim:#6b6560;--line:#e2ddd6;--card:#fff;--accent:#b3341f}
@media (prefers-color-scheme:dark){:root{--bg:#16151a;--fg:#eceaf0;--dim:#9d97a5;
 --line:#302d38;--card:#1e1d24;--accent:#ff8f75}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
 font:16px/1.7 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:44rem;margin:0 auto;padding:3rem 1.25rem 5rem}
h1{font-size:2rem;margin:0 0 .3rem;letter-spacing:-.02em}
h2{font-size:.85rem;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);
 margin:2.5rem 0 .8rem}
.lede{font-size:1.05rem;color:var(--dim);margin:0 0 2rem;max-width:34rem}
form{display:flex;gap:.5rem;flex-wrap:wrap}
input{flex:1;min-width:16rem;padding:.7rem .9rem;border:1px solid var(--line);
 border-radius:8px;background:var(--card);color:var(--fg);
 font-family:ui-monospace,Consolas,monospace;font-size:.85rem}
button[type=submit]{padding:.7rem 1.4rem;border:0;border-radius:8px;
 background:var(--fg);color:var(--bg);font-weight:600;cursor:pointer}
.samples{list-style:none;margin:0;padding:0;border:1px solid var(--line);
 border-radius:10px;overflow:hidden;background:var(--card)}
.samples li{display:flex;align-items:center;gap:1rem;
 border-bottom:1px solid var(--line)}
.samples li:last-child{border-bottom:0}
.samples button{flex:1;text-align:left;padding:.75rem 1rem;border:0;
 background:none;color:var(--fg);font:inherit;cursor:pointer}
.samples button:hover{background:var(--bg);color:var(--accent)}
.samples .dim{padding-right:1rem;white-space:nowrap}
.dim{color:var(--dim);font-size:.85rem}
.dist{display:flex;gap:.5rem;flex-wrap:wrap;margin:0 0 .8rem}
.tag{font-size:.72rem;font-weight:700;padding:.2em .7em;border-radius:999px;
 letter-spacing:.02em;white-space:nowrap}
.tag.flagged{background:#fdf0ec;color:#b3341f}
.tag.clear{background:#eef6f1;color:#2f6b46}
.tag.unknown{background:#fdf6e7;color:#8a6410}
@media (prefers-color-scheme:dark){
 .tag.flagged{background:#2e1a16;color:#ff8f75}
 .tag.clear{background:#14261c;color:#7fd3a3}
 .tag.unknown{background:#2a2110;color:#e8b950}}
.json{flex:none;padding:.4rem 1rem;font-size:.72rem;color:var(--dim);border:0;
 background:none;cursor:pointer;font-family:ui-monospace,Consolas,monospace}
.json:hover{color:var(--accent);text-decoration:underline}
.note{font-size:.85rem;color:var(--dim)}
code{font-family:ui-monospace,Consolas,monospace;font-size:.85em}
"#;
