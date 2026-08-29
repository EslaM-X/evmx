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

use evmx_api::{ContentType, respond};
use evmx_rpc::{ChainId, RecordedProvider};
use std::path::{Path, PathBuf};

const ADDR: &str = "127.0.0.1:8080";

/// One row on the landing page: a transaction the visitor can analyse.
struct Sample {
    tx: String,
    name: String,
    steps: u64,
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
    let samples = samples(&root, chain);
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
fn samples(root: &Path, chain: ChainId) -> Vec<Sample> {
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
        out.push(Sample {
            tx: tx.to_owned(),
            name: name.to_owned(),
            steps: json["steps"].as_u64().unwrap_or(0),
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
  <span class="dim">{steps} steps</span>
</li>"#,
                tx = esc(&s.tx),
                name = esc(&pretty(&s.name)),
                steps = s.steps
            )
        })
        .collect();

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

<h2>Recorded incidents</h2>
<ul class="samples">{rows}</ul>

<p class="note">Each opens <code>POST /v1/report</code> — the same analysis
<code>/v1/analyze</code> returns as JSON, rendered for a human.</p>
</main>
<script>
// A plain fetch, then hand the rendered page to a new tab. No form-encoding
// tricks: the API speaks JSON, so the page speaks JSON to it.
const post = async (tx) => {{
  const w = window.open('', '_blank');
  const r = await fetch('/v1/report', {{
    method: 'POST',
    headers: {{ 'content-type': 'application/json' }},
    body: JSON.stringify({{ chain: "{name}", tx_hash: tx }})
  }});
  w.document.write(await r.text());
  w.document.close();
}};
document.querySelectorAll('button[data-tx]').forEach(b =>
  b.onclick = () => post(b.dataset.tx));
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
.note{font-size:.85rem;color:var(--dim)}
code{font-family:ui-monospace,Consolas,monospace;font-size:.85em}
"#;
