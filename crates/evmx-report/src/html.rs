//! Page rendering — **self-contained, with no external origin**.
//!
//! No fonts, no scripts, no images fetched from the network. A forensic report
//! is emailed, archived, and opened a year later; a single external asset
//! breaks that. Everything the page needs is inside it.
//!
//! تصييرُ الصفحة قائمةً بذاتها، بلا أصلٍ خارجي.

use crate::{Lang, census, evidence_of, narrate};
use evmx_analysis::report::{EvidenceBundle, Verdict};
use evmx_analysis::{Analysis, Report};

/// Escapes anything entering HTML. **Every** string passes through here.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// `**bold**`, `` `code` `` and paragraphs — the least that is needed, without
/// pulling in a markdown crate for one file.
fn rich(s: &str) -> String {
    let mut out = String::new();
    for para in s.split("\n\n") {
        out.push_str("<p>");
        let mut bold = false;
        let mut code = false;
        let mut chars = para.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '*' && chars.peek() == Some(&'*') {
                chars.next();
                out.push_str(if bold { "</strong>" } else { "<strong>" });
                bold = !bold;
            } else if c == '`' {
                out.push_str(if code { "</code>" } else { "<code>" });
                code = !code;
            } else {
                out.push_str(&esc(&c.to_string()));
            }
        }
        if bold {
            out.push_str("</strong>");
        }
        if code {
            out.push_str("</code>");
        }
        out.push_str("</p>");
    }
    out
}

/// Truncates long hex for display; the full value stays in `title`.
fn short(s: &str) -> String {
    if s.len() > 20 {
        format!(
            "<span class=\"hex\" title=\"{}\">{}…{}</span>",
            esc(s),
            esc(&s[..10]),
            esc(&s[s.len() - 6..])
        )
    } else {
        format!("<span class=\"hex\">{}</span>", esc(s))
    }
}

fn t(lang: Lang, en: &'static str, ar: &'static str) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::Ar => ar,
    }
}

pub fn page(a: &Analysis, lang: Lang) -> String {
    let head = crate::overall(a, lang);
    let body = match a {
        Analysis::Completed(r) => completed(r, lang),
        _ => String::new(),
    };
    let tx = match a {
        Analysis::Completed(r) => r.tx.clone(),
        _ => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="{code}" dir="{dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EVMX Report{suffix}</title>
<style>{CSS}</style>
</head>
<body>
<main>
  <header class="top">
    <div class="brand">EVMX · {brand}</div>
    <div class="verdict {tone}">
      <div class="badge">{label}</div>
      <h1>{title}</h1>
      {intro}
    </div>
  </header>
  {body}
  <footer>
    <p><strong>{limit_h}</strong> {limit_b}</p>
    <p class="mono">{prov}</p>
  </footer>
</main>
</body>
</html>"#,
        code = lang.code(),
        dir = lang.dir(),
        suffix = if tx.is_empty() {
            String::new()
        } else {
            format!(" · {}", &tx[..10.min(tx.len())])
        },
        CSS = CSS,
        brand = t(
            lang,
            "Transaction forensic report",
            "تقرير جنائيّ لمعاملة"
        ),
        tone = head.tone.css(),
        label = esc(head.tone.label(lang)),
        title = esc(&head.title),
        intro = rich(&head.body),
        body = body,
        limit_h = t(lang, "Scope of this report.", "حدّ هذا التقرير."),
        limit_b = t(
            lang,
            "It describes a <em>structure</em> in the execution trace. It does not establish \
             that funds were lost, nor that the contract is exploitable. \"Pattern not present\" \
             is not a clean bill of health, and \"undetermined\" is not a negative.",
            "يصف <em>بنيةً</em> في أثر التنفيذ، ولا يُقرَّر منه أن أموالًا فُقدت ولا أن العقد \
             قابل للاستغلال. و«لم يتحقّق النمط» ليست شهادة سلامة، و«لم يُحسم» ليست نفيًا."
        ),
        prov = t(
            lang,
            "Generated from a recorded or live-queried trace, with the provenance stated above. \
             Neither the provider URL nor any key appears in this report — the host name alone.",
            "وُلِّد من أثرٍ مسجَّل أو مُستعلَم، بمنشأٍ مذكور أعلاه. ولا يُنشر في التقرير رابطُ \
             المزوّد ولا أي مفتاح — المضيف وحده."
        ),
    )
}

fn completed(r: &Report, lang: Lang) -> String {
    let (flagged, clear, unknown) = census(r);
    let chain = r.source.chain.unwrap_or("—");
    let verdicts: String = grouped(&r.verdicts)
        .iter()
        .map(|g| verdict_block(g, lang))
        .collect();

    format!(
        r#"<section class="facts">
  <h2>{h_tx}</h2>
  <dl>
    <div><dt>{l_hash}</dt><dd>{tx}</dd></div>
    <div><dt>{l_chain}</dt><dd>{chain} <span class="dim">({chain_id})</span></dd></div>
    <div><dt>{l_src}</dt><dd>{host} <span class="dim">· {origin}</span></dd></div>
    <div><dt>{l_size}</dt><dd>{steps} {u_steps} · {events} {u_events}</dd></div>
    <div><dt>{l_shape}</dt><dd>{frames} {u_frames} · {u_depth} {depth} · {contracts} {u_contracts}</dd></div>
    <div><dt>{l_state}</dt><dd>{reads} {u_reads} · {writes} {u_writes}</dd></div>
  </dl>
  <p class="note">{shape_note}</p>
</section>

<section class="tally">
  <h2>{h_tally}</h2>
  <div class="cards">
    <div class="card flagged"><b>{flagged}</b><span>{c_flag}</span></div>
    <div class="card clear"><b>{clear}</b><span>{c_clear}</span></div>
    <div class="card unknown"><b>{unknown}</b><span>{c_unk}</span></div>
  </div>
  <p class="note">{tally_note}</p>
</section>

<section class="verdicts">
  <h2>{h_verdicts}</h2>
  {verdicts}
</section>"#,
        h_tx = t(lang, "Transaction", "المعاملة"),
        l_hash = t(lang, "Hash", "الهاش"),
        l_chain = t(lang, "Network", "الشبكة"),
        l_src = t(lang, "Trace source", "مصدر الأثر"),
        l_size = t(lang, "Trace size", "حجم الأثر"),
        u_steps = t(lang, "steps", "خطوة"),
        u_events = t(lang, "events extracted", "حدثًا مستخرجًا"),
        tx = short(&r.tx),
        chain = esc(chain),
        chain_id = r.source.chain_id,
        host = esc(&r.source.endpoint_host),
        origin = if r.source.recorded {
            t(lang, "recorded evidence", "دليل مسجَّل")
        } else {
            t(lang, "live query", "استعلام حيّ")
        },
        steps = r.evidence.steps,
        events = r.evidence.events,
        l_shape = t(lang, "Call structure", "بنية النداءات"),
        l_state = t(lang, "State access", "الوصول للحالة"),
        frames = r.evidence.frames,
        u_frames = t(lang, "frames", "إطارًا"),
        u_depth = t(lang, "max depth", "أقصى عمق"),
        depth = r.evidence.max_depth,
        contracts = r.evidence.contracts,
        u_contracts = t(lang, "contracts touched", "عقدًا لُمس"),
        reads = r.evidence.storage_reads,
        u_reads = t(lang, "storage reads", "قراءة تخزين"),
        writes = r.evidence.storage_writes,
        u_writes = t(lang, "storage writes", "كتابة تخزين"),
        shape_note = t(
            lang,
            "Measured facts about the transaction, independent of any verdict. They are here              so that a report finding nothing still tells you what the transaction did.",
            "وقائع مقيسة عن المعاملة، مستقلة عن أي حكم. وهي هنا حتى يبقى التقرير الذي لم يجد              شيئًا مُخبرًا بما فعلته المعاملة."
        ),
        h_tally = t(lang, "Outcome", "الحصيلة"),
        c_flag = t(lang, "structure observed", "بنيةٌ مرصودة"),
        c_clear = t(lang, "ruled out on grounds", "نُفيت بسند"),
        c_unk = t(lang, "undetermined", "غير محسوم"),
        flagged = flagged,
        clear = clear,
        unknown = unknown,
        tally_note = t(
            lang,
            "There is no aggregate verdict above these three. Where patterns disagree, that \
             disagreement is information; collapsing it into one number hides what must be seen.",
            "لا حكمَ جامع فوق هذه الثلاثة. اختلافُ الأنماط معلومةٌ، وطيُّها في رقمٍ واحد يُخفي \
             ما يجب أن يُرى."
        ),
        h_verdicts = t(lang, "Verdicts, pattern by pattern", "الأحكام، نمطًا نمطًا"),
        verdicts = verdicts,
    )
}

/// Verdicts that say **exactly the same thing**, collapsed into one block.
///
/// # Why group rather than repeat
///
/// When both detectors reach the same named reason, the narrative is identical
/// word for word. Printing it twice is correct and tedious, and a reader who
/// skims will not notice the second block is not new information.
///
/// # And why not simply drop the duplicate
///
/// Because *two independent detectors agreeing* is itself a fact, and dropping
/// one would hide it. So the block is rendered once and **both names are
/// carried on it** — the agreement is shown, the repetition is not.
///
/// Findings are never grouped: each carries its own evidence, and evidence is
/// what the block exists to show.
fn grouped(verdicts: &[Verdict]) -> Vec<Vec<&Verdict>> {
    let mut out: Vec<Vec<&Verdict>> = Vec::new();
    for v in verdicts {
        let joinable = v.evidence.is_none();
        let slot = joinable
            .then(|| {
                out.iter_mut().find(|g| {
                    let f = g[0];
                    f.evidence.is_none() && f.status == v.status && f.reason == v.reason
                        && f.detail == v.detail
                })
            })
            .flatten();
        match slot {
            Some(g) => g.push(v),
            None => out.push(vec![v]),
        }
    }
    out
}

fn verdict_block(group: &[&Verdict], lang: Lang) -> String {
    let v = group[0];
    let p = narrate::of_verdict(v, lang);
    let reason = match (v.reason, v.detail) {
        (Some(r), Some(d)) => format!("<span class=\"code-tag\">{}·{}</span>", esc(r), esc(d)),
        (Some(r), None) => format!("<span class=\"code-tag\">{}</span>", esc(r)),
        _ => String::new(),
    };
    let ev = evidence_of(v)
        .map(|e| evidence_block(e, lang))
        .unwrap_or_default();

    // Both names on one block: the agreement is the point, the repetition is not.
    let det: String = group
        .iter()
        .map(|v| format!("<code class=\"det\">{}</code>", esc(&v.detector)))
        .collect::<Vec<_>>()
        .join(" ");
    let agree = if group.len() > 1 {
        format!(
            "<p class=\"note agree\">{}</p>",
            t(
                lang,
                "Two detectors reached this independently, by different pairing rules.",
                "بلغ هذا كاشفان مستقلّان، بقاعدتَي اقترانٍ مختلفتين."
            )
        )
    } else {
        String::new()
    };

    format!(
        r#"<article class="v {tone}">
  <div class="vhead">
    {det}
    <span class="badge">{label}</span>
    {reason}
  </div>
  <h3>{title}</h3>
  {agree}
  {body}
  {ev}
</article>"#,
        tone = p.tone.css(),
        det = det,
        agree = agree,
        label = esc(p.tone.label(lang)),
        reason = reason,
        title = esc(&p.title),
        body = rich(&p.body),
        ev = ev,
    )
}

/// The five items **in the order they occurred**, not the order they are named.
///
/// The reader follows the event as it happened: read → call → re-entry → stale
/// read → write. `E1..E5` is a definition order, not a chronological one.
fn evidence_block(e: &EvidenceBundle, lang: Lang) -> String {
    let n = |en: &str, ar: &str| -> String {
        match lang {
            Lang::En => en.to_owned(),
            Lang::Ar => ar.to_owned(),
        }
    };

    let steps = [
        (
            "1",
            t(lang, "Read before the call", "قراءة قبل النداء"),
            "E2",
            e.e2_state_read_before_call.seq,
            n(
                &format!(
                    "<b>{}</b> read slot {} and found {}",
                    short(&e.e2_state_read_before_call.addr),
                    short(&e.e2_state_read_before_call.slot),
                    short(&e.e2_state_read_before_call.value),
                ),
                &format!(
                    "قرأ <b>{}</b> الموضع {} فوجده {}",
                    short(&e.e2_state_read_before_call.addr),
                    short(&e.e2_state_read_before_call.slot),
                    short(&e.e2_state_read_before_call.value),
                ),
            ),
        ),
        (
            "2",
            t(lang, "External call", "نداء خارجي"),
            "E1",
            e.e1_external_call.seq,
            n(
                &format!(
                    "<b>{}</b> called {}{}",
                    short(&e.e1_external_call.from),
                    short(&e.e1_external_call.to),
                    match &e.e1_external_call.value {
                        Some(v) => format!(" carrying {}", short(v)),
                        None =>
                            " <span class=\"dim\">(no value parameter)</span>".to_owned(),
                    }
                ),
                &format!(
                    "نادى <b>{}</b> العقدَ {}{}",
                    short(&e.e1_external_call.from),
                    short(&e.e1_external_call.to),
                    match &e.e1_external_call.value {
                        Some(v) => format!(" مع قيمة {}", short(v)),
                        None => " <span class=\"dim\">(لا معامل قيمة)</span>".to_owned(),
                    }
                ),
            ),
        ),
        (
            "3",
            t(lang, "Re-entry", "إعادة دخول"),
            "E4",
            e.e5_stale_read.seq,
            n(
                &format!(
                    "execution re-entered frame <b>{}</b> from within <b>{}</b> \
                     <span class=\"dim\">(lineage of {} frames)</span>",
                    e.e4_reentry.inner,
                    e.e4_reentry.outer,
                    e.e4_reentry.lineage.len()
                ),
                &format!(
                    "عاد التنفيذ فدخل الإطار <b>{}</b> من داخل <b>{}</b> \
                     <span class=\"dim\">(سلالة من {} إطارًا)</span>",
                    e.e4_reentry.inner,
                    e.e4_reentry.outer,
                    e.e4_reentry.lineage.len()
                ),
            ),
        ),
        (
            "4",
            t(lang, "Stale read", "قراءةٌ قديمة"),
            "E5",
            e.e5_stale_read.seq,
            n(
                &format!(
                    "the inner frame read the same slot and found {} — <b>the stale value</b>",
                    short(&e.e5_stale_read.stale_value),
                ),
                &format!(
                    "وقرأ الإطارُ الداخلي الموضع نفسه فوجده {} — <b>القيمة القديمة</b>",
                    short(&e.e5_stale_read.stale_value),
                ),
            ),
        ),
        (
            "5",
            t(lang, "Write after the call", "كتابة بعد النداء"),
            "E3",
            e.e3_state_write_after_call.seq,
            n(
                &format!(
                    "the slot was then written: {} ⟶ {}",
                    match &e.e3_state_write_after_call.old {
                        Some(o) => short(o),
                        None => "<span class=\"dim\">prior unknown</span>".to_owned(),
                    },
                    short(&e.e3_state_write_after_call.new),
                ),
                &format!(
                    "ثم كُتب الموضع: {} ⟶ {}",
                    match &e.e3_state_write_after_call.old {
                        Some(o) => short(o),
                        None => "<span class=\"dim\">سابقٌ غير معروف</span>".to_owned(),
                    },
                    short(&e.e3_state_write_after_call.new),
                ),
            ),
        ),
    ];

    let at = t(lang, "position", "موضع");
    let rows: String = steps
        .iter()
        .map(|(num, name, code, seq, text)| {
            format!(
                r#"<li>
  <span class="n">{num}</span>
  <div>
    <div class="sname">{name} <span class="code-tag">{code}</span>
      <span class="dim">{at} {seq}</span></div>
    <div class="stext">{text}</div>
  </div>
</li>"#
            )
        })
        .collect();

    format!(
        r#"<div class="chain">
  <h4>{h}</h4>
  <ol class="steps">{rows}</ol>
  <p class="note">{note}</p>
</div>"#,
        h = t(
            lang,
            "Evidence chain — in the order it occurred",
            "سلسلة الأدلة — بترتيب وقوعها"
        ),
        rows = rows,
        note = t(
            lang,
            "The five items are <b>all or nothing</b>: a finding missing any one of them is \
             never constructed. Position numbers point back into the original trace, so every \
             line here can be independently re-checked.",
            "الأدلة الخمسة <b>كلٌّ أو لا شيء</b>: إشارةٌ ينقصها عنصرٌ منها لا تُبنى أصلًا. \
             وأرقام المواضع تحيل إلى الأثر الأصلي، فكلُّ سطرٍ هنا قابل لإعادة التحقّق منه."
        ),
    )
}

const CSS: &str = r#"
:root{--bg:#fbfaf8;--fg:#1a1917;--dim:#6b6560;--line:#e2ddd6;--card:#fff;
 --flag:#b3341f;--flagbg:#fdf0ec;--clear:#2f6b46;--clearbg:#eef6f1;
 --unk:#8a6410;--unkbg:#fdf6e7;--codebg:#f2efe9}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){
 --bg:#16151a;--fg:#eceaf0;--dim:#9d97a5;--line:#302d38;--card:#1e1d24;
 --flag:#ff8f75;--flagbg:#2e1a16;--clear:#7fd3a3;--clearbg:#14261c;
 --unk:#e8b950;--unkbg:#2a2110;--codebg:#26242c}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
 font:16px/1.7 system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif}
main{max-width:52rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}
h1{font-size:1.6rem;line-height:1.35;margin:.4rem 0 .6rem;letter-spacing:-.01em}
h2{font-size:.95rem;margin:2.5rem 0 .9rem;color:var(--dim);
 font-weight:600;letter-spacing:.06em;text-transform:uppercase}
h3{font-size:1.12rem;margin:.6rem 0 .5rem}
h4{font-size:.95rem;margin:0 0 .8rem;color:var(--dim)}
p{margin:.7rem 0}
code,.mono,.hex{font-family:ui-monospace,"Cascadia Code",Consolas,monospace;
 font-size:.86em;direction:ltr;unicode-bidi:embed}
code{background:var(--codebg);padding:.1em .35em;border-radius:4px}
.brand{font-size:.8rem;color:var(--dim);letter-spacing:.08em;text-transform:uppercase;
 border-bottom:1px solid var(--line);padding-bottom:.9rem;margin-bottom:1.6rem}
.verdict{border-inline-start:4px solid var(--line);padding:.2rem 1.1rem .4rem}
.verdict.flagged{border-color:var(--flag)}
.verdict.clear{border-color:var(--clear)}
.verdict.unknown{border-color:var(--unk)}
.badge{display:inline-block;font-size:.7rem;font-weight:700;padding:.25em .8em;
 border-radius:999px;letter-spacing:.04em;text-transform:uppercase}
.flagged>.badge,.v.flagged .badge{background:var(--flagbg);color:var(--flag)}
.clear>.badge,.v.clear .badge{background:var(--clearbg);color:var(--clear)}
.unknown>.badge,.v.unknown .badge{background:var(--unkbg);color:var(--unk)}
dl{margin:0;border:1px solid var(--line);border-radius:10px;overflow:hidden;
 background:var(--card)}
dl>div{display:flex;gap:1rem;padding:.7rem 1rem;border-bottom:1px solid var(--line)}
dl>div:last-child{border-bottom:0}
dt{width:9rem;flex:none;color:var(--dim);font-size:.9rem}
dd{margin:0}
.cards{display:flex;gap:.7rem;flex-wrap:wrap}
.card{flex:1;min-width:8rem;border:1px solid var(--line);border-radius:10px;
 padding:.9rem 1rem;background:var(--card)}
.card b{display:block;font-size:1.7rem;line-height:1.2}
.card span{font-size:.8rem;color:var(--dim)}
.card.flagged b{color:var(--flag)}
.card.clear b{color:var(--clear)}
.card.unknown b{color:var(--unk)}
.v{border:1px solid var(--line);border-radius:12px;padding:1.1rem 1.3rem;
 margin:0 0 1rem;background:var(--card)}
.v.flagged{border-inline-start:4px solid var(--flag)}
.v.clear{border-inline-start:4px solid var(--clear)}
.v.unknown{border-inline-start:4px solid var(--unk)}
.vhead{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-bottom:.3rem}
.det{background:var(--codebg)}
.code-tag{font-family:ui-monospace,Consolas,monospace;font-size:.72rem;
 color:var(--dim);direction:ltr}
.dim{color:var(--dim);font-size:.85em}
.agree{margin:.1rem 0 .5rem;font-style:italic}
.chain{margin-top:1.2rem;padding-top:1rem;border-top:1px dashed var(--line)}
.steps{list-style:none;margin:0;padding:0}
.steps li{display:flex;gap:.85rem;padding:.6rem 0;border-bottom:1px solid var(--line)}
.steps li:last-child{border-bottom:0}
.n{flex:none;width:1.9rem;height:1.9rem;border-radius:50%;
 background:var(--codebg);display:grid;place-items:center;font-size:.85rem;
 font-weight:700}
.sname{font-size:.85rem;color:var(--dim);margin-bottom:.15rem}
.stext{font-size:.95rem}
.note{font-size:.85rem;color:var(--dim);margin-top:.8rem}
footer{margin-top:3rem;padding-top:1.2rem;border-top:1px solid var(--line);
 font-size:.85rem;color:var(--dim)}
"#;
