//! # evmx-report
//!
//! A forensic report **readable by someone who has never heard of `R1`..`R6`**.
//!
//! ## Why a separate layer
//!
//! `evmx-analysis` produces a verdict and its evidence. This crate turns both
//! into a **narrative**. The split is not housekeeping: the analysis output is
//! a stable machine contract, while presentation shifts with the audience.
//! Merging them means a wording change can break a consumer's integration.
//!
//! ## The principle it is built on
//!
//! **`Inconclusive` is not a failure, and is not presented as one.**
//!
//! In JSON, `INCONCLUSIVE` reads as something missing. In the report it reads
//! as what it is: **a limit whose cause is known**, together with what would
//! lift it. This is `INV-2` made visible — a tool that says "I do not know,
//! and here is why" is more honest than one that says "clean".
//!
//! ## No external assets
//!
//! HTML is written by hand. A template engine would add a dependency and a
//! second language for negligible savings in a single file. Nothing is fetched
//! at render time: a forensic report emailed today must display identically
//! when opened a year from now, offline.
//!
//! تقريرٌ جنائيّ يقرأه من لا يعرف `R1`..`R6`. و`Inconclusive` تُعرض حدًّا
//! معروفَ السبب لا نقصًا — ومعها ما يلزم لرفعه.

#![forbid(unsafe_code)]

use evmx_analysis::report::{EvidenceBundle, Status, Verdict};
use evmx_analysis::{Analysis, Report};

mod html;
mod narrate;

pub use narrate::{Plain, headline, of_verdict};

/// Output language.
///
/// English is the default because the audience for a security report is
/// international. Arabic is kept as a first-class peer, not a translation
/// afterthought: both live side by side in [`narrate`], so neither can drift
/// out of sync with the other unnoticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Ar,
}

impl Lang {
    /// The `lang` attribute for the document root.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ar => "ar",
        }
    }

    /// Writing direction. Drives layout, not just text.
    pub fn dir(self) -> &'static str {
        match self {
            Lang::En => "ltr",
            Lang::Ar => "rtl",
        }
    }
}

/// Renders the whole report as a self-contained HTML page.
pub fn render_html(analysis: &Analysis, lang: Lang) -> String {
    html::page(analysis, lang)
}

/// What is said about the analysis as a whole — **before any detail**.
///
/// This is the most important line in the report: a reader who reads only this
/// must not be misled by it.
pub fn overall(analysis: &Analysis, lang: Lang) -> Plain {
    let say = |en: &str, ar: &str| match lang {
        Lang::En => en.to_owned(),
        Lang::Ar => ar.to_owned(),
    };

    match analysis {
        Analysis::Completed(r) => headline(r, lang),

        // **Provider capability is its own story, not a generic failure.**
        //
        // Measured across thirteen free endpoints on six networks: none served
        // the per-step struct logs this engine consumes. So "we could not fetch
        // it" is the single most likely thing a new user will hit — and the
        // report has to tell them what to do about it, by name.
        Analysis::EvidenceUnavailable { reason, .. } => {
            let (what, next) = provider_guidance(reason, lang);
            Plain {
                title: say(
                    "The evidence could not be retrieved",
                    "لم نتمكّن من إحضار الدليل",
                ),
                body: format!(
                    "{what}

{}

{next}",
                    say(
                        "**No verdict follows from this** — neither positive nor negative. The engine did not see the transaction.",
                        "**ولا يترتّب على هذا حكم** — لا بالإيجاب ولا بالسلب. لم تر الأداة المعاملة أصلًا.",
                    )
                ),
                tone: Tone::Unknown,
            }
        }

        Analysis::InvalidRequest { reason } => Plain {
            title: say("The request itself is not valid", "الطلب نفسه غير صالح"),
            body: say(
                &format!("No analysis was performed. {reason}."),
                &format!("لم يُنفَّذ تحليل. {reason}."),
            ),
            tone: Tone::Unknown,
        },

        Analysis::NotRepresentable { reason, .. } => Plain {
            title: say(
                "The trace lies outside what this engine models",
                "الأثر خارج ما تمثّله الأداة",
            ),
            body: say(
                &format!(
                    "The trace arrived but no timeline could be built from it. Cause: {reason}. \
                     This is a limit of the engine, not a statement about the transaction."
                ),
                &format!(
                    "وصل الأثر ولم يُبنَ منه خطٌّ زمنيّ يمكن الحكم عليه. السبب: {reason}. وهذا \
                     حدٌّ في الأداة، لا وصفٌ للمعاملة."
                ),
            ),
            tone: Tone::Unknown,
        },
    }
}

/// Turns a named fetch failure into what happened and what to do next.
///
/// The codes come from `evmx_analysis::describe`, which in turn comes from the
/// classifier in `evmx-rpc`. Nothing is guessed here: an unrecognised code is
/// reported as itself rather than dressed up in a sentence we cannot support.
fn provider_guidance(reason: &str, lang: Lang) -> (String, String) {
    let say = |en: &str, ar: &str| match lang {
        Lang::En => en.to_owned(),
        Lang::Ar => ar.to_owned(),
    };
    let head = reason.split(':').next().unwrap_or(reason);

    match head {
        "TRACING_UNSUPPORTED" => (
            say(
                "The trace provider does not serve the tracing method this engine needs.",
                "المزوّد لا يخدم طريقة التتبّع التي يحتاجها المحرّك.",
            ),
            say(
                "**Next:** use a node that exposes `debug_traceTransaction` with the default struct logger. Most public endpoints do not.",
                "**الخطوة التالية:** استعمل عقدة تعرض `debug_traceTransaction` بالـstruct logger الافتراضي. ومعظم العقد العامة لا تفعل.",
            ),
        ),
        "ACCESS_DENIED" => (
            say(
                "The provider serves the tracing method, but this key or plan may not call it.",
                "المزوّد يخدم الطريقة، لكن هذا المفتاح أو هذه الخطة ممنوعة منها.",
            ),
            say(
                "**Next:** this is an entitlement, not a capability — a plan change or a different key resolves it, without changing provider.",
                "**الخطوة التالية:** هذا تخويلٌ لا قدرة — تُحلّ بترقية خطة أو مفتاحٍ آخر، بلا تغيير المزوّد.",
            ),
        ),
        "TRACER_UNSUPPORTED" => (
            say(
                "The provider serves the method but refuses the tracer this engine requires. It offers `callTracer` and `prestateTracer` instead, which do not carry per-step storage reads and writes.",
                "المزوّد يخدم الطريقة ويرفض الـtracer الذي يحتاجه المحرّك. ويعرض `callTracer` و`prestateTracer` بدلًا منه، وهما لا يحملان قراءات التخزين وكتاباته خطوةً بخطوة.",
            ),
            say(
                "**Next:** no plan change fixes this — the provider will not run the struct logger at all. A different tracing provider is required.",
                "**الخطوة التالية:** لا تُصلحه ترقية خطة — المزوّد لا يشغّل الـstruct logger لأحد. المطلوب مزوّد تتبّع آخر.",
            ),
        ),
        "TRANSACTION_NOT_FOUND" => (
            say(
                "The provider does not have this transaction.",
                "المزوّد لا يملك هذه المعاملة.",
            ),
            say(
                "**Next:** check the hash and the network, or use an archive node if the transaction is old.",
                "**الخطوة التالية:** تحقّق من الهاش والشبكة، أو استعمل عقدة أرشيفية إن كانت المعاملة قديمة.",
            ),
        ),
        "PAYLOAD_TOO_LARGE" => (
            say(
                "The trace exceeds the size this engine will accept. It is refused whole rather than truncated.",
                "الأثر يتجاوز الحدّ الذي تقبله الأداة. ويُرفض كاملًا بدل أن يُقتطع.",
            ),
            say(
                "**Next:** a truncated trace yields a confident wrong answer, so the limit is deliberate. Raise it only with the memory to match.",
                "**الخطوة التالية:** الأثر المبتور يُنتج جوابًا واثقًا وخاطئًا، فالحدّ مقصود. ولا يُرفع إلا بذاكرةٍ تكفيه.",
            ),
        ),
        other => (
            say(
                &format!("Fetching the evidence failed. Recorded cause: {other}."),
                &format!("تعذّر إحضار الدليل. السبب المسجَّل: {other}."),
            ),
            String::new(),
        ),
    }
}

/// Presentation tone — **three-valued, like the verdict**, so "unknown" is
/// never folded into "clean".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// A structure was observed, with its evidence.
    Flagged,
    /// Ruled out on named grounds.
    Clear,
    /// Not decided — which is neither of the above.
    Unknown,
}

impl Tone {
    pub fn of(status: Status) -> Self {
        match status {
            Status::PatternCandidate => Tone::Flagged,
            Status::NoFinding => Tone::Clear,
            Status::Inconclusive => Tone::Unknown,
        }
    }

    /// The badge text.
    ///
    /// Deliberately not "vulnerable" / "safe". The engine reports **structure**,
    /// and the label must not promise more than the evidence carries.
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Tone::Flagged, Lang::En) => "Structure observed",
            (Tone::Flagged, Lang::Ar) => "بنيةٌ مرصودة",
            (Tone::Clear, Lang::En) => "Pattern not present",
            (Tone::Clear, Lang::Ar) => "لا بنية",
            (Tone::Unknown, Lang::En) => "Undetermined",
            (Tone::Unknown, Lang::Ar) => "غير محسوم",
        }
    }

    pub fn css(self) -> &'static str {
        match self {
            Tone::Flagged => "flagged",
            Tone::Clear => "clear",
            Tone::Unknown => "unknown",
        }
    }
}

/// The five pieces of evidence, when present.
pub(crate) fn evidence_of(v: &Verdict) -> Option<&EvidenceBundle> {
    v.evidence.as_ref()
}

/// How many verdicts fall under each tone — for display, never for judging.
pub(crate) fn census(r: &Report) -> (usize, usize, usize) {
    let mut c = (0, 0, 0);
    for v in &r.verdicts {
        match Tone::of(v.status) {
            Tone::Flagged => c.0 += 1,
            Tone::Clear => c.1 += 1,
            Tone::Unknown => c.2 += 1,
        }
    }
    c
}

// ═══════════════════════ Provider capability, told plainly

#[cfg(test)]
mod tests {
    use super::*;

    /// The named causes a fetch failure can carry, and whether each is
    /// something the reader can act on.
    const CAUSES: [&str; 5] = [
        "TRACING_UNSUPPORTED",
        "ACCESS_DENIED:code=-32053",
        "TRACER_UNSUPPORTED",
        "TRANSACTION_NOT_FOUND",
        "PAYLOAD_TOO_LARGE",
    ];

    /// **Every known refusal tells the reader what to do next.**
    ///
    /// This is the whole point of the taxonomy: a commercial consumer that
    /// reads "malformed response" has nowhere to go. One that reads "this key
    /// may not call the method" knows to change the plan.
    #[test]
    fn every_named_cause_carries_a_next_step() {
        for lang in [Lang::En, Lang::Ar] {
            for cause in CAUSES {
                let (what, next) = provider_guidance(cause, lang);
                assert!(!what.is_empty(), "{cause}: no explanation");
                assert!(
                    next.contains("Next:") || next.contains("الخطوة التالية"),
                    "{cause} ({lang:?}): no next step — {next}"
                );
            }
        }
    }

    /// **And the three provider states are told apart, not merged.**
    ///
    /// Each implies a different action, so each must read differently. A
    /// consumer who cannot tell "change plan" from "change provider" has been
    /// given nothing.
    #[test]
    fn the_three_provider_states_read_differently() {
        let g = |c: &str| provider_guidance(c, Lang::En);
        let (unsupported, _) = g("TRACING_UNSUPPORTED");
        let (denied, denied_next) = g("ACCESS_DENIED:code=-32053");
        let (tracer, tracer_next) = g("TRACER_UNSUPPORTED");

        assert_ne!(unsupported, denied);
        assert_ne!(denied, tracer);
        assert_ne!(unsupported, tracer);

        // Access denial points at the plan; tracer refusal points past it.
        assert!(denied_next.to_lowercase().contains("plan"), "{denied_next}");
        assert!(
            tracer_next.to_lowercase().contains("no plan change"),
            "a tracer refusal must not be read as an upgrade prompt: {tracer_next}"
        );
    }

    /// **An unrecognised cause is reported as itself, never dressed up.**
    #[test]
    fn an_unknown_cause_is_not_invented() {
        let (what, next) = provider_guidance("SOMETHING_NEW", Lang::En);
        assert!(what.contains("SOMETHING_NEW"), "{what}");
        assert!(next.is_empty(), "no advice we cannot support: {next}");
    }

    /// And the failure page renders the guidance for a real cause.
    #[test]
    fn the_failure_page_carries_the_guidance() {
        let a = Analysis::EvidenceUnavailable {
            tx: format!("0x{}", "11".repeat(32)),
            reason: "TRACER_UNSUPPORTED".to_owned(),
        };
        let html = render_html(&a, Lang::En);
        assert!(html.contains("refuses the tracer"), "{html:.400}");
        assert!(html.contains("No verdict follows from this"));
        assert_eq!(overall(&a, Lang::En).tone, Tone::Unknown);
    }
}
