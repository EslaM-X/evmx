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

        Analysis::EvidenceUnavailable { reason, .. } => Plain {
            title: say(
                "The evidence could not be retrieved",
                "لم نتمكّن من إحضار الدليل",
            ),
            body: say(
                &format!(
                    "The execution trace never arrived, so there is no verdict — neither \
                     positive nor negative. Recorded cause: {reason}."
                ),
                &format!(
                    "لم يصل أثر المعاملة، فلا حكم — لا بالإيجاب ولا بالسلب. السبب المسجَّل: \
                     {reason}."
                ),
            ),
            tone: Tone::Unknown,
        },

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
