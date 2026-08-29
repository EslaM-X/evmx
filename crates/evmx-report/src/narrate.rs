//! Named reasons rendered as sentences a non-specialist can act on.
//!
//! # The rule every line here obeys
//!
//! No state is ever rendered as "safe". `NO_FINDING` means **this specific
//! pattern did not hold** — not that the transaction is sound. The distinction
//! is not rhetorical: a tool that says "safe" about something it never examined
//! manufactures false confidence, which is worse than silence.
//!
//! # And every "undetermined" carries what would lift it
//!
//! A limit without an exit leaves the reader where it found them. So each
//! undecided state states **what it would take to decide it** — turning a gap
//! from a shortcoming into a next step.
//!
//! ترجمةُ الأسباب المسمّاة إلى جُملٍ يقرأها غير المتخصّص. ولا تُترجَم حالةٌ
//! إلى «سليم»، ولكلّ «غير محسوم» ما يرفعه.

use crate::{Lang, Report, Tone};
use evmx_analysis::report::{Status, Verdict};

/// Human-facing text: a title, a body, and a tone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plain {
    pub title: String,
    pub body: String,
    pub tone: Tone,
}

/// Picks one of two strings by language. Keeps call sites to a single line.
fn t(lang: Lang, en: &str, ar: &str) -> String {
    match lang {
        Lang::En => en.to_owned(),
        Lang::Ar => ar.to_owned(),
    }
}

/// What is said about a single verdict.
pub fn of_verdict(v: &Verdict, lang: Lang) -> Plain {
    let tone = Tone::of(v.status);
    match v.status {
        Status::PatternCandidate => Plain {
            title: t(
                lang,
                "A reentrancy structure was observed, with all five pieces of evidence",
                "رُصدت بنية إعادة دخول بأدلتها الخمسة",
            ),
            body: t(
                lang,
                "The contract read a value from its own storage, then called an external \
                 contract. During that call, execution re-entered the contract and read the \
                 **stale value** before it had been updated. The new value was written only \
                 after the external call returned. The five steps below are the evidence, each \
                 anchored to its position in the execution trace.",
                "قرأ العقد قيمةً من تخزينه، ثم نادى عقدًا خارجيًّا، وأثناء ذلك النداء عاد \
                 فدخل نفسه وقرأ **القيمة القديمة** قبل أن تُحدَّث، ثم كُتبت القيمة الجديدة \
                 بعد عودة النداء. والخطوات الخمس أدناه هي الدليل، كلٌّ بموضعه من الأثر.",
            ),
            tone,
        },
        Status::NoFinding => not_found(v.reason, v.detail, tone, lang),
        Status::Inconclusive => undecided(v.reason, v.detail, tone, lang),
    }
}

/// **"The pattern did not hold" — never "safe".**
fn not_found(reason: Option<&str>, detail: Option<&str>, tone: Tone, lang: Lang) -> Plain {
    let body = match reason {
        Some("NO_READ_CALL_WRITE_STRUCTURE") => t(
            lang,
            "This transaction contains no sequence of \"read from storage → external call → \
             write to what was read\". That sequence is what this pattern is built on.",
            "لا يوجد في هذه المعاملة تسلسلُ «قراءةٍ من التخزين ← نداءٍ خارجي ← كتابةٍ على ما \
             قُرئ» أصلًا. وهو التسلسل الذي يقوم عليه هذا النمط.",
        ),
        Some("EXTERNAL_CALL_REVERTED") => t(
            lang,
            "The sequence is present, but the external call **reverted**, undoing its effects. \
             Nothing is concluded from what was rolled back.",
            "التسلسل موجود، لكن النداء الخارجي **ارتدّ**، فأُلغيت آثاره. وما ارتدّ لا يُبنى \
             عليه حكم.",
        ),
        Some("ONLY_STATIC_CALLS_BETWEEN") => t(
            lang,
            "Every call between the read and the write is of a kind that cannot write to \
             storage (`STATICCALL`). The callee had no way to change anything.",
            "النداءات الواقعة بين القراءة والكتابة كلها من نوع لا يستطيع الكتابة على التخزين \
             (`STATICCALL`). فلا سبيل لأن يغيّر المستدعى شيئًا.",
        ),
        Some("GUARD_DETECTED") => t(
            lang,
            "The sequence is present, and **the reentrancy guard worked**: it was raised \
             before the call and lowered after it. The contract defended itself.",
            "التسلسل موجود، **وحارس إعادة الدخول عمل**: رُفع قبل النداء وأُنزل بعده. فالعقد \
             دافع عن نفسه.",
        ),
        Some("NO_STALE_READ_IN_INNER") => match detail {
            Some("NO_READ_OF_TARGET") => t(
                lang,
                "Re-entry did occur, but the inner frame **never read** the storage location \
                 in question. No stale value was consumed.",
                "أُعيد الدخول فعلًا، لكن الإطار الداخلي **لم يقرأ** الموضع محلّ السؤال. فلا \
                 قيمةَ قديمة استُعملت.",
            ),
            Some("WRITTEN_BEFORE_READ") => t(
                lang,
                "Re-entry occurred, and the location was **written before it was read** inside \
                 the inner frame. What it read was therefore not stale.",
                "أُعيد الدخول، والموضع **كُتب قبل أن يُقرأ** داخل الإطار الداخلي. فما قرأه لم \
                 يكن قديمًا.",
            ),
            Some("VALUE_DIFFERS") => t(
                lang,
                "Re-entry occurred and the location was read, but the value read is **not** the \
                 one that preceded the write. There was no stale read.",
                "أُعيد الدخول وقُرئ الموضع، لكن القيمة المقروءة **ليست** القيمة التي سبقت \
                 الكتابة. فلا قراءةَ قديمة.",
            ),
            _ => t(
                lang,
                "Re-entry occurred, and no stale read materialised inside the inner frame.",
                "أُعيد الدخول، ولم تتحقّق القراءة القديمة داخل الإطار الداخلي.",
            ),
        },
        _ => t(
            lang,
            "The pattern did not hold; the reason is recorded in the machine-readable output.",
            "لم يتحقّق النمط، والسبب مسجَّل في المخرَج الآليّ.",
        ),
    };

    let caveat = t(
        lang,
        "**This is not a clean bill of health.** One specific pattern was examined. Other \
         patterns — and vulnerabilities of an entirely different class — are outside what was \
         checked here.",
        "**وهذا ليس شهادةَ سلامة.** المفحوص نمطٌ واحد بعينه؛ وأنماطٌ أخرى — وثغراتٌ من صنفٍ \
         آخر — خارج ما فُحص هنا.",
    );

    Plain {
        title: t(lang, "This pattern did not hold", "لم يتحقّق هذا النمط"),
        body: format!("{body}\n\n{caveat}"),
        tone,
    }
}

/// **A named limit — and what would lift it.**
fn undecided(reason: Option<&str>, detail: Option<&str>, tone: Tone, lang: Lang) -> Plain {
    let (body, remedy) = match reason {
        Some("SELECTOR_UNAVAILABLE") => (
            t(
                lang,
                "We could not determine **which function** each frame invoked. Without that, \
                 there is no way to state whether the contract was re-entered through the same \
                 function or a different one — a distinction that changes the verdict.",
                "تعذّر تحديد **أي دالّة** نادى كلُّ إطار. وبدون ذلك لا يمكن الجزم بأن العقد \
                 أُعيد دخوله في الدالّة نفسها أم في دالّةٍ أخرى — وهو فارقٌ يغيّر الحكم.",
            ),
            Some(t(
                lang,
                "Re-capture the trace with memory enabled (`enableMemory: true`); the function \
                 selector is read from it.",
                "يُرفع بإعادة التقاط الأثر مع الذاكرة مفعّلة (`enableMemory: true`)؛ فالمُحدِّد \
                 يُقرأ منها.",
            )),
        ),
        Some("NO_REENTRY_PAIR") => (
            t(
                lang,
                "No frame re-entered the same contract while an earlier call into it was still \
                 open. Read → call → write sequences may well exist, but none of them sits \
                 **inside** a re-entry.",
                "لم يُرصد إطارٌ أعاد دخول العقد نفسه بينما نداءٌ سابق إليه ما يزال مفتوحًا. وقد \
                 توجد تسلسلات «قراءة ← نداء ← كتابة»، لكن لا واحد منها **داخل** إعادة دخول.",
            ),
            Some(t(
                lang,
                "Re-capturing will not change this: it is the boundary of what this pattern \
                 covers on this transaction. Other patterns may find what this one did not.",
                "لا يُرفع بإعادة التقاط: هذا حدُّ ما يغطّيه هذا النمط على هذه المعاملة. \
                 وأنماطٌ أخرى قد تجد ما لم يجده.",
            )),
        ),
        Some("STALE_READ_UNDETERMINED") => match detail {
            Some("INNER_SPAN_OPEN") => (
                t(
                    lang,
                    "Re-entry occurred, but the inner frame **never closed** in the available \
                     trace — so what happened inside it is not fully known.",
                    "أُعيد الدخول، لكن الإطار الداخلي **لم يُغلَق** في الأثر المتاح — فلا نعرف \
                     ما جرى داخله كاملًا.",
                ),
                Some(t(
                    lang,
                    "Supply an untruncated trace covering the transaction to its end.",
                    "يُرفع بأثرٍ غير مبتور يغطّي المعاملة إلى نهايتها.",
                )),
            ),
            Some("PRIOR_VALUE_UNKNOWN") => (
                t(
                    lang,
                    "Re-entry occurred, but the trace **does not record the value that preceded \
                     the write**. Without it, no claim can be made that what was read was stale.",
                    "أُعيد الدخول، لكن الأثر **لا يسجّل القيمة السابقة** للكتابة. وبدونها لا \
                     يمكن القول إن ما قُرئ كان قديمًا.",
                ),
                Some(t(
                    lang,
                    "Capture with pre-write storage state (`disableStorage: false`, or a \
                     prestate tracer).",
                    "يُرفع بالتقاطٍ يحمل حالة التخزين قبل الكتابة (`disableStorage: false`، أو \
                     تتبّعٌ للحالة السابقة).",
                )),
            ),
            _ => (
                t(
                    lang,
                    "Re-entry occurred, and neither the presence nor the absence of a stale read \
                     could be established.",
                    "أُعيد الدخول، وتعذّر الجزم بوجود قراءةٍ قديمة أو انتفائها.",
                ),
                None,
            ),
        },
        _ => (
            t(
                lang,
                "No decision was reached; the reason is recorded in the machine-readable output.",
                "تعذّر الحسم، والسبب مسجَّل في المخرَج الآليّ.",
            ),
            None,
        ),
    };

    let caveat = t(
        lang,
        "**Do not read this as a negative.** \"We do not know\" is not \"there is nothing\"; \
         the engine declines to rule rather than guess.",
        "**ولا يُقرأ هذا نفيًا.** «لا نعرف» ليست «لا يوجد»؛ والأداة تمتنع عن الحكم بدل أن \
         تخمّنه.",
    );

    let mut text = format!("{body}\n\n{caveat}");
    if let Some(r) = remedy {
        text.push_str(&format!(
            "\n\n**{}** {r}",
            t(lang, "What it would take:", "ما يلزم:")
        ));
    }

    Plain {
        title: t(
            lang,
            "Undetermined — and here is why",
            "لم نستطع الحسم — وهذا سببه",
        ),
        body: text,
        tone,
    }
}

/// The top line about the whole report.
///
/// Built from **the census**, never from weighing verdicts against one another:
/// this system has no aggregate verdict (`summary.rs`), and none is invented here.
pub fn headline(r: &Report, lang: Lang) -> Plain {
    let (flagged, clear, unknown) = crate::census(r);
    let n = r.verdicts.len();

    let (title, tone) = if flagged > 0 {
        (
            t(
                lang,
                "A structure worth investigating was observed",
                "رُصدت بنيةٌ تستحقّ الفحص",
            ),
            Tone::Flagged,
        )
    } else if unknown > 0 {
        (
            t(
                lang,
                "Undetermined — with a specific reason",
                "لم يُحسم — والسبب مُحدَّد",
            ),
            Tone::Unknown,
        )
    } else {
        (
            t(
                lang,
                "None of the examined patterns held",
                "لم يتحقّق أيٌّ من الأنماط المفحوصة",
            ),
            Tone::Clear,
        )
    };

    let body = t(
        lang,
        &format!(
            "The transaction was examined against {n} pattern(s). **{flagged}** observed a \
             structure with full evidence, **{clear}** ruled it out on named grounds, and \
             **{unknown}** reached no decision.\n\nEach pattern is presented with its own \
             verdict and reason. **They are never merged into a single score** — where they \
             disagree, that disagreement is information."
        ),
        &format!(
            "فُحصت المعاملة بـ{n} نمطًا. رصد منها **{flagged}** بنيةً بأدلتها، و**{clear}** نفت \
             بسندٍ مسمّى، و**{unknown}** لم تحسم.\n\nوكل نمطٍ يُعرض بحكمه وسببه منفردًا. **ولا \
             يُجمع بينها في حكمٍ واحد** — فاختلافُها معلومةٌ لا تُطوى."
        ),
    );

    Plain {
        title,
        body,
        tone,
    }
}
