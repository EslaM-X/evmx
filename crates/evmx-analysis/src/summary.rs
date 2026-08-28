//! إحصاءُ أحكام الـdetectors — **وصفٌ، لا حكمٌ فوقها**.
//!
//! # القرار: لا حكم جامع
//!
//! التقرير يحمل حكم كل detector مستقلًّا، **ولا يحمل فوقها حكمًا رابعًا**.
//!
//! والسبب مقيس: على corpus الحوادث الاثنتي عشرة اختلف الحكمان في **عشر**.
//! فالاتفاق استثناء والاختلاف قاعدة.
//!
//! ```text
//!                        classic          cross_function
//!   9201 Visor           CANDIDATE        NO_FINDING
//!   9204 Curve           INCONCLUSIVE     CANDIDATE
//!   9208 Revest          CANDIDATE        NO_FINDING (GUARD_DETECTED)
//!   9212 HypeBears       CANDIDATE        INCONCLUSIVE
//! ```
//!
//! و«أي مرشَّح يفوز» يُخفي أن محرّكًا **نفى بسند** — كـ`9208`، حيث رصد
//! التقاطع حارسًا حقيقيًا. و«الأقوى دليلًا» يفرض ترتيبًا دلاليًا بين
//! المحرّكات لم يُثبَت.
//!
//! فكلاهما يحتاج قاعدةَ قرارٍ جديدة. ولا قاعدة بلا سند — `F-b` و`B5-D2`.
//!
//! # ولماذا لا يوجد الحقل أصلًا
//!
//! تركُ حقلٍ جامع فارغًا **يُبقي الحكم ممكنًا بالبناء**: أولُ من يحتاج سطرًا
//! في لوحة يملؤه، ويصير الترتيب أمرًا واقعًا بلا قرار.
//!
//! فـ[`Summary`] **لا يحمل حقلًا من نوع [`Status`]** — لا موضع يقبل حكمًا
//! جامعًا. وهذا هو أسلوب المشروع نفسه: لا `winner()` على تعارض، ولا `latest`
//! على [`BlockRef`]، ولا `into_inner` على تفسيرٍ غير موثوق.
//!
//! والمنعُ بالنوع أصدق من المنع بالاتفاق.
//!
//! [`Status`]: crate::report::Status
//! [`BlockRef`]: https://docs.rs/evmx-state

use crate::report::{Status, Verdict};

/// من قال ماذا — **بالأسماء، لا بحصيلة**.
///
/// # ما ليس فيها
///
/// لا حقل `overall`، ولا `verdict`، ولا أي [`Status`]. فمن أراد حكمًا واحدًا
/// فعليه أن يعرّف قاعدته ويتحمّلها — لا أن يجدها هنا جاهزة بلا سند.
///
/// [`Status`]: crate::report::Status
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    /// الـdetectors التي أخرجت إشارة بأدلتها.
    pub candidates: Vec<String>,
    /// وتلك التي **لم تحسم**.
    pub inconclusive: Vec<String>,
    /// وتلك التي نفت **بسند مسمّى**.
    pub no_finding: Vec<String>,
}

impl Summary {
    /// يوزّع الأحكام على مجموعاتها. **ولا يقارن بينها.**
    ///
    /// وكل detector يظهر في مجموعة واحدة بالضبط، فمجموع الثلاث هو عدد
    /// الأحكام — وهذا ما يجعل التوزيع **بلا فقدان**.
    pub fn of(verdicts: &[Verdict]) -> Self {
        let pick = |want: Status| -> Vec<String> {
            verdicts
                .iter()
                .filter(|v| v.status == want)
                .map(|v| v.detector.clone())
                .collect()
        };
        Self {
            candidates: pick(Status::PatternCandidate),
            inconclusive: pick(Status::Inconclusive),
            no_finding: pick(Status::NoFinding),
        }
    }

    /// عدد الأحكام الموزَّعة — للتحقق من أن التوزيع لم يُسقط شيئًا.
    pub fn total(&self) -> usize {
        self.candidates.len() + self.inconclusive.len() + self.no_finding.len()
    }
}
