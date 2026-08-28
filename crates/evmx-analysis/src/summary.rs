//! الحكم الجامع عند تعدّد الـdetectors — **قرارٌ مفتوح**.
//!
//! # المسألة
//!
//! التقرير يحمل حكم كل detector مستقلًّا، وهذا محسوم. والسؤال: هل يحمل
//! **فوقها** حقلًا جامعًا؟ وبأي قاعدة؟
//!
//! # وليست مسألة أسلوب — القياس يقول إنها تقع كثيرًا
//!
//! على corpus الحوادث الاثنتي عشرة، اختلف الحكمان في **عشر** منها:
//!
//! ```text
//!                        classic          cross_function
//!   9201 Visor           CANDIDATE        NO_FINDING
//!   9202 NFT Trader      INCONCLUSIVE     CANDIDATE
//!   9203 Jaypeggers      INCONCLUSIVE     NO_FINDING
//!   9204 Curve           INCONCLUSIVE     CANDIDATE
//!   9205 ChainPaint      CANDIDATE        CANDIDATE
//!   9206 Lendf.Me        INCONCLUSIVE     CANDIDATE
//!   9207 DFX Finance     INCONCLUSIVE     CANDIDATE
//!   9208 Revest          CANDIDATE        NO_FINDING (GUARD_DETECTED)
//!   9209 Rugged Art      INCONCLUSIVE     NO_FINDING (GUARD_DETECTED)
//!   9210 Peapods         INCONCLUSIVE     NO_FINDING
//!   9211 n00dleSwap      CANDIDATE        CANDIDATE
//!   9212 HypeBears       CANDIDATE        INCONCLUSIVE
//! ```
//!
//! فاتفاقُهما هو الاستثناء (`9205` · `9211` · `9203` · `9210`)، والاختلاف هو
//! القاعدة.
//!
//! # الخيارات، وما تكلّفه
//!
//! **(أ) `أي مرشَّح يفوز`** — إن قال أحدهما `CANDIDATE` فالجامع كذلك.
//! أعلى استدعاءً، ويجعل `9208` (حارسٌ مرصود في التقاطع) مرشَّحًا لأن
//! `classic` رآه. ويخفي أن نصف المحرّكات نفت.
//!
//! **(ب) `الأقوى دليلًا`** — ترتيب `CANDIDATE > INCONCLUSIVE > NO_FINDING`.
//! متسقٌ مع `INV-2`: لا يُدَّعى نفيٌ ما دام محرّكٌ لم يحسم. لكنه يجعل الجامع
//! `INCONCLUSIVE` في `9203` و`9210` رغم أن كليهما له نفيٌ **مسنود** من
//! أحدهما.
//!
//! **(ج) لا حقل جامع** — يُترك للمستهلك أن يقرأ الحكمين. أصدقُها: الجمع
//! **يفقد** أيَّهما قال ماذا، وهو ما تقوم عليه فلسفة المشروع. وأثقلُها على
//! من يريد سطرًا واحدًا في لوحة.
//!
//! # ولماذا لم أختر
//!
//! الثلاثة صحيحة تقنيًا. والفرق **منتَجيّ**: من يقرأ التقرير، وماذا يفعل
//! بالسطر الجامع؟ ولوحةُ فرزٍ تريد (أ)، ومراجعُ أمنٍ يريد (ج)، و(ب) وسطٌ
//! يحفظ `INV-2` ويخسر حدّة النفي المسنود.
//!
//! # المطلوب
//!
//! نفِّذ [`summarise`] أدناه بالقاعدة التي تختارها — وإن اخترت (ج) فاحذف
//! هذه الوحدة وقُل ذلك، فحذفُها قرارٌ مثل تنفيذها.

use crate::report::{Status, Verdict};

/// الحكم الجامع فوق أحكام الـdetectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Summary {
    /// محرّكٌ واحد على الأقل أخرج إشارة.
    Candidate,
    /// لا إشارة، وبقي ما لم يُحسم.
    Inconclusive,
    /// لا إشارة، وكلُّ ما جرى حُسم نفيًا مسنودًا.
    NoFinding,
}

/// يطوي أحكام الـdetectors إلى حكم واحد.
///
/// # المعطيات
///
/// * `verdicts` — حكمٌ لكل detector شُغِّل، بترتيب تشغيلها. لا تكون فارغة:
///   `analyze` يشغّل اثنين على الأقل.
///
/// # ما يجب أن يبقى صحيحًا مهما كانت القاعدة
///
/// * لا يُخرَج [`Summary::NoFinding`] وأحدُ الأحكام `INCONCLUSIVE` — ذلك
///   نفيٌ مع بقاء ما لم يُحسم، وهو `INV-2` بعينه.
/// * والحقل الجامع **لا يستبدل** أحكام الـdetectors في التقرير؛ يُضاف فوقها.
///
/// # TODO — قرارك
///
/// نفِّذ القاعدة. خمسة أسطر تكفي لأيٍّ من الخيارات (أ) أو (ب).
pub fn summarise(verdicts: &[Verdict]) -> Summary {
    let _ = verdicts;
    let _ = Status::PatternCandidate;
    todo!("اختر القاعدة — راجع وثيقة الوحدة أعلاه")
}
