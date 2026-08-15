//! `EVIDENCE_CONFLICT` — قاعدة التعارض. `v0.3-b` · `INV-5` · `D-53`.
//!
//! ## القاعدة بنصّها
//!
//! `docs/02 §4`: «لو مصدران أعطيا قيمتين مختلفتين لنفس الهدف ⇒ **لا نختار**.
//! نُصدر `EVIDENCE_CONFLICT`، والـverdict النهائي `INCONCLUSIVE`. التعارض نفسه
//! يُسجَّل في الـartifact **كدليل**».
//!
//! و`07 INV-5`: «التعارض لا يُحسم تلقائيًا — `EVIDENCE_CONFLICT → INCONCLUSIVE`
//! **بلا استثناء**».
//!
//! ## لماذا يُبنى **قبل** تقاطع RPC لا بعده
//!
//! `D-53`. تقاطعُ مصدرين بلا قاعدة تعارض ليس «ناقصًا قليلًا» — هو أخطر ما
//! يُبنى ناقصًا: مصدران يختلفان، ولا شيء في النوع يمنع أن يُقرأ أحدهما ويُهمَل
//! الآخر. والاختيار الضمني لا يظهر في نتيجة خضراء.
//!
//! ## سلّم السلطة **لا يحسم التعارض**
//!
//! هذه أدقّ نقطة في الملف، وأسهل ما يُنفَّذ خطأً.
//!
//! سلّم `D-04` — `ReplayDerived` ← `RpcDerived` ← `TraceDerived` — يجيب سؤال
//! «**بأي مصدر أستشهد** حين تتوفر عدة مصادر متفقة، أو مصدر واحد؟». وهو **لا**
//! يجيب «من يفوز حين يختلفان؟»، لأن ذلك السؤال **ممنوع طرحه**: جوابه دائمًا
//! «لا أحد».
//!
//! ولذلك [`EvidenceSource`] **لا يشتق `Ord` ولا `PartialOrd`**: ترتيبٌ في النوع
//! يدعو إلى `max()` على مصدرين متعارضين، وهو نقض `INV-5` في سطر واحد.
//!
//! ## التعارض **مخرَج لا خطأ**
//!
//! [`Comparison`] حالة في نوع العائد، ولا نظير لها في [`crate::error::StateError`]
//! — على سنّة `UNEXPLAINED_DELTA` (`D-23`). والسبب واحد: خطأٌ يُمرَّر بـ`?`
//! يصير عطلًا في الطريق، ويغري بـ`unwrap_or`. والتعارض **دليل يُنشر**، لا فشل
//! يُبلَّغ.
//!
//! ولذلك [`Comparison::citation_source`] — الموضع الوحيد الذي يُطبَّق فيه
//! السلّم — يعيد `None` على التعارض، ودالة الرتبة نفسها `pub(crate)` فلا
//! يستطيع مستهلك خارجي ترتيب مصدرين متعارضين أصلًا.
//!
//! ## وما يمنعه النوع
//!
//! لا `winner()` ولا `resolve()` ولا `preferred()` ولا `value()` على مسار
//! التعارض، ولا `Deref`. للحصول على قيمة **يجب** مطابقة [`Comparison::Agreed`]
//! صراحةً — تمامًا كما مُنع `into_inner` عن `UntrustedInterpretation`.

use crate::diff::{EvidenceSource, Provenance};
use evmx_core::{Address, B256, U256};

/// ما الذي تتكلم عنه شهادتان. المقارنة لا تصحّ إلا بين شهادتين على **الهدف
/// نفسه**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceTarget {
    Storage { address: Address, slot: B256 },
    Balance(Address),
    Nonce(Address),
}

/// شهادة مصدر واحد على قيمة هدف واحد.
///
/// # لماذا enum لا حقلَي `target` و`value`
///
/// لأن `target: Storage` مع `value: Nonce(u64)` **هراء**، وحقلان منفصلان
/// يجعلانه قابلًا للبناء. هنا الاقتران **بنيوي**: لا سبيل لبناء شهادة تخلط
/// نوع الهدف بنوع القيمة (`INV-1` بالتقنية نفسها).
///
/// و`provenance` **إلزامي في كل حالة** ولا يقبل `Option` — `INV-2`: «كل دليل
/// يذكر مصدره وطريقة اشتقاقه».
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateEvidence {
    Storage {
        address: Address,
        slot: B256,
        value: B256,
        provenance: Provenance,
    },
    Balance {
        address: Address,
        value: U256,
        provenance: Provenance,
    },
    Nonce {
        address: Address,
        value: u64,
        provenance: Provenance,
    },
}

impl StateEvidence {
    pub fn target(&self) -> EvidenceTarget {
        match self {
            Self::Storage { address, slot, .. } => EvidenceTarget::Storage {
                address: *address,
                slot: *slot,
            },
            Self::Balance { address, .. } => EvidenceTarget::Balance(*address),
            Self::Nonce { address, .. } => EvidenceTarget::Nonce(*address),
        }
    }

    pub fn provenance(&self) -> &Provenance {
        match self {
            Self::Storage { provenance, .. }
            | Self::Balance { provenance, .. }
            | Self::Nonce { provenance, .. } => provenance,
        }
    }
}

/// القيمة التي اتفق عليها مصدران.
///
/// تُنتَج **فقط** من [`Comparison::Agreed`]. لا يوجد طريق إليها من التعارض.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgreedValue {
    Storage(B256),
    Balance(U256),
    Nonce(u64),
}

/// تعارض مصدرين على الهدف نفسه.
///
/// **لا يحمل فائزًا، ولا سبيل لاستخراج قيمة منه.** الشهادتان محفوظتان كاملتين
/// لأن `docs/02` يشترط تسجيل التعارض **كدليل** لا مجرد الإبلاغ عنه.
///
/// الحقول خاصة، والبناء عبر [`compare`] وحدها — فلا تُصنَّع حالة تعارض بين
/// شهادتين على هدفين مختلفين.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceConflict {
    target: EvidenceTarget,
    left: StateEvidence,
    right: StateEvidence,
}

impl EvidenceConflict {
    /// الهدف المتنازَع عليه — واحد بالبناء.
    pub fn target(&self) -> EvidenceTarget {
        self.target
    }

    /// الشهادة الأولى. `left`/`right` **موضع لا رتبة**: لا أفضلية لأيّهما.
    pub fn left(&self) -> &StateEvidence {
        &self.left
    }

    pub fn right(&self) -> &StateEvidence {
        &self.right
    }

    /// المصدران المتعارضان — للنشر في الـartifact.
    pub fn sources(&self) -> [&Provenance; 2] {
        [self.left.provenance(), self.right.provenance()]
    }

    // عمدًا غير موجودة: winner · resolve · preferred · value · into_inner.
    // وجود أيٍّ منها نقضٌ لـINV-5، ولا يظهر النقض في نتيجة خضراء.
}

/// نتيجة مقارنة شهادتين — **ثلاثية**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// المصدران يشهدان بالقيمة نفسها.
    Agreed {
        value: AgreedValue,
        sources: [Provenance; 2],
    },
    /// يختلفان. **لا فائز** — يُصعَّد إلى `INCONCLUSIVE` (`INV-5`).
    Conflict(EvidenceConflict),
    /// ليستا عن الهدف نفسه، فلا معنى للمقارنة أصلًا.
    ///
    /// **ليست تعارضًا**: التعارض خبرٌ عن العالم، وهذه خطأ في الاستدعاء. خلطهما
    /// يضخّم عدد التعارضات بحوادث برمجية.
    DifferentTargets,
}

/// رتبة السلطة في سلّم `D-04` — **`pub(crate)` عمدًا**.
///
/// خارج هذه الـcrate **لا سبيل إلى الرتبة أصلًا**، فلا يُكتب `max()` على
/// تعارض ولو أراد كاتبه. الرتبة تُطبَّق في موضع واحد:
/// [`Comparison::citation_source`]، ومدخله اتفاقٌ لا اختلاف.
///
/// `ReplayDerived` ستأخذ 3 حين تُبنى في v0.5 (`D-45`).
pub(crate) fn authority(source: &EvidenceSource) -> u8 {
    match source {
        EvidenceSource::RpcDerived { .. } => 2,
        EvidenceSource::TraceDerived { .. } => 1,
    }
}

impl Comparison {
    /// المصدر الذي يُستشهد به — سلّم `D-04` **داخل الاتفاق وحده**.
    ///
    /// `None` على التعارض وعلى [`Comparison::DifferentTargets`].
    ///
    /// # الفرق الذي يُخطئ فيه التنفيذ عادةً
    ///
    /// السلّم يجيب «**بأي مصدر أستشهد** حين تتفق المصادر؟». وهو **لا** يجيب
    /// «من يفوز حين يختلفان؟» — ذلك السؤال جوابه دائمًا «لا أحد» (`INV-5`).
    ///
    /// ولذلك المدخل هنا [`Comparison::Agreed`] وحدها: القيمة **واحدة أصلًا**،
    /// والاستشهاد اختيار **راوٍ** لا اختيار **قيمة**.
    pub fn citation_source(&self) -> Option<&Provenance> {
        match self {
            Self::Agreed { sources, .. } => sources.iter().max_by_key(|p| authority(&p.source)),
            Self::Conflict(_) | Self::DifferentTargets => None,
        }
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }

    /// التعارض إن وُجد — للنشر، لا لاستخراج قيمة.
    pub fn conflict(&self) -> Option<&EvidenceConflict> {
        match self {
            Self::Conflict(c) => Some(c),
            _ => None,
        }
    }

    // عمدًا غير موجودة: value() ولا agreed_or_default() ولا unwrap_agreed().
    // القيمة تُنتزع بمطابقة `Agreed` صراحةً، فيكون تجاهل التعارض فعلًا
    // مكتوبًا لا سهوًا.
}

/// يقارن شهادتين على الهدف نفسه.
///
/// **لا يعيد `Result`** عمدًا: التعارض ليس فشلًا في القراءة بل نتيجةً منها
/// (`D-23`). ولا يأخذ سلّم السلطة في الحسبان — راجع رأس الملف.
///
/// والدالة **متماثلة**: `compare(a, b)` و`compare(b, a)` تعطيان الحكم نفسه،
/// وتختلفان في موضع الشهادتين فقط.
pub fn compare(left: &StateEvidence, right: &StateEvidence) -> Comparison {
    use StateEvidence as E;

    let (agrees, value) = match (left, right) {
        (
            E::Storage {
                address: a1,
                slot: s1,
                value: v1,
                ..
            },
            E::Storage {
                address: a2,
                slot: s2,
                value: v2,
                ..
            },
        ) => {
            if a1 != a2 || s1 != s2 {
                return Comparison::DifferentTargets;
            }
            (v1 == v2, AgreedValue::Storage(*v1))
        }
        (
            E::Balance {
                address: a1,
                value: v1,
                ..
            },
            E::Balance {
                address: a2,
                value: v2,
                ..
            },
        ) => {
            if a1 != a2 {
                return Comparison::DifferentTargets;
            }
            (v1 == v2, AgreedValue::Balance(*v1))
        }
        (
            E::Nonce {
                address: a1,
                value: v1,
                ..
            },
            E::Nonce {
                address: a2,
                value: v2,
                ..
            },
        ) => {
            if a1 != a2 {
                return Comparison::DifferentTargets;
            }
            (v1 == v2, AgreedValue::Nonce(*v1))
        }
        _ => return Comparison::DifferentTargets,
    };

    if agrees {
        Comparison::Agreed {
            value,
            sources: [left.provenance().clone(), right.provenance().clone()],
        }
    } else {
        Comparison::Conflict(EvidenceConflict {
            target: left.target(),
            left: left.clone(),
            right: right.clone(),
        })
    }
}
