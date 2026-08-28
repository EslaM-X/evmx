//! شكلُ التقرير **على السلك** — عقدٌ مع الخارج، مستقلٌّ عن أنواع النواة.
//!
//! # ولماذا لا يُشتقّ بـ`derive` من `Outcome`
//!
//! ربطُ الواجهة بأنواع داخلية يجعل أي إعادة هيكلة تكسر العقد **بصمت**. وهذه
//! أنواعٌ منفصلة، والتحويل إليها **مطابقةٌ شاملة** — فإضافة حالة إلى
//! [`Outcome`] لا تمرّ: يرفض المترجم حتى يُتَّخذ قرارٌ في الواجهة.
//!
//! فالانفصال هنا ليس تكرارًا؛ هو ما يمنع الانجراف.

use evmx_detectors::{
    Finding, InconclusiveReason, MissingStaleRead, NoFindingReason, Outcome, UnknownStaleRead,
};

/// حالةُ الحكم — ثلاثيةٌ كالنواة، بأسماء مستقرة على السلك.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    PatternCandidate,
    NoFinding,
    Inconclusive,
}

/// حكمُ detector واحد.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Verdict {
    pub detector: String,
    pub status: Status,
    /// سببٌ **مسمّى** — لا نصٌّ حر. `null` مع الإشارة وحدها.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// تفصيلُ السبب حيث يحمله. مثال: `NO_READ_OF_TARGET`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceBundle>,
}

/// `E1`..`E5` كما في `docs/03 §6` — **الخمسة أو لا شيء**.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EvidenceBundle {
    pub e1_external_call: ExternalCallDto,
    pub e2_state_read_before_call: StateReadDto,
    pub e3_state_write_after_call: StateWriteDto,
    pub e4_reentry: ReentryDto,
    pub e5_stale_read: StaleReadDto,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExternalCallDto {
    pub frame: u32,
    pub seq: u32,
    pub from: String,
    pub to: String,
    /// `null` حين **لا تحمل العملية معامل قيمة** (`DELEGATECALL`/`STATICCALL`)
    /// — لا صفرًا. و«لم يُمرَّر شيء» ≠ «مُرِّر صفر».
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StateReadDto {
    pub addr: String,
    pub slot: String,
    pub value: String,
    pub seq: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StateWriteDto {
    pub addr: String,
    pub slot: String,
    /// `null` حين لا سابق معروف داخل الأثر (`docs/12 §T-4`).
    pub old: Option<String>,
    pub new: String,
    pub seq: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReentryDto {
    pub outer: u32,
    pub inner: u32,
    /// السلالة الكاملة من الخارجي إلى الداخلي، بما بينهما.
    pub lineage: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StaleReadDto {
    pub frame: u32,
    pub addr: String,
    pub slot: String,
    pub stale_value: String,
    pub seq: u32,
}

fn bundle(f: &Finding) -> EvidenceBundle {
    EvidenceBundle {
        e1_external_call: ExternalCallDto {
            frame: f.e1.frame.0,
            seq: f.e1.seq,
            from: format!("{:?}", f.e1.from),
            to: format!("{:?}", f.e1.to),
            value: f.e1.value.map(|v| format!("0x{v:x}")),
        },
        e2_state_read_before_call: StateReadDto {
            addr: format!("{:?}", f.e2.addr),
            slot: format!("{:?}", f.e2.slot),
            value: format!("{:?}", f.e2.value),
            seq: f.e2.seq,
        },
        e3_state_write_after_call: StateWriteDto {
            addr: format!("{:?}", f.e3.addr),
            slot: format!("{:?}", f.e3.slot),
            old: f.e3.old.map(|o| format!("{o:?}")),
            new: format!("{:?}", f.e3.new),
            seq: f.e3.seq,
        },
        e4_reentry: ReentryDto {
            outer: f.e4.outer.0,
            inner: f.e4.inner.0,
            lineage: f.e4.lineage.iter().map(|i| i.0).collect(),
        },
        e5_stale_read: StaleReadDto {
            frame: f.e5.frame.0,
            addr: format!("{:?}", f.e5.addr),
            slot: format!("{:?}", f.e5.slot),
            stale_value: format!("{:?}", f.e5.stale_value),
            seq: f.e5.seq,
        },
    }
}

/// يحوّل حكم النواة إلى شكل السلك — **بمطابقة شاملة**.
///
/// وكلُّ `match` هنا بلا `_`: حالةٌ جديدة في النواة تُوقف الترجمة حتى
/// يُقرَّر اسمُها على السلك. وهذا هو الحارس ضد الانجراف.
pub fn verdict_of(detector: &str, outcome: &Outcome) -> Verdict {
    let (status, reason, detail, evidence) = match outcome {
        Outcome::PatternCandidate(f) => (
            Status::PatternCandidate,
            None,
            None,
            Some(bundle(f.as_ref())),
        ),

        Outcome::NoFinding { reason } => {
            let (name, detail) = match reason {
                NoFindingReason::NoReadCallWriteStructure => ("NO_READ_CALL_WRITE_STRUCTURE", None),
                NoFindingReason::ExternalCallReverted { .. } => ("EXTERNAL_CALL_REVERTED", None),
                NoFindingReason::OnlyStaticCallsBetween => ("ONLY_STATIC_CALLS_BETWEEN", None),
                NoFindingReason::GuardDetected { .. } => ("GUARD_DETECTED", None),
                NoFindingReason::NoStaleReadInInner { detail, .. } => (
                    "NO_STALE_READ_IN_INNER",
                    Some(match detail {
                        MissingStaleRead::NoReadOfTarget => "NO_READ_OF_TARGET",
                        MissingStaleRead::WrittenBeforeRead => "WRITTEN_BEFORE_READ",
                        MissingStaleRead::ValueDiffers => "VALUE_DIFFERS",
                    }),
                ),
            };
            (Status::NoFinding, Some(name), detail, None)
        }

        Outcome::Inconclusive { reason } => {
            let (name, detail) = match reason {
                InconclusiveReason::SelectorUnavailable { .. } => ("SELECTOR_UNAVAILABLE", None),
                InconclusiveReason::NoReentryPair { .. } => ("NO_REENTRY_PAIR", None),
                InconclusiveReason::StaleReadUndetermined { detail, .. } => (
                    "STALE_READ_UNDETERMINED",
                    Some(match detail {
                        UnknownStaleRead::InnerSpanOpen => "INNER_SPAN_OPEN",
                        UnknownStaleRead::PriorValueUnknown => "PRIOR_VALUE_UNKNOWN",
                    }),
                ),
            };
            (Status::Inconclusive, Some(name), detail, None)
        }
    };

    Verdict {
        detector: detector.to_owned(),
        status,
        reason,
        detail,
        evidence,
    }
}
