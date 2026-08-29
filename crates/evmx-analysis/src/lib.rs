//! # evmx-analysis
//!
//! تنسيق الشريحة الرأسية: **مزوّد ← IR ← detectors ← تقرير**.
//!
//! ```text
//! TraceProvider ──► RawTrace ──► AccessTimeline ──► Detector ──► Report
//! ```
//!
//! ## ما لا تفعله هذه الـcrate
//!
//! لا تضيف منطق كشف. `R1`..`R6` تبقى في `evmx-detectors` وحدها، وهذه الطبقة
//! **تستدعي ولا تقرّر**.
//!
//! ولا تلمس الشبكة: تستقبل [`TraceProvider`] جاهزًا. فالاختبار يمرّر مزوّدًا
//! مسجَّلًا، والإنتاج يمرّر حيًّا — والشفرة بينهما واحدة.
//!
//! ## والفشل مصنَّف لا مطوي
//!
//! ثلاث حالات متمايزة، ولا واحدة منها «لا نتيجة»:
//!
//! | | |
//! |---|---|
//! | [`Analysis::EvidenceUnavailable`] | الدليل لم يُجلَب |
//! | [`Analysis::NotRepresentable`] | جُلِب، ولا يُبنى منه IR |
//! | [`Analysis::Completed`] | بُني، ولكل detector حكمه |
//!
//! و[`Analysis::NotRepresentable`] ليست حالةً نادرة: **اثنتا عشرة** من سبع
//! وعشرين حادثة موثَّقة في `B-5` تستعمل `CREATE`/`SELFDESTRUCT`، والمنتِج
//! يتوقف عندها صراحةً (`F-h`). فطيُّها إلى «لا شيء» كذبٌ على نصف الحالات.

#![forbid(unsafe_code)]

pub mod api;
pub mod report;
pub mod summary;

use evmx_core::{Address, B256};
use evmx_detectors::Detector;
use evmx_detectors::reentrancy::{ReentrancyClassic, ReentrancyCrossFunction};
use evmx_rpc::{ProviderError, RawSource, TraceProvider};
use evmx_trace::timeline::{TimelineError, timeline_from_struct_logs};
use report::{Verdict, verdict_of};
use summary::Summary;

/// حدُّ الخطوات الافتراضي.
///
/// أكبر دليل عندنا `134,031` خطوة (`9212-hypebears`). والحدّ فوقه بهامش،
/// و[`TimelineError::StepLimitExceeded`] **خطأٌ لا بتر** — فالتجاوز يُعلَن
/// ولا يُقتطع منه شيء.
pub const DEFAULT_STEP_LIMIT: usize = 1_000_000;

/// منشأ الدليل كما يظهر في التقرير.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceInfo {
    /// الشبكة — رقمُها كما في `EIP-155`.
    pub chain_id: u64,
    /// واسمُها المتعارَف إن كان معروفًا. و`null` لا تعني عطبًا.
    pub chain: Option<&'static str>,
    pub method: &'static str,
    /// المضيف وحده — لا رابط ولا مفتاح.
    pub endpoint_host: String,
    /// هل أُعيد الإنتاج من دليل محفوظ؟ يدخل التقرير صراحةً.
    pub recorded: bool,
}

impl From<&RawSource> for SourceInfo {
    fn from(s: &RawSource) -> Self {
        Self {
            chain_id: s.chain.0,
            chain: s.chain.name(),
            method: s.method,
            endpoint_host: s.endpoint_host.clone(),
            recorded: s.recorded,
        }
    }
}

/// ما بُني من الأثر — **أرقامٌ تصف الدليل ولا تفسّره**.
///
/// # ولماذا شكلُ المعاملة جزءٌ من التقرير
///
/// حكمٌ سلبيّ أو غير محسوم يترك القارئ بلا شيء إن لم يُرِه المعاملة نفسها.
/// فهذه الأرقام **وقائع مقيسة لا استنتاجات**: كم إطارًا، وكم عمقًا، وكم عقدًا
/// لُمس، وكم قراءةً وكتابة. وهي ما يجعل تقرير «لم أحسم» صالحًا للعمل عليه
/// بدل أن يكون اعتذارًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct EvidenceInfo {
    pub steps: usize,
    pub events: usize,
    /// أطر النداء المرصودة. و**لا تساوي عدد أكواد `CALL`**: نداءُ precompile
    /// لا يُنتج إطارًا، وهو سلوكٌ مقيس لا نقص.
    pub frames: usize,
    /// أقصى تداخل بلغه التنفيذ.
    pub max_depth: usize,
    /// العقود التي لُمس تخزينها أو نودِيت.
    pub contracts: usize,
    pub storage_reads: usize,
    pub storage_writes: usize,
}

/// تقريرُ تحليلٍ اكتمل.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub tx: String,
    pub source: SourceInfo,
    pub evidence: EvidenceInfo,
    /// حكم كل detector مستقلًّا — **وهو المخرَج، لا مقدّمةً لحكمٍ فوقه**.
    pub verdicts: Vec<Verdict>,
    /// من قال ماذا. وصفٌ لا حكم: لا حقل جامع فيه (`summary.rs`).
    pub summary: Summary,
}

/// حصيلةُ التحليل — **ثلاثية عند الجذر أيضًا**.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Analysis {
    Completed(Report),
    /// الدليل لم يُجلَب — والسبب مصنَّف من طبقة الإحضار.
    EvidenceUnavailable {
        tx: String,
        reason: String,
    },
    /// جُلِب ولم يُبنَ منه IR. `CREATE`/`SELFDESTRUCT` أشهر أسبابه.
    NotRepresentable {
        tx: String,
        source: SourceInfo,
        reason: String,
    },
    /// الطلب نفسه غير صالح — قبل أن يُمَسّ أي دليل.
    ///
    /// واسمُ detector مجهول **خطأ لا تجاهُل**: تجاهلُه يُشغّل مجموعة غير
    /// التي طُلبت، ويُرجع تقريرًا يبدو جوابًا عن سؤال لم يُسأل.
    InvalidRequest {
        reason: String,
    },
}

/// أي الـdetectors تُشغَّل.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detectors {
    /// كل المعروفة.
    All,
    /// بأسمائها كما في [`Detector::id`].
    Named(Vec<String>),
}

/// كل الـdetectors المعروفة، بمعرّفاتها.
pub fn known_detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(ReentrancyClassic),
        Box::new(ReentrancyCrossFunction),
    ]
}

fn select(which: &Detectors) -> Result<Vec<Box<dyn Detector>>, String> {
    match which {
        Detectors::All => Ok(known_detectors()),
        Detectors::Named(names) if names.is_empty() => Err("لم يُطلب أي detector".to_owned()),
        Detectors::Named(names) => {
            let mut out = Vec::new();
            for name in names {
                let found = known_detectors().into_iter().find(|d| d.id() == name);
                match found {
                    Some(d) => out.push(d),
                    None => return Err(format!("detector مجهول: {name}")),
                }
            }
            Ok(out)
        }
    }
}

/// يُخرج عنوان الجذر من كائن المعاملة.
///
/// ومعاملةُ **إنشاء عقد** (`to = null`) ليست عطبًا: هي حالةٌ لا جذرَ لها في
/// نموذجنا، فتُصنَّف `NotRepresentable` لا تُبتَر.
fn root_address(transaction: &str) -> Result<Address, String> {
    let v: serde_json::Value =
        serde_json::from_str(transaction).map_err(|e| format!("كائن المعاملة غير مقروء: {e}"))?;
    match v.get("to").and_then(serde_json::Value::as_str) {
        Some(to) => to
            .parse::<Address>()
            .map_err(|e| format!("عنوان `to` غير صالح: {e}")),
        None => Err("معاملة إنشاء عقد (`to = null`) — لا جذر لها في هذا النموذج".to_owned()),
    }
}

/// الشريحة كاملة: إحضارٌ، فبناءٌ، فأحكام.
pub fn analyze<P: TraceProvider>(provider: &P, tx: B256) -> Analysis {
    analyze_with(provider, tx, &Detectors::All, DEFAULT_STEP_LIMIT)
}

/// وبحدِّ خطوات صريح.
pub fn analyze_with_limit<P: TraceProvider>(provider: &P, tx: B256, step_limit: usize) -> Analysis {
    analyze_with(provider, tx, &Detectors::All, step_limit)
}

/// وباختيارٍ صريح للـdetectors وحدِّ الخطوات.
pub fn analyze_with<P: TraceProvider>(
    provider: &P,
    tx: B256,
    which: &Detectors,
    step_limit: usize,
) -> Analysis {
    let hash = format!("{tx:?}");

    // الطلب يُفحص **قبل** أي إحضار: طلبٌ باطل لا يستهلك دليلًا.
    let chosen = match select(which) {
        Ok(d) => d,
        Err(reason) => return Analysis::InvalidRequest { reason },
    };

    let raw = match provider.fetch(tx) {
        Ok(raw) => raw,
        Err(e) => {
            return Analysis::EvidenceUnavailable {
                tx: hash,
                reason: describe(&e),
            };
        }
    };
    let source = SourceInfo::from(&raw.provenance);

    let root = match root_address(&raw.transaction) {
        Ok(a) => a,
        Err(reason) => {
            return Analysis::NotRepresentable {
                tx: hash,
                source,
                reason,
            };
        }
    };

    let timeline = match timeline_from_struct_logs(&raw.payload, root, step_limit) {
        Ok(t) => t,
        Err(e) => {
            return Analysis::NotRepresentable {
                tx: hash,
                source,
                reason: describe_timeline(&e),
            };
        }
    };

    let verdicts: Vec<Verdict> = chosen
        .iter()
        .map(|d| verdict_of(d.id(), &d.run(&timeline)))
        .collect();
    let summary = Summary::of(&verdicts);

    Analysis::Completed(Report {
        tx: hash,
        source,
        evidence: evidence_info(&timeline),
        verdicts,
        summary,
    })
}

/// وقائعُ شكل المعاملة — مقيسة من الخط الزمني، بلا تفسير.
fn evidence_info(t: &evmx_trace::timeline::AccessTimeline) -> EvidenceInfo {
    use evmx_trace::timeline::AccessKind;
    use std::collections::BTreeSet;

    let (mut frames, mut reads, mut writes) = (0usize, 0usize, 0usize);
    let (mut depth, mut max_depth) = (0usize, 0usize);
    let mut contracts = BTreeSet::new();

    for e in &t.events {
        match &e.kind {
            AccessKind::CallEnter { to, .. } => {
                frames += 1;
                depth += 1;
                max_depth = max_depth.max(depth);
                contracts.insert(*to);
            }
            AccessKind::CallExit { .. } => depth = depth.saturating_sub(1),
            AccessKind::SLoad { addr, .. } => {
                reads += 1;
                contracts.insert(*addr);
            }
            AccessKind::SStore { addr, .. } => {
                writes += 1;
                contracts.insert(*addr);
            }
        }
    }

    EvidenceInfo {
        steps: t.steps,
        events: t.events.len(),
        frames,
        max_depth,
        contracts: contracts.len(),
        storage_reads: reads,
        storage_writes: writes,
    }
}

/// أسبابٌ **مسمّاة** لا رسائل حرة — بمطابقة شاملة.
fn describe(e: &ProviderError) -> String {
    match e {
        ProviderError::TransactionNotFound { .. } => "TRANSACTION_NOT_FOUND".into(),
        ProviderError::TracingUnsupported { .. } => "TRACING_UNSUPPORTED".into(),
        ProviderError::Malformed { .. } => "MALFORMED_RESPONSE".into(),
        ProviderError::TooLarge { .. } => "PAYLOAD_TOO_LARGE".into(),
        ProviderError::HttpStatus { status, .. } => format!("HTTP_STATUS:{status}"),
        ProviderError::Unreachable { .. } => "SOURCE_UNREACHABLE".into(),

        // **هويّة الشبكة** — وتُفصَل عن سائر الأعطال لأنها ليست تعذّرًا في
        // الإحضار بل خطرَ إحضارٍ **ناجحٍ من الشبكة الخطأ**. والرقمان يُنشران:
        // «اختلفت» بلا أرقام لا تُصحَّح بها إعدادات.
        ProviderError::ChainMismatch {
            declared, actual, ..
        } => format!("CHAIN_MISMATCH:declared={declared},actual={actual}"),

        // ولم تُقَس ≠ خالفت (`INV-2`).
        ProviderError::ChainUnverifiable { .. } => "CHAIN_UNVERIFIABLE".into(),

        // **قدرة المزوّد** — ثلاث حالات لا واحدة، لأن كلًّا منها يستدعي
        // فعلًا مختلفًا: غيّر المزوّد · غيّر الخطة · هذا المزوّد لا يصلح.
        // وطيُّها في «ردٌّ غير مقروء» يترك المستهلك بلا خطوة تالية.
        ProviderError::AccessDenied { code, .. } => format!("ACCESS_DENIED:code={code}"),
        ProviderError::TracerUnsupported { .. } => "TRACER_UNSUPPORTED".into(),
    }
}

fn describe_timeline(e: &TimelineError) -> String {
    match e {
        TimelineError::UnsupportedFrameOp { op, .. } => format!("UNSUPPORTED_FRAME_OP:{op}"),
        TimelineError::SelfDestruct { .. } => "SELFDESTRUCT".into(),
        TimelineError::StepLimitExceeded { .. } => "STEP_LIMIT_EXCEEDED".into(),
        other => format!("MALFORMED_TRACE:{other}"),
    }
}
