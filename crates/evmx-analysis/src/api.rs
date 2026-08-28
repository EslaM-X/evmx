//! عقدُ `POST /v1/analyze` — **ومعالجُه، بلا نقل**.
//!
//! # لماذا لا خادم هنا
//!
//! `docs/03 §2`: «أي منطق قابل للاختبار — يبقى في المكتبات». فالمعالج دالةٌ
//! تُستدعى بطلبٍ مُفكَّك، ويصير خادم HTTP قشرةً رقيقة فوقها.
//!
//! وأثرُ ذلك عملي: هذا الملف **مُختبَرٌ بالكامل بلا شبكة ولا منفذ**.
//!
//! # وما يخرج ليس علمًا
//!
//! التقرير يحمل هوية المعاملة، ومنشأ الدليل، وأحكام الـdetectors كلٌّ على
//! حدة — ولا يحمل `"vulnerability": true`. فالقيمة المعروضة **إعادة إنتاج
//! الحكم**، لا الحكم وحده.

use crate::{Analysis, DEFAULT_STEP_LIMIT, Detectors, analyze_with};
use evmx_core::B256;
use evmx_rpc::{ChainId, TraceProvider};

/// طلبُ تحليل، كما يصل على السلك.
///
/// ```json
/// { "chain": "ethereum", "tx_hash": "0x…", "detectors": ["reentrancy.classic"] }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct AnalyzeRequest {
    /// اسم الشبكة المتعارَف. و**اسمٌ مجهول يُرفض** — لا تُفترض شبكة.
    pub chain: String,
    pub tx_hash: String,
    /// `null` أو غياب ⇒ كل الـdetectors المعروفة.
    #[serde(default)]
    pub detectors: Option<Vec<String>>,
    /// `null` أو غياب ⇒ [`DEFAULT_STEP_LIMIT`].
    #[serde(default)]
    pub step_limit: Option<usize>,
}

/// يعالج الطلب من طرفه إلى طرفه.
///
/// # ترتيب الفحص مقصود
///
/// الطلب يُفحص **بالكامل قبل** أن يُمَسّ أي دليل: الشبكة، فمطابقتها للمزوّد،
/// فصيغة الهاش. فطلبٌ باطل لا يستهلك تتبّعًا ولا شبكة.
///
/// # ومطابقة الشبكة ليست تجميلًا
///
/// مزوّدٌ يخدم شبكةً واحدة، وطلبٌ لغيرها **يُرفض** ولا يُنفَّذ عليها. فهاش
/// المعاملة قد يوجد على شبكتين بمعنيين مختلفين، وتنفيذُ الطلب على الشبكة
/// الخطأ يُنتج تقريرًا صحيح الشكل عن معاملة أخرى.
pub fn handle<P: TraceProvider>(provider: &P, request: &AnalyzeRequest) -> Analysis {
    let Some(requested) = ChainId::from_name(&request.chain) else {
        return Analysis::InvalidRequest {
            reason: format!("شبكة مجهولة: {}", request.chain),
        };
    };

    let served = provider.chain();
    if requested != served {
        return Analysis::InvalidRequest {
            reason: format!(
                "الطلب لشبكة {} ({}) والمزوّد يخدم {}",
                request.chain,
                requested.0,
                served.name().unwrap_or("—")
            ),
        };
    }

    let Ok(tx) = request.tx_hash.parse::<B256>() else {
        return Analysis::InvalidRequest {
            reason: format!("هاش معاملة غير صالح: {}", request.tx_hash),
        };
    };

    let which = match &request.detectors {
        None => Detectors::All,
        Some(names) => Detectors::Named(names.clone()),
    };

    analyze_with(
        provider,
        tx,
        &which,
        request.step_limit.unwrap_or(DEFAULT_STEP_LIMIT),
    )
}

/// يعالج طلبًا واردًا نصًّا — الشكل الذي يستقبله خادمُ HTTP.
///
/// وطلبٌ غير مقروء يُرفض **بنفس التصنيف**، فلا يحتاج المستهلك أن يفرّق بين
/// خطأ نقلٍ وخطأ تحليل.
pub fn handle_json<P: TraceProvider>(provider: &P, body: &str) -> Analysis {
    match serde_json::from_str::<AnalyzeRequest>(body) {
        Ok(req) => handle(provider, &req),
        Err(e) => Analysis::InvalidRequest {
            reason: format!("طلب غير مقروء: {e}"),
        },
    }
}
