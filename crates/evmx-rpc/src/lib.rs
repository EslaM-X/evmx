//! # evmx-rpc
//!
//! إحضار الدليل الخام، وتسجيل **منشئه**. لا أكثر.
//!
//! ## الحدّ الذي لا تتجاوزه هذه الـcrate
//!
//! `docs/03 §2`: مسؤولة عن `TraceProvider` وتنفيذاته وحدودِ الحجم وتسجيلِ
//! `RawSource`. و**ممنوع عليها**: تفسير المحتوى، وبناء أي IR.
//!
//! فلا `evmx-trace` في تبعياتها ولا `evmx-detectors`. ما تُخرجه **بايتات
//! ومنشأ**، ومن يبني منها [`AccessTimeline`] طبقةٌ أخرى.
//!
//! وهذا ما يجعل حياد النواة قابلًا للحفظ: `evmx-detectors` لا يعرف من أين
//! جاء الأثر، وهذه الـcrate لا تعرف ما يعنيه.
//!
//! ## ولماذا متزامنة اليوم
//!
//! `docs/01 §3` يُدرج `tokio` و`alloy-provider` لهذه الـcrate — أي أنها
//! تتوقّع مزوّدًا **حيًّا**. وهو لم يُبنَ بعد.
//!
//! وتثبيتُ توقيعٍ غير متزامن قبل وجود منفِّذٍ يحتاجه هو **تثبيت شكلٍ لم
//! يُبنَ** — وهو ما رفضه المشروع صراحةً في `TimelineProducer`. فالعقد يبدأ
//! متزامنًا، ويُراجَع عند أول مزوّد حيّ، لا قبله.
//!
//! [`AccessTimeline`]: https://docs.rs/evmx-trace

#![forbid(unsafe_code)]

use evmx_core::B256;

mod envelope;
pub use envelope::{RpcFailure, result_slice};

mod replay;
pub use replay::ReplayProvider;

mod refusal;
pub use refusal::{Refusal, classify, sanitize};

mod chain;
// المنطق **عامّ لا داخليّ**: هويّة الشبكة جزءٌ من عقد هذه الـcrate
// (المنشأ)، ولا معنى لإخفاء الفحص الذي يقوم عليه. وإبقاؤه داخليًّا كان
// يجعله شفرةً ميتة في البناء الافتراضي — أي حارسًا لا يستدعيه شيء.
pub use chain::{chain_verdict, parse_chain_id};
#[cfg(feature = "live")]
mod live;
#[cfg(feature = "live")]
pub use live::{LiveEndpoint, LiveProvider};

#[cfg(feature = "recorded")]
mod recorded;
#[cfg(feature = "recorded")]
pub use recorded::RecordedProvider;

/// هوية الشبكة — رقمُها كما في `EIP-155`.
///
/// # ولماذا رقمٌ لا اسم
///
/// الأسماء تتبدّل وتتشابه، والرقم جزءٌ من توقيع المعاملة نفسها. فهو الهوية
/// التي لا تختلف عليها عقدتان.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct ChainId(pub u64);

impl ChainId {
    pub const ETHEREUM: Self = Self(1);

    /// **Arbitrum One** — أول شبكة ثانية، مضافةٌ بعد قياسٍ لا بافتراض.
    ///
    /// والاسم `arbitrum-one` بالتحديد لا `arbitrum`: فـ**Arbitrum Nova**
    /// شبكةٌ أخرى برقمٍ آخر (`42170`)، واسمٌ عامٌّ يجمعهما يدعو إلى الخلط
    /// الذي بُني حارس `eth_chainId` لمنعه.
    pub const ARBITRUM_ONE: Self = Self(42161);

    /// **Base Mainnet** — إضافةٌ ثالثة، مضافةٌ بعد قياسٍ لا بافتراض
    /// (`probe_base.rs`): العنوان خدم `0x2105` وأعاد `structLogs` كاملةً في
    /// معاملتين (بسيطة + تهجين/swap معقَّدة، 20,509 خطوة · عمق 8 · 33 نداءًا).
    ///
    /// والاسم `base` لا `base-mainnet`: فعلى Base جميع القيم EVM قياسية، ولا
    /// فرعُ شبكةٍ يحمل اسمًا يلتبس، فبقي الاسم قصيرًا. ورغم ذلك فإضافةُ أي
    /// شبكة تبقى **بقياسٍ لا بافتراض**، و`eth_chainId` حارسُها.
    pub const BASE_MAINNET: Self = Self(8453);

    /// الاسم المتعارف، إن كان معروفًا.
    ///
    /// و`None` ليست عطبًا: شبكةٌ برقمٍ لا نعرف اسمها تبقى **مُعرَّفة برقمها**.
    pub fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("ethereum"),
            42161 => Some("arbitrum-one"),
            8453 => Some("base"),
            _ => None,
        }
    }

    /// من الاسم المتعارف. واسمٌ مجهول ⇒ `None` — **لا افتراضَ للشبكة**.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ethereum" => Some(Self::ETHEREUM),
            "arbitrum-one" => Some(Self::ARBITRUM_ONE),
            "base" => Some(Self::BASE_MAINNET),
            _ => None,
        }
    }
}

/// منشأ الدليل — **ما يجوز حفظه، لا أكثر**.
///
/// # ولا مفتاح ولا رابط كامل
///
/// نقطة النهاية تُختزل إلى **المضيف** وحده. فروابط المزوّدين تحمل المفاتيح
/// في المسار أو الاستعلام، وحفظُ الرابط كاملًا يسرّبها إلى كل تقرير.
///
/// وهذا قيدٌ قائم في المشروع منذ `docs/14`، ويُنفَّذ هنا **بالنوع**: لا حقل
/// يقبل رابطًا كاملًا أصلًا.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RawSource {
    /// الشبكة التي جاء منها الدليل.
    ///
    /// # ولماذا يُصرَّح بها للمزوّد المسجَّل
    ///
    /// صيغةُ التسجيل الحالية **لا تحمل الشبكة** في `manifest.json` — وهي
    /// ثغرةٌ مقيسة في الصيغة، لا في هذه الطبقة. فبدل افتراضِ شبكةٍ بعينها
    /// صامتًا، يُصرّح بها فاتحُ المزوّد، فتظهر الثغرة بدل أن تُخبَّأ.
    pub chain: ChainId,
    /// اسم طريقة الـRPC كما طُلبت.
    pub method: &'static str,
    /// **المضيف وحده** — `docs-demo.quiknode.pro` مثلًا.
    pub endpoint_host: String,
    /// هل جاء من دليل مسجَّل بدل الشبكة؟
    ///
    /// يدخل التقرير صراحةً: قارئٌ يجب أن يعرف أن الحكم أُعيد إنتاجه من
    /// دليل محفوظ لا من استعلامٍ حيّ.
    pub recorded: bool,
}

/// الدليل الخام كما وصل — **بلا تفسير**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTrace {
    pub tx: B256,
    /// حمولة `result` من ردّ الـJSON-RPC، بلا غلاف.
    pub payload: String,
    /// كائن المعاملة (`eth_getTransactionByHash`) — يحمل `to` الذي يحتاجه
    /// بانِي الـIR جذرًا.
    ///
    /// يُحضَر هنا لأن إحضاره **إحضار**، وقراءته منه تفسير. فتُسلَّم خامًا.
    pub transaction: String,
    pub provenance: RawSource,
}

/// حدُّ الحجم الافتراضي — **مقيس لا مقدَّر**.
///
/// أكبر دليل في المستودع `202.3` ميجابايت (`9212-hypebears`, 134,031 خطوة).
/// فالحدّ فوقه بهامش، ووظيفته أن **يرفض بصوت** لا أن يقتطع.
///
/// والفرق ليس نظريًا: `867eb5a` وثّق التقاطًا اقتُطع صامتًا فأنتج JSON
/// صالحًا وناقصًا مرّ كل فحص شكلي. فالرفض الصريح شرطٌ لا تحسين.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;

/// لماذا تعذّر إحضار الدليل — **مصنَّفًا، لا رسالةً واحدة**.
///
/// # ولماذا التصنيف
///
/// «تعذّر الإحضار» ليست حالة واحدة. ومعاملةٌ غير موجودة تختلف عن مزوّدٍ لا
/// يخدم التتبّع، ويختلفان عن ردٍّ وصل ولم يُقرأ.
///
/// وطيُّها إلى خطأ عام يجعل المستهلك يخمّن — أو أسوأ: يعاملها كلها «لا
/// نتيجة». وهو `INV-2` في طبقة الإحضار.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    #[error("المعاملة {tx} غير موجودة عند هذا المصدر")]
    TransactionNotFound { tx: B256 },

    #[error("المصدر {host} لا يخدم {method}")]
    TracingUnsupported { host: String, method: &'static str },

    /// الردّ وصل، ولا يمكن قراءته حمولةً صالحة.
    #[error("ردٌّ غير مقروء من {host}: {detail}")]
    Malformed { host: String, detail: String },

    /// تجاوز الحدّ. **يُرفض ولا يُقتطع.**
    ///
    /// و`bytes` **اختيارية**: المزوّد المسجَّل يعرف الحجم من الـmanifest،
    /// والحيّ يوقف القراءة عند الحدّ فلا يعرف ما وراءه. فـ`None` تعني
    /// «تجاوز، والمقدار غير مقيس» — لا تُملأ بالحدّ فيُدَّعى قياسٌ لم يقع.
    #[error("الحمولة تتجاوز الحدّ {limit} — تُرفض ولا تُقتطع")]
    TooLarge { bytes: Option<usize>, limit: usize },

    /// **وُصِل إليه، ورفض** — برمز HTTP غير ناجح.
    ///
    /// ويُفصَل عن [`ProviderError::Unreachable`] عمدًا: `429` تعني «أعد
    /// المحاولة لاحقًا»، و`404` تعني «الرابط خطأ»، وانقطاعُ الشبكة شيءٌ
    /// ثالث. وطيُّها معًا يجعل المستهلك يخمّن أيَّها وقع.
    #[error("{host} ردّ برمز {status}")]
    HttpStatus { host: String, status: u16 },

    /// تعذّر الوصول أصلًا — شبكة، مهلة، قرص.
    #[error("تعذّر الوصول إلى {host}: {detail}")]
    Unreachable { host: String, detail: String },

    /// **العقدة تخدم شبكةً غير المُعلَنة.**
    ///
    /// وهذا رفضٌ لا تحذير: هاش المعاملة قد يوجد على شبكتين بمعنيين
    /// مختلفين، فالإحضار من الشبكة الخطأ يُنتج تقريرًا **صحيح الشكل عن
    /// معاملة أخرى**. والرقمان يُذكران معًا لأن أحدهما وحده لا يفيد.
    #[error("{host} يخدم الشبكة {actual} والمُعلَن {declared}")]
    ChainMismatch {
        host: String,
        declared: u64,
        actual: u64,
    },

    /// **وُصِل إليه، وفهم الطلب، ومنع** — بمفتاحٍ أو خطةٍ لا تسمح.
    ///
    /// ويُفصَل عن [`ProviderError::TracingUnsupported`]: ذاك يعني «لا يخدم
    /// الطريقة»، وهذا يعني «يخدمها ولستَ مخوَّلًا». والفرق هو الفرق بين
    /// «غيّر المزوّد» و«غيّر الخطة» — وهو ما يحتاجه مستهلكٌ يدفع.
    #[error("{host} لا يسمح لهذا المفتاح باستدعاء {method} (رمز {code})")]
    AccessDenied {
        host: String,
        method: &'static str,
        code: i64,
        detail: String,
    },

    /// **يخدم الطريقة، ويرفض هذا الـtracer.**
    ///
    /// ولا تُصلحه ترقيةُ خطة: المزوّد لا يشغّل الـstruct logger لأحد. وهو
    /// **مقيس**: من ثلاث عشرة نقطة نهاية مجانية على ست شبكات، لم تخدم واحدة
    /// الـstruct logs التي يستهلكها هذا المحرّك.
    #[error("{host} يخدم {method} ولا يقبل هذا الـtracer")]
    TracerUnsupported {
        host: String,
        method: &'static str,
        detail: String,
    },

    /// **لم تُقَس شبكة العقدة** — لا أنها خالفت.
    ///
    /// `INV-2`: «لا نعرف» ≠ «لا يوجد». عقدةٌ لا تجيب عن `eth_chainId`
    /// إجابةً مفهومة تبقى **مجهولة الشبكة**، ولا يُفترض تطابقها صمتًا.
    #[error("تعذّر قياس شبكة {host}: {detail}")]
    ChainUnverifiable { host: String, detail: String },
}

/// عقدُ إحضار الدليل.
///
/// # ما لا يفعله المنفِّذ
///
/// لا يبني IR، ولا يفسّر الحمولة، ولا يحكم على السلوك. يُحضر ويسجّل المنشأ.
///
/// وحدُّ الحجم من مسؤوليته: يفحصه **قبل** التسليم، ويرفع
/// [`ProviderError::TooLarge`] بدل تسليم ما لا يُوثَق به.
pub trait TraceProvider {
    /// الشبكة التي يخدمها هذا المزوّد.
    ///
    /// ويُفحص الطلب ضدّها: طلبٌ لشبكةٍ غير التي يخدمها **يُرفض**، ولا
    /// يُنفَّذ على غيرها.
    fn chain(&self) -> ChainId;

    /// يُحضر أثر المعاملة وكائنها معًا.
    ///
    /// معًا لأن بانِي الـIR يحتاج الاثنين، وفصلُهما يُدخل حالةً وسيطة
    /// يملك فيها المستهلك نصفَ دليل.
    fn fetch(&self, tx: B256) -> Result<RawTrace, ProviderError>;

    /// الحدّ الذي يطبّقه هذا المنفِّذ.
    fn max_payload_bytes(&self) -> usize {
        DEFAULT_MAX_PAYLOAD_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Base مرتبطة باسمٍ ورقمٍ ثابتين** (`EIP-155: 8453`).
    ///
    /// وهو اختبار افتراضي بلا شبكة: هويّة Base ثابتة في النظام، والقياس
    /// الحيّ `eth_chainId = 0x2105` أُجري في `probe_base.rs` — لا افتراضًا.
    #[test]
    fn base_is_a_known_network() {
        assert_eq!(ChainId::BASE_MAINNET.0, 8453);
        assert_eq!(ChainId::BASE_MAINNET.name(), Some("base"));
        assert_eq!(ChainId::from_name("base"), Some(ChainId::BASE_MAINNET));
    }

    /// ولا يُرجع الاسمُ المجهول افتراضًا: `base` صريحةٌ لا تُخمَّن.
    #[test]
    fn unknown_names_stay_unknown() {
        assert_eq!(ChainId::from_name("base-mainnet"), None);
        assert_eq!(ChainId::from_name("optimism"), None);
        assert_eq!(ChainId(8453).name(), Some("base"));
    }
}
