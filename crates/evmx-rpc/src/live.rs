//! مزوّدٌ حيّ عبر `JSON-RPC` — **يُحضر البايتات كما وصلت**.
//!
//! # لماذا لا `alloy`
//!
//! `docs/03 §2` يمنع على هذه الـcrate تفسير المحتوى. و`alloy` يفسّر: يحوّل
//! الردّ إلى أنواع مطبوعة. فلو أعدنا تسلسلها لخرجت **ببايتات غير التي
//! وصلت** — ترتيبُ مفاتيح، ومسافات، وتمثيلُ أرقام — فينهار `raw_sha256`
//! وتنهار إعادة الإنتاج التي بُنيت الطبقة كلها لأجلها.
//!
//! # فكيف تُقتطع الحمولة؟
//!
//! **يُحلَّل الردّ للتحقق، ويُقتطع بالمواضع.**
//!
//! * التحليل الكامل يمسك **الاقتطاع**: ردٌّ مبتور لا يُحلَّل.
//! * والاقتطاع بالمواضع يحفظ البايتات كما هي.
//!
//! والشقّ الأول ليس احتياطًا نظريًا: `867eb5a` وثّق أداةً اقتطعت بتوازن
//! الأقواس وحده، فأنتجت من ردٍّ مبتور **JSON صالحًا وناقصًا** مرّ كل فحص
//! شكلي. فالتحليل قبل الاقتطاع هو الدرس المستفاد منها.

use crate::chain::chain_verdict;
use crate::envelope::{RpcFailure, result_slice};
use crate::{
    ChainId, DEFAULT_MAX_PAYLOAD_BYTES, ProviderError, RawSource, RawTrace, TraceProvider,
};
use evmx_core::B256;
use std::time::Duration;

/// نقطة نهاية `JSON-RPC` **لم تُتحقَّق شبكتها بعد** — ولا تُحضر أثرًا.
///
/// # لماذا نوعان لا نوع
///
/// شبكةُ العقدة **تُقاس ولا تُعلَن**. ومزوّدٌ يقبل `ChainId` تصريحًا يجعل
/// توجيهَ رقمِ إيثيريوم إلى عقدة أخرى ينتج تقريرًا **صحيح الشكل عن معاملةٍ
/// أخرى** — وهو ما يحذّر منه `evmx-analysis::api` بنصّه. والحارس القائم هناك
/// يقارن **المطلوب بالمُعلَن**، ولا شيء كان يقارن **المُعلَن بالفعلي**.
///
/// فبدل فحصٍ وقت التشغيل يُنسى، الحالةُ غير المشروعة **غير قابلة للتمثيل**:
/// هذا النوع لا يُنفّذ [`TraceProvider`]، و[`LiveProvider`] لا يُبنى إلا من
/// [`LiveEndpoint::verify`]. فالإحضار من عقدةٍ مجهولة الشبكة لا يُكتب أصلًا.
///
/// # والرابط لا يُعرَض أبدًا
///
/// روابط المزوّدين تحمل المفاتيح في المسار أو الاستعلام. فالرابط محفوظٌ
/// خاصًّا، ولا يظهر في المنشأ ولا في رسائل الأخطاء — و[`std::fmt::Debug`]
/// **مكتوبٌ يدويًا** ليحجبه، فلا يتسرّب بطباعةٍ عابرة في سجلّ.
pub struct LiveEndpoint {
    endpoint: String,
    host: String,
    max_payload_bytes: usize,
    timeout: Duration,
}

impl std::fmt::Debug for LiveEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveEndpoint")
            .field("endpoint", &"<REDACTED>")
            .field("host", &self.host)
            .finish()
    }
}

/// عقدةٌ **قِيست شبكتها وطابقت المُعلَنة**.
///
/// ولا سبيل إلى بنائه غير [`LiveEndpoint::verify`] — فوجودُ قيمةٍ من هذا
/// النوع **هو** الدليل على أن `eth_chainId` سُئل وأجاب بالمطابقة.
pub struct LiveProvider {
    endpoint: LiveEndpoint,
    chain: ChainId,
}

impl std::fmt::Debug for LiveProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveProvider")
            .field("endpoint", &"<REDACTED>")
            .field("host", &self.endpoint.host)
            .field("chain", &self.chain)
            .finish()
    }
}

impl LiveProvider {
    /// المضيف — وهو **كل** ما يُنشر عن نقطة النهاية.
    pub fn host(&self) -> &str {
        &self.endpoint.host
    }
}

impl LiveEndpoint {
    /// المهلة الافتراضية. تتبّعُ 200 ميجابايت يستغرق دقائق على وصلة عادية.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

    /// ورابطٌ بلا مضيف يُرفض — **ولا تُخمَّن عقدة**.
    ///
    /// ولا شبكةَ هنا: هذه نقطةُ نهاية، وشبكتُها تُقاس في [`Self::verify`].
    pub fn new(endpoint: impl Into<String>) -> Result<Self, ProviderError> {
        let endpoint = endpoint.into();
        let host = host_of(&endpoint).ok_or_else(|| ProviderError::Malformed {
            // ولا يُعاد الرابط في الرسالة: قد يحمل مفتاحًا.
            host: "<REDACTED>".to_owned(),
            detail: "رابط بلا مضيف".to_owned(),
        })?;
        Ok(Self {
            endpoint,
            host,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            timeout: Self::DEFAULT_TIMEOUT,
        })
    }

    /// **يسأل العقدة عن شبكتها، ويقارنها بالمُعلَنة.**
    ///
    /// ```text
    /// eth_chainId ──► طابقت      ⟶ LiveProvider
    ///             ──► خالفت      ⟶ ChainMismatch
    ///             ──► لم تُقَس    ⟶ ChainUnverifiable
    /// ```
    ///
    /// والحالات ثلاث لا اثنتان (`INV-2`): عقدةٌ لا تجيب عن شبكتها **ليست
    /// مطابِقة ولا مخالِفة** — هي مجهولة، وتُرفض بسببٍ يسمّي ما جهلناه بدل
    /// أن يُفترض التطابق صمتًا.
    pub fn verify(self, declared: ChainId) -> Result<LiveProvider, ProviderError> {
        let raw = self.call("eth_chainId", "[]")?;
        let slice = self.extract("eth_chainId", &raw)?;
        let actual = chain_verdict(declared, &slice, &self.host)?;

        Ok(LiveProvider {
            endpoint: self,
            chain: actual,
        })
    }

    pub fn with_max_payload_bytes(mut self, limit: usize) -> Self {
        self.max_payload_bytes = limit;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// المضيف — وهو **كل** ما يُنشر عن نقطة النهاية.
    pub fn host(&self) -> &str {
        &self.host
    }

    fn call(&self, method: &'static str, params: &str) -> Result<String, ProviderError> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .build()
            .into();

        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);

        let mut response = agent
            .post(&self.endpoint)
            .header("content-type", "application/json")
            .send(&body)
            .map_err(|e| match e {
                // وُصِل إليه ورفض — يُفصَل عن انقطاع الشبكة.
                ureq::Error::StatusCode(status) => ProviderError::HttpStatus {
                    host: self.host.clone(),
                    status,
                },
                other => ProviderError::Unreachable {
                    host: self.host.clone(),
                    detail: other.to_string(),
                },
            })?;

        // الحدّ يُطبَّق على القراءة نفسها: تجاوزُه يوقفها بدل أن يملأ الذاكرة.
        //
        // ويُفرَّق بين التجاوز وخطأ القراءة: خطأُ شبكةٍ ليس تجاوزَ حدّ، وطيُّهما
        // معًا يجعل المستهلك يخمّن أيَّهما وقع.
        let text = response
            .body_mut()
            .with_config()
            .limit(self.max_payload_bytes as u64)
            .read_to_string()
            .map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(limit) => ProviderError::TooLarge {
                    bytes: None,
                    limit: limit as usize,
                },
                other => ProviderError::Unreachable {
                    host: self.host.clone(),
                    detail: other.to_string(),
                },
            })?;

        Ok(text)
    }

    fn extract(&self, method: &'static str, raw: &str) -> Result<String, ProviderError> {
        match result_slice(raw) {
            Ok(slice) => Ok(slice.to_owned()),
            Err(RpcFailure::NotJson(detail)) => Err(ProviderError::Malformed {
                host: self.host.clone(),
                detail: format!("ردٌّ غير مقروء (ورُبّما مبتور): {detail}"),
            }),
            Err(RpcFailure::NoResult) => Err(ProviderError::Malformed {
                host: self.host.clone(),
                detail: "ردٌّ بلا حقل result".to_owned(),
            }),
            Err(RpcFailure::RpcError { code, message }) => {
                // تصنيف الخطأ = f(code, message) — القاعدة التي أرستها
                // تقييمات المزوّدين، وتعيش الآن في `refusal.rs`.
                let detail = crate::sanitize(&message);
                Err(match crate::classify(code, &message) {
                    crate::Refusal::MethodUnavailable => ProviderError::TracingUnsupported {
                        host: self.host.clone(),
                        method,
                    },
                    crate::Refusal::AccessDenied => ProviderError::AccessDenied {
                        host: self.host.clone(),
                        method,
                        code,
                        detail,
                    },
                    crate::Refusal::TracerUnsupported => ProviderError::TracerUnsupported {
                        host: self.host.clone(),
                        method,
                        detail,
                    },
                    crate::Refusal::Unclassified => ProviderError::Malformed {
                        host: self.host.clone(),
                        detail: format!("خطأ JSON-RPC {code}: {detail}"),
                    },
                })
            }
        }
    }
}

/// المضيف من الرابط — **بلا تبعية تحليلِ روابط**.
///
/// الحاجة سطرٌ واحد: ما بين `//` وأول `/` أو `?`، وبلا اعتماد المستخدم.
fn host_of(url: &str) -> Option<String> {
    let after = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = after
        .split(['/', '?', '#'])
        .next()
        .filter(|s| !s.is_empty())?;
    // `user:pass@host` — والمستخدم قد يكون مفتاحًا، فيُسقَط.
    let host = authority.rsplit('@').next()?;
    (!host.is_empty()).then(|| host.to_owned())
}

impl TraceProvider for LiveProvider {
    fn chain(&self) -> ChainId {
        self.chain
    }

    fn fetch(&self, tx: B256) -> Result<RawTrace, ProviderError> {
        let hash = format!("{tx:?}");

        let tx_raw = self.endpoint.call("eth_getTransactionByHash", &format!("[\"{hash}\"]"))?;
        let transaction = self.endpoint.extract("eth_getTransactionByHash", &tx_raw)?;

        let trace_raw = self.endpoint.call(
            "debug_traceTransaction",
            &format!(
                "[\"{hash}\",{{\"enableMemory\":true,\"disableStack\":false,\"disableStorage\":false}}]"
            ),
        )?;
        let payload = self.endpoint.extract("debug_traceTransaction", &trace_raw)?;

        if payload.len() > self.endpoint.max_payload_bytes {
            return Err(ProviderError::TooLarge {
                bytes: Some(payload.len()),
                limit: self.endpoint.max_payload_bytes,
            });
        }

        Ok(RawTrace {
            tx,
            payload,
            transaction,
            provenance: RawSource {
                chain: self.chain,
                method: "debug_traceTransaction",
                endpoint_host: self.endpoint.host.clone(),
                recorded: false,
            },
        })
    }

    fn max_payload_bytes(&self) -> usize {
        self.endpoint.max_payload_bytes
    }
}
