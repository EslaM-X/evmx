//! إعادةُ تشغيل ردودٍ مسجَّلة **كما وصلت من الشبكة** — بأغلفتها.
//!
//! # الفرق عن [`RecordedProvider`]
//!
//! ذاك يقرأ **الحمولة** المخزَّنة بعد استخراجها. وهذا يقرأ **الردّ الكامل**
//! بغلاف `JSON-RPC`، ويمرّ به على [`result_slice`] نفسها التي يستعملها
//! المزوّد الحيّ.
//!
//! فاختبارُه ليس محاكاةً للمسار الحيّ؛ هو تشغيلٌ لشفرة الاستخراج نفسها على
//! ردودٍ حقيقية — بلا شبكة.
//!
//! ```text
//! ردٌّ مسجَّل ──► result_slice ──► بايتاتٌ متطابقة ──► هاشٌ متطابق
//!                                                        ──► حكمٌ متطابق
//! ```
//!
//! [`RecordedProvider`]: crate::RecordedProvider

use crate::envelope::{RpcFailure, result_slice};
use crate::{
    ChainId, DEFAULT_MAX_PAYLOAD_BYTES, ProviderError, RawSource, RawTrace, TraceProvider,
};
use evmx_core::B256;
use std::collections::BTreeMap;

struct Envelopes {
    transaction: String,
    trace: String,
}

/// مزوّدٌ يعيد تشغيل ردودٍ مسجَّلة بأغلفتها.
pub struct ReplayProvider {
    chain: ChainId,
    host: String,
    entries: BTreeMap<B256, Envelopes>,
    max_payload_bytes: usize,
}

impl ReplayProvider {
    /// و`host` يُصرَّح به: الردّ المسجَّل لا يحمل مضيفه، فلا يُفترض.
    pub fn new(chain: ChainId, host: impl Into<String>) -> Self {
        Self {
            chain,
            host: host.into(),
            entries: BTreeMap::new(),
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }

    /// يضيف ردَّي معاملةٍ واحدة **كما وصلا**، بغلافيهما.
    pub fn insert(
        &mut self,
        tx: B256,
        transaction_envelope: impl Into<String>,
        trace_envelope: impl Into<String>,
    ) -> &mut Self {
        self.entries.insert(
            tx,
            Envelopes {
                transaction: transaction_envelope.into(),
                trace: trace_envelope.into(),
            },
        );
        self
    }

    pub fn with_max_payload_bytes(mut self, limit: usize) -> Self {
        self.max_payload_bytes = limit;
        self
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn extract(&self, method: &'static str, envelope: &str) -> Result<String, ProviderError> {
        match result_slice(envelope) {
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

impl TraceProvider for ReplayProvider {
    fn chain(&self) -> ChainId {
        self.chain
    }

    fn fetch(&self, tx: B256) -> Result<RawTrace, ProviderError> {
        let Some(entry) = self.entries.get(&tx) else {
            return Err(ProviderError::TransactionNotFound { tx });
        };

        let transaction = self.extract("eth_getTransactionByHash", &entry.transaction)?;
        let payload = self.extract("debug_traceTransaction", &entry.trace)?;

        if payload.len() > self.max_payload_bytes {
            return Err(ProviderError::TooLarge {
                bytes: Some(payload.len()),
                limit: self.max_payload_bytes,
            });
        }

        Ok(RawTrace {
            tx,
            payload,
            transaction,
            provenance: RawSource {
                chain: self.chain,
                method: "debug_traceTransaction",
                endpoint_host: self.host.clone(),
                // أُعيد من تسجيل، لا من استعلامٍ حيّ.
                recorded: true,
            },
        })
    }

    fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
}
