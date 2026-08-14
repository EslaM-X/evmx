//! استخراج الحقول المستعمَلة من المعاملة والإيصال.
//!
//! ## لماذا الصرامة هنا تختلف عنها في `diff.rs`
//!
//! `diff.rs` **ينمذج** كائن الـprestate كاملًا، فأي مفتاح خارج المرصود يوقف
//! القراءة: مفتاح لم نره يعني أن نموذجنا ناقص.
//!
//! هذان النوعان **لا ينمذجان** شيئًا. المعاملة تحمل واحدًا وعشرين حقلًا
//! والإيصال أربعة عشر، ونحن نستعمل خمسة. تسميتهما `Transaction` و`Receipt`
//! كانت ستدّعي تمثيلًا لا نملكه، ورفضُ الحقول الأخرى كان سيكسر القراءة على
//! كل معاملة تحمل حقلًا جديدًا — `0004` وحدها تحمل `authorizationList` الذي
//! لا تحمله الثلاث الأخرى.
//!
//! لذلك: `Facts` لا `Transaction`، واستخراج الحقول المسمّاة لا نمذجة، وأي
//! حقل مطلوب غائب أو بشكل غير مرصود **يوقف القراءة** كما في `diff.rs`.

use crate::error::StateError;
use crate::quantity::{parse_quantity_u64, parse_quantity_u256};
use evmx_core::{Address, B256, Bytes, JsonValue, U256};

/// ما نستعمله من `eth_getTransactionByHash` (`S1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionFacts {
    pub from: Address,
    /// **سلسلة hex في المصدر**، بخلاف `prestate.nonce` العدد (`quantity.rs`).
    pub nonce: u64,
    pub value: U256,
}

/// ما نستعمله من `eth_getTransactionReceipt` (`S2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptFacts {
    /// `status == 0x1`. المعاملة الفاشلة تدفع غازها ولا تنقل قيمتها.
    pub succeeded: bool,
    pub gas_used: U256,
    pub effective_gas_price: U256,
    pub logs: Vec<LogFacts>,
}

/// حدث واحد من الإيصال. الإيصال أغنى من الشجرة هنا (`docs/10 §S-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFacts {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

impl TransactionFacts {
    pub fn parse(raw: &str) -> Result<Self, StateError> {
        let root = JsonValue::parse_strict(raw)?;
        Ok(TransactionFacts {
            from: address_field(&root, "from", "S1")?,
            nonce: parse_quantity_u64(string_field(&root, "nonce", "S1")?, "S1", "nonce")?,
            value: parse_quantity_u256(string_field(&root, "value", "S1")?, "S1", "value")?,
        })
    }
}

impl ReceiptFacts {
    pub fn parse(raw: &str) -> Result<Self, StateError> {
        let root = JsonValue::parse_strict(raw)?;
        let status = string_field(&root, "status", "S2")?;
        let succeeded = match status {
            "0x1" => true,
            "0x0" => false,
            other => {
                return Err(StateError::UnexpectedValue {
                    at: "S2".to_owned(),
                    field: "status",
                    value: other.to_owned(),
                    expected: "0x1 أو 0x0",
                });
            }
        };
        let logs = match root.get("logs") {
            Some(JsonValue::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(i, item)| LogFacts::read(item, i))
                .collect::<Result<Vec<_>, _>>()?,
            Some(other) => {
                return Err(StateError::UnexpectedFieldForm {
                    at: "S2".to_owned(),
                    field: "logs",
                    found: kind_of(other),
                    expected: "مصفوفة",
                });
            }
            None => Vec::new(),
        };
        Ok(ReceiptFacts {
            succeeded,
            gas_used: parse_quantity_u256(string_field(&root, "gasUsed", "S2")?, "S2", "gasUsed")?,
            effective_gas_price: parse_quantity_u256(
                string_field(&root, "effectiveGasPrice", "S2")?,
                "S2",
                "effectiveGasPrice",
            )?,
            logs,
        })
    }
}

impl LogFacts {
    fn read(value: &JsonValue, index: usize) -> Result<Self, StateError> {
        let at = format!("S2.logs[{index}]");
        let topics = match value.get("topics") {
            Some(JsonValue::Array(items)) => items
                .iter()
                .map(|t| {
                    let text = t.as_str().ok_or_else(|| StateError::UnexpectedFieldForm {
                        at: at.clone(),
                        field: "topics",
                        found: kind_of(t),
                        expected: "سلسلة hex",
                    })?;
                    crate::data32::normalize_data32(text, &at, "topics")
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => {
                return Err(StateError::UnexpectedFieldForm {
                    at,
                    field: "topics",
                    found: "غائب أو غير مصفوفة",
                    expected: "مصفوفة سلاسل",
                });
            }
        };
        let data = crate::data32::decode_hex_bytes(string_field(value, "data", &at)?, &at, "data")?;
        Ok(LogFacts {
            address: address_field(value, "address", &at)?,
            topics,
            data: Bytes::from(data),
        })
    }
}

// ---------------------------------------------------------------- داخلي

fn string_field<'a>(
    root: &'a JsonValue,
    key: &'static str,
    at: &str,
) -> Result<&'a str, StateError> {
    match root.get(key) {
        Some(JsonValue::String(text)) => Ok(text),
        Some(other) => Err(StateError::UnexpectedFieldForm {
            at: at.to_owned(),
            field: key,
            found: kind_of(other),
            expected: "سلسلة",
        }),
        None => Err(StateError::UnexpectedFieldForm {
            at: at.to_owned(),
            field: key,
            found: "غائب",
            expected: "سلسلة",
        }),
    }
}

fn address_field(root: &JsonValue, key: &'static str, at: &str) -> Result<Address, StateError> {
    let text = string_field(root, key, at)?;
    text.parse().map_err(|_| StateError::InvalidAddress {
        value: text.to_owned(),
    })
}

fn kind_of(value: &JsonValue) -> &'static str {
    match value {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "bool",
        JsonValue::Number(_) => "عدد",
        JsonValue::String(_) => "سلسلة",
        JsonValue::Array(_) => "مصفوفة",
        JsonValue::Object(_) => "كائن",
    }
}
