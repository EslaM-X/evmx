//! قراءة JSON صارمة + كتابة canonical — تنفيذ `docs/05 §3`.
//!
//! لماذا نوع خاص بدل `serde_json::Value`؟ سببان:
//!
//! 1. `serde_json::Value` يقبل المفاتيح المكررة ويطبّق "آخر واحد يكسب" بصمت.
//!    القاعدة C-4 ترفضها. الصمت هنا يعني مستندًا مختلفًا عمّا ظنّه الكاتب.
//! 2. الكتابة الـcanonical ليست تنسيقًا بل مواصفة. `to_string` لا يضمن
//!    ترتيب المفاتيح ولا شكل الهروب، و`docs/05 §4` يمنع استخدامه للصيغة النهائية.
//!
//! الـtokenizer نفسه من `serde_json` — مُجرَّب ولا داعي لإعادة كتابته.
//! نضيف فوقه القواعد فقط.

use crate::error::CanonError;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeSet;
use std::fmt;

/// قيمة JSON محفوظة بترتيب الإدخال. الترتيب الـcanonical يُطبَّق عند الكتابة لا عند القراءة،
/// حتى تبقى القراءة قادرة على وصف المصدر كما وصل.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// `null` مسموح في **المصادر الخام** ومرفوض في مستندات EVMX.
    /// التمييز مقصود: إيصال المعاملة يحتوي `contractAddress: null` فعليًا،
    /// ورفضه هنا كان سيجعل الـparser يرفض إيصالًا صحيحًا (fixture 0001، تأكيد A11).
    Null,
    Bool(bool),
    /// النص الخام للعدد كما ورد — لا تحويل إلى `f64` ولا إعادة تنسيق.
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    /// قراءة صارمة: ترفض المفاتيح المكررة والأعداد العشرية والتعشيش المفرط.
    pub fn parse_strict(text: &str) -> Result<JsonValue, CanonError> {
        Self::parse_strict_with_nesting(text, MAX_NESTING)
    }

    /// نفس `parse_strict` بحدّ تعشيش صريح — للاختبارات وحالات خاصة.
    pub fn parse_strict_with_nesting(text: &str, limit: usize) -> Result<JsonValue, CanonError> {
        // الفحص **قبل** أي عمل تعاودي: مدخل بتعشيش خيالي يُرفض بمرور خطي
        // واحد ولا يصل إلى مسار يستطيع إسقاط المكدس (`docs/07 T-08`).
        let depth = max_nesting(text);
        if depth > limit {
            return Err(CanonError::NestingTooDeep { depth, limit });
        }
        let mut de = serde_json::Deserializer::from_str(text);
        // حدّ التعاود الافتراضي في `serde_json` هو 128 مستوى، أي ~63 إطارًا
        // فقط بعد حساب مستويي الكائن والمصفوفة لكل إطار. عمق النداءات في
        // EVM يصل إلى 1024، فكان الـparser يرفض traces مشروعة برسالة
        // «JSON غير صالح» — عطل صحّة لا حدّ أمان. الحدّ الآن حدّنا، ومفحوص
        // قبل التعاود لا أثناءه.
        de.disable_recursion_limit();
        let value = JsonValue::deserialize(&mut de).map_err(|e| classify(&e))?;
        de.end().map_err(|e| CanonError::Malformed(e.to_string()))?;
        Ok(value)
    }

    /// الصيغة الـcanonical حسب `docs/05 §3`: مفاتيح مرتّبة ببايتات UTF-8، بلا مسافات،
    /// وهروب أدنى.
    pub fn to_canonical(&self) -> String {
        let mut out = String::new();
        write_canonical(self, &mut out);
        out
    }
}

/// أقصى تعشيش مسموح في مستند JSON.
///
/// عمق النداءات في EVM يبلغ 1024، وكل إطار في `callTracer` يضيف مستويين
/// (كائن الإطار ثم مصفوفة `calls`)، أي ~2049 مستوى لأعمق trace ممكن.
/// الحد هنا يتجاوز ذلك بهامش، ويبقى أصغر بكثير من أن يهدد المكدس.
pub const MAX_NESTING: usize = 2400;

/// أقصى تعشيش في النص، بمرور خطي واحد بلا تعاود.
///
/// واعٍ بالسلاسل: قوس داخل نص ليس تعشيشًا. لا يتحقق من صحة الـJSON — تلك
/// وظيفة الـparser؛ هذا حارس يسبقه.
#[must_use]
pub fn max_nesting(text: &str) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for b in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    max = depth;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// أخطاء `serde_json` نصية؛ نعيد تصنيفها لأخطاء domain حتى لا يضيع سبب الرفض.
fn classify(e: &serde_json::Error) -> CanonError {
    let msg = e.to_string();
    if let Some(rest) = msg.strip_prefix("__evmx_dup__") {
        let key = rest.split(" at line").next().unwrap_or(rest).to_string();
        return CanonError::DuplicateKey { key };
    }
    if let Some(rest) = msg.strip_prefix("__evmx_float__") {
        let token = rest.split(" at line").next().unwrap_or(rest).to_string();
        return CanonError::FloatNumber { token };
    }
    CanonError::Malformed(msg)
}

fn write_canonical(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(raw) => out.push_str(raw),
        JsonValue::String(s) => write_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            // C-3: الترتيب ببايتات UTF-8. مقارنة `str` في Rust بايتية أصلًا.
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_canonical(val, out);
            }
            out.push('}');
        }
    }
}

/// C-8: يُهرَّب `"` و`\` وأكواد التحكم C0 فقط. غير ASCII يُكتب خامًا.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl<'de> Deserialize<'de> for JsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = JsonValue;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("قيمة JSON صالحة")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(JsonValue::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(JsonValue::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(JsonValue::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(JsonValue::Number(v.to_string()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(JsonValue::Number(v.to_string()))
    }

    /// C-6: العشري مرفوض. الوصول إلى هنا يعني أن المصدر خالف القاعدة.
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Err(E::custom(format!("__evmx_float__{v}")))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(JsonValue::String(v.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(JsonValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("__evmx_dup__{key}")));
            }
            let value = map.next_value()?;
            entries.push((key, value));
        }
        Ok(JsonValue::Object(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_object_keys_by_bytes() {
        let v = JsonValue::parse_strict(r#"{"b":1,"a":2}"#).unwrap();
        assert_eq!(v.to_canonical(), r#"{"a":2,"b":1}"#);
    }

    #[test]
    fn rejects_duplicate_keys() {
        let err = JsonValue::parse_strict(r#"{"a":1,"a":2}"#).unwrap_err();
        assert_eq!(err, CanonError::DuplicateKey { key: "a".into() });
    }

    #[test]
    fn rejects_float_numbers() {
        let err = JsonValue::parse_strict(r#"{"x":1.5}"#).unwrap_err();
        assert!(matches!(err, CanonError::FloatNumber { .. }));
    }

    #[test]
    fn preserves_null_in_raw_sources() {
        // إيصال المعاملة يحتوي contractAddress: null فعليًا — fixture 0001 تأكيد A11
        let v = JsonValue::parse_strict(r#"{"contractAddress":null}"#).unwrap();
        assert_eq!(v.to_canonical(), r#"{"contractAddress":null}"#);
    }

    #[test]
    fn preserves_integer_text_without_reformatting() {
        let v = JsonValue::parse_strict(r#"{"n":18446744073709551615}"#).unwrap();
        assert_eq!(v.to_canonical(), r#"{"n":18446744073709551615}"#);
    }

    #[test]
    fn escapes_only_what_c8_requires() {
        let v = JsonValue::parse_strict("{\"k\":\"a\\u0007b\\\"c\"}").unwrap();
        assert_eq!(v.to_canonical(), "{\"k\":\"a\\u0007b\\\"c\"}");
    }

    #[test]
    fn writes_non_ascii_raw() {
        let v = JsonValue::parse_strict(r#"{"k":"م"}"#).unwrap();
        assert_eq!(v.to_canonical(), "{\"k\":\"م\"}");
    }

    #[test]
    fn rejects_trailing_data() {
        assert!(JsonValue::parse_strict(r#"{"a":1} {"b":2}"#).is_err());
    }

    #[test]
    fn canonical_form_is_idempotent() {
        let src = r#"{ "z" : [ 1 , { "b":true, "a":null } ] , "y" : "x" }"#;
        let once = JsonValue::parse_strict(src).unwrap().to_canonical();
        let twice = JsonValue::parse_strict(&once).unwrap().to_canonical();
        assert_eq!(once, twice);
    }
}
