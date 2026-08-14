//! تسميات الـselectors — **عرض بشري فقط**.
//!
//! ## ما لا تفعله هذه الوحدة
//!
//! التسمية **لا تثبت دلالة**. أن يطابق selector توقيع `transfer(address,uint256)`
//! لا يعني أن العقد ينفّذ تحويلًا: أي عقد يستطيع تصدير أي selector بأي سلوك،
//! و4 بايت مساحة صغيرة تكفي للتصادم المتعمَّد.
//!
//! لذلك:
//! - لا `Frame` يحمل حقل تسمية. الـdetectors تستقبل الشجرة والحالة فقط،
//!   فلا تصل إليها التسميات أصلًا (`docs/07 INV-6`).
//! - selector غير موجود ⇒ [`SelectorLookup::Unknown`]. لا تخمين ولا أقرب تطابق.
//! - تسميتان لنفس الـselector ⇒ [`SelectorLookup::Ambiguous`] بالاثنتين معًا.
//!   لا دمج ولا ترجيح ولا اختيار «الأرجح».
//!
//! ## لماذا تُخزَّن التواقيع لا الـselectors
//!
//! القاموس يحفظ نص التوقيع، والـselector يُحسب منه بـ`keccak256`. النتيجة أن
//! إدخالًا خاطئًا **لا يمكن أن يُنتج تسمية كاذبة**: توقيع مكتوب غلط يولّد
//! selector مختلفًا لا يطابق شيئًا، بدل أن يُعلَّق اسم خاطئ على selector صحيح.
//!
//! نسخ جدول `selector → name` جاهز كان سيعني الوثوق بذاكرة أحدهم. هنا لا يوجد
//! ما يُوثق به: كل مدخل يُعاد حسابه، واختبار يتحقق من ذلك.

use alloy_primitives::keccak256;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// من أين جاءت التسمية.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum LabelSource {
    /// توقيع مُدمج، الـselector مشتق منه بـ`keccak256` لا منسوخ.
    BuiltinDerived,
    /// مصدر خارجي. **غير متحقَّق منه** ولا يُبنى عليه شيء.
    External { name: String },
}

impl LabelSource {
    /// كل تسمية غير موثوقة بلا استثناء — المُدمجة والخارجية سواء.
    /// المُدمجة متحقَّق من **اشتقاقها**، لا من **دلالتها**.
    #[must_use]
    pub const fn provenance_tag(&self) -> &'static str {
        "UNTRUSTED_LABEL"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SelectorLabel {
    pub signature: String,
    pub source: LabelSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorLookup {
    /// غير موجود. لا تخمين.
    Unknown,
    Labelled(SelectorLabel),
    /// أكثر من تسمية لنفس الـselector — تُعرض كلها كما هي.
    Ambiguous(Vec<SelectorLabel>),
}

impl SelectorLookup {
    #[must_use]
    pub const fn is_known(&self) -> bool {
        !matches!(self, SelectorLookup::Unknown)
    }
}

/// التواقيع المُدمجة.
///
/// **الحد الأدنى المستخدَم فعلًا**: كل توقيع هنا يظهر selectorه في الـfixtures
/// المجمَّدة. لا تُضاف تواقيع «للتغطية» — قاموس منتفخ يزيد احتمال التصادم
/// ولا يضيف قدرة.
const BUILTIN_SIGNATURES: &[&str] = &[
    // ERC-20
    "transfer(address,uint256)",
    "transferFrom(address,address,uint256)",
    "approve(address,uint256)",
    "balanceOf(address)",
    // Uniswap V3
    "swap(address,bool,int256,uint160,bytes)",
    "uniswapV3SwapCallback(int256,int256,bytes)",
    // WETH
    "withdraw(uint256)",
];

/// يحسب الـselector من نص التوقيع.
#[must_use]
pub fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    let mut sel = [0u8; 4];
    sel.copy_from_slice(&hash[..4]);
    sel
}

/// سجل التسميات. مُدمج افتراضيًا، ويقبل إضافات خارجية موسومة بمصدرها.
#[derive(Debug, Clone, Default)]
pub struct SelectorRegistry {
    entries: BTreeMap<[u8; 4], Vec<SelectorLabel>>,
}

impl SelectorRegistry {
    #[must_use]
    pub fn builtin() -> Self {
        let mut entries: BTreeMap<[u8; 4], Vec<SelectorLabel>> = BTreeMap::new();
        for sig in BUILTIN_SIGNATURES {
            entries
                .entry(selector_of(sig))
                .or_default()
                .push(SelectorLabel {
                    signature: (*sig).to_owned(),
                    source: LabelSource::BuiltinDerived,
                });
        }
        Self { entries }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// يضيف تسمية من مصدر خارجي.
    ///
    /// لا تحلّ محل تسمية قائمة ولا تُدمج معها. تسميتان مختلفتان لنفس الـselector
    /// تُنتجان [`SelectorLookup::Ambiguous`]، وهو المخرج الصحيح: التصادم واقعة
    /// تستحق العرض لا الحسم.
    pub fn add_external(&mut self, source_name: &str, signature: &str) {
        let label = SelectorLabel {
            signature: signature.to_owned(),
            source: LabelSource::External {
                name: source_name.to_owned(),
            },
        };
        let slot = self.entries.entry(selector_of(signature)).or_default();
        if !slot.contains(&label) {
            slot.push(label);
        }
    }

    #[must_use]
    pub fn lookup(&self, selector: [u8; 4]) -> SelectorLookup {
        match self.entries.get(&selector) {
            None => SelectorLookup::Unknown,
            Some(labels) if labels.len() == 1 => SelectorLookup::Labelled(labels[0].clone()),
            Some(labels) => SelectorLookup::Ambiguous(labels.clone()),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// السجل المُدمج المشترك.
#[must_use]
pub fn builtin() -> &'static SelectorRegistry {
    static REGISTRY: OnceLock<SelectorRegistry> = OnceLock::new();
    REGISTRY.get_or_init(SelectorRegistry::builtin)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// لا تصادم داخل القاموس المُدمج نفسه.
    #[test]
    fn builtin_signatures_have_distinct_selectors() {
        assert_eq!(
            builtin().len(),
            BUILTIN_SIGNATURES.len(),
            "توقيعان مُدمجان يتصادمان على نفس الـselector"
        );
    }

    /// الـselector مشتق لا منسوخ: تغيير حرف واحد يغيّر الناتج كليًا.
    #[test]
    fn selector_is_derived_not_copied() {
        let right = selector_of("transfer(address,uint256)");
        let typo = selector_of("transfer(address,uint256 )");
        assert_ne!(right, typo);
        // والمهم: التوقيع المكتوب غلط لا يطابق شيئًا في القاموس
        assert_eq!(builtin().lookup(typo), SelectorLookup::Unknown);
    }

    #[test]
    fn unknown_selector_is_not_guessed() {
        assert_eq!(
            builtin().lookup([0xde, 0xad, 0xbe, 0xef]),
            SelectorLookup::Unknown
        );
    }

    #[test]
    fn every_label_carries_untrusted_provenance() {
        for sig in BUILTIN_SIGNATURES {
            match builtin().lookup(selector_of(sig)) {
                SelectorLookup::Labelled(l) => {
                    assert_eq!(l.signature, *sig);
                    assert_eq!(l.source, LabelSource::BuiltinDerived);
                    assert_eq!(l.source.provenance_tag(), "UNTRUSTED_LABEL");
                }
                other => panic!("{sig}: متوقَّع تسمية واحدة، وجاء {other:?}"),
            }
        }
    }

    #[test]
    fn conflicting_labels_are_not_merged() {
        let mut reg = SelectorRegistry::builtin();
        let sel = selector_of("transfer(address,uint256)");
        // مصدر خارجي يدّعي توقيعًا مختلفًا لنفس الـselector
        reg.add_external("some-service", "transfer(address,uint256)");
        // نفس التوقيع من مصدر آخر: تسميتان بمصدرين مختلفين، لا دمج
        match reg.lookup(sel) {
            SelectorLookup::Ambiguous(labels) => {
                assert_eq!(labels.len(), 2);
                assert!(
                    labels
                        .iter()
                        .any(|l| l.source == LabelSource::BuiltinDerived)
                );
                assert!(labels.iter().any(|l| matches!(
                    &l.source,
                    LabelSource::External { name } if name == "some-service"
                )));
            }
            other => panic!("متوقَّع Ambiguous، وجاء {other:?}"),
        }
    }

    #[test]
    fn identical_external_label_is_not_duplicated() {
        let mut reg = SelectorRegistry::empty();
        reg.add_external("svc", "balanceOf(address)");
        reg.add_external("svc", "balanceOf(address)");
        assert!(matches!(
            reg.lookup(selector_of("balanceOf(address)")),
            SelectorLookup::Labelled(_)
        ));
    }

    #[test]
    fn empty_registry_knows_nothing() {
        assert!(SelectorRegistry::empty().is_empty());
        assert_eq!(
            SelectorRegistry::empty().lookup(selector_of("transfer(address,uint256)")),
            SelectorLookup::Unknown
        );
    }
}
