//! نموذج فرق الحالة — **diff صريح، لا snapshot متنكّر**.
//!
//! ## لماذا ليس `StateSnapshot`
//!
//! `prestateTracer` في `diffMode` يعطي شيئين مختلفين في جانبيه:
//!
//! - `pre` — الحالة السابقة **للحسابات التي تغيّرت**، لا لكل ما قُرئ ولا للسلسلة
//!   كلها. عقد نُفِّذت شفرته دون أن تتغيّر حالته **لا يظهر إطلاقًا** (`docs/11 §O-4`).
//! - `post` — **ما تغيّر فقط**. غياب حقل منه شهادة على أنه لم يتغيّر.
//!
//! أي أن الجانبين معًا لا يشكّلان صورة للحالة. نوع اسمه `StateSnapshot` كان
//! سيدّعي اكتمالًا لا يملكه، ومن يقرأ `post.balance == None` سيقرؤها «رصيد
//! صفر» بدل «لم يتغيّر». الفرق بين القراءتين هو الفرق بين تقرير صحيح وتقرير
//! يخترع أرصدة.
//!
//! لذلك: كل حقل هنا [`Delta`] يقول صراحةً **ما شهد به الدليل**، والغياب
//! التام يُمثَّل بـ`None` لا بقيمة افتراضية.
//!
//! ## الأشكال المقيسة التي بُني عليها هذا النموذج
//!
//! | الملاحظة | المصدر |
//! |---|---|
//! | `nonce` عدد JSON بينما `balance` سلسلة hex — في الكائن نفسه | `docs/10 §S-3` |
//! | كل حقل اختياري في الجانبين | `docs/10 §S-4` |
//! | حساب يظهر في `post` بلا نظير في `pre` (`0003`) | `docs/10 §S-5` |
//! | `post` يحمل `code`/`codeHash` عند تغيّر الشفرة فعلًا (`0004`) | `docs/10 §S-8` |

use crate::data32::{decode_hex_bytes, normalize_data32};
use crate::error::StateError;
use evmx_core::{Address, B256, Bytes, JsonValue, U256};
use std::collections::BTreeMap;

/// مجموعة الحقول المرصودة في حساب. أي مفتاح خارجها يوقف القراءة.
const ACCOUNT_FIELDS: &str = "balance, code, codeHash, nonce, storage";

/// ما **بلّغ عنه** الـtracer عن قيمة حقل واحد.
///
/// ## هذا النوع يصف تقريرًا، لا يصف العالم
///
/// كل حالة أدناه عبارة عن جملة عن **ما ورد في الدليل**، لا جملة عن الحالة
/// الفعلية على السلسلة. الفرق ليس لفظيًا:
///
/// - `pre` يذكر حقلًا و`post` لا يذكره ⇒ **لا تغيير مُبلَّغًا عنه**. أن نستنتج
///   من ذلك «القيمة لم تتغيّر» يتطلب افتراضًا إضافيًا اسمه [`تمام التقرير`]،
///   وهو افتراض عن الـtracer لم نتحقق منه بمصدر ثانٍ (v0.3-b محجوبة).
/// - `post` يذكر حقلًا و`pre` لا يذكره ⇒ الدليل **صامت** عن السابق، لا أنه صفر.
///
/// [`تمام التقرير`]: Delta::after_assuming_complete_post
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delta<T> {
    /// **مُبلَّغ عنه في الجانبين.** الاسم وصف لموضع القيمتين في الدليل، لا
    /// ادعاء بأنهما مختلفتان.
    ///
    /// `before == after` ممكن ولا يُطوى: يعني أن الـclient ذكر الحقل في `post`
    /// رغم تساوي القيمتين، وهو بذاته دليل يُحفظ. من يريد «تغيّر فعلي» يسأل
    /// [`Delta::has_effective_change`] لا يقرأ اسم الحالة.
    Changed { before: T, after: T },

    /// **مذكور في `pre` وغائب عن `post` ⇒ لا تغيير مُبلَّغًا عنه.**
    ///
    /// وليس: «القيمة مؤكَّد أنها لم تتغيّر». `post` دلتا يبلّغ ما رصده الـtracer
    /// من تغييرات؛ الغياب شهادة على **التقرير** لا على القيمة. تغيير حدث ولم
    /// يُبلَّغ عنه سيظهر هنا بالضبط، ولن يفرّقه شيء عن عدم التغيّر — وهذا هو
    /// حدّ ما يمكن قوله بمصدر واحد.
    Unchanged(T),

    /// **مذكور في `post` وحده.** الحالة السابقة غير مذكورة في الدليل.
    ///
    /// ليست «أُنشئ» ولا «نُشر عقد». `0004` تعطي المثال المباشر: الحساب
    /// `0x1e2b35d8…` **موجود في `pre`** (برصيد وnonce) وتظهر له `code` في
    /// `post` وحدها. أي أن ظهور شفرة في `post` لا يعني حسابًا جديدًا ولا عقدًا
    /// منشورًا — الشفرة هناك 23 بايت بالبادئة `0xef0100`، أي مفوِّض لا عقد
    /// (`docs/10 §S-8`). التفسير لا يدخل النموذج (`D-04`).
    AfterOnly(T),
}

impl<T> Delta<T> {
    /// القيمة السابقة **كما وردت في `pre`**.
    pub fn before(&self) -> Option<&T> {
        match self {
            Delta::Changed { before, .. } | Delta::Unchanged(before) => Some(before),
            Delta::AfterOnly(_) => None,
        }
    }

    /// القيمة اللاحقة **كما وردت في `post`** — `None` إن لم يبلّغ عنها.
    ///
    /// هذه هي الدالة التي تصف الدليل وحده. من يحتاج قيمة في كل الحالات
    /// يستدعي [`Delta::after_assuming_complete_post`] ويقبل افتراضها صراحةً.
    pub fn reported_after(&self) -> Option<&T> {
        match self {
            Delta::Changed { after, .. } | Delta::AfterOnly(after) => Some(after),
            Delta::Unchanged(_) => None,
        }
    }

    /// القيمة اللاحقة **بافتراض أن `post` يبلّغ عن كل تغيير حدث**.
    ///
    /// # الافتراض المحمول
    ///
    /// في حالة [`Delta::Unchanged`] تعيد هذه الدالة قيمة `pre`. ذلك صحيح
    /// **فقط إذا** كان تقرير الـtracer تامًّا. هذا افتراض عن أداة، لا حقيقة
    /// مقيسة: لا مصدر ثانٍ في أدلتنا يشهد على ما لم يبلّغ عنه المصدر الأول،
    /// وهو بالضبط ما تفتحه v0.3-b عند توفر مزوّد (`OQ-01`).
    ///
    /// الاسم طويل عمدًا: من يستدعيها يكون قد قرأ الافتراض.
    pub fn after_assuming_complete_post(&self) -> &T {
        match self {
            Delta::Changed { after, .. } | Delta::Unchanged(after) | Delta::AfterOnly(after) => {
                after
            }
        }
    }

    /// هل وردت القيمة في الجانبين معًا؟ سؤال عن **موضع الدليل** لا عن التغيّر.
    pub fn is_reported_in_both(&self) -> bool {
        matches!(self, Delta::Changed { .. })
    }

    /// هل يشهد الدليل بقيمتين **مختلفتين**؟
    ///
    /// `Unchanged` تعطي `false` لأن لا تغيير مُبلَّغًا عنه. و`AfterOnly` تعطي
    /// `false` كذلك: الدليل لا يعرف السابق، والادعاء بأن قيمة ظهرت في `post`
    /// «تغيّرت» يفترض أن غيابها من `pre` يعني صفرًا.
    pub fn has_effective_change(&self) -> bool
    where
        T: PartialEq,
    {
        matches!(self, Delta::Changed { before, after } if before != after)
    }
}

/// في أي جانبي الدليل ظهر الحساب.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// في `pre` و`post` معًا.
    Both,
    /// في `pre` وحده. **غير مرصود في أدلتنا الأربع** — صفر حالة. يبقى ممثَّلًا
    /// لأن النموذج لا يفترض تماثل الجانبين، لا لأننا رأيناه.
    PreOnly,
    /// في `post` وحده — مرصود في `0003` (`docs/10 §S-5`).
    PostOnly,
}

/// فرق حساب واحد. كل حقل `None` يعني **غيابًا تامًا من الجانبين**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDiff {
    pub address: Address,
    pub presence: Presence,
    pub balance: Option<Delta<U256>>,
    pub nonce: Option<Delta<u64>>,
    pub code: Option<Delta<Bytes>>,
    pub code_hash: Option<Delta<B256>>,
    /// مفاتيح وقيم مطبَّعة إلى 32 بايت (`crate::data32`).
    pub storage: BTreeMap<B256, Delta<B256>>,
}

/// مصدر الدليل — درجتان من سلّم `D-04`.
///
/// `ReplayDerived` — أعلى الدرجات — **غير موجودة**: مدخلها `revm` المؤجَّل
/// إلى v0.5 (`D-45`)، وقِيس أن 7 من 17 مصدر شفرة نُفِّذت غائبة عن الأدلة.
/// فالسلّم هنا **درجتان من ثلاث**، ولا يُوصَف بالاكتمال (`D-52`).
///
/// # لا `Ord` ولا `PartialOrd` — عمدًا
///
/// ترتيبٌ في النوع يدعو إلى `max()` على مصدرين **متعارضين**، وهو نقض
/// `INV-5` في سطر واحد. الترتيب موجود، لكنه `pub(crate)` ويُطبَّق **داخل
/// الاتفاق وحده** — راجع `Comparison::citation_source`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceSource {
    /// مشتق من tracer عبر مصدر خام مجمَّد.
    TraceDerived { tracer: &'static str },
    /// مقروء مباشرة من مزوّد عبر JSON-RPC.
    ///
    /// الكتلة **جزء من الهوية** لا حاشية عليها: `H-a` أثبت أن دليلًا بلا
    /// كتلة مسمّاة لا معنى له. والمزوّد يُسجَّل باسمه ومضيفه فقط.
    RpcDerived {
        method: crate::provenance::RpcMethod,
        block: crate::provenance::BlockRef,
        provider: crate::provenance::ProviderIdentity,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub source: EvidenceSource,
    /// وصف الاشتقاق كما يظهر لاحقًا في الـproof (`D-04`).
    pub derivation: &'static str,
}

/// فرق الحالة كاملًا لمعاملة واحدة.
///
/// **ليس حالة السلسلة ولا جزءًا منها، ولا حتى كل ما لمسته المعاملة.** هو ما
/// شهد به `prestateTracer diffMode` عن الحسابات التي **تغيّرت**. عقد نُفِّذت
/// شفرته دون أن تتغيّر حالته لا يظهر هنا إطلاقًا (`docs/11 §O-4`) — ولهذا
/// وحده لا يصلح هذا النوع أساسًا لبناء witness (`06 v0.5`، قيد `E-d`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDiff {
    pub accounts: BTreeMap<Address, AccountDiff>,
    pub provenance: Provenance,
}

impl StateDiff {
    pub fn account(&self, address: &Address) -> Option<&AccountDiff> {
        self.accounts.get(address)
    }

    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }
}

/// يقرأ حمولة `debug_traceTransaction` بـ`prestateTracer` و`diffMode: true`.
///
/// المدخل هو حمولة `result` وحدها بلا غلاف JSON-RPC (`docs/05 §3.4.1`) —
/// وهو ما تحفظه الـfixtures في `sources/S5.raw`.
pub fn parse_prestate_diff(raw: &str) -> Result<StateDiff, StateError> {
    let root = JsonValue::parse_strict(raw)?;
    let mut pre: Option<&[(String, JsonValue)]> = None;
    let mut post: Option<&[(String, JsonValue)]> = None;

    for (key, value) in object(&root, "root")? {
        match key.as_str() {
            "pre" => pre = Some(object(value, "pre")?),
            "post" => post = Some(object(value, "post")?),
            other => {
                return Err(StateError::UnknownField {
                    at: "root".to_owned(),
                    key: other.to_owned(),
                    known: "pre, post",
                });
            }
        }
    }

    let pre = index_by_address(pre.unwrap_or(&[]), "pre")?;
    let post = index_by_address(post.unwrap_or(&[]), "post")?;

    let mut accounts = BTreeMap::new();
    for address in pre.keys().chain(post.keys()).copied().collect::<Vec<_>>() {
        if accounts.contains_key(&address) {
            continue;
        }
        let diff = build_account(
            address,
            pre.get(&address).copied(),
            post.get(&address).copied(),
        )?;
        accounts.insert(address, diff);
    }

    Ok(StateDiff {
        accounts,
        provenance: Provenance {
            source: EvidenceSource::TraceDerived {
                tracer: "prestateTracer",
            },
            derivation: "prestateTracer diffMode — pre/post كما وردا، بلا استكمال",
        },
    })
}

// ---------------------------------------------------------------- داخلي

fn object<'a>(value: &'a JsonValue, at: &str) -> Result<&'a [(String, JsonValue)], StateError> {
    match value {
        JsonValue::Object(entries) => Ok(entries),
        _ => Err(StateError::NotAnObject { at: at.to_owned() }),
    }
}

fn index_by_address<'a>(
    entries: &'a [(String, JsonValue)],
    side: &str,
) -> Result<BTreeMap<Address, &'a JsonValue>, StateError> {
    let mut out: BTreeMap<Address, (&str, &JsonValue)> = BTreeMap::new();
    for (key, value) in entries {
        let address = key
            .parse::<Address>()
            .map_err(|_| StateError::InvalidAddress {
                value: key.to_owned(),
            })?;
        // مفتاحان مختلفان نصًا لعنوان واحد (صور حروف مختلفة) لا يُدمجان بصمت.
        // قارئ JSON لا يرى هذا التصادم: المفتاحان مختلفان فعلًا عنده.
        if let Some((first, _)) = out.insert(address, (key.as_str(), value)) {
            return Err(StateError::CanonicalKeyCollision {
                at: side.to_owned(),
                first: first.to_owned(),
                second: key.to_owned(),
                canonical: format!("{address:?}"),
            });
        }
    }
    Ok(out.into_iter().map(|(k, (_, v))| (k, v)).collect())
}

/// حقول حساب كما وردت، قبل أي تفسير.
#[derive(Default)]
struct RawAccount<'a> {
    balance: Option<&'a JsonValue>,
    nonce: Option<&'a JsonValue>,
    code: Option<&'a JsonValue>,
    code_hash: Option<&'a JsonValue>,
    storage: Option<&'a JsonValue>,
}

impl<'a> RawAccount<'a> {
    fn read(value: &'a JsonValue, at: &str) -> Result<Self, StateError> {
        let mut out = RawAccount::default();
        for (key, field) in object(value, at)? {
            match key.as_str() {
                "balance" => out.balance = Some(field),
                "nonce" => out.nonce = Some(field),
                "code" => out.code = Some(field),
                "codeHash" => out.code_hash = Some(field),
                "storage" => out.storage = Some(field),
                other => {
                    return Err(StateError::UnknownField {
                        at: at.to_owned(),
                        key: other.to_owned(),
                        known: ACCOUNT_FIELDS,
                    });
                }
            }
        }
        Ok(out)
    }
}

fn build_account(
    address: Address,
    pre: Option<&JsonValue>,
    post: Option<&JsonValue>,
) -> Result<AccountDiff, StateError> {
    let presence = match (pre.is_some(), post.is_some()) {
        (true, true) => Presence::Both,
        (true, false) => Presence::PreOnly,
        (false, true) => Presence::PostOnly,
        (false, false) => unreachable!("العنوان جاء من أحد الجانبين"),
    };

    let at_pre = format!("pre.{address}");
    let at_post = format!("post.{address}");
    let pre = pre.map(|v| RawAccount::read(v, &at_pre)).transpose()?;
    let post = post.map(|v| RawAccount::read(v, &at_post)).transpose()?;

    let (pre, post) = (pre.as_ref(), post.as_ref());

    Ok(AccountDiff {
        address,
        presence,
        balance: delta(
            read_u256(pre.and_then(|a| a.balance), &at_pre)?,
            read_u256(post.and_then(|a| a.balance), &at_post)?,
        ),
        nonce: delta(
            read_u64(pre.and_then(|a| a.nonce), &at_pre)?,
            read_u64(post.and_then(|a| a.nonce), &at_post)?,
        ),
        code: delta(
            read_code(pre.and_then(|a| a.code), &at_pre)?,
            read_code(post.and_then(|a| a.code), &at_post)?,
        ),
        code_hash: delta(
            read_hash(pre.and_then(|a| a.code_hash), &at_pre)?,
            read_hash(post.and_then(|a| a.code_hash), &at_post)?,
        ),
        storage: build_storage(
            pre.and_then(|a| a.storage),
            post.and_then(|a| a.storage),
            &at_pre,
            &at_post,
        )?,
    })
}

fn delta<T>(before: Option<T>, after: Option<T>) -> Option<Delta<T>> {
    match (before, after) {
        (Some(before), Some(after)) => Some(Delta::Changed { before, after }),
        (Some(before), None) => Some(Delta::Unchanged(before)),
        (None, Some(after)) => Some(Delta::AfterOnly(after)),
        (None, None) => None,
    }
}

fn build_storage(
    pre: Option<&JsonValue>,
    post: Option<&JsonValue>,
    at_pre: &str,
    at_post: &str,
) -> Result<BTreeMap<B256, Delta<B256>>, StateError> {
    let read = |value: Option<&JsonValue>, at: &str| -> Result<BTreeMap<B256, B256>, StateError> {
        let Some(value) = value else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (slot, item) in object(value, at)? {
            let key = normalize_data32(slot, at, "storage.key")?;
            let text = item
                .as_str()
                .ok_or_else(|| StateError::UnexpectedFieldForm {
                    at: at.to_owned(),
                    field: "storage.value",
                    found: kind_of(item),
                    expected: "سلسلة hex",
                })?;
            let value = normalize_data32(text, at, "storage.value")?;
            // slotان يختلفان نصًا (`0x4` مقابل الصورة المبطَّنة) ويتطابقان بعد
            // التطبيع لا يُدمجان بصمت — أيّهما يفوز سؤال لا جواب له في الدليل.
            if let Some((first, _)) = out.insert(key, (slot.as_str(), value)) {
                return Err(StateError::CanonicalKeyCollision {
                    at: format!("{at}.storage"),
                    first: first.to_owned(),
                    second: slot.to_owned(),
                    canonical: format!("{key:?}"),
                });
            }
        }
        Ok(out.into_iter().map(|(k, (_, v))| (k, v)).collect())
    };

    let pre = read(pre, at_pre)?;
    let mut post = read(post, at_post)?;
    let mut out = BTreeMap::new();
    for (slot, before) in pre {
        let entry = match post.remove(&slot) {
            Some(after) => Delta::Changed { before, after },
            None => Delta::Unchanged(before),
        };
        out.insert(slot, entry);
    }
    for (slot, after) in post {
        out.insert(slot, Delta::AfterOnly(after));
    }
    Ok(out)
}

fn read_u256(value: Option<&JsonValue>, at: &str) -> Result<Option<U256>, StateError> {
    let Some(value) = value else { return Ok(None) };
    let text = value
        .as_str()
        .ok_or_else(|| StateError::UnexpectedFieldForm {
            at: at.to_owned(),
            field: "balance",
            found: kind_of(value),
            expected: "سلسلة hex",
        })?;
    if !text.starts_with("0x") {
        return Err(StateError::InvalidHex {
            at: at.to_owned(),
            field: "balance".to_owned(),
            value: text.to_owned(),
        });
    }
    text.parse::<U256>()
        .map(Some)
        .map_err(|_| StateError::InvalidHex {
            at: at.to_owned(),
            field: "balance".to_owned(),
            value: text.to_owned(),
        })
}

/// `nonce` **عدد JSON** لا سلسلة hex (`docs/10 §S-3`).
///
/// صورة السلسلة تُرفض صراحةً بدل قبولها «احتياطًا»: client يعطي `"0x1"` هنا
/// اختلافٌ يستحق تحقيقًا (`RISK-03`)، وابتلاعه يخفي أن أشكال المصادر تتباين.
fn read_u64(value: Option<&JsonValue>, at: &str) -> Result<Option<u64>, StateError> {
    let Some(value) = value else { return Ok(None) };
    let JsonValue::Number(text) = value else {
        return Err(StateError::UnexpectedFieldForm {
            at: at.to_owned(),
            field: "nonce",
            found: kind_of(value),
            expected: "عدد JSON عشري",
        });
    };
    text.parse::<u64>()
        .map(Some)
        .map_err(|_| StateError::NumberOutOfRange {
            at: at.to_owned(),
            field: "nonce",
            value: text.to_owned(),
        })
}

fn read_code(value: Option<&JsonValue>, at: &str) -> Result<Option<Bytes>, StateError> {
    let Some(value) = value else { return Ok(None) };
    let text = value
        .as_str()
        .ok_or_else(|| StateError::UnexpectedFieldForm {
            at: at.to_owned(),
            field: "code",
            found: kind_of(value),
            expected: "سلسلة hex",
        })?;
    decode_hex_bytes(text, at, "code").map(|bytes| Some(Bytes::from(bytes)))
}

fn read_hash(value: Option<&JsonValue>, at: &str) -> Result<Option<B256>, StateError> {
    let Some(value) = value else { return Ok(None) };
    let text = value
        .as_str()
        .ok_or_else(|| StateError::UnexpectedFieldForm {
            at: at.to_owned(),
            field: "codeHash",
            found: kind_of(value),
            expected: "سلسلة hex",
        })?;
    normalize_data32(text, at, "codeHash").map(Some)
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
