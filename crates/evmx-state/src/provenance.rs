//! أصل الدليل المقروء من مزوّد — `RpcDerived`. `v0.3-b` · `D-04`.
//!
//! ## مشتقّ من ردود حقيقية، لا من مواصفة
//!
//! `docs/10 §6` منع بناء هذه الأنواع «حتى يتوفر أول مزوّد حقيقي، فتُشتق
//! الواجهة من **البيانات الفعلية**». وقد توفّر: `14 §7` و`§8` قاسا مئات الردود
//! على `eth_getStorageAt` و`debug_traceTransaction`. فما هنا **وصفٌ لما رأيناه**
//! لا تصوّرٌ لما قد يأتي.
//!
//! ## هذه الـcrate لا تتصل بشبكة
//!
//! `docs/03 §الحدود`: `evmx-state` ممنوعة من الشبكة، وتستقبل `RawSource`
//! جاهزة. وما هنا **وصف أصل الدليل** لا جالبه: لا عميل HTTP، ولا عنوان كامل،
//! ولا مهلة، ولا إعادة محاولة. الجلب شأن `evmx-rpc` حين تُبنى.
//!
//! ## والمفتاح لا يمرّ من هنا — بالنوع لا بالانضباط
//!
//! قاعدة المشروع: التقارير تحفظ **اسم المزوّد والمضيف فقط**، والمفتاح
//! `NEVER PERSIST`. وقد انكشف مفتاحان في هذا المشروع بالفعل.
//!
//! ولذلك [`ProviderIdentity`] **لا تُبنى من عنوان**: بانيها يرفض أي نصّ فيه
//! مخطَّط أو مسار أو `@` — وهي بالضبط المواضع التي يسكنها المفتاح في عناوين
//! المزوّدين (`.../v2/<KEY>` و`.../<KEY>`). فتسريبه يصير **خطأ ترجمة منطقي**
//! لا سهوًا في المراجعة.

use std::fmt;

/// طريقة JSON-RPC — **محصورة بما نُودي به فعلًا وقِيس**.
///
/// لا `latest`-style helpers ولا طرق «قد نحتاجها»: كل حالة هنا لها ردّ حقيقي
/// مقيس في `14`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcMethod {
    /// قيمة slot عند كتلة — أساس معيار `v0.3-1`.
    GetStorageAt,
    GetBalance,
    GetTransactionCount,
}

impl RpcMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GetStorageAt => "eth_getStorageAt",
            Self::GetBalance => "eth_getBalance",
            Self::GetTransactionCount => "eth_getTransactionCount",
        }
    }
}

impl fmt::Display for RpcMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// الكتلة المرجعية — **رقم صريح دائمًا**.
///
/// # لماذا لا وجود لـ`latest`
///
/// لا تمثيل لـ`latest` ولا `pending` ولا `safe` ولا `finalized` — **بالتصميم**.
/// دليلٌ مأخوذ عند «الأحدث» غير قابل لإعادة الإنتاج: يعطي اليوم قيمةً وغدًا
/// أخرى، فلا يصلح شهادةً على شيء. وغيابها من النوع يعني أن بناء دليل غير
/// قابل للتكرار **غير ممكن**، لا مرفوضًا في مراجعة.
///
/// وهذا امتداد مباشر لدرس `H-a`: «عند N» ليست لحظة ما لم تُسمَّ صراحةً.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlockRef(u64);

impl BlockRef {
    pub fn number(n: u64) -> Self {
        Self(n)
    }

    pub fn get(self) -> u64 {
        self.0
    }

    /// `N−1` — الكتلة التي يقارَن بها `prestate.pre` في معيار `v0.3-1`.
    ///
    /// `None` عند الكتلة صفر: لا سابق لها، ولا تُختلق.
    pub fn previous(self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }
}

impl fmt::Display for BlockRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// رفض بناء هوية مزوّد.
///
/// # لماذا لا يحمل النصّ المرفوض
///
/// كل أخطاء هذه الـcrate تذكر القيمة المخالفة — `InvalidHex { value }` مثلًا —
/// لأن ذلك يسرّع التشخيص. **وهذا الخطأ يخالفها عمدًا**: النصّ المرفوض هو
/// بالضبط ما يُشتبه أنه يحمل مفتاحًا، وطباعته في رسالة خطأ تعني كتابته في
/// السجلات — وهو ما بُني الحارس لمنعه.
///
/// أي أن تشخيصًا أضعف هنا **مقصود**، وثمنه معلوم.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProviderIdentityError {
    #[error("اسم المزوّد فارغ")]
    EmptyName,
    #[error("المضيف فارغ")]
    EmptyHost,
    /// النصّ يشبه عنوانًا لا مضيفًا. **لا يُطبع** — قد يحمل مفتاحًا.
    #[error("المضيف يحوي {0} — يبدو عنوانًا لا مضيفًا. المسموح: المضيف وحده")]
    NotABareHost(&'static str),
}

/// هوية المزوّد المسجَّلة في الدليل — **الاسم والمضيف فقط**.
///
/// الحقول خاصة والبناء عبر [`ProviderIdentity::new`] وحده، فلا تُبنى هوية
/// تحمل عنوانًا كاملًا بأي مسار.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderIdentity {
    name: String,
    endpoint_host: String,
}

impl ProviderIdentity {
    /// يبني هوية من اسم ومضيف **مجرَّد**.
    ///
    /// يُرفض كل ما يشبه عنوانًا: المخطَّط (`://`)، والمسار (`/`)، والاستعلام
    /// (`?`)، والشظية (`#`)، ومعلومات المستخدم (`@`). وهذه المواضع بعينها هي
    /// التي يسكنها مفتاح المزوّد في عناوين الطبقات المجانية.
    pub fn new(
        name: impl Into<String>,
        endpoint_host: impl Into<String>,
    ) -> Result<Self, ProviderIdentityError> {
        let name = name.into();
        let host = endpoint_host.into();

        if name.trim().is_empty() {
            return Err(ProviderIdentityError::EmptyName);
        }
        if host.trim().is_empty() {
            return Err(ProviderIdentityError::EmptyHost);
        }

        // الترتيب من الأخصّ إلى الأعمّ، فتكون الرسالة أدلّ بلا كشف النصّ.
        for (needle, label) in [
            ("://", "مخطَّطًا"),
            ("@", "معلومات مستخدم"),
            ("?", "استعلامًا"),
            ("#", "شظية"),
            ("/", "مسارًا"),
            (" ", "فراغًا"),
        ] {
            if host.contains(needle) {
                return Err(ProviderIdentityError::NotABareHost(label));
            }
        }

        Ok(Self {
            name,
            endpoint_host: host,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn endpoint_host(&self) -> &str {
        &self.endpoint_host
    }
}
