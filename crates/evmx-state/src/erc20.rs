//! قراءة أحداث الإيصال كتحويلات ERC-20 — **موسومة `UNTRUSTED_INTERPRETATION`**.
//!
//! ## لماذا الوسم مفروض بالنوع لا بتعليق
//!
//! ما هنا ليس حالة ولا تغيّر حالة: هو **قراءتنا** لأحداث أصدرها عقد لا نثق
//! به. أي عقد يستطيع إصدار حدث بالشكل نفسه بلا نقل أي شيء، والحدث لا يثبت
//! تحويلًا — يثبت أن سطرًا في عقد نفّذ `LOG3`.
//!
//! الخطر أن يتسرّب هذا لاحقًا إلى مسار يعامله كحقيقة. لذلك المخرَج مغلَّف في
//! [`UntrustedInterpretation`]، ولا يوجد `into_inner` ولا `Deref` ولا `AsRef`:
//! كل وصول يمر بدالة اسمها [`UntrustedInterpretation::interpretation`]. لا
//! يمكن استعماله دون كتابة الكلمة.
//!
//! ## الشكل المقيس
//!
//! تسعة أحداث `Transfer` عبر `0002` و`0003`، **كلها** ثلاثة topics وحمولة
//! 32 بايت. لا شيء غير ذلك في أدلتنا.
//!
//! `topic0` نفسه لا يكفي للتمييز: ERC-721 يستعمل التوقيع ذاته مع `tokenId`
//! كـtopic رابع. حدث بأربعة topics ليس تحويل ERC-20 وقيمته ليست مبلغًا،
//! فيُصنَّف صراحةً [`LogReading::TransferTopicUnmeasuredShape`] ولا يُفكّ.

use crate::facts::{LogFacts, ReceiptFacts};
use evmx_core::{Address, B256, U256};

/// `keccak256("Transfer(address,address,uint256)")`.
///
/// ثابت مُضمَّن، ومُتحقَّق منه في الاختبارات بحساب keccak من التوقيع النصي
/// (`tests/crosscheck.rs`). ثابت hex بلا تحقق هو بالضبط ما يجعل خطأً مطبعيًا
/// يمر صامتًا إلى تفسير خاطئ.
pub const TRANSFER_TOPIC0: B256 = B256::new([
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
]);

/// غلاف يمنع استعمال تفسير كأنه دليل.
///
/// لا `into_inner` ولا `Deref` ولا `AsRef` **عمدًا**. الوصول الوحيد عبر
/// [`Self::interpretation`]، فيظهر اسم ما تقرأه في موضع الاستعمال لا في
/// تعليق بعيد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedInterpretation<T> {
    value: T,
}

impl<T> UntrustedInterpretation<T> {
    pub fn new(value: T) -> Self {
        UntrustedInterpretation { value }
    }

    /// الوسم كما يظهر في الـproof لاحقًا (`D-14` نفس منطق `UNTRUSTED_LABEL`).
    pub const fn tag(&self) -> &'static str {
        "UNTRUSTED_INTERPRETATION"
    }

    /// القراءة نفسها. الاسم هو الحاجز.
    pub fn interpretation(&self) -> &T {
        &self.value
    }
}

/// تحويل ERC-20 **مُرشَّح**. ليس تحويلًا مؤكَّدًا ولا تغيّر حالة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCandidate {
    /// العقد الذي أصدر الحدث. **ليس دليلًا** على أنه عقد ERC-20.
    pub emitter: Address,
    pub from: Address,
    pub to: Address,
    pub value: U256,
    /// موضع الحدث في الإيصال — للإحالة لا للترتيب الزمني.
    pub log_index: usize,
}

/// تصنيف حدث واحد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogReading {
    /// ثلاثة topics وحمولة 32 بايت — الشكل المقيس الوحيد.
    Erc20TransferCandidate(TransferCandidate),
    /// `topic0` مطابق لكن الشكل غير المقيس. **لا يُفكّ ولا يُخمَّن**:
    /// أربعة topics تعني ERC-721 على الأرجح، و«الأرجح» ليست قراءة.
    TransferTopicUnmeasuredShape { topics: usize, data_len: usize },
    /// `topic0` مختلف — لا يعنينا هنا.
    NotATransfer,
}

/// يصنّف كل أحداث الإيصال بالترتيب.
pub fn read_logs(receipt: &ReceiptFacts) -> UntrustedInterpretation<Vec<LogReading>> {
    UntrustedInterpretation::new(
        receipt
            .logs
            .iter()
            .enumerate()
            .map(|(index, log)| read_log(log, index))
            .collect(),
    )
}

fn read_log(log: &LogFacts, index: usize) -> LogReading {
    if log.topics.first() != Some(&TRANSFER_TOPIC0) {
        return LogReading::NotATransfer;
    }
    if log.topics.len() != 3 || log.data.len() != 32 {
        return LogReading::TransferTopicUnmeasuredShape {
            topics: log.topics.len(),
            data_len: log.data.len(),
        };
    }
    LogReading::Erc20TransferCandidate(TransferCandidate {
        emitter: log.address,
        // العنوان في الـtopic محاذًى يمينًا داخل 32 بايت.
        from: Address::from_slice(&log.topics[1][12..]),
        to: Address::from_slice(&log.topics[2][12..]),
        value: U256::from_be_slice(&log.data),
        log_index: index,
    })
}
