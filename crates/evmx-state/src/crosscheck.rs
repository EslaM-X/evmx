//! تقاطعات offline بين مصادر الـfixture الواحدة.
//!
//! ## ما تثبته هذه الفحوص — وما لا تثبته
//!
//! المصادر الثلاثة (`S1` معاملة · `S2` إيصال · `S5` prestate) تأتي من
//! **الـclient نفسه في اللحظة نفسها**. اتفاقها ينفي تناقضًا داخليًا، ولا ينفي
//! خطأً مشتركًا بينها. أي أن ما نقيسه هنا **اتساق مصادر offline**، لا صحة
//! حالة مستقلة على mainnet.
//!
//! التحقق المستقل يحتاج مصدرًا ثانيًا — `eth_getBalance` من مزوّد — وهو
//! بالضبط ما يجعل `v0.3-b` مرحلة منفصلة محجوبة على `OQ-01` لا تفصيلًا يُدمج
//! هنا (`docs/10 §6`).
//!
//! ## `UNEXPLAINED_DELTA` مخرَج لا خطأ
//!
//! عدم إغلاق المعادلة **ليس عطلًا في القارئ**، وليس إشارة إلى تجاهله. هو
//! نتيجة تُسمّى وتُنشر بفارقها المضبوط. لذلك [`BalanceOutcome`] حالة في نوع
//! العائد، ولا يوجد لها نظير في [`StateError`] (`D-23`).

use crate::diff::{Delta, StateDiff};
use crate::error::StateError;
use crate::facts::{ReceiptFacts, TransactionFacts};
use evmx_core::{Address, U256};

// ═══════════════════════════════════════════════════════════ الـnonce

/// نتيجة تقاطع نونس **المُرسِل** — ولا أحد غيره.
///
/// `docs/10 §7.6`: «نونس واحد يزيد في كل معاملة» تعميم **مكذَّب بدليل**.
/// `0004` فيها حسابان بتغيّر nonce مُبلَّغ عنه، والثاني سلطة تفويض EIP-7702
/// لا المُرسِل. لذلك الفحص مربوط بـ`tx.from` بالبناء، والباقي **يُذكر ولا
/// يُحاكَم**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceCheck {
    pub sender: Address,
    /// من `S1` — سلسلة hex في المصدر.
    pub tx_nonce: u64,
    /// من `S5.pre` — عدد JSON في المصدر.
    pub prestate_pre: Option<u64>,
    pub prestate_post: Option<u64>,
    pub agreement: NonceAgreement,
    /// حسابات أخرى بتغيّر nonce مُبلَّغ عنه. **بيانات بلا حكم**: في `0004`
    /// يفسّرها `authorizationList` في المعاملة، وتفسير التفويض شأن v0.4.
    pub other_reported_changes: Vec<Address>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceAgreement {
    /// `tx.nonce == pre` و`post == pre + 1`.
    Agree { next: u64 },
    /// المعاملة والـprestate يختلفان على الحالة السابقة — تعارض مصدرين.
    PreMismatch { tx: u64, prestate: u64 },
    /// `post` موجود لكنه ليس `pre + 1`.
    PostUnexpected { pre: u64, post: u64 },
    /// المُرسِل غائب عن `pre` — لا يمكن التقاطع.
    SenderMissingFromPre,
    /// لا تغيير nonce مُبلَّغًا عنه للمُرسِل. لافت لأن كل معاملة تزيد نونسه،
    /// لكن الغياب شهادة عن **التقرير** لا عن السلسلة (`D-22`).
    NoReportedChange,
}

/// الإيصال ليس معاملًا هنا: لا شيء فيه يدخل تقاطع النونس. معامل غير مستعمَل
/// يوحي بعلاقة لا وجود لها.
pub fn check_nonce(diff: &StateDiff, tx: &TransactionFacts) -> NonceCheck {
    let account = diff.account(&tx.from);
    let nonce = account.and_then(|a| a.nonce.as_ref());
    let pre = nonce.and_then(Delta::before).copied();
    let post = nonce.and_then(Delta::reported_after).copied();

    let agreement = match (pre, post) {
        (None, _) => NonceAgreement::SenderMissingFromPre,
        (Some(pre), _) if pre != tx.nonce => NonceAgreement::PreMismatch {
            tx: tx.nonce,
            prestate: pre,
        },
        (Some(_), None) => NonceAgreement::NoReportedChange,
        (Some(pre), Some(post)) if post == pre + 1 => NonceAgreement::Agree { next: post },
        (Some(pre), Some(post)) => NonceAgreement::PostUnexpected { pre, post },
    };

    let other_reported_changes = diff
        .accounts
        .values()
        .filter(|a| a.address != tx.from)
        .filter(|a| {
            a.nonce
                .as_ref()
                .is_some_and(super::diff::Delta::has_effective_change)
        })
        .map(|a| a.address)
        .collect();

    NonceCheck {
        sender: tx.from,
        tx_nonce: tx.nonce,
        prestate_pre: pre,
        prestate_post: post,
        agreement,
        other_reported_changes,
    }
}

// ══════════════════════════════════════════════════════════ الرصيد

/// نتيجة معادلة رصيد المُرسِل.
///
/// # هذه معادلة **تحت نموذج تدفق محدَّد**، وليست invariant
///
/// `pre − post == fee + value_transferred` تفترض أن المُرسِل **دافع صافٍ**:
/// يدفع غازه وقيمته ولا يستقبل شيئًا داخل معاملته. النموذج شائع، وليس قانونًا:
/// عقد يستطيع أن يرسل ETH إلى المُرسِل في المعاملة نفسها، فتنهار المعادلة بلا
/// خطأ في أي مصدر.
///
/// لذلك التسمية مقصودة: `BalanceCheck` **تقاطع** لا `BalanceInvariant`. من
/// يسمّيها invariant يحوّل نموذجًا افتراضيًا إلى قانون، ثم يقرأ أي انحراف عنه
/// عطلًا بدل أن يقرأه حالة لم يشملها النموذج.
///
/// خروج التدفق عن النموذج له مخرَجان مسمّيان — [`BalanceOutcome::UnexplainedDelta`]
/// و[`BalanceOutcome::UnexplainedIncrease`] — ولا شيء منهما خطأ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceCheck {
    pub sender: Address,
    pub pre: U256,
    pub post: U256,
    /// `gasUsed × effectiveGasPrice`.
    pub fee: U256,
    /// القيمة المنقولة فعلًا: **صفر عند فشل المعاملة**.
    pub value_transferred: U256,
    pub outcome: BalanceOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BalanceOutcome {
    /// `pre − post == fee + value_transferred` بالضبط.
    Closed,
    /// الرصيد نقص، لكن بغير المقدار المتوقَّع. **ليست خطأً**: فارق يُسمّى
    /// ويُنشر بمقداره واتجاهه.
    UnexplainedDelta {
        expected: U256,
        observed_decrease: U256,
        magnitude: U256,
        direction: DeltaDirection,
    },
    /// الرصيد **ارتفع**. معادلة الإنفاق لا تفسّر هذا إطلاقًا — يحدث حين يكون
    /// المُرسِل مستقبِلًا داخل معاملته.
    ///
    /// **فرع غير مرصود في أدلتنا الأربع**: في الأربع جميعًا نقص الرصيد. أي
    /// أن هذا المسار مُصنَّع بالكامل ولا يُوصَف بغير ذلك.
    UnexplainedIncrease {
        expected_decrease: U256,
        increase: U256,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaDirection {
    /// نقص من الرصيد أكثر مما تفسّره الرسوم والقيمة.
    ObservedExceedsExpected,
    /// نقص أقل مما هو متوقَّع — دخل غير مفسَّر.
    ExpectedExceedsObserved,
}

pub fn check_balance(
    diff: &StateDiff,
    tx: &TransactionFacts,
    receipt: &ReceiptFacts,
) -> Result<BalanceCheck, StateError> {
    let balance = diff
        .account(&tx.from)
        .and_then(|a| a.balance.as_ref())
        .ok_or_else(|| StateError::SenderBalanceMissing {
            sender: format!("{:?}", tx.from),
        })?;

    let pre = *balance
        .before()
        .ok_or_else(|| StateError::SenderBalanceMissing {
            sender: format!("{:?}", tx.from),
        })?;
    // غياب `post` = لا تغيير مُبلَّغًا عنه ⇒ الرصيد اللاحق هو السابق، تحت
    // افتراض تمام التقرير المُسمّى في `D-22`.
    let post = *balance.after_assuming_complete_post();

    let fee = receipt
        .gas_used
        .checked_mul(receipt.effective_gas_price)
        .ok_or(StateError::FeeOverflow)?;

    // **المعاملة الفاشلة تدفع غازها ولا تنقل قيمتها.**
    let value_transferred = if receipt.succeeded {
        tx.value
    } else {
        U256::ZERO
    };

    let expected = fee
        .checked_add(value_transferred)
        .ok_or(StateError::FeeOverflow)?;

    let outcome = if post > pre {
        BalanceOutcome::UnexplainedIncrease {
            expected_decrease: expected,
            increase: post - pre,
        }
    } else {
        let observed_decrease = pre - post;
        if observed_decrease == expected {
            BalanceOutcome::Closed
        } else {
            let (magnitude, direction) = if observed_decrease > expected {
                (
                    observed_decrease - expected,
                    DeltaDirection::ObservedExceedsExpected,
                )
            } else {
                (
                    expected - observed_decrease,
                    DeltaDirection::ExpectedExceedsObserved,
                )
            };
            BalanceOutcome::UnexplainedDelta {
                expected,
                observed_decrease,
                magnitude,
                direction,
            }
        }
    };

    Ok(BalanceCheck {
        sender: tx.from,
        pre,
        post,
        fee,
        value_transferred,
        outcome,
    })
}
