//! # evmx-state
//!
//! فرق الحالة من `prestateTracer` — `v0.3-a`.
//!
//! ## الحدود
//!
//! هذه الـcrate تقرأ **دليلًا مجمَّدًا** وتصفه. لا تتصل بشبكة، ولا تعرف ما هو
//! المزوّد، ولا تحمل نوعًا واحدًا لمصدر لم نره بعد.
//!
//! `v0.3-b` **مفتوحة بحدود** (`H-d` · `D-52`): التغطية دليلان من أربعة، والسلّم
//! **درجتان من ثلاث** — `ReplayDerived` خارج النطاق حتى v0.5 (`D-45`).
//!
//! والمبنيّ منها هنا حتى الآن: [`conflict`] وحدها — قاعدة التعارض (`INV-5`)
//! تُبنى **قبل** أي تقاطع يستعملها (`D-53`)، لأن تقاطع مصدرين بلا قاعدة يترك
//! اختيار أحدهما ضمنًا.
//!
//! و`RpcDerived` و`provider abstraction` **ما زالا غير موجودين**: القيد أن
//! تُشتق الواجهة من ردود حقيقية لا من تخمين، وذلك خطوةٌ تالية بترتيب مقصود.
//!
//! ## الاعتمادية
//!
//! `evmx-core` وحدها (`D-b`). لا `evmx-trace`: لا شيء من مدخلات `v0.3-a` يمر
//! عبر شجرة التنفيذ (`docs/10 §3`).
//!
//! ## التسمية
//!
//! [`StateDiff`] وليس `StateSnapshot`. السبب في `diff` — وهو سبب جوهري لا
//! تفضيل تسمية.

#![forbid(unsafe_code)]

pub mod conflict;
pub mod crosscheck;
pub mod data32;
pub mod diff;
pub mod erc20;
pub mod error;
pub mod facts;
pub mod provenance;
pub mod quantity;

pub use conflict::{
    AgreedValue, Comparison, EvidenceConflict, EvidenceTarget, StateEvidence, compare,
};
pub use crosscheck::{BalanceCheck, BalanceOutcome, NonceAgreement, NonceCheck};
pub use data32::normalize_data32;
pub use diff::{
    AccountDiff, Delta, EvidenceSource, Presence, Provenance, StateDiff, parse_prestate_diff,
};
pub use erc20::{TransferCandidate, UntrustedInterpretation};
pub use error::StateError;
pub use facts::{ReceiptFacts, TransactionFacts};
pub use provenance::{BlockRef, ProviderIdentity, ProviderIdentityError, RpcMethod};
