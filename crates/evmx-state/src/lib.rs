//! # evmx-state
//!
//! فرق الحالة من `prestateTracer` — `v0.3-a`.
//!
//! ## الحدود
//!
//! هذه الـcrate تقرأ **دليلًا مجمَّدًا** وتصفه. لا تتصل بشبكة، ولا تعرف ما هو
//! المزوّد، ولا تحمل نوعًا واحدًا لمصدر لم نره بعد.
//!
//! `v0.3-b` — تقاطع `eth_getStorageAt` وسلّم السلطة الثلاثي (`D-04`) — محجوبة
//! على `OQ-01`. لا `provider abstraction` ولا `RpcDerived` هنا: بناء واجهة
//! لمصدر لم يصل يعني تثبيت شكله بالتخمين، وهو ما كلّفنا حدّ العمق 63
//! وinvariant الغاز. عند وصول أول مصدر حقيقي تُشتق الواجهة من بياناته.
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

pub mod crosscheck;
pub mod data32;
pub mod diff;
pub mod erc20;
pub mod error;
pub mod facts;
pub mod quantity;

pub use crosscheck::{BalanceCheck, BalanceOutcome, NonceAgreement, NonceCheck};
pub use data32::normalize_data32;
pub use diff::{
    AccountDiff, Delta, EvidenceSource, Presence, Provenance, StateDiff, parse_prestate_diff,
};
pub use erc20::{TransferCandidate, UntrustedInterpretation};
pub use error::StateError;
pub use facts::{ReceiptFacts, TransactionFacts};
