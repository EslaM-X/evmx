//! # evmx-core
//!
//! الأنواع المشتركة وأخطاء الـdomain وقواعد الـcanonicalization.
//!
//! ## ما ليس هنا — وسبب غيابه
//!
//! `docs/03 §2`: هذه الـcrate تحتوي **فقط** ما تستخدمه crateان أو أكثر فعلًا.
//! لا `TraceProvider` ولا أنواع الـproof ولا منطق detector، ولا `StorageSlot`
//! ولا `Evidence` — لأن v0.1 لا تلمس الحالة ولا تصدر أحكامًا. إضافتها الآن
//! تجعلها واجهات غير مُختبَرة تتصلّب قبل أن يثبت شكلها الصحيح.
//!
//! ## ما هنا
//!
//! - [`json`] — قراءة صارمة وكتابة canonical (`docs/05 §3`).
//! - [`frame`] — شجرة التنفيذ واشتقاق سياق التخزين (`docs/03 §4`).
//! - [`decode`] — أوليات قراءة ترميز ABI. بنية تحتية بلا تفسير.
//! - [`error`] — أخطاء الـdomain.

#![forbid(unsafe_code)]

pub mod decode;
pub mod error;
pub mod frame;
pub mod json;

pub use decode::{RevertAgreement, RevertData, RevertDecode, compare_revert_reason, decode_revert};
pub use error::{CanonError, DecodeError, TraceError};
pub use frame::{
    ExecutionTree, Frame, FrameId, FrameKind, FrameStatus, TraceLog, derive_storage_context,
};
pub use json::JsonValue;

/// إعادة تصدير الأوليات المستخدمة عبر الـworkspace، حتى لا تعتمد كل crate
/// على `alloy-primitives` بإصدار قد ينزلق.
pub use alloy_primitives::{Address, B256, Bytes, U256};
