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
//! - [`frame`] — شجرة التنفيذ (`docs/03 §4`).
//! - [`error`] — أخطاء الـdomain.

#![forbid(unsafe_code)]

pub mod error;
pub mod frame;
pub mod json;

pub use error::{CanonError, TraceError};
pub use frame::{ExecutionTree, Frame, FrameId, FrameKind, FrameStatus, TraceLog};
pub use json::JsonValue;

/// إعادة تصدير الأوليات المستخدمة عبر الـworkspace، حتى لا تعتمد كل crate
/// على `alloy-primitives` بإصدار قد ينزلق.
pub use alloy_primitives::{Address, B256, Bytes, U256};
