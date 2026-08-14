//! شجرة التنفيذ — تنفيذ `docs/03 §4`.
//!
//! التمثيل arena بمؤشرات رقمية لا `Rc<RefCell<…>>`: التسلسل أسهل، والاجتياز أسرع،
//! ومدقّق الاستعارة لا يقاوم.

use alloy_primitives::{Address, B256, Bytes, U256};

pub type FrameId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
    Create,
    Create2,
}

impl FrameKind {
    /// أنواع تنفّذ كودًا **بسياق تخزين المتصل**.
    ///
    /// هذه الدالة هي مصدر التمييز بين `address` و`code_address`. الخطأ فيها
    /// يُسند كل عمليات التخزين لعنوان الـimplementation بدل الـproxy، وهو
    /// أول مصدر false positives (docs/03 §4، وfixture 0002 بستة إطارات تثبته).
    #[must_use]
    pub const fn borrows_caller_storage(self) -> bool {
        matches!(self, FrameKind::DelegateCall | FrameKind::CallCode)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            FrameKind::Call => "CALL",
            FrameKind::StaticCall => "STATICCALL",
            FrameKind::DelegateCall => "DELEGATECALL",
            FrameKind::CallCode => "CALLCODE",
            FrameKind::Create => "CREATE",
            FrameKind::Create2 => "CREATE2",
        }
    }

    /// لا تخمين: نوع غير معروف يُرجع `None` ويُصعّده المتصل خطأً صريحًا.
    #[must_use]
    pub fn from_tracer_str(s: &str) -> Option<Self> {
        match s {
            "CALL" => Some(FrameKind::Call),
            "STATICCALL" => Some(FrameKind::StaticCall),
            "DELEGATECALL" => Some(FrameKind::DelegateCall),
            "CALLCODE" => Some(FrameKind::CallCode),
            "CREATE" => Some(FrameKind::Create),
            "CREATE2" => Some(FrameKind::Create2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameStatus {
    Success,
    /// نص الخطأ كما ورد من الـtracer. لا يُفسَّر ولا يُصنَّف في v0.1 —
    /// التصنيف بلا مواصفة تخمين.
    Failed {
        error: String,
        revert_reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub id: FrameId,
    pub parent: Option<FrameId>,
    pub depth: u16,
    pub kind: FrameKind,

    pub from: Address,
    /// غائب في `CREATE`/`CREATE2` قبل معرفة العنوان الناتج.
    pub to: Option<Address>,

    /// سياق التخزين: العنوان الذي تقع عليه قراءات وكتابات الحالة.
    pub address: Address,
    /// الكود المنفَّذ فعليًا. يختلف عن `address` في `DELEGATECALL`/`CALLCODE`.
    pub code_address: Option<Address>,

    pub value: U256,
    pub input: Bytes,
    pub output: Bytes,
    pub gas: u64,
    pub gas_used: u64,
    pub status: FrameStatus,
    pub children: Vec<FrameId>,
    pub logs: Vec<TraceLog>,
}

impl Frame {
    /// أول أربعة بايتات من `input` إن وُجدت. لا اسم دالة ولا تفسير —
    /// فك الأسماء من قاموس محلي وظيفة v0.2 وموسومة `UNTRUSTED_LABEL`.
    #[must_use]
    pub fn selector(&self) -> Option<[u8; 4]> {
        if self.input.len() < 4 {
            return None;
        }
        let mut sel = [0u8; 4];
        sel.copy_from_slice(&self.input[..4]);
        Some(sel)
    }

    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self.status, FrameStatus::Failed { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionTree {
    /// الفهرس هو `FrameId`، بترتيب الدخول (pre-order).
    pub frames: Vec<Frame>,
    pub root: FrameId,
}

impl ExecutionTree {
    #[must_use]
    pub fn frame(&self, id: FrameId) -> &Frame {
        &self.frames[id as usize]
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[must_use]
    pub fn max_depth(&self) -> u16 {
        self.frames.iter().map(|f| f.depth).max().unwrap_or(0)
    }

    #[must_use]
    pub fn total_logs(&self) -> usize {
        self.frames.iter().map(|f| f.logs.len()).sum()
    }

    /// أسلاف الإطار من الأقرب إلى الجذر.
    #[must_use]
    pub fn ancestors(&self, id: FrameId) -> Vec<FrameId> {
        let mut out = Vec::new();
        let mut cur = self.frame(id).parent;
        while let Some(p) = cur {
            out.push(p);
            cur = self.frame(p).parent;
        }
        out
    }

    /// عقد **غير جذرية** يتجاوز فيها مجموع غاز الأبناء غازَ العقدة.
    ///
    /// الجذر مستثنى بدليل: في fixture 0003 يتجاوز مجموع أبناء الجذر الجذرَ
    /// بـ24,977 لأن الجذر يبلّغ محاسبة المعاملة كاملة. الصيغة الأصلية للشرط
    /// في `docs/02 §3` كانت "لكل عقدة" وكانت خاطئة — راجع التصحيح هناك.
    #[must_use]
    pub fn nonroot_gas_violations(&self) -> Vec<FrameId> {
        self.frames
            .iter()
            .filter(|f| f.parent.is_some() && !f.children.is_empty())
            .filter(|f| {
                let child_sum: u64 = f.children.iter().map(|c| self.frame(*c).gas_used).sum();
                child_sum > f.gas_used
            })
            .map(|f| f.id)
            .collect()
    }
}
