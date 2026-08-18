//! `AccessTimeline` — ترتيب أحداث الوصول إلى التخزين والنداءات.
//!
//! # ما هذه الوحدة، وما ليست
//!
//! `callTracer` يعطي **شجرة** بلا ترتيب زمني داخلي: لا يقول أيّ `SLOAD` سبق
//! أيّ نداء. و`reentrancy` سؤال **ترتيب** قبل أن يكون سؤال بنية (`RISK-01`).
//! هذه الوحدة تبني ذلك الترتيب من `structLogs`.
//!
//! # ما تفرضه الأدلة المقاسة (`docs/12`)
//!
//! | القيد | السند |
//! |---|---|
//! | سياق التخزين يُعاد بناؤه أثناء المرور؛ `DELEGATECALL` يبقي العنوان ويبدّل الشفرة | `T-5` |
//! | كل حقل خارج `pc/op/gas/gasCost/depth/stack` **اختياري** — `refund` غائب تمامًا عن `0002` | `T-2` |
//! | القيمة **السابقة** لـ`SSTORE` ليست في خطوته | `T-4` — 57/57 |
//! | المدخل قد يبلغ 10 ميجابايت | `T-1` |
//!
//! # حدّان مُعلَنان
//!
//! - `CREATE`/`CREATE2`/`SELFDESTRUCT` **توقف البناء** ولا تُخمَّن (`F-h`).
//!   صفر حالة في أدلتنا، فالمسار غير مُتحقَّق على mainnet.
//! - عنوان الإطار الجذري **مدخَل** لا مشتق (`F-i`): `tx.to` يكون `null` في
//!   معاملات إنشاء العقود.

use crate::TraceError;
use evmx_core::{Address, B256, JsonValue, U256};
use std::collections::HashMap;

/// من أنتج هذا الـtimeline. جزء من البنية عمدًا (`docs/03 §5`): مصداقية أي
/// evidence مشتق منه تختلف باختلاف منتِجه (`docs/07 §4`).
///
/// # مفتوح للمنتِجين، مغلقٌ على الأشكال المخترَعة
///
/// `Replay` وغيره **غير موجودين**: لا منفِّذ لهما، وشكل ما لم يُبنَ لا
/// يُثبَّت. وذلك القيد يبقى.
///
/// لكن غيابَ الأشكال كان يعني — قبل هذا — أن منتِجًا من **خارج هذه الـcrate**
/// لا يستطيع بناء [`AccessTimeline`] أصلًا، لأنه لا يجد ما يضعه في `producer`.
/// فكان الحدّ الفاصل مغلقًا فعليًا وإن بدا مفتوحًا (`19 §3.3 · E-1`).
///
/// و[`TimelineProducer::External`] يفتحه بأقل ما يصحّ: **اسمُ المنتِج**، وهو
/// الحدّ الأدنى الصادق عن أي منتِج — ولا يفترض عنه شكلًا ولا معاملات.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimelineProducer {
    StructLogs {
        step_limit: usize,
    },
    /// منتِجٌ من خارج هذه الـcrate. يحمل معرّفه، ولا يُفسَّر هنا.
    External {
        backend: &'static str,
    },
}

/// معرّف إطار **داخل هذا الـtimeline وحده**.
///
/// ليس [`crate::FrameId`] عمدًا. المقابلة بين الاثنين **غير ثابتة**: إطارات
/// تظهر في `callTracer` بلا خطوات EVM إطلاقًا — نداء precompile، وتحويل ETH
/// إلى حساب بلا شفرة. رُصدت حالتان في `0003` (`docs/12 §5.2`). فادعاء تطابق
/// المعرّفين كان سينسب أحداثًا إلى الإطار الخطأ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimelineFrameId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessEvent {
    /// مفتاح الترتيب داخل هذا الـtimeline — **يُقارَن ولا يُفسَّر**.
    ///
    /// # العقد
    ///
    /// **غير متناقص** بحكم البناء: الأحداث تُلحَق بترتيب التنفيذ. وهذا كل ما
    /// يجوز لمستهلكٍ أن يبني عليه.
    ///
    /// # وما ليس من العقد
    ///
    /// ليس عدّادًا متصلًا، ولا موضعًا في مصدرٍ بعينه. والمنتِج القائم يضعه
    /// **موضعَ الخطوة في `structLogs`**، فتظهر فيه فجوات: أغلب الخطوات لا
    /// تنتج حدثًا أصلًا.
    ///
    /// والمقيس على أدلتنا: `9103` — 211 حدثًا من 13,375 خطوة، **210 فجوة**.
    /// و`9105` — 226 من 32,586، **224 فجوة**. فوصفه «بلا فجوات» كان خطأً
    /// صُحِّح، لا اختصارًا.
    ///
    /// ومنتِجٌ آخر (VM آخر · إعادة تنفيذ · أثرٌ بصيغة أخرى) يضع فيه ترتيبَه
    /// هو. فلا يجوز لمستهلكٍ أن يشتقّ منه عددَ خطوات ولا موضعًا في مصدر.
    pub seq: u32,
    pub frame: TimelineFrameId,
    pub pc: Option<u32>,
    pub kind: AccessKind,
}

/// المُحدِّد (`selector`) للنداء — **ثلاثي، لا `Option`**.
///
/// # لماذا ليس `Option<[u8; 4]>`
///
/// الغياب سببان **مختلفان جوهريًا**، و`None` يخلطهما:
///
/// * `NoCalldata` — **حقيقة عن النداء**: طوله أقل من أربعة بايتات، فلا
///   مُحدِّد فيه أصلًا. تحويلُ قيمة إلى عقد بلا بيانات مثاله.
/// * `Unavailable` — **نقص في الدليل**: الذاكرة غائبة عن الالتقاط، فالمُحدِّد
///   موجود ولا نراه.
///
/// خلطهما يحوّل «لا نعرف» إلى «لا يوجد» — وهو بعينه ما بُني `F-b` لمنعه.
///
/// # وأثره على `R1`/`R2`
///
/// `03 §6` يعرّف `F_outer` بـ`(code_address, selector)`. فمطابقة إطارين
/// تصحّ حين يتفق مُحدِّداهما **أو حين يكون كلاهما `NoCalldata`** — إذ تلك
/// هوية معلومة `(code_address, بلا بيانات)`، وهي شكل الـreentrancy الكلاسيكية
/// عبر `fallback`. أما `Unavailable` فلا يطابق شيئًا ولا ينفي شيئًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorEvidence {
    /// أربعة بايتات مقروءة من الذاكرة عند خطوة النداء.
    Known([u8; 4]),
    /// `argsLength < 4` — لا مُحدِّد، وهذا **معلوم** لا مجهول.
    NoCalldata,
    /// الذاكرة غائبة عن الالتقاط (`S6` بلا `enableMemory`).
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessKind {
    /// دخول إطار. `code` يختلف عن `to` في `DELEGATECALL`/`CALLCODE` وحدهما
    /// هنا — التفويض (EIP-7702) لا يظهر في `structLogs` ولا يُخمَّن (`D-31`).
    ///
    /// `from` صاحب التخزين في الإطار **المُصدِر** للنداء. أُضيف لمستهلك قائم
    /// لا تحسبًا: شرط `R3` يسأل عن نداء خارجي **صادر من** إطار بعينه، وحدث
    /// الدخول وحده لا يقول من أصدره — حقله `frame` معرّف المستدعى.
    CallEnter {
        from: Address,
        to: Address,
        code: Address,
        kind: CallKind,
        /// من ذاكرة خطوة النداء. `Unavailable` على الأدلة الملتقَطة بلا
        /// `enableMemory` — راجع [`SelectorEvidence`].
        selector: SelectorEvidence,
        /// القيمة **المُمرَّرة في النداء** — معاملُ العملية، لا `msg.value`.
        ///
        /// | العملية | الحال |
        /// |---|---|
        /// | `CALL` · `CALLCODE` | `Some(v)` — معامل صريح على المكدس |
        /// | `DELEGATECALL` · `STATICCALL` | `None` — **لا معامل للقيمة** |
        ///
        /// و`None` تعني «العملية لا تحمل هذا المعامل»، لا «تعذّرت القراءة»:
        /// فشلُ قراءة المكدس يوقف البناء بخطأ كسائر الحقول الإلزامية.
        ///
        /// # ولماذا معامل النداء لا `msg.value`
        ///
        /// `msg.value` داخل `DELEGATECALL` **موروثة** من المُستدعِي، وسلسلة
        /// الوراثة تنتهي عند إطار الجذر — وقيمته في المعاملة نفسها، لا في
        /// `structLogs`. فتمثيلها هنا يوجب `None` عند كل تفويض من الجذر،
        /// ويخلط «موروثة ونعرفها» بـ«موروثة ولا نعرفها».
        ///
        /// ومعامل النداء **مقروء من الأثر وحده**، وهو ما يعنيه `E1` في
        /// `03 §6`: هل حمل هذا النداء الخارجي أثيرًا؟ و`STATICCALL` ممنوعة
        /// من نقل القيمة أصلًا (`EIP-214`)، و`DELEGATECALL` بلا معامل.
        value: Option<U256>,
    },
    /// خروج إطار، بما استُنتج من آخر opcode قبل هبوط العمق.
    CallExit { outcome: ExitOutcome },
    SLoad {
        addr: Address,
        slot: B256,
        value: B256,
    },
    /// `old` **اختيارية**: `docs/03 §5` عرّفها `B256` غير اختياري، والقياس
    /// يكذّب ذلك — أربع كتابات من سبع وخمسين لا سابق معروف لها داخل التتبّع
    /// (`docs/12 §T-4`). القيمة تُملأ من `SLOAD` أو `SSTORE` سابق لنفس
    /// `(العنوان, الـslot)`، وتبقى `None` إن لم يوجد.
    SStore {
        addr: Address,
        slot: B256,
        old: Option<B256>,
        new: B256,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
}

/// ما انتهى به الإطار، مستنتَجًا من آخر opcode قبل هبوط العمق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitOutcome {
    Returned,
    Reverted,
    /// آخر opcode ليس من المجموعة المعروفة — نفاد غاز مثلًا. **لا يُخمَّن**.
    Unknown,
}

/// جواب عن سؤال **يقيّده الدليل**، لا عن العالم.
///
/// # لماذا ثلاث حالات لا اثنتان
///
/// السؤال «هل غيّرت هذه الكتابة القيمة؟» لا جواب ثنائي له على أدلتنا. قياس
/// كل كتابة في الأدلة الأربع (`docs/12`):
///
/// | | العدد |
/// |---|---|
/// | تغيّرت فعلًا | 50 |
/// | كُتبت القيمة الموجودة أصلًا | 3 |
/// | **لا سابق معروف داخل التتبّع** | 4 |
///
/// الأربعة الأخيرة ليست «لم تتغيّر». إجبارها على أحد الطرفين اختراعُ جواب:
/// أحدهما يخترع تغييرًا، والآخر ينفيه. وهي المصدر الفعلي لـ`INCONCLUSIVE`
/// في `docs/05 §6.3` — الحالة التي يفتقدها مخرَج الـdetector في `06 v0.4`.
///
/// وحسم الحالة الثالثة يحتاج **مصدرًا ثانيًا** — والمصدران يجيبان عن سؤالين
/// مختلفين: التتبّع يحكم على **كل كتابة**، و`prestateTracer` يحكم على
/// **الصافي** عبر المعاملة. في `0003` كتابة بلا سابق معروف ثم تصفير، وصافيهما
/// صفر فيغيب الحساب عن الجانبين (`docs/12 §T-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Determination {
    /// الدليل يشهد بقيمتين مختلفتين.
    Changed,
    /// الدليل يشهد بأن المكتوب هو الموجود أصلًا — كتابة بلا أثر.
    Unchanged,
    /// **لا سابق في الدليل.** ليست نفيًا ولا إثباتًا.
    Undetermined,
}

impl AccessKind {
    /// هل غيّرت هذه الكتابة القيمة؟ `None` لما ليس كتابةً أصلًا.
    ///
    /// **`R5` يُعرَّف على هذا لا على وقوع `SSTORE`** (`F-c`): ثلاث كتابات في
    /// أدلتنا كتبت القيمة الموجودة، فتحقّق الشرط بنيويًا بلا أن يتغيّر شيء.
    pub fn effective_change(&self) -> Option<Determination> {
        match self {
            AccessKind::SStore { old, new, .. } => Some(match old {
                None => Determination::Undetermined,
                Some(old) if old == new => Determination::Unchanged,
                Some(_) => Determination::Changed,
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTimeline {
    pub producer: TimelineProducer,
    pub events: Vec<AccessEvent>,
    /// عدد الخطوات المقروءة — لتوثيق الكلفة (`RISK-02`).
    pub steps: usize,
}

/// أخطاء بناء الـtimeline. منفصلة عن [`TraceError`] لأن مصادرها مختلفة،
/// و`evmx-core` لا تُمسّ من أجل نوع تستعمله crate واحدة (`docs/03 §2`).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimelineError {
    #[error(transparent)]
    Trace(#[from] TraceError),

    #[error("عدد الخطوات {steps} يتجاوز الحد {limit} — يُعامَل كحد لا كعطل")]
    StepLimitExceeded { steps: usize, limit: usize },

    /// `F-h`. الرسالة تسمّي العملية وموضعها فيمكن تتبّعها في المصدر.
    #[error(
        "عملية {op} عند الخطوة {step}: عنوان العقد المُنشأ لا يُقرأ من المكدس \
         (CREATE يُشتق من المُنشئ وnonce، وCREATE2 من المُنشئ وsalt وhash(init_code)). \
         البناء يتوقف ولا ينسب الأحداث إلى عنوان مخمَّن"
    )]
    UnsupportedFrameOp { op: String, step: usize },

    #[error("عملية SELFDESTRUCT عند الخطوة {step}: غير مرصودة في أي دليل، ولا تُنمذَج بلا دليل")]
    SelfDestruct { step: usize },

    #[error("الخطوة {step}: المكدس أقصر مما تتطلبه {op} ({have} عنصرًا)")]
    StackTooShort {
        step: usize,
        op: String,
        have: usize,
    },

    #[error("الخطوة {step}: حقل {field} غائب أو بشكل غير مرصود")]
    MalformedStep { step: usize, field: &'static str },
}

/// # سياسة الحقول (`F-d`)
///
/// | الحقل | الحال | السند |
/// |---|---|---|
/// | `pc` · `op` · `depth` · `stack` | **إلزامية**، وغيابها يوقف القراءة | حاضرة في 41,751 خطوة من 41,751 |
/// | `storage` | إلزامية **على عمليات التخزين وحدها** | تظهر عليها بالضبط: 129 · 76 · 1 |
/// | `refund` · `gas` · `gasCost` · `memory` | **لا تُقرأ إطلاقًا** | `refund` غائب تمامًا عن `0002` وحاضر في كل خطوات `0004` |
///
/// وحقل غير مرصود يظهر في خطوة **لا يوقف القراءة**: هذه الدالة **تستخرج** ما
/// تحتاجه ولا تنمذج الخطوة كاملة، فرفض المجهول هنا يكسر القراءة على أول
/// client يضيف حقلًا. نفس التمييز في `D-26`.
///
/// يبني الـtimeline من حمولة `debug_traceTransaction` بـ`structLogs`.
///
/// `root` هو عنوان الإطار الجذري — **مدخَل** لا مشتق (`F-i`).
pub fn timeline_from_struct_logs(
    raw: &str,
    root: Address,
    step_limit: usize,
) -> Result<AccessTimeline, TimelineError> {
    let doc = JsonValue::parse_strict(raw).map_err(TraceError::from)?;
    let steps = match doc.get("structLogs") {
        Some(JsonValue::Array(items)) => items,
        _ => {
            return Err(TimelineError::MalformedStep {
                step: 0,
                field: "structLogs",
            });
        }
    };
    if steps.len() > step_limit {
        return Err(TimelineError::StepLimitExceeded {
            steps: steps.len(),
            limit: step_limit,
        });
    }

    let mut builder = Builder::new(root);
    for (index, step) in steps.iter().enumerate() {
        builder.consume(index, step)?;
    }

    Ok(AccessTimeline {
        producer: TimelineProducer::StructLogs { step_limit },
        events: builder.events,
        steps: steps.len(),
    })
}

// ---------------------------------------------------------------- داخلي

/// إطار قيد التنفيذ: صاحب التخزين ومعرّفه في هذا الـtimeline.
///
/// **بلا حقل لمصدر الشفرة** رغم أنه مفهوم قائم: لا شيء في هذا المنطق يقرؤه —
/// `DELEGATECALL` يأخذ صاحب التخزين من الأب والشفرة من المستدعى مباشرةً.
/// مصدر الشفرة مسجَّل في حدث `CallEnter` حيث يُستعمل فعلًا. حقل لا يقرؤه أحد
/// يوهم بحالة مُنمذَجة (`docs/03 §2`).
#[derive(Clone, Copy)]
struct Frame {
    storage: Address,
    id: TimelineFrameId,
}

struct Builder {
    stack: Vec<Frame>,
    /// نداء قُرئ وينتظر ارتفاع العمق. قد **لا يرتفع**: نداء precompile أو
    /// تحويل ETH إلى حساب بلا شفرة لا ينشئ إطار تنفيذ (`docs/12 §5.2`).
    /// البائت لا يُستهلَك خطأً لأن أي ارتفاع مسبوق مباشرةً بنداء يكتب فوقه —
    /// وهو `M-2`، مقيس 51/51.
    pending: Option<PendingCall>,
    next_frame: u32,
    /// آخر قيمة معروفة لكل `(عنوان, slot)` — المصدر الوحيد لـ`old` (`T-4`).
    seen: HashMap<(Address, B256), B256>,
    /// آخر opcode ومستواه، لاستنتاج سبب الخروج.
    last_op: Option<(String, usize)>,
    events: Vec<AccessEvent>,
}

impl Builder {
    fn new(root: Address) -> Self {
        Builder {
            stack: vec![Frame {
                storage: root,
                id: TimelineFrameId(0),
            }],
            pending: None,
            next_frame: 1,
            seen: HashMap::new(),
            last_op: None,
            events: Vec::new(),
        }
    }

    fn consume(&mut self, index: usize, step: &JsonValue) -> Result<(), TimelineError> {
        let depth = u64_field(step, "depth", index)? as usize;
        let op = str_field(step, "op", index)?.to_owned();
        // `pc` و`stack` **إلزاميان لكل خطوة**: كلاهما حاضر في 41,751 من
        // 41,751 عبر الأدلة الأربع. قراءتهما عند الحاجة فقط تساهلٌ لا يسنده
        // قياس — خطوة بلا مكدس كانت تمر ما دام opcodeها لا يقرؤه (`F-d`).
        let pc = u64_field(step, "pc", index)? as u32;
        if !matches!(step.get("stack"), Some(JsonValue::Array(_))) {
            return Err(TimelineError::MalformedStep {
                step: index,
                field: "stack",
            });
        }

        // هبوط العمق ⇒ خروج إطار أو أكثر.
        while self.stack.len() > depth.max(1) {
            let frame = self.stack.pop().expect("المكدس غير فارغ");
            let outcome = match self.last_op.as_ref().map(|(o, _)| o.as_str()) {
                Some("REVERT") => ExitOutcome::Reverted,
                Some("RETURN") | Some("STOP") => ExitOutcome::Returned,
                _ => ExitOutcome::Unknown,
            };
            self.events.push(AccessEvent {
                seq: index as u32,
                frame: frame.id,
                pc: None,
                kind: AccessKind::CallExit { outcome },
            });
        }
        // ارتفاع العمق ⇒ دخول الإطار الذي أعلن عنه النداء السابق مباشرةً.
        if self.stack.len() < depth
            && let Some(PendingCall {
                from,
                to,
                code,
                kind,
                selector,
                value,
            }) = self.pending.take()
        {
            let id = TimelineFrameId(self.next_frame);
            self.next_frame += 1;
            self.stack.push(Frame { storage: to, id });
            self.events.push(AccessEvent {
                seq: index as u32,
                frame: id,
                pc: None,
                kind: AccessKind::CallEnter {
                    from,
                    to,
                    code,
                    kind,
                    selector,
                    value,
                },
            });
        }

        let current = *self.stack.last().expect("الجذر لا يُزال");
        match op.as_str() {
            "CREATE" | "CREATE2" => {
                return Err(TimelineError::UnsupportedFrameOp { op, step: index });
            }
            "SELFDESTRUCT" => return Err(TimelineError::SelfDestruct { step: index }),
            "CALL" | "STATICCALL" | "DELEGATECALL" | "CALLCODE" => {
                let callee = address_at(step, index, &op, 2)?;
                let selector = selector_at(step, index, &op)?;
                // معامل القيمة موجود في `CALL`/`CALLCODE` وحدهما، وموضعه
                // الثالث من قمة المكدس بعد `gas` و`to`.
                let value = match op.as_str() {
                    "CALL" | "CALLCODE" => Some(value_at(step, index, &op, 3)?),
                    _ => None,
                };
                // `DELEGATECALL`/`CALLCODE` يبقيان صاحب التخزين ويبدّلان الشفرة.
                self.pending = Some(match op.as_str() {
                    "CALL" => PendingCall::new(
                        current.storage,
                        callee,
                        callee,
                        CallKind::Call,
                        selector,
                        value,
                    ),
                    "STATICCALL" => PendingCall::new(
                        current.storage,
                        callee,
                        callee,
                        CallKind::StaticCall,
                        selector,
                        value,
                    ),
                    "DELEGATECALL" => PendingCall::new(
                        current.storage,
                        current.storage,
                        callee,
                        CallKind::DelegateCall,
                        selector,
                        value,
                    ),
                    _ => PendingCall::new(
                        current.storage,
                        current.storage,
                        callee,
                        CallKind::CallCode,
                        selector,
                        value,
                    ),
                });
            }
            "SLOAD" => {
                let slot = word_at(step, index, &op, 1)?;
                let value = storage_value(step, &slot).ok_or(TimelineError::MalformedStep {
                    step: index,
                    field: "storage",
                })?;
                self.seen.insert((current.storage, slot), value);
                self.events.push(AccessEvent {
                    seq: index as u32,
                    frame: current.id,
                    pc: Some(pc),
                    kind: AccessKind::SLoad {
                        addr: current.storage,
                        slot,
                        value,
                    },
                });
            }
            "SSTORE" => {
                let slot = word_at(step, index, &op, 1)?;
                let new = word_at(step, index, &op, 2)?;
                let old = self.seen.insert((current.storage, slot), new);
                self.events.push(AccessEvent {
                    seq: index as u32,
                    frame: current.id,
                    pc: Some(pc),
                    kind: AccessKind::SStore {
                        addr: current.storage,
                        slot,
                        old,
                        new,
                    },
                });
            }
            _ => {}
        }

        self.last_op = Some((op, depth));
        Ok(())
    }
}

fn str_field<'a>(
    step: &'a JsonValue,
    key: &'static str,
    index: usize,
) -> Result<&'a str, TimelineError> {
    step.get(key)
        .and_then(JsonValue::as_str)
        .ok_or(TimelineError::MalformedStep {
            step: index,
            field: key,
        })
}

fn number_of(value: &JsonValue) -> Option<u64> {
    match value {
        JsonValue::Number(text) => text.parse().ok(),
        _ => None,
    }
}

fn u64_field(step: &JsonValue, key: &'static str, index: usize) -> Result<u64, TimelineError> {
    step.get(key)
        .and_then(number_of)
        .ok_or(TimelineError::MalformedStep {
            step: index,
            field: key,
        })
}

/// المُحدِّد من ذاكرة خطوة النداء.
///
/// موضع `argsOffset`/`argsLength` على المكدس يختلف بالعملية: `CALL` و
/// `CALLCODE` تحملان `value` بينهما، والأخريان لا.
///
/// | العملية | `argsOffset` | `argsLength` |
/// |---|---|---|
/// | `CALL` · `CALLCODE` | 4 | 5 |
/// | `STATICCALL` · `DELEGATECALL` | 3 | 4 |
///
/// والذاكرة كلمات من 32 بايت تُوصَل ثم يُقتطع منها `[off .. off+4]`.
///
/// **ولا يُخمَّن شيء**: غياب `memory` يعطي [`SelectorEvidence::Unavailable`]،
/// وطولٌ أقل من أربعة يعطي [`SelectorEvidence::NoCalldata`]. والفرق بينهما
/// معنويّ لا شكليّ.
fn selector_at(
    step: &JsonValue,
    index: usize,
    op: &str,
) -> Result<SelectorEvidence, TimelineError> {
    let (off_pos, len_pos) = match op {
        "CALL" | "CALLCODE" => (4, 5),
        _ => (3, 4),
    };

    let offset = stack_usize(step, index, op, off_pos)?;
    let length = stack_usize(step, index, op, len_pos)?;
    if length < 4 {
        return Ok(SelectorEvidence::NoCalldata);
    }

    let Some(JsonValue::Array(words)) = step.get("memory") else {
        return Ok(SelectorEvidence::Unavailable);
    };

    // الذاكرة كلمات 32 بايت. البايت رقم `offset` يقع في الكلمة `offset / 32`.
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte = offset + i;
        let Some(word) = words.get(byte / 32).and_then(JsonValue::as_str) else {
            return Ok(SelectorEvidence::Unavailable);
        };
        let hex = word.strip_prefix("0x").unwrap_or(word);
        let at = (byte % 32) * 2;
        let Some(pair) = hex.get(at..at + 2) else {
            return Ok(SelectorEvidence::Unavailable);
        };
        *slot = u8::from_str_radix(pair, 16).map_err(|_| TimelineError::MalformedStep {
            step: index,
            field: "memory",
        })?;
    }
    Ok(SelectorEvidence::Known(out))
}

/// عنصر مكدس كعدد. يُرفض ما لا يسعه `usize` بدل أن يُقتطع صامتًا.
fn stack_usize(
    step: &JsonValue,
    index: usize,
    op: &str,
    from_top: usize,
) -> Result<usize, TimelineError> {
    let word = word_at(step, index, op, from_top)?;
    let bytes = word.0;
    if bytes[..24].iter().any(|b| *b != 0) {
        return Err(TimelineError::MalformedStep {
            step: index,
            field: "stack",
        });
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&bytes[24..]);
    usize::try_from(u64::from_be_bytes(n)).map_err(|_| TimelineError::MalformedStep {
        step: index,
        field: "stack",
    })
}

/// العنصر رقم `from_top` من أعلى المكدس، مطبَّعًا إلى 32 بايت.
fn word_at(
    step: &JsonValue,
    index: usize,
    op: &str,
    from_top: usize,
) -> Result<B256, TimelineError> {
    let stack =
        step.get("stack")
            .and_then(JsonValue::as_array)
            .ok_or(TimelineError::MalformedStep {
                step: index,
                field: "stack",
            })?;
    if stack.len() < from_top {
        return Err(TimelineError::StackTooShort {
            step: index,
            op: op.to_owned(),
            have: stack.len(),
        });
    }
    let text = stack[stack.len() - from_top]
        .as_str()
        .ok_or(TimelineError::MalformedStep {
            step: index,
            field: "stack",
        })?;
    pad_word(text).ok_or(TimelineError::MalformedStep {
        step: index,
        field: "stack",
    })
}

/// نداءٌ أُعلن عنه ولم يبدأ إطاره بعد.
///
/// بنيةٌ لا رباعية: ستة حقول متجانسة النوع (`Address` ثلاثًا) في رباعية
/// مجهولة تُخطئ بالترتيب صامتةً.
struct PendingCall {
    from: Address,
    to: Address,
    code: Address,
    kind: CallKind,
    selector: SelectorEvidence,
    value: Option<U256>,
}

impl PendingCall {
    fn new(
        from: Address,
        to: Address,
        code: Address,
        kind: CallKind,
        selector: SelectorEvidence,
        value: Option<U256>,
    ) -> Self {
        Self {
            from,
            to,
            code,
            kind,
            selector,
            value,
        }
    }
}

/// كلمة المكدس كعدد 256-بت — بلا اقتطاع، بخلاف [`stack_usize`].
fn value_at(
    step: &JsonValue,
    index: usize,
    op: &str,
    from_top: usize,
) -> Result<U256, TimelineError> {
    Ok(U256::from_be_bytes(word_at(step, index, op, from_top)?.0))
}

fn address_at(
    step: &JsonValue,
    index: usize,
    op: &str,
    from_top: usize,
) -> Result<Address, TimelineError> {
    let word = word_at(step, index, op, from_top)?;
    Ok(Address::from_slice(&word[12..]))
}

/// `0x` + ما دون 64 رقمًا يُبطَّن يسارًا، وما زاد يُرفض.
fn pad_word(text: &str) -> Option<B256> {
    let body = text.strip_prefix("0x")?;
    if body.len() > 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, ch) in body.chars().rev().enumerate() {
        let nib = ch.to_digit(16)? as u8;
        let byte = &mut out[31 - i / 2];
        if i.is_multiple_of(2) {
            *byte |= nib;
        } else {
            *byte |= nib << 4;
        }
    }
    Some(B256::from(out))
}

/// قيمة الـslot من حقل `storage` على الخطوة. مفاتيحه قد تحمل البادئة أو لا.
fn storage_value(step: &JsonValue, slot: &B256) -> Option<B256> {
    let JsonValue::Object(entries) = step.get("storage")? else {
        return None;
    };
    entries
        .iter()
        .find(|(key, _)| pad_word(&with_prefix(key)).as_ref() == Some(slot))
        .and_then(|(_, value)| pad_word(&with_prefix(value.as_str()?)))
}

fn with_prefix(text: &str) -> String {
    if text.starts_with("0x") {
        text.to_owned()
    } else {
        format!("0x{text}")
    }
}
