# 03 — Architecture

> حدود الـcrates، عقود الواجهات، ونماذج البيانات.
> القاعدة الحاكمة: **الـtypes تعيش في أقرب crate يحتاجها. `evmx-core` ليس مكب نفايات.**

---

## 1. الـworkspace

```text
evmx/
├── Cargo.toml              # [workspace] + [workspace.dependencies] لكل إصدار مرة واحدة
├── Cargo.lock              # مرفوع
├── rust-toolchain.toml
├── deny.toml
├── crates/
│   ├── evmx-core/
│   ├── evmx-rpc/
│   ├── evmx-trace/
│   ├── evmx-state/
│   ├── evmx-detectors/
│   ├── evmx-proof/
│   └── evmx-cli/
├── tests/fixtures/         # الـregistry (08)
└── docs/
```

كل الإصدارات تُعرَّف مرة واحدة في `[workspace.dependencies]` وتُشار إليها بـ`workspace = true`. ممنوع تكرار رقم إصدار في crate فرعية.

---

## 2. مسؤولية كل crate (والحد الذي لا تتجاوزه)

| Crate | مسؤول عن | **ممنوع عليه** |
|---|---|---|
| `evmx-core` | الأنواع المشتركة بين **≥ 2** crate، أخطاء الـdomain، قواعد الـcanonical encoding | I/O، شبكة، أي منطق detector |
| `evmx-rpc` | `TraceProvider` trait + تنفيذاته، إعادة المحاولة، حدود الحجم، تسجيل الـRawSource | تفسير المحتوى، بناء أي IR |
| `evmx-trace` | RawTrace → `ExecutionTree` → `AccessTimeline`، فك الـselectors | الشبكة، الحكم على السلوك |
| `evmx-state` | `StateDiff`، `StateEvidence`، سلّم السلطة، تفسير ERC-20 | الشبكة مباشرة (يستقبل RawSource جاهزة) |
| `evmx-detectors` | `Detector` trait + `reentrancy.classic` | **كل** I/O. دالة نقية: IR → Claim |
| `evmx-proof` | Witness، Replay بـrevm، Verification، قراءة/كتابة `.evmxproof` | تعريف أنماط الثغرات |
| `evmx-cli` | تحليل الأوامر، تهيئة الـtracing، صياغة العرض البشري، أكواد الخروج | أي منطق قابل للاختبار — يبقى في المكتبات |

**اختبار الحدود:** لو نوع يُستخدم في crate واحدة فقط، مكانه تلك الـcrate. النقل إلى `evmx-core` يحتاج مستخدمًا ثانيًا **موجودًا فعلًا**، مش متوقعًا.

---

## 3. العقود (Traits)

### 3.1 `TraceProvider` — نقطة العزل الوحيدة عن الشبكة

```rust
// evmx-rpc
#[async_trait]
pub trait TraceProvider: Send + Sync {
    async fn transaction(&self, tx: B256) -> Result<RawSource, RpcError>;
    async fn receipt(&self, tx: B256) -> Result<RawSource, RpcError>;
    async fn block_header(&self, n: BlockNumber) -> Result<RawSource, RpcError>;

    async fn call_trace(&self, tx: B256) -> Result<RawSource, RpcError>;
    async fn prestate_trace(&self, tx: B256) -> Result<RawSource, RpcError>;
    async fn struct_logs(&self, tx: B256, limits: StepLimits)
        -> Result<RawSource, RpcError>;

    async fn storage_at(&self, a: Address, slot: B256, n: BlockNumber)
        -> Result<RawSource, RpcError>;
    async fn balance(&self, a: Address, n: BlockNumber) -> Result<RawSource, RpcError>;
    async fn nonce(&self, a: Address, n: BlockNumber) -> Result<RawSource, RpcError>;
    async fn proof(&self, a: Address, slots: &[B256], n: BlockNumber)
        -> Result<RawSource, RpcError>;

    fn identity(&self) -> ProviderIdentity;   // client string + fingerprint، بلا URL
    fn capabilities(&self) -> Capabilities;   // نتيجة checklist 01 §5
}
```

**قواعد:**
- كل دالة تُرجع `RawSource` (بايتات + hash)، **لا** نوعًا مفسَّرًا. التفسير مسؤولية crate أخرى. ده اللي يخلي D-11 قابلًا للإنفاذ.
- تنفيذان في v0.x: `HttpProvider` (alloy) و`MockProvider` (يقرأ من fixture directory، بدون أي شبكة).
- كل اختبارات المنطق تعمل على `MockProvider`. اختبار يحتاج شبكة يُوسَم `#[ignore]` ويعمل في وظيفة CI منفصلة.

### 3.2 `Detector` — دالة نقية

```rust
// evmx-detectors
pub trait Detector {
    fn id(&self) -> &'static str;        // "reentrancy.classic"
    fn version(&self) -> u32;            // يزيد مع أي تغيير سلوكي
    fn analyze(&self, ctx: &AnalysisContext) -> Option<Finding>;
}

pub struct AnalysisContext<'a> {
    pub tree: &'a ExecutionTree,
    pub timeline: Option<&'a AccessTimeline>,   // None قبل v0.4
    pub diff: &'a StateDiff,
}

pub struct Finding {
    pub claim: Claim,
    pub evidence: Vec<Evidence>,   // ≥ 1 وإلا الـFinding غير صالح بنيويًا
}
```

`analyze` **لا** تُرجع verdict. `Finding` بلا evidence = خطأ برمجي، يُرفض في وقت البناء بـconstructor لا يقبل قائمة فارغة.

### 3.3 `ReplayEngine`

```rust
// evmx-proof
pub trait ReplayEngine {
    fn engine_id(&self) -> EngineId;                 // "revm/42.0.1"
    fn replay(&self, env: &Environment, witness: &Witness, tx: &TxEnv)
        -> Result<ReplayOutcome, ReplayError>;
}
```

الـengine **يقرأ من الـwitness فقط**. لو طُلبت قيمة غير موجودة في الـwitness ⇒ خطأ `WitnessMiss(address, slot)` — **ولا يُسمح بجلبها من الشبكة أثناء الـreplay**. ده اللي يضمن أن الـproof مكتفٍ ذاتيًا وأن `evmx verify --offline` ممكن أصلًا.

> بناء الـwitness يحدث في مرحلة سابقة ومنفصلة (`WitnessBuilder`) وهي وحدها التي تتكلم مع الشبكة.

---

## 4. `ExecutionTree`

تمثيل arena بمؤشرات رقمية، لا `Rc<RefCell<...>>`. السبب: التسلسل canonical أسهل، والاجتياز أسرع، والـborrow checker لا يقاوم.

```rust
pub struct ExecutionTree {
    pub frames: Vec<Frame>,     // index = FrameId، بترتيب الدخول (pre-order)
    pub root: FrameId,
}

pub struct Frame {
    pub id: FrameId,
    pub parent: Option<FrameId>,
    pub depth: u16,
    pub kind: FrameKind,
    pub caller: Address,
    pub address: Address,        // سياق التخزين
    pub code_address: Address,   // مصدر الشفرة. يختلف عن address في DELEGATECALL،
                                 // و**قد يكون مجهولًا** مع تفويض EIP-7702 (E-a)
    pub value: U256,
    pub input: Bytes,
    pub gas: u64,
    pub gas_used: u64,
    pub output: Bytes,
    pub status: FrameStatus,
    pub children: Vec<FrameId>,
    pub logs: Vec<LogIdx>,
}

pub enum FrameKind { Call, StaticCall, DelegateCall, CallCode, Create, Create2 }

pub enum FrameStatus {
    Success,
    Revert { reason: Option<RevertReason> },
    OutOfGas,
    InvalidOpcode,
    Halt(HaltKind),
}
```

**نقطة تصميم مقصودة:** `address` مقابل `code_address`. في `DELEGATECALL` الكود يعمل على تخزين المتصل. أي detector يقارن العناوين بدون التفريق بينهما سيعطي نتائج خاطئة، وده مصدر false positives الأول في أدوات المنافسين.

> **تصحيح `E-c` (EIP-7702).** الصياغة الأولى افترضت أن `code_address = to` في `CALL`. **هذا خطأ واقعي مع الحسابات المفوَّضة**: `0004` تحوي نداء `CALL` على حساب مفوَّض نفّذ شفرة تقع في عنوان آخر، والشجرة لا تحمل أي إشارة إلى ذلك (`11 §O-1` و`§O-6`).
>
> الصياغة الصحيحة:
> - `address` — **صاحب التخزين والسياق**. يبقى الحساب المُنادى عليه، والتفويض لا ينقله.
> - `code_address` — **مصدر الشفرة**، و**قد يكون غير مؤكَّد**. لا يُفترض `= to`.
>
> والقيد على الـdetectors: لا تُبنى مقارنة عناوين على `code_address` غير مؤكَّد المصدر. هذا **قيد تصميم مستنتَج**، لا قياسٌ على detector — لا detector مكتوب بعد.
>
> التنفيذ في v0.4 (`E-e`). v0.2 المجمَّدة لا تُمسّ.

`RevertReason` يفكّ `Error(string)` و`Panic(uint256)` القياسيين فقط. أي شيء آخر يبقى bytes خام. ممنوع التخمين.

---

## 5. `AccessTimeline`

```rust
pub struct AccessTimeline {
    pub producer: TimelineProducer,   // StructLogs { step_limit } | Replay { engine }
    pub events: Vec<AccessEvent>,     // مرتبة بـseq تصاعديًا، بلا فجوات
}

pub struct AccessEvent {
    pub seq: u32,
    pub frame: FrameId,
    pub pc: Option<u32>,
    pub kind: AccessKind,
}

pub enum AccessKind {
    CallEnter { to: Address, code: Address, value: U256, kind: FrameKind },
    CallExit  { status: FrameStatus },
    SLoad  { addr: Address, slot: B256, value: B256 },
    SStore { addr: Address, slot: B256, old: B256, new: B256 },
    Log    { addr: Address, topics: Vec<B256> },
    Create { addr: Address },
    SelfDestruct { addr: Address, beneficiary: Address },
}
```

`producer` جزء من البنية عن قصد: أي evidence مشتق من timeline يجب أن يذكر من أنتجه، لأن مصداقيته تختلف (07 §4).

> **تصحيحان فرضهما التنفيذ (`F-a`)، لا التصميم:**
>
> 1. **`SStore.old` اختيارية.** الصيغة أعلاه تجعلها `B256` غير اختياري، والقياس يكذّبه: `structLogs` تسجّل على خطوة `SSTORE` القيمة **اللاحقة** (57/57 — `12 §T-4`)، فالسابقة تُشتق من `SLOAD` أو `SSTORE` أسبق لنفس `(العنوان, الـslot)`. **أربع كتابات من سبع وخمسين لا سابق لها داخل التتبّع**. النوع المنفَّذ `Option<B256>`، والاختبار `some_sstores_have_no_derivable_previous_value` يثبّت الرقم.
>
> 2. **`frame` ليس `FrameId`.** المقابلة بين معرّفات الـtimeline ومعرّفات `ExecutionTree` **غير ثابتة**: إطارات تظهر في `callTracer` بلا خطوة EVM واحدة — نداء precompile، وتحويل ETH إلى حساب بلا شفرة، ورُصدت حالتان في `0003`. النوع المنفَّذ `TimelineFrameId` منفصل، ولا يُدّعى تطابق لم يُقس.
>
> و`Create` و`SelfDestruct` **غير منفَّذتين**: صفر حالة في الأدلة، والمنتِج يتوقف عندهما صراحةً (`F-h`) بدل تخمين عنوان لا يُقرأ من المكدس.

---

## 6. `reentrancy.classic` — التعريف التنفيذي

**الشرط الكامل (كله لازم يتحقق):**

| # | الشرط | كيف يُقاس على الـtimeline |
|---|---|---|
| R1 | إطار `F_outer` بـ`(code_address, selector)` معيّن | من `CallEnter` |
| R2 | إطار لاحق `F_inner` في سلالة `F_outer` بنفس `(address, code_address, selector)` | مقارنة مباشرة |
| R3 | بينهما `CallEnter` لعقد **خارجي** (`code_address` مختلف) نشأ من `F_outer` | ترتيب `seq` |
| R4 | `SLoad(addr=address(F_outer), slot=S)` بـ`seq` **قبل** R3 | بحث في الأحداث |
| R5 | `SStore(addr, S)` بـ`seq` **بعد** خروج R3 | بحث في الأحداث |
| R6 | داخل `F_inner`: `SLoad(addr, S)` قبل أي `SStore(addr, S)`، وبقيمة تساوي ما قبل R5 | مقارنة قيم |

**نفي صريح (لا تُطلق الإشارة):**
- `F_inner` تحت `StaticCall` (لا يمكن أن يكتب) → لا candidate.
- الـcall الخارجي في R3 فشل (`status != Success`) وردّ التنفيذ للخلف.
- `SStore` في R5 لا يمس نفس `(addr, S)` المقروء في R4.
- وجود حارس: نفس الـslot كُتب بقيمة non-zero قبل R3 وأُعيد بعده (نمط mutex شائع) → لا candidate، مع تسجيل السبب `GUARD_DETECTED`.

**Evidence المطلوب لكل candidate (بالضبط، لا أقل):**

| ID | النوع | المحتوى |
|---|---|---|
| E1 | `EXTERNAL_CALL` | `frame_id`، seq، `from → to`، value |
| E2 | `STATE_READ_BEFORE_CALL` | `(addr, slot, value, seq)` |
| E3 | `STATE_WRITE_AFTER_CALL` | `(addr, slot, old, new, seq)` |
| E4 | `REENTRY` | `F_outer.id → F_inner.id`، السلالة الكاملة |
| E5 | `STALE_READ` | القراءة داخل `F_inner` والقيمة القديمة |

`Finding` ناقص أي عنصر من E1..E5 = **غير صالح بنيويًا** ويُرفض قبل الوصول للـProof Engine. ده إنفاذ INV-1 على مستوى الأنواع.

---

## 7. `Claim → Evidence → Reproduction → Verification → Verdict` (D-06)

خمسة أنواع منفصلة، لكل منها مالك مختلف. لا نوع منها يحسب الـverdict لنفسه.

```text
┌────────────┐   evmx-detectors   ┌────────────┐
│   Claim    │◄───────────────────│  Evidence  │
└─────┬──────┘                    └──────┬─────┘
      │                                  │
      └──────────────┬───────────────────┘
                     ▼            evmx-proof
              ┌──────────────┐
              │Reproduction  │  (Witness + Environment + Replay)
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │ Verification │  (V1..V8 — فحوص مستقلة)
              └──────┬───────┘
                     ▼
              ┌──────────────┐
              │   Verdict    │  ← دالة نقية من الثلاثة أعلاه
              └──────────────┘
```

```rust
pub fn decide(
    ev: &EvidenceReport,
    rep: Option<&Reproduction>,
    ver: &VerificationReport,
) -> Verdict;    // دالة نقية، بلا I/O، مغطاة باختبارات جدول الحقيقة كاملًا
```

جدول الحقيقة الكامل + قاموس الـverdicts: `05 §6`.

---

## 8. الأخطاء

- كل library crate تعرّف `enum` أخطائها بـ`thiserror`، ولا تستخدم `anyhow` إطلاقًا.
- `evmx-cli` وحدها تستخدم `anyhow` لتجميع الأخطاء وربطها بأكواد الخروج.
- أخطاء الـdomain (`E_TX_NOT_MINED`, `E_PROVIDER_CAPABILITY`, `WitnessMiss`, `EvidenceConflict`, ...) في `evmx-core` لأن أكثر من crate تُنتجها.
- **ممنوع `unwrap()` / `expect()` / `panic!()`** خارج الاختبارات وخارج شرط ثابت مستحيل مع تعليق يشرح لماذا هو مستحيل.

---

## 9. الحتمية كقيد معماري

| القاعدة | الإنفاذ |
|---|---|
| لا وقت جدار، لا عشوائية، لا HashMap iteration في أي مسار يصل للـartifact | مراجعة + `BTreeMap` افتراضيًا في أنواع الـartifact |
| ترتيب المجموعات محدد صراحة (ترتيب التنفيذ أو ترتيب canonical) | نوع البيانات نفسه (`Vec` مرتبة، لا `HashSet`) |
| التوازي مسموح في الجلب فقط، وتُعاد النتائج لترتيب ثابت قبل أي معالجة | `join_all` ثم `sort_by_key` |
| `run_id` وأي معرّف جلسة يعيش في الـlogs فقط | لا يوجد حقل له في schema الـartifact |

> لو أضفت خاصية وكسرت أي بند هنا، الـartifact يتوقف عن كونه proof. ده مش تفضيل أسلوبي.
