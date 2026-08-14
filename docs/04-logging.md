# 04 — Logging & Observability

> الهدف: نعرف **بالضبط** إيه اللي حصل في تشغيلة معيّنة، بدون أن نبطّئ التنفيذ، وبدون أن نسرّب سرًا، وبدون أن نلوّث الـartifact.

---

## 1. القواعد الحاكمة

| # | القاعدة |
|---|---|
| L-1 | كل الـlogs على **stderr**. `stdout` للنتيجة فقط (D-15). |
| L-2 | لا `println!` / `eprintln!` / `dbg!` في أي library crate. `tracing` فقط. |
| L-3 | الـsubscriber يُهيَّأ **مرة واحدة** في `evmx-cli::main`. المكتبات لا تعرف شيئًا عن الإخراج. |
| L-4 | الكتابة **غير حظرية** عبر `tracing-appender::NonBlocking`. |
| L-5 | لا شيء من الـlogs يدخل الـ`.evmxproof` أبدًا، والعكس: أي حقل في الـartifact لا يُشتق من log. |
| L-6 | ممنوع تسجيل: URL المزوّد، أي API key، أي header، أي بايت من `Authorization`. |

---

## 2. المستويات — أربعة فقط، بتعريف صارم

| المستوى | متى بالضبط | مثال |
|---|---|---|
| `error` | العملية فشلت ولن تكتمل | فشل الاتصال بعد كل المحاولات، witness ناقص |
| `warn` | العملية ستكتمل لكن بجودة أقل، أو حالة تستحق تحقيقًا | `EVIDENCE_CONFLICT`، تجاوز حد الخطوات، تراجع لمصدر أضعف |
| `info` | معالم دورة الحياة التي يهتم بها المستخدم | بداية/نهاية كل Stage، حجم الشجرة، الـverdict النهائي |
| `debug` | تفاصيل للمطوّر | كل استدعاء RPC وزمنه، كل خطوة في الـtimeline |

**لا يوجد `trace`.** المستوى الخامس دائمًا يتحول لمكب. لو احتجت تفصيلًا أعمق من `debug`، اكتب fixture ولا تكتب log.

الافتراضي: `info`. يُضبط بـ`EVMX_LOG` (صيغة `EnvFilter`) أو `-v` / `-vv`.

```bash
EVMX_LOG=evmx_rpc=debug,evmx_proof=debug evmx prove 0xabc...
```

---

## 3. الـSpans تطابق المراحل

كل Stage في `02` = span. التداخل يعطي شجرة زمنية مقروءة بلا مجهود.

```text
run
└── stage.acquisition   { tx_hash }
    ├── rpc.call        { method, attempt, bytes, ms }
    └── rpc.call        { ... }
└── stage.structuring   { tx_hash, frames, max_depth }
└── stage.state         { tx_hash, slots_changed, accounts_touched }
└── stage.detection     { tx_hash, detector, detector_version }
└── stage.proof         { tx_hash, engine, witness_entries }
    ├── replay.run      { pass = 1 }
    └── replay.run      { pass = 2 }      ← فحص الحتمية
```

### الحقول القياسية (نفس الاسم في كل مكان)

| الحقل | النوع | ملاحظة |
|---|---|---|
| `tx_hash` | string | مختصر في العرض البشري، كامل في JSON |
| `block` | u64 | |
| `stage` | string | acquisition / structuring / state / detection / proof / verify |
| `frame_id`, `frame_depth` | u32/u16 | داخل الشجرة |
| `seq` | u32 | داخل الـtimeline |
| `detector`, `detector_version` | string/u32 | |
| `source_id` | string | `S1`.. — يربط أي سطر log بمصدر خام محدد |
| `provider_fingerprint` | string | **بدل** URL المزوّد |
| `run_id` | string | معرّف التشغيلة. **يعيش هنا فقط** (§1 L-5، وقاعدة الحتمية 03 §9) |
| `elapsed_ms` | u64 | |

> `source_id` هو أهم حقل: يخلي أي شكوى ("الأداة قالت كذا") قابلة للتتبع من السطر إلى البايتات الخام.

---

## 4. التهيئة

```rust
// evmx-cli
let (writer, _guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
    .lossy(false)                 // في CI: لا نقبل إسقاط سطور
    .finish(std::io::stderr());

tracing_subscriber::registry()
    .with(EnvFilter::try_from_env("EVMX_LOG").unwrap_or_else(|_| EnvFilter::new("info")))
    .with(fmt::layer().with_writer(writer).with_ansi(atty).json_if(opts.log_json))
    .init();
// _guard يُحفظ حتى نهاية main — إسقاطه مبكرًا يبتلع آخر السطور
```

**مصائد معروفة، موثَّقة عمدًا:**
1. إسقاط `_guard` مبكرًا ⇒ ضياع الـlogs الأخيرة، وغالبًا هي الأهم عند الفشل. يُحفظ في `main` لآخر سطر.
2. `lossy(true)` (الافتراضي) يسقط سطورًا تحت الضغط بصمت. نضبطه `false`، والضغط يظهر كبطء لا كفجوة.
3. `--format json` (stdout) و`--log-json` (stderr) **مفتاحان منفصلان**. خلطهما يكسر الـpiping.

---

## 5. منع تسريب الأسرار

| الخطر | الإجراء |
|---|---|
| مفتاح API في URL المزوّد | `ProviderIdentity` **لا تحتفظ بالـURL أصلًا**. الحقل الوحيد المتاح هو `provider_fingerprint = keccak256(host)`. المنع على مستوى النوع، لا على مستوى الانضباط |
| مفتاح في متغير بيئة يُطبع عند الخطأ | أخطاء `evmx-rpc` لا تحمل الـURL؛ اختبار يؤكد أن `Display` لأي `RpcError` لا يحتوي `://` |
| تسريب في رسالة خطأ من `alloy` | نغلّف أخطاء الـtransport ولا نمررها بـ`Display` الخام؛ نستخرج النوع والكود فقط |
| مسارات ملفات المستخدم في الـartifact | الـartifact لا يحتوي مسارات إطلاقًا (05 §3) |

**اختبار ملزم:** `no_secret_in_logs` — يشغّل مسارًا كاملًا على `MockProvider` بـURL يحوي `?key=SECRET123`، يلتقط stderr، ويؤكد غياب `SECRET123` وغياب `://`.

---

## 6. الأداء

- الـlogging لا يجوز أن يظهر في الـhot path لبناء الشجرة أو الـtimeline. سطر `debug` داخل حلقة على مئات الآلاف من الخطوات = خطأ تصميم. البديل: عدّاد يُسجَّل مرة عند نهاية الـspan.
- تكوين حقول مكلفة (تسلسل شجرة كاملة) يجب أن يمر بفحص المستوى أولًا، لأن `tracing` يُقيّم الوسائط.
- قياس مقبول: تشغيل بـ`info` مقابل تشغيل بلا logs — الفرق < 2% في الزمن الكلي.

---

## 7. ماذا **لا** نبني الآن

- لا metrics backend، لا OpenTelemetry، لا exporters. سطر واحد في `PROJECT_MAP` §ORPHANS لو احتجناه لاحقًا.
- لا ملفات log دوّارة على القرص. المستخدم يعيد التوجيه بنفسه لو أراد: `evmx prove 0x… 2> run.log`.
