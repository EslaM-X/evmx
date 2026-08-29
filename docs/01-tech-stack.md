# 01 — Tech Stack

> كل الإصدارات أدناه تم التحقق منها من `crates.io` و`blog.rust-lang.org` بتاريخ **2026-08-13**.
> القاعدة: نثبّت إصدارًا **مستقرًا معروف التاريخ**، ولا نكتب `*` ولا `latest` في أي `Cargo.toml`.

---

## 1. Toolchain

| العنصر | القيمة | التاريخ | المبرر |
|---|---|---|---|
| Rust stable | **1.97.1** | 2026-07-16 | آخر stable وقت التثبيت |
| MSRV (مثبتة) | **1.91.0** | — | `revm 42.0.1` يطلب 1.91.0، و`alloy` MSRV = 1.91. لا نستطيع النزول تحتها |
| Edition | **2024** | — | مستقرة منذ 1.85؛ لا سبب لبدء مشروع جديد على 2021 |
| `rust-toolchain.toml` | `channel = "1.97.1"` | — | بناء قابل لإعادة الإنتاج على كل جهاز وفي CI |

```toml
# rust-toolchain.toml
[toolchain]
channel = "1.97.1"
components = ["rustfmt", "clippy"]
```

> **قاعدة:** رفع الـMSRV = تغيير يستحق سطرًا في `PROJECT_MAP` §DECISIONS. مش قرار عابر.

---

## 2. الاعتمادات المعتمدة

### 2.1 Ethereum layer

| Crate | الإصدار | التاريخ | الدور |
|---|---|---|---|
| `alloy-primitives` | **1.6.1** | 2026-07-16 | `Address`, `B256`, `U256`, `Bytes`, `keccak256`. الأساس المشترك الوحيد |
| `alloy-provider` | **2.4.1** | 2026-08-13 | `Provider` trait، استدعاءات JSON-RPC |
| `alloy-rpc-client` | 2.4.x | — | طبقة الـclient تحت الـprovider (batching) |
| `alloy-transport-http` | 2.4.x | — | HTTP transport؛ نحتاج الوصول للـbytes الخام (D-11) |
| `alloy-rpc-types-eth` | 2.4.x | — | أنواع `eth_*` (Transaction, Receipt, Block) |
| `alloy-rpc-types-trace` | **2.4.1** | 2026-08-13 | أنواع `debug_*`: `CallFrame`, `PreStateFrame`, `GethTrace` |
| `alloy-dyn-abi` | 1.6.x | — | فك الـcalldata في v0.2 (dynamic، بدون توليد كود) |
| `alloy-json-abi` | 1.6.x | — | تمثيل الـABI للقاموس المحلي للـselectors |
| `revm` | **42.0.1** | 2026-07 | محرك إعادة التنفيذ في v0.5. MSRV 1.91.0 |

**ملاحظتان مهمتان:**

1. `alloy` (الـmeta-crate، حاليًا **2.4.1**) **ممنوع**. نعتمد الـcrates الفردية فقط. السبب: الـmeta-crate يجرّ signers وnetwork stacks لا نحتاجها، ويخلي الـdependency direction غير مقروء من `Cargo.toml`.
2. عائلتا الإصدارات مختلفتان عمدًا: `alloy-core` (primitives, sol-types, dyn-abi) على **1.6.x**، وطبقة الـRPC/provider على **2.4.x**. ده طبيعي وليس خطأ — لا تحاول توحيدهم.
3. الإصدارات المعلَّمة `x` أعلاه على نفس release train المؤكَّد (2.4.1 / 1.6.1) لكن لم أتحقق من رقمها فردًا؛ تُثبَّت بـ`cargo add` عند أول commit وتُسجَّل هنا بتاريخها.

### 2.2 Runtime & CLI

| Crate | الإصدار | التاريخ | الدور |
|---|---|---|---|
| `tokio` | **1.53.1** | 2026-07-20 | async runtime. features: `rt-multi-thread`, `macros`, `fs`, `time` فقط |
| `clap` | **4.6.6** | 2026-08-06 | CLI. `derive` + `env` |
| `serde` | **1.0.229** | 2026-07-18 | `derive` |
| `serde_json` | **1.0.151** | 2026-07-20 | JSON. يُستخدم للقراءة والكتابة، لكن الـcanonical writer بتاعنا (راجع 05 §4) |

### 2.3 Observability & errors

| Crate | الإصدار | التاريخ | الدور |
|---|---|---|---|
| `tracing` | **0.1.44** | 2025-12-18 | الـfacade. لا `log`، ولا `println!` في المكتبات |
| `tracing-subscriber` | **0.3.23** | 2026-03-13 | `EnvFilter` + `fmt` + `json` |
| `tracing-appender` | **0.2.5** | 2026-04-17 | `NonBlocking` writer (راجع 04) |
| `thiserror` | **2.0.20** | 2026-08-08 | أخطاء المكتبات (typed) |
| `anyhow` | **1.0.104** | 2026-07-18 | **في `evmx-cli` فقط**. ممنوع في أي library crate |

### 2.4 Testing

| Crate | الإصدار | التاريخ | الدور |
|---|---|---|---|
| `insta` | **1.48.0** | 2026-06-11 | snapshot testing لشجرة التنفيذ والـdiff — لم يُستخدم بعد |
| `wiremock` | **0.6.5** | 2025-08-24 | HTTP mocking لاختبار `evmx-rpc` بدون شبكة — لم يُستخدم بعد |
| `sha2` | **0.10.9** | — | **dev-dependency فقط.** أُضيف في v0.1 لسبب واحد: `canonical_trace_hash` في الـfixtures المجمَّدة أنتجته أدوات PowerShell بـsha256، فمقارنة مخرج Rust به تتطلب نفس الخوارزمية. محرك الإثبات نفسه يستخدم `keccak256` (D-10) عبر `alloy-primitives`، ولا تداخل بين المسارين لأن هذا المسار لا يُنتج proof artifacts |

> الـfixtures المحفوظة (08) هي خط الدفاع الأول؛ `wiremock` لاختبار سلوك الـtransport نفسه (retries, timeouts, malformed body) مش لاختبار المنطق.

---

## 3. مصفوفة الاعتمادية لكل crate (ملزمة)

القاعدة: **لا تعتمد crate كاملة لو محتاج primitive واحد.** أي إضافة سطر هنا تحتاج مبررًا في الـPR.

```text
evmx-core
  └── alloy-primitives, serde, serde_json, thiserror
      ← serde_json للـtokenizer فقط (feature: unbounded_depth).
        القواعد الصارمة والكتابة الـcanonical مكتوبة فوقه، لا به.

evmx-rpc
  └── evmx-core
  └── serde, serde_json, thiserror
  └── ureq  (اختيارية: feature `live`)   ← عميل HTTP **حاجب**
  └── flate2, sha2 (اختياريتان: feature `recorded`)

  ← **`alloy-*` و`tokio` أُسقطت.** والسبب حدُّ الـcrate نفسه في `03 §2`:
    ممنوع عليها **تفسير المحتوى**. و`alloy` يفسّر — يحوّل الردّ إلى أنواع
    مطبوعة، فتُعاد تسلسلته ببايتات غير التي وصلت، فينهار الهاش وتنهار
    إعادة الإنتاج التي بُنيت الطبقة لأجلها.
    ونداءان JSON-RPC متتاليان لا يحتاجان وقت تشغيل غير متزامن. فلا `tokio`.

evmx-api
  └── evmx-analysis, evmx-rpc, evmx-report, serde_json
  └── tiny_http   ← خادم HTTP **حاجب ورقيق**. مِحوَلٌ لا أكثر: يفكّ الطلب،
                    ويستدعي المعالج القائم، ويكتب JSON أو HTML. ولا منطق فيه.

evmx-report
  └── evmx-analysis        ← **وحدها. صفر تبعية خارجية.**
  └── dev: evmx-rpc (recorded), evmx-core

  ← **لماذا crate رابعة ولم تُدمج في `evmx-analysis`.** مخرَج التحليل عقدٌ
    آليّ مستقرّ يعتمد عليه مستهلك؛ والعرضُ يتبدّل بتبدّل من يقرأ. ودمجُهما
    يجعل تغييرَ صياغةٍ في التقرير يكسر عقدًا مع مستهلك. والفصل يمنع ذلك
    **بالبناء** لا بالانضباط.
  ← **ولا مولّد قوالب.** الـHTML مكتوب باليد: قالبٌ خارجي كان سيضيف تبعيةً
    ولغةً ثانية مقابل توفيرٍ لا يُذكر في ملفٍ واحد. والصفحة **قائمة بذاتها**
    بلا أي أصل خارجي — تقريرٌ جنائيّ يُؤرشف ويُفتح بعد سنة بلا شبكة، وأصلٌ
    خارجيّ واحد يكسر ذلك.

evmx-trace
  └── evmx-core, alloy-primitives, thiserror
  └── dev: sha2, serde_json, flate2   ← flate2 لفكّ ضغط S6 المخزَّنة .gz
      serde, serde_json, tracing

evmx-state
  └── evmx-core            ← فقط (D-b). لا evmx-trace:
                             مدخلات v0.3-a لا يمر شيء منها عبر شجرة التنفيذ،
                             وتفسير ERC-20 الإيصال أنسب له (10 §S-7 و§3).
                             تُضاف عند حاجة فعلية لا تحسبًا.

evmx-detectors
  └── evmx-core, evmx-trace, evmx-state
  └── alloy-primitives, serde, tracing
      ← ممنوع: أي شيء يلمس الشبكة أو الملفات

evmx-proof
  └── evmx-core, evmx-trace, evmx-state, evmx-detectors
  └── revm, alloy-primitives, serde, serde_json, tracing

evmx-cli
  └── الكل
  └── clap, tokio, tracing-subscriber, tracing-appender, anyhow
```

### مبررات الأسطر المضافة (`Backend v0.2`)

| التبعية | المكان | المبرر |
|---|---|---|
| `ureq` | `evmx-rpc` · feature `live` | عميل HTTP **متزامن**، يسلّم جسم الردّ نصًّا فتُحفظ البايتات كما وصلت. ولا يجرّ وقت تشغيل. |
| `tiny_http` | `evmx-api` | خادم **حاجب ورقيق**، معزول عن النواة. والمنطق كله في المكتبة (`03 §2`). |
| ~~`tokio`~~ | — | **لا تُضاف.** نداءان متتاليان لا يحتاجان تزامنًا. |
| ~~`alloy-*`~~ | — | **لا تُضاف.** الطبقة تحتاج **دليلًا خامًا** لا تفسيرًا مطبوعًا، وإعادةُ التسلسل تكسر الهاش. |

> والقاعدة أعلاه — «لا تعتمد crate كاملة لو محتاج primitive واحد» — تُطبَّق
> هنا في الاتجاهين: تُضاف اثنتان، **وتُسقَط أربع** كانت مخطَّطة.

**فحوص CI الملزمة:**
- `cargo tree -i evmx-rpc` يجب ألا يظهر تحت `evmx-detectors`.
- `cargo deny check` — licenses + advisories + bans.
- `cargo clippy --workspace --all-targets -- -D warnings`.

---

## 4. القائمة الممنوعة (Deprecated / Banned)

| ممنوع | السبب | البديل |
|---|---|---|
| `ethers-rs` | مهجور؛ `alloy` هو إعادة كتابته الرسمية | `alloy-*` |
| `web3` | غير مصان | `alloy-provider` |
| `ethabi` | متجاوَز | `alloy-dyn-abi` / `alloy-json-abi` |
| `alloy` (meta-crate) | يجرّ اعتمادات لا نحتاجها ويخفي اتجاه الاعتمادية | crates فردية |
| `openssl` / `native-tls` | ألم في البناء عبر المنصات | `rustls` عبر feature الـtransport |
| `chrono` / أي وقت جدار في مسار الـartifact | يكسر الحتمية | لا وقت داخل الـcanonical document إطلاقًا (05 §3) |
| `rand` في مسار الـproof | يكسر الحتمية | لا يوجد استخدام مشروع |
| `unsafe` بدون مبرر مكتوب | — | `#![forbid(unsafe_code)]` في كل crate ما عدا استثناء موثَّق |
| أي مكالمة لـ`4byte.directory` أو label service | third-party labels غير موثوقة (07 INV-6) | قاموس selectors محلي مُضمَّن |
| أي SDK لـLLM داخل الـworkspace | AI ليس جزءًا من مسار الـverdict | خارج الـworkspace تمامًا |

---

## 5. Checklist قدرات المزوّد (OQ-01 — يُنفَّذ قبل أول سطر Rust)

قبل اختيار المزوّد، تحقق يدويًا بـ`curl` من كل بند وسجّل النتيجة في `docs/provider-eval.md`:

| # | القدرة | كيف تتحقق | لازم لـ |
|---|---|---|---|
| P-1 | `eth_getTransactionByHash` + `eth_getTransactionReceipt` | استدعاء مباشر | v0.1 |
| P-2 | `debug_traceTransaction` + `{"tracer":"callTracer"}` | على tx قديمة (> 128 block) | v0.1 |
| P-3 | `callTracer` مع `withLog: true` | مقارنة الـlogs بالـreceipt | v0.3 |
| P-4 | `prestateTracer` مع `{"diffMode": true}` | التحقق من وجود `pre` و`post` | v0.3 |
| P-5 | historical state عند block قديم | `nonce(sender, N-1) < nonce(sender, N)` لحساب أرسل معاملة في N — لا يمكن خداعه بادعاء | v0.3 |
| P-6 | `eth_getProof` عند block قديم | لتوثيق الـwitness | v0.5 |
| P-7 | struct logs مع `disableMemory:true` وحد للخطوات | قياس حجم الاستجابة الفعلي | v0.4 (RISK-01) |
| P-8 | `web3_clientVersion` | تسجيل هوية الـclient في الـproof | v0.5 |
| P-9 | batch requests | قياس التحسّن | أداء |
| P-10 | حدود المعدل والحجم | من وثائق المزوّد | التخطيط |

> **P-2 وP-4 وP-5 حاسمة.** لو مزوّد فشل فيها، هو مرفوض بغض النظر عن السعر.
> لو الاختيار self-hosted Geth: لازم `--gcmode=archive` وتفعيل namespace الـ`debug`، والقرص المطلوب كبير — قيّمه قبل الالتزام.

---

## 6. سياسة تحديث الاعتمادات

- تحديث الـpatch: مسموح في أي وقت، بشرط مرور الـFixtures Registry بالكامل.
- تحديث الـminor لـ`alloy-*` أو `revm`: يستدعي إعادة تشغيل الـregistry + مراجعة `05` (هل تغيّرت صيغة أي مصدر خام؟).
- تحديث الـmajor لـ`revm`: **يغيّر هوية محرك التنفيذ**، وبالتالي يُسجَّل في كل proof جديد كـ`producer.engine` مختلف. الـproofs القديمة تظل صالحة للتحقق بشرط توفر المحرك القديم أو الاكتفاء بالفحوص التي لا تحتاجه (05 §7).
- `Cargo.lock` **يُرفَع للمستودع**. المشروع ينتج binary، مش مكتبة.
