# PROJECT_MAP — EVMX Proof Engine

> الذاكرة الخارجية للمشروع. أي قرار معماري لا يوجد هنا = غير موجود.
> يُحدَّث مع كل تغيير في الـarchitecture، وقبل بداية كل milestone.

| | |
|---|---|
| **الحالة** | `ARCHITECTURE REVIEW — round 2` (لم تُجمَّد بعد) |
| **آخر تحديث** | 2026-08-13 |
| **النطاق المعتمد** | v0.1 → v0.5 |
| **الكود** | لم يبدأ. ممنوع كتابة Rust قبل `ARCHITECTURE FROZEN` |
| **لغة الوثائق** | عربية + مصطلحات إنجليزية. كل الـidentifiers والـschemas والـcode إنجليزي فقط |

---

## [DOCS INDEX]

| الملف | يجيب على |
|---|---|
| [01-tech-stack.md](01-tech-stack.md) | إيه بنستخدم، بأي إصدار، وليه — ومصفوفة الاعتمادية لكل crate |
| [02-system-flow.md](02-system-flow.md) | الرحلة من tx hash للـartifact، مرحلة بمرحلة، بشروط فشل صريحة |
| [03-architecture.md](03-architecture.md) | حدود الـcrates، العقود (traits)، نماذج البيانات، تعريف الـdetector |
| [04-logging.md](04-logging.md) | التتبع غير الحظري، الحقول القياسية، منع تسريب الأسرار |
| [05-proof-format.md](05-proof-format.md) | الـcanonicalization، مخطط `.evmxproof`، الـverdicts، معنى كل ✓ في `verify` |
| [06-milestones.md](06-milestones.md) | v0.1→v0.5 بمعايير نجاح مقيسة وخارج-النطاق صريح |
| [07-threat-model.md](07-threat-model.md) | حدود الثقة، سيناريوهات الهجوم، الثوابت الأمنية INV-1..INV-11 |
| [08-fixtures-registry.md](08-fixtures-registry.md) | الـregistry ككيان رسمي: المخطط، دورة الحياة، عقد CI |
| [09-v0.2-review.md](09-v0.2-review.md) | مراجعة v0.2 الثابتة: شجرة الاعتماديات، السطح العام، حدود الـAPI، وخمس نتائج |
| [10-v0.3-review.md](10-v0.3-review.md) | مراجعة v0.3 قبل الكود: نموذج الحالة المقيس، اتجاه الاعتمادية، وأصغر أساس قابل للبناء |
| [11-oq05-review.md](11-oq05-review.md) | `OQ-05` — دلالة تفويض EIP-7702 قبل v0.4. ستّ ملاحظات مقيسة من `0004`، وستة قرارات مطلوبة (E-a..E-f). لا كود. |

---

## [SCOPE]

### داخل النطاق
- Ethereum mainnet + public testnets (Sepolia, Holesky/ما يخلفها).
- معاملات **تاريخية مُعدَّنة** فقط.
- مصدر التنفيذ: JSON-RPC من execution client واحد في v0.1–v0.5.
- Reproduction = إعادة تنفيذ محلية عند نفس الـblock من witness مسجَّل.
- detector واحد فقط: reentrancy (classic، single-transaction).

### خارج النطاق (v0.x)
- EVM-equivalent chains (L2s, sidechains) — التصميم لا يمنعها، لكن لا تُختبَر ولا تُدعَم.
- pending / simulated transactions.
- cross-transaction و cross-block attacks (read-only reentrancy عبر معاملات منفصلة).
- fuzzing (v0.7)، differential across clients (v0.8)، EELS oracle (v0.9).
- أي استخدام لـAI في مسار الـverdict — إلى الأبد. راجع `07-threat-model.md` INV-9.

---

## [TECH_STACK] — ملخص

Rust stable **1.97.1**، MSRV مثبتة على **1.91.0**، edition **2024**.
الاعتماد الأساسي: `alloy-*` (granular، ممنوع الـmeta-crate)، `revm 42.0.1`، `clap 4.6.6`، `tokio 1.53.1`، `tracing 0.1.44`.
`ethers-rs` ممنوع. القائمة الكاملة والمبررات ومصفوفة الاعتمادية لكل crate: **[01-tech-stack.md](01-tech-stack.md)**.

---

## [SYSTEM_FLOW] — ملخص

```text
tx hash
   │
   ▼
evmx-rpc ──────► RawSource (bytes + raw_hash)      [eth_getTransaction*, debug_trace*]
   │
   ▼
evmx-trace ────► ExecutionTree (Frames, arena)
   │
   ├──────────► AccessTimeline (ترتيب SLOAD/SSTORE/CALL)   ◄── v0.4
   ▼
evmx-state ────► StateDiff + StateEvidence{Rpc|Trace|Replay}
   │
   ▼
evmx-detectors► Claim + Evidence[]                  → verdict = PATTERN_CANDIDATE
   │
   ▼
evmx-proof ────► Witness → Reproduction → Verification → Verdict
   │
   ▼
.evmxproof ────► evmx verify (offline strict / --online)
```

التفصيل الكامل بالأهداف القابلة للتحقق: **[02-system-flow.md](02-system-flow.md)**.

---

## [ARCHITECTURE] — شجرة الـcrates

```text
evmx/
├── crates/
│   ├── evmx-core/         الأنواع المشتركة فعليًا + أخطاء الـdomain + قواعد canonicalization
│   ├── evmx-rpc/          TraceProvider trait + HttpProvider + MockProvider
│   ├── evmx-trace/        RawTrace → ExecutionTree → AccessTimeline
│   ├── evmx-state/        StateDiff + StateEvidence + token interpretation
│   ├── evmx-detectors/    Detector trait + reentrancy.classic (منطق نقي، لا I/O)
│   ├── evmx-proof/        Witness + Replay (revm) + Verifier + .evmxproof I/O
│   └── evmx-cli/          clap + tracing init + stdout/stderr contract
├── tests/
│   └── fixtures/          Fixtures Registry (كيان رسمي — 08)
├── tools/
│   └── rpc-provider-check.ps1   أداة حسم OQ-01 (لا علاقة لها بالـruntime)
├── docs/
├── Cargo.toml             workspace
├── rust-toolchain.toml    1.97.1
└── deny.toml
```

### اتجاه الاعتمادية (ملزم)

```text
evmx-cli
   ↓
evmx-proof
   ↓
evmx-detectors
   ↓
evmx-trace ── evmx-state ── evmx-rpc
   ↓             ↓             ↓
        evmx-core (لا يعتمد على أي crate داخلي)
```

- **ممنوع circular dependencies.** يُفرَض بالـworkspace graph + فحص `cargo tree` في CI.
- `evmx-detectors` **ممنوع** أن يعتمد على `evmx-rpc`. الـdetector يستقبل IR جاهز ولا يعرف الشبكة.
- `evmx-core` لا يحتوي إلا الأنواع المستخدمة في **crateين أو أكثر فعليًا**. لا micro-files، ولا trait لكود يُستدعى مرة واحدة.

التفصيل + عقود الواجهات + نماذج البيانات: **[03-architecture.md](03-architecture.md)**.

---

## [DECISIONS] — سجل القرارات

| ID | القرار | الحالة | المبرر المختصر |
|---|---|---|---|
| D-01 | Rust + workspace من 7 crates | FROZEN | أداء، EVM ecosystem، revm/alloy |
| D-02 | `alloy` granular بدل `ethers-rs` وبدل الـmeta-crate | FROZEN | ethers مهجور؛ الـmeta-crate يجرّ اعتمادات لا نحتاجها |
| D-03 | `TraceProvider` trait كنقطة عزل وحيدة عن الشبكة | FROZEN | تبديل المزوّد/الclient لاحقًا بدون لمس المنطق |
| D-04 | StateEvidence بثلاثة مصادر + authority ladder | FROZEN | prestateTracer وحده لا يكفي (مراجعة #1) |
| D-05 | Canonicalization مواصفة مستقلة بإصدار مستقل | FROZEN | بدونها الـartifact مجرد JSON report (مراجعة #2) |
| D-06 | فصل Claim → Evidence → Reproduction → Verification → Verdict | FROZEN | يسمح بـ"الdetector قال candidate والproof رفض" (مراجعة #3) |
| D-07 | `PROOF_VERIFIED` بدل `CONFIRMED` + scope statement إجباري | FROZEN | إثبات سلوك ≠ إثبات exploitability (مراجعة #4) |
| D-08 | envelope كامل للـreproduction + **witness مضمّن** | FROZEN | reproducibility حقيقية + verify يعمل offline (مراجعة #5) |
| D-09 | Fixtures Registry كيان رسمي بـmetadata وregistry index | FROZEN | regression suite حقيقي (مراجعة #7) |
| D-10 | keccak256 لكل الـhashing؛ لا sha2 | FROZEN | متاح في alloy-primitives، domain-native، dependency أقل |
| D-11 | raw sources تُهَش كـ**bytes كما وصلت**، لا re-serialization | FROZEN | يمنع فئة كاملة من عدم التطابق |
| D-12 | fork engine = `revm` in-process، لا Anvil subprocess | RECOMMENDED | determinism، التقاط الwitness طبيعي، لا بيئة عملية خارجية |
| D-13 | AccessTimeline له producer قابل للتبديل؛ structLogs في v0.4، revm في v0.5 | RECOMMENDED | راجع RISK-01 أدناه |
| D-14 | selector→signature من قاموس محلي مُضمَّن، لا 4byte.directory | FROZEN | third-party labels غير موثوقة (07 INV-6) |
| D-15 | stdout = مخرجات machine-readable فقط؛ stderr = logs | FROZEN | pipe-ability + لا تلوّث للـartifacts |
| D-16 | v0.3 تنقسم: `a` offline قابلة للتحقق الآن، `b` محجوبة على OQ-01 | FROZEN | معيار v0.3-1 لا مصدر له في أي fixture (10 §S-1) |
| D-17 | `evmx-state → evmx-core` فقط، بلا `evmx-trace` | FROZEN | لا شيء من مدخلات v0.3-a يمر عبر شجرة التنفيذ (10 §3) |
| D-18 | `AccessTimeline` تُنقل من v0.3 إلى v0.4 | FROZEN | واجهة بلا منفِّذ ولا مستهلك = تخمين متصلّب (10 §4) |
| D-19 | معيار v0.3-5 (تطبيع DATA32) يُوسم **بنيويًا** لا mainnet-validated | FROZEN | 51/51 قيمة storage مبطّنة أصلًا؛ التطبيع دالة هوية على أدلتنا (10 §S-6) |
| D-20 | `StateDiff` نموذج **فرق صريح**، وممنوع أن يدّعي أنه state snapshot | FROZEN | `post` دلتا؛ غياب حقل = «لم يتغيّر» لا «صفر». `Delta` بثلاث حالات صريحة |
| D-21 | لا provider abstraction ولا RPC evidence types قبل وصول أول مصدر حقيقي | FROZEN | الـAPI تُشتق من بيانات فعلية. `EvidenceSource` بحالة واحدة حتى يصل مصدر ثانٍ |
| D-22 | `Delta` يصف **التقرير** لا العالم: غياب حقل من `post` = «لا تغيير مُبلَّغًا عنه» | FROZEN | استنتاج «لم يتغيّر» يحتاج افتراض تمام تقرير الـtracer، وهو غير مُتحقَّق بمصدر ثانٍ. الواجهة تفصل `reported_after()` عن `after_assuming_complete_post()` (10 §7.1) |
| D-23 | حدود سلطة Commit 2 مثبَّتة قبله: `UNEXPLAINED_DELTA` مخرَج لا خطأ · `UNTRUSTED_INTERPRETATION` لا يُنزع · تقاطع الـnonce مربوط بـ`tx.from` | FROZEN | 0004 فيها **حسابان** بتغيّر nonce، الثاني سلطة تفويض 7702 لا المُرسِل — التعميم مكذَّب بدليل (10 §7.6) |
| D-24 | الطول الفردي مشروع في `DATA32` (CV-06) وخطأ في `DATA` (CV-10) — قاعدتان لنوعين لا تعارض | FROZEN | `05 §3.2` حسمها قبل النقاش. صُحّحت صياغة `06 v0.3-5` وأُضيفت اختبارات باسم المتجهات؛ **لا تغيير في السلوك** (10 §7.4) |
| D-25 | تفسير ERC-20 مغلَّف في `UntrustedInterpretation<T>` بلا `into_inner`/`Deref`/`AsRef` | FROZEN | الوسم مفروض بالنوع لا بتعليق: كل وصول يمر بدالة اسمها `interpretation()`، فلا يُستعمل تفسير كأنه دليل |
| D-26 | `TransactionFacts`/`ReceiptFacts` **استخراج** لا نمذجة، فلا رفض للحقول غير المستعمَلة | FROZEN | الصرامة على المفاتيح المجهولة في `diff.rs` لأنه ينمذج الكائن كاملًا؛ تطبيقها هنا كان سيكسر القراءة على `authorizationList` في `0004` وحدها |
| D-27 | معادلة الرصيد **تقاطع تحت نموذج «المُرسِل دافع صافٍ»**، وتسميتها invariant ممنوعة | FROZEN | عقد يرسل ETH للمُرسِل يكسرها بلا خطأ في أي مصدر. حارس يرفض `invariant` في شفرة `crosscheck.rs` (10 §9.1) |
| D-28 | أدلة كل commit تُنتَج بـ`tools/build-evidence.ps1`: بصمة مصدر قبل/بعد + دليل بناء جديد + هاش كل ثنائي | FROZEN | «الشجرة نظيفة» لا يثبت أن الـartifacts من المصدر الحالي (10 §9.3) |
| D-29 | ادعاء «أُعيد بناء crates المشروع من مصدرها» لا يُغلق إلا على `BUILD EVIDENCE OK`؛ و`BLOCKED` دليل بيئي **لا يُحوَّل بإعادة المحاولة** | FROZEN | أُسقطت إعادة المحاولة: نجاح بعد محاولتين محجوبتين كان يُقرأ نجاحًا نظيفًا. والنطاق مسمّى صراحةً — `cargo clean -p` لا بيئة كاملة (10 §10.1 و§10.6) |
| D-30 | بصمة الشجرة تُحسب بطريقتين مستقلتين (sha256 + blob-digest من git)، والأداة مثبَّتة بهاشها والتزامها | FROZEN | بصمة تنتجها أداة واحدة تشهد لنفسها؛ والثانية يعيد المراجع حسابها بـ`git ls-tree` بلا تشغيل شيء من عندنا (10 §10.2 و§10.3) |
| D-31 | `code_address` **مصدر الشفرة، وقد يكون غير مؤكَّد**. لا يُفترض `= to` في `CALL` | FROZEN | تفويض EIP-7702 ينفّذ شفرة عنوان آخر والشجرة لا ترى ذلك (11 §O-1 و§O-6). القيد على الـdetectors **مستنتَج** لا مقيس: لا detector مكتوب بعد |
| D-32 | `pre` في `diffMode` = الحسابات التي **تغيّرت**، لا التي لُمست | FROZEN | `tx.to` وهدف التفويض نُفِّذا وغابا عن `pre` في `0004` (11 §O-4) |
| D-33 | الـwitness **لا يُبنى** من `prestateTracer diffMode` وحده | FROZEN | الشفرة المنفَّذة غير موجودة في الدليل. قيد على `WitnessBuilder` في v0.5 (11 §O-5) |
| D-34 | تنفيذ D-31 في **v0.4** لا الآن؛ v0.2 المجمَّدة لا تُمسّ | FROZEN | القرار محسوم والتغيير مؤجَّل — إعادة فتح إصدار مجمَّد لقرار غير مستعجَل تكلفة بلا مقابل |

---

## [RISKS]

| ID | الخطر | الأثر | الاستجابة |
|---|---|---|---|
| RISK-01 | كشف الـreentrancy يحتاج **ترتيب** SLOAD/SSTORE مقابل CALL، وde لا يوفره `callTracer` ولا `prestateTracer` | v0.4 قد يحتاج قدرة RPC إضافية (structLogs) أو تقديم revm من v0.5 إلى v0.4 | `AccessTimeline` كواجهة مجرّدة من v0.3؛ producer أول = structLogs بحدود صارمة؛ producer ثانٍ = revm في v0.5 ويصبح الاثنان cross-check (INV-8) |
| RISK-02 | حجم استجابة structLogs لمعاملة كبيرة قد يصل لمئات الميجابايت | فشل ذاكرة / timeout | `disableMemory:true`، step cap صريح، streaming parse، وإسقاط المعاملة كـ`INCONCLUSIVE(TRACE_TOO_LARGE)` لا crash |
| RISK-03 | اختلاف صيغ `prestateTracer` بين clients/providers | كسر الـparser عند تبديل المزوّد | fixtures لكل client في الـregistry + `client_profile` في `evmx-rpc` |
| RISK-04 | المزوّد النهائي غير محدد؛ بعض المزوّدين يقيّدون `debug_*` | تعطيل v0.1 بالكامل | checklist القدرات في 01 §5 يُنفَّذ **قبل** أول سطر Rust |

---

## [ORPHANS & PENDING]

### أسئلة مفتوحة تمنع التجميد
- **OQ-01 — المزوّد النهائي.** لا يُختار بالاسم. يُحسم بتشغيل `tools/rpc-provider-check.ps1` على كل مرشّح وملء المصفوفة في [provider-eval.md](provider-eval.md). الأداة تعطي `ACCEPT` / `REJECT` / `INCONCLUSIVE`، وسقوط أي قدرة إجبارية = `REJECT` بلا تعويض. **آخر blocker فعلي أمام التجميد.**
- **OQ-02 — هل نقدّم revm من v0.5 إلى v0.4؟** مرتبط بـRISK-01. القرار عند نهاية v0.3 ببيانات حقيقية عن حجم structLogs على fixtures.
- **OQ-03 — hardfork resolution.** كيف نحدد الـspec id للـblock تاريخيًا بدون شبكة (جدول مُضمَّن مقابل استعلام). مطلوب قبل v0.5.
- **OQ-05 — دلالة تفويض EIP-7702.** **محسوم جزئيًا (2026-08-14).** E-a..E-e مغلقة كـD-31..D-34 و`11 §5`. **الباقي `E-f` وحده: التقاط fixture لتفويض قائم من قبل يُنادى عليه — محجوب على OQ-01.** لم يعد مانعًا لـv0.4: القرار التصميمي محدَّد، وE-f fixture إضافية لا شرط.
- **OQ-04 — الـwitness لمعاملات ما قبل الهدف.** `REPLAY_PREFIX` (إعادة تنفيذ tx 0..i-1) مقابل `STATE_OVERRIDE`. الأول أصدق والثاني أرخص. القرار عند بداية v0.5.

### قيد بيئة: Application Control يحجب البناء داخل المشروع
على جهاز التطوير الحالي، سياسة Windows Application Control تحجب تشغيل ملفات الاختبار المبنية تحت `D:\New folder\evmx\target\` (`os error 4551`)، ويتكرر الحجب مع كل إعادة بناء تغيّر محتوى الـbinary. الحل المستخدم: بناء خارج المشروع.

**توسعة (2026-08-14):** الحجب يطال **سكربتات بناء الطرف الثالث** التي ينفّذها cargo، لا ثنائيات الاختبار وحدها. وهو **متقطّع**: أسقط ثلاث محاولات متتالية في تشغيلة على دليل بناء جديد كليًا، وغاب تمامًا في تشغيلة أخرى بالشروط نفسها. لذلك `tools/build-evidence.ps1` لا يعتمد عليه: يعيد بناء crates المشروع وحدها بـ`cargo clean -p` افتراضيًا، ويترك `-FreshTargetDir` خيارًا صريحًا. عدد محاولات كل بوابة يظهر في التقرير.

```bash
$env:CARGO_TARGET_DIR = "<مسار خارج المستودع>"; cargo test
```

قيد جهاز لا قيد مشروع، ولا أثر له على المستودع (`/target/` مستبعَد أصلًا).

### لا بيانات revert حقيقية
الـfixtures الثلاث كلها ناجحة (`status = 0x1`، صفر إطار فاشل). فكّ `Error(string)`/`Panic(uint256)` ومسار المقارنة مع `revertReason` مغطّيان بمدخلات مُصنَّعة فقط — `structural behavior only; no real fixture validation yet`. يلزم fixture بمعاملة فاشلة قبل الاعتماد على أي منهما.

### أنواع إطارات بلا fixture من mainnet
`CALLCODE` · `CREATE` · `CREATE2` · `SELFDESTRUCT` — تُحلَّل ويُشتق سياق تخزينها، ومغطاة باختبارات بنيوية على مدخلات مُصنَّعة. **لا ادعاء بأن الشكل الذي يصدره geth لها مطابق لما صنعناه.** يلزم fixture حقيقية لكل نوع قبل الاعتماد عليها. مطلوب قبل إغلاق v0.2 معيار 1.

### مؤجَّل بوعي (لا يُنفَّذ الآن)
- ترجمة الوثائق للإنجليزية عند أول release عام.
- `evmx incident` (التقرير الموحّد) — بعد v0.5.
- v0.6 proof verification المتبادل بين أدوات مختلفة، v0.7 fuzzing، v0.8 differential، v0.9 EELS.
- توقيع الـartifacts تشفيريًا (signed proofs) — مذكور في 07 كسطح هجوم، التنفيذ خارج v0.x.

### غير مربوط بعد (orphans)
- لا يوجد. أي نوع أو ملف يُنشأ بدون مالك في الشجرة أعلاه يُسجَّل هنا فورًا.

---

## [FREEZE GATE] — شروط `ARCHITECTURE FROZEN`

- [ ] `tools/rpc-provider-check.ps1` مُشغَّل على كل مرشّح، والمصفوفة في `provider-eval.md` ممتلئة.
- [ ] OQ-01 محسوم بناءً على المصفوفة ومسجَّل كـD-16.
- [x] `05-proof-format.md` فيه test vectors للـcanonicalization (≥ 12 حالة، شاملة `0x01` vs `0x1`).
      · CV-01..CV-18 مكتوبة. **أربعة منها فقط مُنفَّذة كاختبارات Rust** (CV-05/06/07/09/10 في `evmx-state`)؛ الباقي وثيقة بلا إنفاذ. البند يخص وجود المتجهات، وإنفاذها كاملًا شرط v0.5 لا هذا.
- [ ] `08-fixtures-registry.md` فيه 3 fixtures حقيقية مُسجَّلة فعلًا (positive / negative / edge).
      · **أربع** fixtures مجمَّدة، لكن **لا `detector_known_positive` بينها**: 0001 negative، و0002/0003/0004 حواف. البند يشترط positive صراحةً، فيبقى مفتوحًا. لا يُشطب بحجّة العدد.
- [ ] جدول الـverdict decision function مراجَع سطرًا بسطر.
- [ ] كل INV في `07-threat-model.md` له آلية إنفاذ محددة (مش نية).
- [ ] مراجعة معمارية أخيرة → تحديث هذا الملف إلى `FROZEN` مع التاريخ.

---

## [MAP CHANGELOG]

| التاريخ | التغيير |
|---|---|
| 2026-08-14 | **إغلاق E-a..E-e من مراجعة OQ-05.** `code_address` صار **مصدر الشفرة وقد يكون غير مؤكَّد** ولا يُفترض `= to` (D-31)، و`03 §4` صُحّح. و`pre` في diffMode = حسابات **تغيّرت** لا **لُمست** (D-32) — صُحّح في `10 §S-4` وفي ترويسة `diff.rs` و`StateDiff`. وقيد الـwitness نُقل إلى `06 v0.5` (D-33). والتنفيذ في v0.4 لا الآن (D-34). وصياغة أثر الـdetectors ضُبطت: **قيد تصميم مستنتَج** لا إثبات فشل — لا detector مكتوب بعد ولا قياس أُجري عليه. `E-f` وحدها تبقى محجوبة على OQ-01، وOQ-05 لم يعد مانعًا لـv0.4. |
| 2026-08-14 | **مراجعة `OQ-05` قبل v0.4** — [11-oq05-review.md](11-oq05-review.md). لا كود. أهم ما قيس: الشجرة **لا ترى التفويض إطلاقًا** (نداء `CALL` عادي)، والحساب المفوَّض **نفّذ شفرة عقد** فارتدّ بـ`Error(string)` — أي بنية `DELEGATECALL` بلا إعلانها. وإشارتا الكشف offline **كلٌّ ناقصة**: `authorizationList` تكشف تفويض هذه المعاملة، و`pre.code` تكشف القائم قبلها، و`0004` تحوي واحدة من كل نوع. **وتصحيحان**: `pre` في diffMode حسابات **تغيّرت** لا **لُمست** (`tx.to` وهدف التفويض غائبان عنه رغم تنفيذهما)، و`code_address` في `03 §4` لا يساوي `to` في `CALL` بالضرورة. وأثر على v0.5: الشفرة المنفَّذة غير موجودة في الدليل، فالـwitness لا يُبنى من `prestateTracer` وحده. |
| 2026-08-14 | **v0.3-a مغلقة بمراجعة مستقلة.** الالتزامات الأربعة (`338270e` · `ff50ecb` · `56506fb` · `6df77a5`) فُحص كلٌّ منها من الحزمة نفسها لا من الوصف، واعتُمدت D-27..D-30. الحالة: معيارا v0.3 **2 و3 مُغلَقان**، و**4 و5 بنيويان**، و**1 محجوب على OQ-01**. 138 اختبارًا · `BUILD EVIDENCE OK` عند `6df77a5`. الباقي ليس في الأدوات: `OQ-01` صحة خارجية تحتاج مزوّدًا، و`OQ-05` دلالة تفويض 7702 وهي offline وتسبق v0.4. |
| 2026-08-14 | **v0.3-a Commit 3 — إعادة إنتاجية الأدلة.** لا توسيع لدلالات التقاطعات. `D-29`: ادعاء البناء النظيف لا يُغلق إلا على `BUILD EVIDENCE OK`، و`BLOCKED` دليل بيئي — **فأُسقطت إعادة المحاولة** لأنها كانت تحوّله إلى نجاح. `D-30`: بصمة الشجرة تُحسب مرتين بخوارزميتين ومسارين مستقلين (sha256 من الملفات · blob-digest من object database)، والثانية أُعيد حسابها خارج الأداة فتطابقت؛ ويُسجَّل `HEAD^{tree}` وهو جزء من الالتزام لا من إنتاجنا. والأداة مثبَّتة بهاشها والالتزام الذي مسّها. الحزمة صارت عقدًا: أحد عشر ملفًا بأسماء ثابتة، فغياب ملف يُلاحَظ. |
| 2026-08-14 | **إغلاق ملاحظتي مراجعة Commit 2 وقائيًا + أداة أدلة البناء.** لا واحدة من الملاحظتين كانت خطأً قائمًا — البحث أكّد أن الشفرة لا تسمّي المعادلة invariant ولا ترفع فرع الفشل إلى validated — فأُغلقتا **بنيويًا**: ترويسة `BalanceCheck` تسمّي نموذج التدفق، وحارس يرفض `invariant` في شفرة `crosscheck.rs` (D-27، أُثبت إطلاقه بالطفرة). وأُضيفت `tools/build-evidence.ps1` (D-28): بصمة شجرة المصدر قبل البناء وبعده، دليل بناء يُتحقق أنه جديد، وهاش لكل ثنائي اختبار. **ثلاثة أعطال في الأداة نفسها**، أخطرها أن `$Args` اسم تلقائي في PowerShell فابتلع الوسائط ونفّذ `cargo` بلا أمر — أداة أدلة تقول «نجح» بلا تشغيل شيء؛ كشفه عدّاد الاختبارات المارّة (صفر). 138 اختبارًا. |
| 2026-08-14 | **v0.3-a Commit 2 — التقاطعات الثلاثة.** تقاطع النونس 4/4 بمصدرين بترميزين مختلفين (`S1` سلسلة hex · `S5` عدد JSON)، **مربوطًا بـ`tx.from`** لا invariant عامًا. معادلة الرصيد تغلق بفارق صفر في الأربع، و`UNEXPLAINED_DELTA` **حالة في نوع العائد لا خطأ** — واختبار يثبت أن عدم الإغلاق يعيد `Ok` (D-23). أُضيفت حالة ثالثة لم تكن في التصور: ارتفاع رصيد المُرسِل، غير مرصود ومُصنَّع وموسوم. تسعة مرشَّحي `Transfer` من إيصالي 0002 و0003، مغلَّفين في `UntrustedInterpretation` بلا مهرب (D-25)، وشكل ERC-721 بأربعة topics **لا يُفكّ**. 41 اختبارًا في evmx-state (137 إجمالًا). **S-8 ترقّت من قراءة بايتات إلى تأكيد بمصدر ثانٍ**: `S1.type = 0x4` و`authorizationList[0].address` = هدف التفويض داخل `post.code`، و`.nonce = 0x81` = `pre.nonce` للسلطة بالضبط. معيارا v0.3 رقم 2 و3 مُغلَقان لـv0.3-a. |
| 2026-08-14 | **إغلاق OQ-06 بلا تغيير سلوك.** رفعته باعتباره تعارضًا بين المراجعة والمعيار، وكان تأطيرًا خاطئًا: `05 §3.2` يحمل الجواب في متجهين متقابلين — `CV-06` يقبل `0x4` كـDATA32 ويبطّنه، و`CV-10` يرفض `0xabc` كـDATA بـ`E_CANON_ODD_LENGTH`. التنفيذ كان مطابقًا لهما أصلًا؛ الناقص كان صياغة `06 v0.3-5` وترويسة `data32.rs`. صُحّحت الصياغتان، وأُضيف اختبار يربط الدالتين بأربعة متجهات بأسمائها (CV-06/07/09/10) — **أول تغطية Rust لمتجهات `05 §4` إطلاقًا**. D-24. |
| 2026-08-14 | **إغلاق ملاحظات مراجعة Commit 1** (10 §7). دلالة `Delta` صُحّحت في الشفرة لا في التوثيق وحده: `after()` القديمة كانت تدّعي أن الغياب من `post` يثبت الثبات، فانقسمت إلى `reported_after()` (دليل) و`after_assuming_complete_post()` (افتراض مُسمّى) — D-22. `is_changed()` انقسمت إلى `is_reported_in_both()` و`has_effective_change()` بلا إضافة حالة رابعة. تصادم المفاتيح صار خطأً مستقلًا `CanonicalKeyCollision` بعد أن كان يشترك مع التكرار الحرفي في نوع واحد — اختبار كان قد يمر بفضل المسار الخطأ. حارس مفرداتي يمنع دخول أي مفردة إنشاء إلى الـcrate. **الحارسان الجديدان أُثبت إطلاقهما بالطفرة**: حذف فحص التصادم يجعل المفتاحين يندمجان بصمت (`nonce: 2`)، وإضافة مفردة `created` تُسقط الحارس. 23 اختبارًا في evmx-state (119 إجمالًا). فُتح OQ-06 لتعارض الطول الفردي بدل حسمه بصمت. |
| 2026-08-14 | **v0.3-a — الأساس: crate `evmx-state`.** اعتماد D-16..D-21. النموذج **فرق صريح** لا snapshot: كل حقل `Delta` بثلاث حالات (`Changed` / `Unchanged` / `AfterOnly`) وغياب تام = `None`، فلا يُقرأ «غائب من post» أنه صفر. قراءة صارمة: أي مفتاح أو شكل خارج المرصود يوقف القراءة برسالة تسمّي الحقل والشكلين. اثنا عشر اختبارًا، خمسة منها للحرّاس **في حالة الإطلاق**. `EvidenceSource` بحالة واحدة (`TraceDerived`) — لا RPC types قبل وصول مصدرها (D-21). **اكتشاف أثناء القياس: تفويض EIP-7702 في `0004` (10 §S-8)** — أبطل تعميم S-4 «post لا يحمل code إطلاقًا»، وفُتح OQ-05. النموذج استوعبه بلا تعديل. |
| 2026-08-14 | **مراجعة v0.3 قبل أي كود** — 10-v0.3-review.md. سبع نتائج مقيسة من الأدلة المجمَّدة. **معيار v0.3-1 غير قابل للتحقق**: لا fixture تحتوي eth_getStorageAt/getBalance/getTransactionCount، فالتقاطع مع RPC محجوب على OQ-01. بالمقابل **تقاطعان يعملان offline ومقيسان**: `tx.nonce` مقابل prestate.pre (4/4 تطابق، وpost = pre + 1)، ومعادلة الرصيد (فرق **صفر** بالضبط، حتى في المعاملة الفاشلة). أشكال مقيسة لا مخمَّنة: 
once **عدد JSON** بينما alance سلسلة hex في الكائن نفسه؛ post دلتا لا حالة كاملة (صفر code/codeHash)؛ حساب في post غير موجود في pre (0003). تطبيع DATA32 **بلا سند حقيقي**: 51 slot كلها مبطّنة أصلًا. توصيات: تقسيم v0.3 إلى offline ومحجوب · evmx-state → evmx-core فقط (الإيصال أغنى من الشجرة للأحداث) · نقل AccessTimeline إلى v0.4 لأنها واجهة بلا منفِّذ ولا مستهلك. |
| 2026-08-14 | **fixture 0004 — أول معاملة فاشلة حقيقية.**  x96cf3d86… من lock 0x188eb8e: إطاران، كلاهما فاشل، الجذر بخطأ مخصص  xa118ebb7 والابن بـError(string)=«Already initialized». **الاختيار مبني على البنية لا على التغطية:** ثلاثة مرشحين فُحصوا، واختير صاحب **الفشل المتداخل** لأنه حالة بنيوية مختلفة عن revert مسطّح؛ المرشحان الآخران مسجَّلان بهاشيهما في 
otes.md. **النتيجة: لم يُكشَف عطل هذه المرة** — فكّ EVMX طابق فكّ geth على بيانات حقيقية، وثلاثة تطبيقات مستقلة (geth · Rust · PowerShell) أعطت النص نفسه. **ما لم نحصل عليه ومسجَّل:** Panic(uint256) لم يظهر، ولم يُرصَد اختلاف بين الفاكّين — المساران يبقيان مُصنَّعين، وغياب الاختلاف ليس دليلًا على استحالته. خطأ منهجي مسجَّل في 
otes.md: أول فحص للبلوكات عدّ 220 معاملة «كلها ناجحة» بينما إيصالات رجعت فارغة وعُوملت بصمت كناجحة — نفس فئة معاملة المجهول كنفي، هذه المرة في **أداة البحث** لا في الشفرة. |
| 2026-08-14 | **إغلاق نتائج المراجعة — وعطل صحّة كان مستترًا.** F-4 لم تكن فجوة تغطية بل **عطلًا**: حدّ التعاود الافتراضي في serde_json (128 مستوى) كان يحدّ الـparser عند **عمق 63 إطارًا** بينما EVM يسمح بـ**1024**، فكان أي trace مشروع أعمق يُرفض برسالة «JSON غير صالح»، وMAX_DEPTH = 1100 شفرة ميتة. أعمق fixture لدينا عمقها 7 فلم يظهر شيء. الإصلاح: تعطيل حدّ serde_json وإحلال حارس خطّي يقيس التعشيش **قبل** أي تعاود. مقيس: 1024 يُحلَّل · 1101 يُرفض نظيفًا · 50,000 تعشيش يُرفض بلا انهيار. F-5 أُغلقت بستة اختبارات تشمل استثناء الجذر بأرقام  003. F-1 و F-2 أُغلقتا. 89 اختبارًا. |
| 2026-08-14 | **مراجعة v0.2 الثابتة** —  9-v0.2-review.md. خمس نتائج، أخطرها **حارسان مُختبَران في حالة صمتهما فقط**: حدّ العمق (MAX_DEPTH/DepthExceeded) بلا اختبار إطلاقًا رغم أن  7 T-08 يشترطه، و
onroot_gas_violations تُؤكَّد فارغةً ولا يُبنى لها انتهاك — وهي الدالة التي وُلدت من تصحيح invariant خاطئ، فلو انقلب شرطها اليوم لظلّت كل الاختبارات خضراء. **تصحيح ادعاء سابق:** منع التسميات عن الـdetectors مسدود عبر البيانات (Frame بلا حقل) ومفتوح عبر الاستيراد (use evmx_trace::labels)؛ الحدّ الحقيقي graph اعتماديات يُرسَم عند إنشاء evmx-detectors لا قبلها. الحالة المعتمدة: 0.2 = frozen implementation + documented validation gaps. |
| 2026-08-14 | **v0.2 خطوة 3 — تسميات الـselectors.** 77 اختبارًا يمر. القرار المفصلي: القاموس يخزّن **نص التوقيع** والـselector يُشتق منه بـ`keccak256`، فلا يمكن لإدخال خاطئ أن يُنتج تسمية كاذبة — توقيع مكتوب غلط يولّد selector لا يطابق شيئًا. نسخ جدول `selector → name` جاهز كان سيعني الوثوق بذاكرة، وهنا لا يوجد ما يُوثق به. اختبار يتحقق أن كل توقيع مُدمج يظهر فعلًا في الـfixtures (سبعة تواقيع، صفر حشو). التسمية **ليست على `Frame`**: البنية التي تصل للـdetectors خالية منها بنيويًا لا بالانضباط. تسميتان لنفس الـselector ⇒ `Ambiguous` بالاثنتين، لا دمج ولا ترجيح. اختبار يثبت أن الهاش الـcanonical لا يتغيّر بوجود التسميات. |
| 2026-08-14 | **v0.2 خطوة 2 — فك `Error(string)` و`Panic(uint256)`.** 65 اختبارًا يمر. القرار الحاكم: `revertReason` من الـclient **دليل مستقل لا مخرج متوقَّع** — geth يفكّه بنفسه، فهو نتيجة تنفيذ آخر. عند الاختلاف يُصدَر `RevertAgreement::Diverge` بالنصّين معًا ولا يُصحَّح أحدهما بالآخر (منطق v0.8 مطبَّقًا على مصدرين متاحين اليوم). حمولة مكسورة بـselector معروف تُسجَّل `RevertDecode::Failed` ولا تتحول إلى `Unknown` — الطمس يخفي تناقضًا. رمز `Panic` يُحفظ خامًا بلا تسمية؛ التسمية label ومكانها الخطوة 3. `revert_agreement()` تُحسب عند الطلب ولا تُخزَّن، بنفس مبدأ فصل `measurements/` عن `sources/`. **فجوة مسجَّلة:** الـfixtures الثلاث ناجحة كلها، فمسار المقارنة غير مُتحقَّق على mainnet — يلزم fixture بمعاملة فاشلة. |
| 2026-08-14 | **v0.2 خطوة 1 — تغطية `FrameKind` كاملة + بنية فك الترميز.** 34 اختبارًا يمر. `SELFDESTRUCT` أُضيف **بدليل لا بتخمين**: مصدر geth (`eth/tracers/native/call.go`) يوثّق `OnEnter` بأنه يُستدعى «via call, create or selfdestruct»، والحقل `Type vm.OpCode` يُسلسَل باسم الـopcode. قرار مسجَّل: `SELFDESTRUCT` لا يُنفَّذ فيه كود، فـ`code_address = None` و`address = from` (الحساب المحذوف) — معاملته كنداء عادي كانت ستجعل الكود «يُنفَّذ» عند المستفيد. اشتقاق سياق التخزين صار دالة واحدة `derive_storage_context` تُختبر مباشرة ومن خلال الـparser معًا. `AUTHCALL` غير مضاف: لم يدخل mainnet. |
| 2026-08-14 | **أول كود Rust — `evmx-core` + `evmx-trace`.** 18 اختبارًا يمر (9 core · 5 trace · 4 fixtures). **النتيجة الحاسمة:** البايتات الـcanonical من Rust هاشها يطابق `canonical_trace_hash` المجمَّد الذي أنتجته أداة PowerShell قبل وجود أي Rust — تنفيذان مستقلان لقواعد `05 §3` وصلا لنفس البايتات. الـcrates الخمس الباقية غير موجودة عمدًا. `StorageSlot` و`Evidence` **لم تُضافا** رغم ورودهما في قائمة الأنواع: v0.1 لا تلمس الحالة ولا تصدر أحكامًا، وإضافتهما الآن واجهات غير مُختبَرة تتصلّب قبل أن يثبت شكلها. |
| 2026-08-14 | **`.gitattributes` قبل أول commit.** الجهاز عليه `core.autocrlf=true`؛ بدون قواعد صريحة يحوّل Git نهايات الأسطر عند الـcheckout فتتغيّر البايتات بين المنصات. ملفات `sources/` الحالية نجت **بالصدفة** (صفر LF)، وأول fixture فيها سطر جديد كانت ستُشوَّه بصمت فيسقط `content_hash` وضمان التجميد معه — و`06 v0.5 §2` يشترط نفس الهاش على Windows وLinux. القاعدة: `sources/**` و`*.raw` و`*.evmxproof` تُعامَل كبايتات (`-text`)، والباقي `eol=lf`. مُتحقَّق: `git check-attr` يعطي `text: unset` لكل ملفات الأدلة. |
| 2026-08-14 | **FIXTURES FROZEN.** الثلاث بـ`frozen: true` و`expected_written: true`. أول commit: `Freeze v0.1 reference fixtures`. من الآن أي تعديل على `sources/` يكسر `content_hash` ويفشل البناء — التغيير يتطلب revision صريحة لا تعديلًا صامتًا. |
| 2026-08-14 | **فصل الطبقات الأربع** (08 §1.0): `sources/` أدلة خام · `measurements/derived.json` قياسات تحسبها الأدوات · `expected/assertions.json` أحكام بشرية · `metadata.json` هوية ووصف بلا قياسات. القاعدة: الرقم المحسوب ليس حكمًا بشريًا. تقاعدت ستة تأكيدات كانت قياسات مجرّدة (عدد الإطارات، الهاش الـcanonical) وانتقلت لـ`measurements/`؛ معرّفاتها لا يُعاد استخدامها. الاستثناء المقصود: قياس مقترن بحكم بشري عن معناه يبقى (تجاوز غاز الجذر في 0003). |
| 2026-08-14 | **`known_negative` → `detector_known_negative`.** الاسم القديم كان يُقرأ كأنه «ثبت أن هذه المعاملة ليست ثغرة» — ادعاء أوسع من الدليل بكثير. الاسم الجديد يقيّده بالـdetector وبالأدلة المقيَّمة، والتعريف مكرَّر عمدًا في `registry.json` تحت `role_semantics` ليقرأه من يفتح الفهرس وحده. |
| 2026-08-14 | تصحيح في `02 §3`: التفسير السببي لتجاوز غاز الجذر (ردّ الغاز) كان مكتوبًا بصيغة حقيقة وهو **فرضية غير مُتحقَّقة**. فُصل الملاحَظ عن المُفترَض؛ المُلزِم هو الاستثناء الملاحَظ لا سببه. |
| 2026-08-14 | **تصحيح invariant في المواصفة، بدليل من mainnet.** `02 §3` و`06 v0.1` كانا يشترطان `sum(children.gas_used) <= parent.gas_used` **لكل عقدة**. في `0003` مجموع غاز أبناء الجذر 425,827 مقابل 400,850 للجذر — تجاوز 24,977، في الجذر **حصرًا** (32 عقدة غير جذرية كلها سليمة). السبب أن الجذر يبلّغ محاسبة المعاملة كاملة (`root.gasUsed == receipt.gasUsed`). الشرط صار «لكل عقدة غير جذرية». لو بقي على صيغته، لكان أول رد فعل «إصلاح» parser سليم أو استبعاد fixture صحيحة. |
| 2026-08-14 | **`expected/` مكتوب — assertions لا نسخة بيانات.** 45 تأكيدًا بشريًا عبر الـfixtures الثلاث (42 PASS · 3 DEFERRED · 0 FAIL). كل تأكيد بـ`kind` يفصل `INVARIANT` (يجب أن يصح لأي client) عن `OBSERVED` (سلوك هذا الالتقاط) — بدون هذا الفصل يتسلل سلوك client ليصبح قاعدة. أقوى التأكيدات تقاطعات بين مصادر مختلفة (S4 مقابل S1/S2). المؤلِّف والمدقِّق منفصلان: `fixture-check-expected.ps1` يعتبر تأكيدًا بلا مُدقِّق فشلًا للبوابة. `frozen` ما زال false. |
| 2026-08-14 | **Track A بدأ.** ثلاث fixtures حقيقية ملتقَطة (`0001` frame واحد عمق 0 · `0002` 21 frame عمق 4 · `0003` 33 frame عمق 7، 27,491 opcode). أدوات جديدة: `fixture-capture` / `fixture-remeasure` / `fixture-registry` + `lib/canon-json.ps1` كنسخة **واحدة** من الـcanonicalizer يشترك فيها الجميع. الـfixtures بحالة `frozen:false` و`expected_written:false` — بوابة `review` البشرية (08 §4) لم تُعبَر بعد. Provider Gate يبقى OPEN. |
| 2026-08-14 | استخراج الـcanonicalizer لمكتبة مشتركة كشف ثلاثة عيوب كانت مستترة: `ConvertTo-Canon` كانت تقرأ `$MaxCanonDepth` من نطاق المُستدعي (تعمل في أداة وتفشل في أخرى بـ`CANON_DEPTH_EXCEEDED` كاذب)؛ `Get-RawResultSlice` كانت تستخدم `TrimEnd('}')` فتقتطع أقواسًا تخصّ الحمولة؛ وحساب عمق النداءات كان بـoff-by-one فأعطى 0 لكل شجرة. الثلاثة استُبدلت بماسح JSON حقيقي مغطّى بسبع حالات اختبار. |
| 2026-08-14 | **أول trace حقيقي — وكشف عطلًا في أداتنا.** الهاش كان يغطي غلاف JSON-RPC ومعه `id` المتغيّر بالضرورة، فأعطى `P3 = FAIL` كاذبًا وكان سيرفض **كل** مزوّد حقيقي. مُثبَت بـprobe: نداءان بنفس الـid متطابقان بايت-ببايت، وحمولة `result` متطابقة دائمًا. الـmock لم يكشفه لأنه يردّ `id` ثابتًا. التصحيح دخل المواصفة: `05 §3.4.1` — الهاش على حمولة `result` وحدها، ويصحح D-11 و08 معًا. |
| 2026-08-14 | أول قياسات P6 حقيقية: ~230–540 بايت/opcode خامًا، ~14–17 مضغوطًا. معاملة بمليون opcode ⇒ ~370 MB. مؤشر قوي لصالح تقديم `revm` في OQ-02، لكن ثلاث عيّنات ليست قرارًا. تفاصيل في `provider-eval.md §2.4`. |
| 2026-08-14 | **أول `REJECT` حقيقي** — `alchemy-app` (Free tier) يصرّح بأن `debug_traceTransaction` غير متاح. هذا هو الـnegative control المطلوب: مسار `FAIL → REJECT` مُثبَت على مزوّد حقيقي لا على mock. اكتشاف مهم: المزوّد أرسل `-32600` (Invalid Request في المواصفة) بينما المعنى `-32601`؛ التصنيف نجح **بنص الرسالة لا بالكود**. يُنقل إلى `evmx-rpc`: `تصنيف الخطأ = f(code, message)`. RISK-03 تحقق في أول احتكاك حقيقي. تفاصيل في `provider-eval.md §2.3 و§4.1-٥`. |
| 2026-08-13 | إعادة تسمية `P5_archive_state` → `P5_historical_state` + حقول `tested_block` / `tested_depth` / `historical_state_verified`. السبب: أي عدد منتهٍ من العيّنات لا يثبت تغطية كل تاريخ Ethereum؛ الاسم القديم كان يدّعي أكثر مما يُثبت. `alchemy-public` أُعيد تصنيفه من negative control إلى **صف معايرة** — `INCONCLUSIVE` ليست دليلًا على غياب قدرة. |
| 2026-08-13 | **أول تشغيلة حقيقية** (`alchemy-public`, mainnet head 25,748,509). P1/P5 نجحا على بيانات حقيقية. P2/P4 رجعا `INCONCLUSIVE` بسبب HTTP 401 — والأداة على حق: 401 لا يثبت غياب قدرة. نتيجتان تصحيحيتان: رفع `ArchiveDepth` الافتراضي من 50k إلى **5M** (50k كان يمرّره عقد باحتفاظ جزئي)، وتصحيح رسالة P5 لتذكر العمق الفعلي بدل قيمة الوسيط. التفاصيل في `provider-eval.md §4.1`. |
| 2026-08-13 | إضافة `LICENSE` (MIT OR Apache-2.0) و`README.md`. الترخيص المزدوج هو عرف Rust/Ethereum tooling: MIT للاحتكاك الصفري، Apache-2.0 لمنحة البراءات التي تطلبها المؤسسات. |
| 2026-08-13 | إضافة `-ArchiveBlock` و`conditions_fingerprint` للأداة: بدون تثبيت المعاملة والـblock، كل تشغيلة تختبر هدفًا مختلفًا (الـhead يتحرك)، والمقارنة بين المزوّدين تفقد معناها. صفوف بـfingerprint مختلف لا تُوضع في نفس الجدول. |
| 2026-08-13 | إضافة `tools/rpc-provider-check.ps1` و`provider-eval.md`. OQ-01 صار مسارًا قابلًا للتنفيذ بدل سؤال مفتوح. الأداة مُختبَرة على mock RPC محلي بثلاثة سيناريوهات (كامل القدرات / بلا prestateTracer / أرشيف مزيّف) وأعطت ACCEPT / REJECT / REJECT على الترتيب. |
| 2026-08-13 | إنشاء الخريطة. دمج مراجعة الـSenior review (النقاط 1–7): tri-source evidence، canonicalization مستقلة، فصل Claim/Evidence/Verdict، `PROOF_VERIFIED`، envelope كامل، مصفوفة alloy، Fixtures Registry. إضافة `07-threat-model.md` و`08-fixtures-registry.md`. تسجيل RISK-01 (ترتيب الوصول للـstate) و D-08 (witness مضمّن). |
