# 06 — Milestones (v0.1 → v0.5)

> لكل إصدار: **هدف واحد**، مخرجات محددة، معيار نجاح **مقيس**، وقائمة "خارج النطاق" صريحة.
> إصدار لا يمر بمعياره لا يُرقَّم. لا نصف-إصدارات.

قاعدة عامة على كل الإصدارات:
- كل الاختبارات تعمل على `MockProvider` من الـFixtures Registry (08). صفر شبكة في CI الافتراضي.
- `cargo clippy -D warnings` + `cargo fmt --check` + `cargo deny check` تمر.
- `PROJECT_MAP.md` مُحدَّث **قبل** إغلاق الإصدار، مش بعده.

---

## v0.1 — Acquisition + شجرة مقروءة

**الهدف الوحيد:** `evmx tx` و`evmx trace` يشتغلوا على معاملة حقيقية.

**المخرجات**
- الـworkspace بالـcrates السبعة (بعضها هيكل فارغ مقصود).
- `TraceProvider` + `HttpProvider` + `MockProvider`.
- `RawSource` بـ`raw_hash` (D-11 مطبَّق من أول يوم — إضافته لاحقًا مؤلمة).
- `ExecutionTree` من `callTracer`.
- عرض بشري للشجرة + `--format json`.
- تهيئة `tracing` كاملة (04).

**معيار النجاح**
1. ثلاث معاملات مرجعية في الـregistry (`simple-transfer`، `erc20-transfer`، `deep-nested-defi`) تُنتج شجرة مطابقة لـ`insta` snapshot، بايت-ببايت.
2. `sum(children.gas_used) <= parent.gas_used` يمر على كل الـfixtures **للعقد غير الجذرية فقط**. الجذر مستثنى بدليل من `0003` — راجع التصحيح في `02 §3`. المعيار على الجذر هو `root.gas_used == receipt.gas_used`.
3. إعادة التشغيل مرتين على نفس الـfixture ⇒ مخرج JSON متطابق بايت-ببايت.
4. اختبار `no_secret_in_logs` (04 §5) يمر.
5. `evmx trace` على tx غير معدّنة ⇒ `E_TX_NOT_MINED`، exit 1، بلا panic.

**خارج النطاق:** فك الأسماء، storage، أي كشف.

---

## v0.2 — Execution Tree كتمثيل داخلي كامل

**الهدف الوحيد:** الشجرة تصبح IR يُبنى عليه، مش عرضًا جميلًا.

**المخرجات**
- كل `FrameKind` مدعوم: `CALL/STATICCALL/DELEGATECALL/CALLCODE/CREATE/CREATE2`.
- تمييز `address` مقابل `code_address` (03 §4) وظهوره في العرض.
- `FrameStatus` بكل حالاته + فك `Error(string)` و`Panic(uint256)`.
- قاموس selectors محلي مُضمَّن + وسم `UNTRUSTED_LABEL` (D-14).

**معيار النجاح**
1. fixture **حقيقية من mainnet** لكل `FrameKind`، وكلها تُحلَّل بلا `Unknown`.

   > **الحالة (2026-08-14):** الأنواع السبعة كلها تُحلَّل، لكن `CALLCODE` و`CREATE` و`CREATE2` و`SELFDESTRUCT` مغطاة بـ**اختبارات بنيوية على مدخلات مُصنَّعة فقط** — `structural behavior only; no real fixture validation yet`.
   >
   > وجود النوع في مصدر geth شيء، وشكل الـ`CallFrame` الذي يصلنا منه بكل تفاصيله شيء آخر. الأول مُتحقَّق، الثاني **لا**. لا يُنقل أي نوع إلى قائمة الـmainnet-validated قبل fixture حقيقية له.
   >
   > `AUTHCALL` (EIP-3074) غير مضاف: لم يدخل mainnet.
2. fixture لـ`DELEGATECALL` يُثبت أن `address != code_address` وأن العرض يفرّق بينهما.
3. fixture بـrevert مخصص يُظهر السبب مفكوكًا، وfixture بـrevert غير قياسي يُظهر bytes خام **بلا تخمين**.
4. اسم دالة غير معروف في القاموس ⇒ يُعرض الـselector فقط، ولا يُخترع اسم.
5. اختبار يؤكد أن أي حقل موسوم `UNTRUSTED_LABEL` لا يظهر في مخرج `--format json` المخصص للأدوات.

**خارج النطاق:** الـtimeline، الـstate.

---

## v0.3 — State Diff + StateEvidence

> **مقسَّمة إلى مرحلتين (D-a).** 0.3-a قابلة للتحقق من الـfixtures المجمَّدة،
> و0.3-b **محجوبة على OQ-01** لأن مصادرها غير موجودة في أي fixture.
> راجع 10-v0.3-review.md.

**هدف v0.3-a:** evmx diff من prestateTracer مع تقاطعات offline المتاحة.
**هدف v0.3-b:** إضافة مصدر RPC وسلّم السلطة الثلاثي (D-04). لا يُبنى قبل توفر مزوّد.

**المخرجات**
- `prestateTracer` diffMode + التطبيع الإجباري لـ`DATA32` (05 §3.2).
- `StateEvidence` بـ`source` و`derivation` لكل عنصر (D-04).
- cross-check مع `eth_getStorageAt` / `eth_getBalance` / `eth_getTransactionCount` عند N-1 وN.
- كشف `EVIDENCE_CONFLICT` وتصعيده.
- تحويلات ERC-20 من الـlogs، موسومة `UNTRUSTED_INTERPRETATION`.
- ~~**تعريف** `AccessTimeline` كنوع وواجهة producer (بدون تنفيذ)~~ → **نُقلت إلى v0.4 (D-c)**: واجهة بلا منفِّذ ولا مستهلك تخالف قاعدة عدم بناء تجريد قبل استعماله. التحوّط لـRISK-01 يتحقق بتسجيل الخطر لا بتجميد واجهة.

**معيار النجاح**
1. **[v0.3-b — محجوب]** على كل fixture: كل slot متغيّر في `prestateTracer.post` يطابق `eth_getStorageAt` عند N.

   > **غير قابل للتحقق من الـfixtures الحالية.** لا واحدة من الأربع تحتوي `eth_getStorageAt` ولا `eth_getBalance` ولا `eth_getTransactionCount` — راجع 10 §S-1. يتطلب مزوّدًا (OQ-01) وrevision للـfixtures. **لا يُحتسب ضمن إغلاق v0.3-a**، ولا يُوصَف بأنه validated.
2. **[مُغلَق — v0.3-a]** `nonce` المرسل يزيد 1 بالضبط في كل fixture.

   > 4/4، بمصدرين بترميزين مختلفين (`S1` سلسلة hex · `S5` عدد JSON). الفحص **مربوط بـ`tx.from`** ولا يُعمَّم على كل حساب: `0004` فيها حسابان بتغيّر nonce، الثاني سلطة تفويض EIP-7702 (10 §7.6 و§8.1).
3. **[مُغلَق — v0.3-a]** معادلة الـbalance تُغلق، أو الفارق مُعلَّم `UNEXPLAINED_DELTA` صراحة (ممنوع الابتلاع الصامت).

   > فارق صفر في الأربع. `UNEXPLAINED_DELTA` حالة في نوع العائد لا في `StateError` — واختبار يثبت أن عدم الإغلاق يعيد `Ok` (10 §8.2). **وهذا اتساق مصادر offline لا صحة حالة مستقلة**؛ الثانية هي v0.3-b.
4. fixture مُصنَّع فيه تعارض متعمد بين المصدرين ⇒ المخرج `EVIDENCE_CONFLICT`، **لا** اختيار تلقائي لأحدهما.
5. **[بنيوي فقط]** fixture بقيمة storage مختصرة (`0x4`) وأخرى كاملة لنفس القيمة ⇒ يُعتبران متطابقين بعد التطبيع.

   > **`0x4` حالة قبول مقصودة، لا حالة فشل.** هذا هو المتجه `CV-06` في `05 §3.2` بنصّه: `DATA32` **كمية محاذاة يمينًا**، فالصور المختصرة مشروعة فيها وتُبطَّن إلى 64 رقمًا.
   >
   > ولا يتعارض ذلك مع رفض الطول الفردي في مكان آخر: `DATA` (calldata، output، `code`) **تسلسل بايتات**، ونصف بايت فيه اقتطاعٌ لا اختصار، فيُرفض بـ`E_CANON_ODD_LENGTH` — وهو المتجه `CV-10`. أي أن الطول الفردي ليس خطأً في ذاته؛ الخطأ هو تطبيق قاعدة أحد النوعين على الآخر.
   >
   > 51 slot عبر الأربع fixtures، **كلها مبطّنة 32 بايت أصلًا** (10 §S-6). التطبيع يبقى دفاعًا مشروعًا ويُختبَر بمدخلات مُصنَّعة، لكنه **غير مُتحقَّق على mainnet** ولا يُوصَف بغير ذلك.

**خارج النطاق:** الكشف، الـreplay.

---

## v0.4 — أول detector: `reentrancy.classic`

> **مقسَّمة ثلاثًا (`F-f`, `D-46`)** — على سابقة `D-16` في v0.3. الحواجز ثلاثة مختلفة، فلا تُعامَل كتلةً واحدة:
>
> | المرحلة | المحتوى | الحال |
> |---|---|---|
> | **v0.4-a** | `AccessTimeline` · الحرّاس · سياسة الحقول · `Determination` · قرار `revm` | **مغلقة** — `12 §5.7` |
> | **v0.4-b** | `evmx-detectors` · `Detector` · `reentrancy.classic` · `E1..E5` · `evmx detect` | قابلة للبناء، تُختبَر على السلبيات المتاحة |
> | **v0.4-c** | مصفوفة الـfixtures العشرين · `benchmark.md` | **محجوبة على `OQ-01`** — 16 fixture ناقصة |
>
> و**v0.4-a ليست محرك كشف**؛ هي `Trace → Typed Evidence`. الوصف الأقوى ادعاء بلا سند: `detector_known_positive` = صفر.

**الهدف الوحيد:** إشارة `PATTERN_CANDIDATE` بأدلة كاملة، بلا أي ادعاء أقوى.

**المخرجات**
- `AccessTimeline` بـ`StructLogsProducer` (RPC، `disableMemory:true`، step cap صريح).
- `Detector` trait + `reentrancy.classic` بشروط R1..R6 والنفي الصريح (03 §6).
- توليد E1..E5 كاملة، وبناء `Finding` مستحيل بدونها.
- `evmx detect` بمخرج `PATTERN_CANDIDATE` أو `NO_FINDING` **أو `INCONCLUSIVE`** — ثلاثي لا ثنائي (`D-42` · `G-a`). إجبار المخرَج على حالتين يحوّل نقص الدليل إلى نفي كاذب.

**معيار النجاح — مصفوفة، مش رقم واحد**

الـregistry يقسم إلى:

| الفئة | المتوقع | العدد الأدنى لإغلاق v0.4 |
|---|---|---|
| `detector_known_positive` | `PATTERN_CANDIDATE` + **مجموعة الأدلة المتوقعة بالضبط** | 3 |
| `detector_known_negative` | `NO_FINDING` **أو** `INCONCLUSIVE` بحسب ما يقدر الدليل عليه (`G-b`) | 12 |
| `edge_guarded` | `NO_FINDING` بسبب `GUARD_DETECTED` | 2 |
| `edge_staticcall` | `NO_FINDING` (لا يمكن الكتابة) | 1 |
| `edge_delegatecall` | حسب `expected.json` — يختبر تمييز `address`/`code_address` | 2 |

**الحال المقيس (2026-08-15):** المتاح `0` · `3` · `0` · `0` · `1` على الترتيب — **4 من 20**. و`edge_staticcall` فجوته **بيانية كالبقية**: الـ14 عملية `STATICCALL` الموجودة **لا واحدة منها** في الموضع الذي يختبره الدور — صفر سلسلة «قراءة ← `STATICCALL` وحده ← كتابة» عبر الأدلة الأربع (12 §5.7). فإسناد الدور إلى fixture قائمة وسمٌ كاذب.

**الشرط:** لكل fixture، الناتج الفعلي = `expected.json` **في الـverdict وفي مجموعة الأدلة معًا**. أي انحراف = `FAIL`، حتى لو الـverdict صح والأدلة ناقصة. verdict صحيح بأدلة خاطئة هو أسوأ من فشل صريح.

**مقاييس تُنشر في `docs/benchmark.md` بعد كل تشغيلة:** precision، recall، وقائمة أسماء الـfixtures الفاشلة. لا رقم بلا القائمة.

**خارج النطاق:** أي محاولة إثبات. الـdetector لا يعرف أن `evmx-proof` موجودة.

---

## v0.5 — Proof Engine + Artifact + Verify

**الهدف الوحيد:** `evmx prove` ينتج `.evmxproof`، و`evmx verify` يتحقق منه offline.

**المخرجات**
- `WitnessBuilder` (المكان الوحيد الذي يتكلم مع الشبكة في هذه المرحلة).

  > **قيد `E-d` — الـwitness لا يُبنى من `prestateTracer diffMode` وحده.** `diffMode` يبلّغ عن الحسابات التي **تغيّرت** لا التي قُرئت. القياس على `0004`: `tx.to` — العقد الجذري المنفَّذ — وهدف تفويض 7702 الذي نُفِّذت شفرته، **كلاهما غائب عن `pre` و`post` معًا** (`11 §O-4` و`§O-5`).
  >
  > أي أن إعادة تنفيذ محلية اعتمادًا عليه ستفتقد شفرة تحتاجها فتفشل بـ`WitnessMiss` — أو أسوأ، تنجح بشفرة خاطئة إن مُلئ الفراغ. `WitnessBuilder` يحتاج مصدرًا للشفرة المقروءة لا المعدَّلة (`eth_getCode` أو tracer آخر)، ويُحسم عند بداية v0.5 ببيانات لا بتخمين.
- `ReplayEngine` بـ`revm`، يقرأ من الـwitness حصريًا (`WitnessMiss` = خطأ، لا جلب).
- الـcanonical writer + كل متجهات CV-01..CV-18.
- دالة `decide` بجدول الحقيقة الكامل (05 §6.3).
- `evmx verify` بفحوص V1..V8 و`--online` و`--strict`.
- `ReplayProducer` للـtimeline + cross-check مع `StructLogsProducer` (INV-8).

**معيار النجاح**
1. **الحتمية:** `evmx prove` على نفس الـfixture مرتين ⇒ ملفان متطابقان بايت-ببايت، ونفس `proof_id`.
2. **الحتمية عبر الأجهزة:** نفس الـproof يُنتَج على Windows وLinux بنفس الـhash (وظيفة CI على المنصتين).
3. **الاكتفاء الذاتي:** `evmx verify` بلا أي اتصال شبكة (مقطوعة فعليًا في بيئة الاختبار) يمر على proof سليم.
4. **الكشف عن العبث:** لكل من الحالات التالية، proof مُعطَّب عمدًا في الـregistry يفشل **بالفحص الصحيح تحديدًا**، لا بأي فشل عام:
   | العبث | يجب أن يفشل عند |
   |---|---|
   | تغيير بايت في `witness.storage` | V5 ثم V6 |
   | تغيير `verdict.value` يدويًا | V7 |
   | تغيير `proof_id` | V8 |
   | إعادة ترتيب مفاتيح object | V1 |
   | حذف عنصر evidence | V4 ثم V7 |
   | استبدال ملف مصدر خام | V3 |
5. **جدول الحقيقة:** كل صف من الأحد عشر في 05 §6.3 له اختبار وحدة.
6. **cross-check:** timeline الـreplay = timeline الـstructLogs على كل fixture، أو `TIMELINE_MISMATCH` صريح.
7. `SYNTHETIC` لا يصل لـ`PROOF_VERIFIED` — اختبار مخصص.

**خارج النطاق:** fuzzing، differential، أي client ثانٍ، أي AI.

---

## تسلسل التبعية بين الإصدارات

```text
v0.1 ─► v0.2 ─► v0.3 ─┬─► v0.4 ─► v0.5
                      │            ▲
                      └────────────┘
                   AccessTimeline يُعرَّف في v0.3
                   ويُنفَّذ مرتين: structLogs (v0.4) ثم replay (v0.5)
```

**نقطة القرار OQ-02:** عند نهاية v0.3، نقيس حجم استجابة structLogs على أكبر fixture. لو تجاوز الحد العملي، نقدّم `revm` إلى v0.4 ونؤجل جزءًا من الـwitness لـv0.5. القرار يُسجَّل في `PROJECT_MAP` ببيانات، لا بانطباع.

---

## ما بعد v0.5 (للتوثيق فقط، ممنوع البدء فيه)

`v0.6` تحقق متبادل بين نسختين من الأداة · `v0.7` fuzzing → minimizer → proof · `v0.8` differential عبر clients · `v0.9` EELS oracle · `v1.0` `evmx incident`.

كل واحد منها يحتاج مراجعة معمارية مستقلة قبل أن يُكتب له سطر.
