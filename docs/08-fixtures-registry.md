# 08 — Fixtures Registry

> الـfixtures مش مجلد اختبارات. ده **كيان رسمي في الـarchitecture**، وهو الأصل الذي يجعل
> إعادة كتابة أي parser بعد ستة أشهر عملية آمنة بدل أن تكون مقامرة.
> بعد شهرين: `127 fixtures → CI → 127/127 PASS`. ده الهدف.

---

## 1. البنية

```text
tests/fixtures/
├── registry.json                 # الفهرس + hash المحتوى لكل fixture
├── canon/                        # متجهات الـcanonicalization CV-01..CV-18 (05 §3.6)
│   └── cv-01/{input.json,expected.txt,metadata.json}
├── tx/                           # معاملات حقيقية
│   ├── 0001-simple-transfer/
│   ├── 0002-erc20-transfer/
│   ├── 0003-deep-nested-defi/
│   └── …
└── proofs/                       # ملفات .evmxproof سليمة ومُعطَّبة عمدًا
    ├── valid-0001/
    └── tampered-witness/
```

### 1.0 الطبقات الأربع — الفصل الحاكم

```text
sources/                  الأدلة الخام        مقدَّسة · لا تتغيّر · تدخل content_hash
measurements/derived.json قياسات مشتقة       تحسبها الأدوات · قابلة لإعادة التوليد · خارج الهاش
expected/assertions.json  أحكام بشرية        أي خصائص يجب أن تصح ولماذا
metadata.json             هوية ووصف          من هي الـfixture وما دورها · لا قياسات
```

### 1.0.1 طبقة خامسة — دليل RPC خارجي (`v0.3-b`)

```text
tests/fixtures/rpc/storage-at-n-minus-1/
├── manifest.json          # اسم المزوّد ومضيفه · sha256 لكل ملف
└── <fixture>.json         # ردود eth_getStorageAt عند N-1
```

**منفصلة عن `tx/` عمدًا.** `sources/` مقدَّسة وتدخل `content_hash`، وإضافة ملف
إليها تغيّر هاش دليل مجمَّد. وهذه أدلة **من مصدر آخر في زمن آخر**، فمكانها
مسار مستقل — لا يمسّه `registry.json` ولا جذر `fixture-verify-offline.ps1`.

كما تضمّ الطبقة أربعة مجلدات أخرى بالبنية نفسها:

```text
account-at-n-minus-1/   eth_getBalance + eth_getTransactionCount عند N-1
storage-at-n/           eth_getStorageAt عند N
account-at-n/           الرصيد والنونس عند N
prior-touch-in-block/   هل مسّت الهدفَ معاملة أسبق؟   (شرط جانب N-1)
later-touch-in-block/   هل مسّته معاملة تالية؟        (شرط جانب N)
```

**والأخيران قياسٌ لا قراءة**: كل ملف يحمل حقل `scan` يقول `Prior` أو `Later`.
وذلك ليس زينةً — حين كتب مسحٌ فوق الآخر، كان هذا الحقل هو ما جعل التشخيص
لحظيًا بدل أن يكون تخمينًا (`16 §4`).

**ولا مفتاح فيها.** المسجَّل اسم المزوّد ومضيفه فقط، يفرضه `ProviderIdentity`
بالنوع لا بالانضباط.

**والملفات بنهايات `LF` صراحةً.** هاشٌ يُحسب على `CRLF` يطابق جهاز مُنشئه وحده
ويفشل على أي نسخة أخرى — ودليل لا يُتحقَّق منه على جهاز آخر ليس دليلًا
(`15 §2`).

### 1.0.2 طبقة سادسة — تتبّع بذاكرة مفعّلة (`S7`)

```text
tests/fixtures/memory-traces/<fixture>/
├── manifest.json          # المضيف · الحجم · عدد الخطوات · sha256
└── S7.raw.gz              # structLogs بـenableMemory=true
```

**ولماذا `S7` لا استبدالُ `S6`:** `sources/` مقدَّسة وتدخل `content_hash`،
فإعادة التقاطها تكسر هاش دليل مجمَّد. والأصل يبقى كما جُمِّد.

**والعَلَم الصحيح `enableMemory` لا `disableMemory`.** الثاني أُرسل عند
الالتقاط الأصلي (`fixture-capture.ps1`) و**لا أثر له** على geth الحديث: الذاكرة
مطفأة افتراضًا. فغياب الذاكرة عن `S6` كان **افتراضًا لا استجابةً لطلبنا** —
وقد نُسب في `13 §1` إلى العَلَم.

**والكلفة مقيسة** (`RISK-02` كان مُدَّعى):

| الدليل | خطوات | خام | نسبة | مضغوط |
|---|---|---|---|---|
| `0004` | 1,125 | 1.01 MB | ×2.76 | — |
| `0002` | 13,135 | 26.88 MB | ×3.97 | **0.48 MB** |
| `0003` | 27,491 | 98.19 MB | ×10.13 | ×2.92 |

النسبة تنمو مع الحجم لأن الذاكرة تكبر أثناء التنفيذ.

**والهاش حاجزها الوحيد.** الطبقة خارج `content_hash`، فيتحقق منه اختبارٌ
صراحةً (`the_side_layer_evidence_matches_its_recorded_hash`) — وإلا كان
الاختبار يثق في القرص.

**القاعدة الفاصلة:** الرقم المحسوب ليس حكمًا بشريًا. `frames = 33` و`canonical_trace_hash` قياسات، ومكانها `measurements/` مهما كانت صحيحة.

**الاستثناء المقصود:** قياس **مقترن بحكم بشري عن معناه** يبقى في `expected/`. مثاله تجاوز غاز الجذر في `0003`: الرقم 24,977 قياس، لكن قرار «هذا التجاوز متوقَّع ولا يُعامَل كعطل، والجذر مستثنى من الشرط» حكم بشري لا يُشتق.

خلط الطبقات يُنتج فخًّا محددًا: قياس يتسلل ليصبح مرجعًا، ثم تُصحَّح شفرة سليمة لترضيه.

### 1.1 محتوى fixture من نوع `tx`

```text
tests/fixtures/tx/0007-classic-reentrancy/
├── metadata.json          # الهوية والمنشأ والتوقع — إلزامي
├── sources/               # البايتات الخام كما وصلت من الشبكة
│   ├── S1.raw             # eth_getTransactionByHash
│   ├── S2.raw             # eth_getTransactionReceipt
│   ├── S3.raw             # eth_getBlockByNumber
│   ├── S4.raw             # debug_traceTransaction / callTracer
│   ├── S5.raw             # debug_traceTransaction / prestateTracer diffMode
│   ├── S6.raw             # struct logs (v0.4+، اختياري حسب الحجم)
│   └── manifest.json      # لكل مصدر: method, params, raw_hash, حجم
├── measurements/
│   └── derived.json       # قياسات تحسبها الأدوات — لا أحكام
├── expected/
│   ├── assertions.json    # أحكام بشرية — الأساسي        (v0.1+)
│   ├── timeline.json      # AccessTimeline المرجعي        (v0.4+)
│   └── diff.json          # StateDiff المتوقع             (v0.3+)
└── notes.md               # اختياري: ليه الـfixture ده موجود، وإيه اللي بيمسكه
```

**قاعدة:** `sources/` هي المدخل الوحيد لـ`MockProvider`. أي اختبار يحتاج شبكة ليس اختبار fixture.

---

## 2. `metadata.json` — المخطط

```jsonc
{
  "schema": "1",
  "name": "classic-reentrancy",
  "id": "0007",
  "category": "detector_known_positive",   // الدور الأساسي = roles[0]، للتوافق فقط
  "roles": ["detector_known_positive", "edge_delegatecall"],
  // detector_known_positive | detector_known_negative | edge_guarded | edge_staticcall
  // | edge_delegatecall | edge_size | edge_revert | malformed | canon | proof_valid | proof_tampered
  //
  // edge_revert أُضيف مع fixture 0004: معاملة mainnet فاشلة بإطار متداخل فاشل.
  // الأدوار البنيوية (edge_*) لا تستلزم دور detector: fixture قد تُلتقَط لتغطية
  // مسار تنفيذ دون أن يكون لها حكم detector مُقيَّم.

  // **البادئة `detector_` مقصودة.** `detector_known_negative` وحدها كانت تُقرأ لاحقًا كأنها
  // «ثبت أن هذه المعاملة ليست ثغرة» — وهو ادعاء أوسع بكثير من الدليل.
  // `detector_known_negative` تعني حصرًا: يجب ألا يصدر مرشّح عن هذه الـfixture
  // من **الأدلة المتاحة** و**الشروط المقيَّمة**. ليست حكمًا على المعاملة.
  // الشروط غير المقيَّمة تُذكر صراحة في detector_known_negative_reason.
  // نفس التعريف مكرَّر في registry.json تحت role_semantics ليقرأه من يفتح الفهرس وحده.

  // التصنيف متعدد الأبعاد عن قصد. البُعدان مستقلان:
  //   edge_*          يصف خصائص الـtrace وحدوده (حجم، عمق، نوع إطارات)
  //   detector_known_*  يصف الدور المرجعي في اختبار الـdetector، مقيَّدًا بالأدلة
  // fixture واحدة تحمل الاثنين بلا تعارض، وحذف أحدهما يفقد معلومة.

  // إلزامي مع detector_known_negative: لماذا هي كذلك، مشتقًا من مواصفة الـdetector
  // (03 §6) لا من الانطباع. يذكر أي شرط لم يتحقق وأي شرط **لم يُقيَّم**.
  "detector_known_negative_reason": "…",

  "chain_id": "0x1",
  "network": "mainnet",
  "block": "0x1296f5e",
  "block_hash": "0x…",
  "tx_hash": "0x…",
  "tx_index": "0x…",
  "hardfork": "PRAGUE",

  "captured": {
    "client": "Geth/v1.16.0-stable",
    "provider_fingerprint": "0x…",       // بلا URL أبدًا
    "captured_at_block": "0x…",           // ارتفاع السلسلة وقت الالتقاط، لا وقت جدار
    "evmx_version": "0.4.0"
  },

  "source": "حادثة عامة موثّقة / عقد اختبار من صنعنا / معاملة عادية مختارة",
  "reference": "رابط أو مرجع نصي — للسياق فقط، لا يُقرأ برمجيًا",

  "expected": {
    "from_milestone": "v0.4",             // أول إصدار يُطبَّق فيه التوقع
    "verdict": "PATTERN_CANDIDATE",
    "detector": "reentrancy.classic",
    "evidence_kinds": ["EXTERNAL_CALL","STATE_READ_BEFORE_CALL",
                       "STATE_WRITE_AFTER_CALL","REENTRY","STALE_READ"],
    "reason": null                        // يُحذف إن لم يوجد (C-5 تنطبق هنا أيضًا)
  },

  "limits": { "max_frames": 512, "sources_bytes": 1843200 },
  "frozen": true                          // بعد التجميد: يُقرأ ولا يُعدَّل
}
```

**التحقق من الحقول:** `evmx fixture check` يرفض أي `metadata.json` ناقص حقلًا إلزاميًا أو بـ`category` خارج المجموعة المغلقة.

---

## 3. `registry.json` — الفهرس

```jsonc
{
  "schema": "1",
  "fixtures": [
    {
      "id": "0007",
      "path": "tx/0007-classic-reentrancy",
      "category": "detector_known_negative",
      "roles": ["detector_known_negative", "edge_size"],
      "content_hash": "0x…",     // keccak على كل ملفات الـfixture بترتيب canonical
      "frozen": true
    }
  ],
  "counts": { "detector_known_positive": 3, "detector_known_negative": 12, "edge_guarded": 2 },
  "role_semantics": { "detector_known_negative": "…التعريف الكامل مكرَّر هنا عمدًا…" }
}
```

- `content_hash` = هاش على تسلسل canonical لـ`(مسار نسبي، hash(محتوى))` لكل ملف **داخل `sources/` فقط**، مرتبًا ببايتات المسار.
- **`metadata.json` و`notes.md` مستثنيان.** الأدلة ثابتة، والتوثيق البشري يتطوّر أثناء المراجعة وبعدها. لو دخل التوثيق في الهاش، لكان تصحيح خطأ مطبعي في ملاحظة يكسر البناء بعد التجميد — وهو ضغط يدفع نحو عدم تصحيح الأخطاء.
- CI يعيد حسابه. عدم التطابق مع `frozen: true` ⇒ **فشل البناء**، مش تحذير.
- ده اللي يمنع "الإصلاح" الصامت لـfixture عشان تعدّي.

---

## 4. دورة الحياة

```text
record ──► review ──► freeze ──► (deprecate)
```

| المرحلة | ماذا يحدث | البوابة |
|---|---|---|
| `record` | `evmx fixture record <TX_HASH>` يلتقط كل المصادر الخام + يبني `metadata.json` مبدئيًا | يحتاج شبكة — الأمر الوحيد الذي يحتاجها في مسار الاختبارات |
| `review` | إنسان يكتب `expected/` **يدويًا** ويراجع `notes.md` | التوقع لا يُولَّد من مخرج الأداة الحالي |
| `freeze` | `frozen: true` + تسجيل `content_hash` في `registry.json` | مراجعة PR |
| `deprecate` | يُنقل لـ`_deprecated/` مع سبب، ولا يُحذف | يُسجَّل في `PROJECT_MAP` |

### ماذا يحتوي `expected/` — وماذا لا يحتوي

`expected/` **ليس نسخة من الشجرة المشتقة.** نسخ الشجرة بالعين هو إعادة اشتقاق بشرية، وهي أكثر عرضة للخطأ من الاشتقاق الآلي — ثبت ذلك عمليًا: العدّ البصري للـcallbacks في `0003` أعطى 3 والعدّ المنهجي أعطى 10، والمنهجي كان الصحيح.

`expected/assertions.json` يحتوي **أحكامًا لا يمكن اشتقاقها**: أي خصائص يجب أن تصح، ولماذا. كل تأكيد له `id` و`kind` و`check` (اسم مُسنَد لمُدقِّق) و`statement` و`rationale`.

| `kind` | المعنى | فشله يعني |
|---|---|---|
| `INVARIANT` | يجب أن يصح لأي تنفيذ صحيح ولأي client | عطل |
| `OBSERVED` | صحيح لهذا الالتقاط بهذا الـclient | اكتشاف يستحق التسجيل (RISK-03)، لا عطلًا بالضرورة |
| `DEFERRED` | حكم بشري مسجَّل غير قابل للتحقق آليًا بعد | — |

التمييز بين `INVARIANT` و`OBSERVED` هو أهم ما في التصنيف: بدونه، سلوك client بعينه يتسلل ليصبح قاعدة عامة.

**أقوى التأكيدات هي التقاطعات بين مصادر مختلفة** — مقارنة `S4` بـ`S1` و`S2` — لأنها لا تُشتق من مصدر واحد ولا يمكن لعطل في الـparser أن يُرضيها بالصدفة. أمثلة: `root.from == S1.from`، وعدد الأحداث في الشجرة == عددها في الإيصال.

**فصل المؤلِّف عن المدقِّق:** `expected/` يُكتب بشريًا، و`tools/fixture-check-expected.ps1` يقيّمه. لا يُشتق أحدهما من الآخر. المدقِّق يُصنّف تأكيدًا بلا مُدقِّق مطابق كـ`UNKNOWN_CHECK` ويعتبره **فشلًا للبوابة** — تأكيد غير مُختبَر ليس تأكيدًا ناجحًا.

### القاعدة الحاكمة على `expected/`

> **ممنوع توليد `expected/` من مخرج الأداة الحالي ثم اعتباره حقيقة.**

مخرج الأداة يُستخدم كمسوّدة، لكن الإنسان يراجع كل قيمة ويوقّع في الـPR. غير كده الـregistry يتحول لمرآة تؤكد أخطاءنا — وهو أسوأ من عدم وجود اختبارات، لأنه يمنحها شرعية.

الاستثناء الوحيد: `tree.snap` (insta) في v0.1 يُقبل كـsnapshot مولَّد، لأنه يوثّق شكلًا لا حكمًا، وأي تغيّر فيه يظهر كـdiff صريح في المراجعة.

---

## 5. التغطية المطلوبة عند كل إصدار

| الفئة | v0.1 | v0.2 | v0.3 | v0.4 | v0.5 |
|---|---|---|---|---|---|
| `detector_known_positive` | — | — | — | **3** | 3 |
| `detector_known_negative` | 3 | 6 | 10 | **12** | 12 |
| `edge_guarded` | — | — | — | **2** | 2 |
| `edge_staticcall` | — | — | — | **1** | 1 |
| `edge_delegatecall` | — | **2** | 2 | 2 | 2 |
| `edge_size` (trace ضخم / عمق كبير) | 1 | 1 | 1 | 2 | 2 |
| `malformed` (استجابات مكسورة عمدًا) | 2 | 2 | 3 | 3 | 3 |
| `canon` (CV-01..CV-18) | — | — | — | — | **18** |
| `proof_valid` | — | — | — | — | **2** |
| `proof_tampered` | — | — | — | — | **6** |

`proof_tampered` الستة تطابق جدول العبث في `06 v0.5 §4` — واحد لكل نوع عبث، وكل واحد يجب أن يفشل **عند الفحص المقصود تحديدًا**.

---

## 6. الحجم والاحتفاظ

| القاعدة | القيمة |
|---|---|
| حد حجم fixture واحد | 8 MB (المصادر الخام مجتمعة) |
| ما فوق الحد | يُخزَّن مضغوطًا `.raw.gz`، والـ`raw_hash` **يظل على البايتات غير المضغوطة** |
| struct logs الضخمة | لا تُخزَّن كاملة؛ يُخزَّن الـ`AccessTimeline` المشتق + عيّنة، مع `truncated: true` في الـmanifest |
| الإجمالي المستهدف للمستودع | < 200 MB بدون Git LFS. عند التجاوز، ننتقل لـLFS بقرار مسجَّل |

**السرية:** الـfixtures بيانات سلسلة عامة. ممنوع أن يحتوي أي ملف على URL مزوّد، مفتاح، أو header. `evmx fixture check` يفحص كل `.raw` عن نمط `://` وعن أسماء headers شائعة ويفشل عند الاشتباه.

---

## 7. عقد الـCI

```text
1. registry integrity   → إعادة حساب content_hash لكل fixture مجمَّد
2. metadata validation  → المخطط + الفئات + الحقول الإلزامية
3. secret scan          → لا أسرار في أي .raw
4. canon vectors        → CV-01..CV-18                      (من v0.5)
5. تشغيل كل fixture عبر المسار المناسب لإصداره
6. مقارنة بـexpected/   → verdict **و** مجموعة الأدلة معًا
7. تقرير: PASS/FAIL لكل fixture + الأسماء الفاشلة صراحة
```

**قواعد صارمة:**
- fixture مجمَّد يفشل ⇒ **البناء أحمر**. لا `allow_failure`، لا تخطي.
- ممنوع تعديل `expected/` في نفس الـPR الذي يغيّر المنطق، إلا بمبرر مكتوب في وصف الـPR يشرح **لماذا كان التوقع القديم خاطئًا**. ده أهم سطر في الملف كله: بدونه، أي فشل يُحلّ بتعديل التوقع، والـregistry يفقد معناه.
- إضافة fixture جديدة لا تُغلق PR فيه إصلاح bug — الاثنان معًا: الـfixture التي تُظهر الـbug + الإصلاح.

---

## 8. الأوامر

```bash
evmx fixture record 0xTX_HASH --name classic-reentrancy --category detector_known_positive
evmx fixture list [--category detector_known_positive]
evmx fixture check [--fixture 0007]      # سلامة + مخطط + فحص أسرار
evmx fixture freeze 0007
```

`record` هو الأمر الوحيد في مسار الاختبارات الذي يلمس الشبكة. كل ما عداه يعمل على القرص فقط.
