# 05 — Proof Format & Canonicalization

> ده الملف اللي بيحوّل `.evmxproof` من "تقرير JSON" إلى **artifact قابل لإعادة التحقق**.
> لو أي قاعدة هنا غامضة، الـproof بيموت. الغموض هنا = bug.

---

## 1. مبدأ الملف

```text
same input  →  same canonical bytes  →  same hash  →  same verdict
```

أي انحراف في أي سهم من الأربعة = الـartifact فقد قيمته. كل باقي الملف هو إنفاذ للجملة دي.

**الـartifact مكتفٍ ذاتيًا:** يحتوي `witness` كافٍ لإعادة التنفيذ بدون شبكة. `evmx verify` الافتراضي **offline**.

---

## 2. الملفات

| الملف | المحتوى | إلزامي |
|---|---|---|
| `<name>.evmxproof` | المستند canonical JSON، UTF-8، بلا BOM، بلا سطر أخير | نعم |
| `<name>.evmxsources/` | البايتات الخام لكل `RawSource` كما وصلت، ملف لكل مصدر باسم `<source_id>.raw` | لا (profile) |

**Profiles:**

| Profile | المصادر الخام | فحص V3 |
|---|---|---|
| `SLIM` | hashes فقط | `SKIPPED` — والـverifier **ملزم** بطباعة ذلك |
| `FULL` | مرفقة في `.evmxsources/` | يعمل فعليًا |

قرار: البايتات الخام **لا تُضمَّن داخل الـJSON** (لا base64). سببان: تلويث الـcanonical bytes بحقول ضخمة، وفتح باب decode معقّد في الـverifier — وهو أخطر كود في المشروع (07 §5).

---

## 3. الـCanonicalization — القواعد المعيارية

`canon_version = 1`. أي تعديل على أي قاعدة هنا ⇒ `canon_version = 2`، والـverifier يحتفظ بمجموعة القواعد القديمة إلى الأبد.

### 3.1 الترميز

| # | القاعدة |
|---|---|
| C-1 | UTF-8، بلا BOM. |
| C-2 | لا مسافات غير دلالية. الفواصل `,` و`:` بلا فراغات. لا سطر جديد في نهاية الملف. |
| C-3 | مفاتيح كل object مرتبة **تصاعديًا بمقارنة بايتات UTF-8** (مش ترتيب أبجدي حسب اللغة). |
| C-4 | **ممنوع تكرار المفاتيح.** القارئ يرفض المستند بـ`E_CANON_DUPLICATE_KEY` (لا "آخر واحد يكسب"). |
| C-5 | **ممنوع `null`** في أي موضع. الحقل الغائب **يُحذف**، ولا يُكتب بقيمة فارغة. |
| C-6 | **ممنوع الأعداد العشرية والأسّية.** الأعداد الوحيدة المسموحة: أعداد صحيحة غير سالبة تُستخدم كإصدارات/فهارس/أعماق، بلا أصفار بادئة، بلا `-0`. |
| C-7 | كل كمية سلسلية (blockchain quantity) تُكتب **كسلسلة نصية**، لا كعدد. لا استثناء. |
| C-8 | السلاسل: تُهرَّب فقط `"` و`\` وأكواد التحكم C0. الاختصارات القياسية `\b \f \n \r \t` تُستخدم عند توفرها، وما عداها `\u00XX` بأحرف صغيرة. **الحروف غير ASCII تُكتب خامًا**، لا `\uXXXX`. |
| C-9 | القيم المنطقية `true` / `false` حرفيًا. |
| C-10 | الـenums: ASCII، `SCREAMING_SNAKE_CASE`. |
| C-11 | ترتيب المصفوفات **دلالي** ومحدد لكل حقل (ترتيب التنفيذ عادةً). لا يُعاد ترتيبها أبدًا. |

### 3.2 أنواع القيم السلسلية (الجواب الحاسم على `0x01` مقابل `0x1`)

| النوع | الاستخدام | الشكل الـcanonical |
|---|---|---|
| `QUANTITY` | block number، gas، value، nonce، chain_id، tx index | `0x` + hex صغير **بأقل عدد أرقام، بلا أصفار بادئة**. الصفر = `0x0` |
| `DATA32` | hashes، **مفاتيح storage**، **قيم storage**، topics | `0x` + **64** رقمًا hex صغيرًا، مبطّنة بأصفار على اليسار. لا اختصار أبدًا |
| `DATA` | calldata، output، bytecode | `0x` + عدد **زوجي** من hex صغير. الفارغ = `0x` |
| `ADDRESS` | كل العناوين | `0x` + 40 hex **صغير**. **بلا EIP-55 checksum** داخل المستند (الـchecksum للعرض البشري فقط) |

> **الفخ الأهم:** الـclients بترجّع قيم الـstorage أحيانًا مختصرة (`0x4`) وأحيانًا كاملة. القاعدة: مفتاح الـstorage وقيمته **دائمًا `DATA32`**، والتطبيع إجباري عند الاستيراد قبل أي مقارنة. مقارنة قبل التطبيع = مصدر divergence وهمي.

### 3.3 الغائب مقابل الفارغ (`omit-when`)

| الحقل | يُحذف عندما |
|---|---|
| `frames[].children` | فارغة |
| `frames[].logs` | فارغة |
| `frames[].output` | `0x` |
| `frames[].value` | `0x0` |
| `revert_reason` | غير مفكوك |
| `verdict.reasons` | فارغة |
| `evidence[].note` | فارغة |

القاعدة العامة: **الغياب هو الصيغة الوحيدة للفراغ.** `""`, `[]`, `{}`, `null` كلها مرفوضة كتمثيل لغياب القيمة، ما لم يُنص هنا على أن الحقل فارغ يحمل معنى مختلفًا عن الغياب (لا يوجد حاليًا).

### 3.4 الـhashing

```text
H(kind, doc) = keccak256(
      "EVMX-CANON" || 0x00 || canon_version || 0x00 || kind || 0x00 || canonical_bytes(doc)
)
```

- `keccak256` من `alloy-primitives` (D-10). الخرج: `0x` + 64 hex صغير.
- `kind` ASCII من مجموعة مغلقة: `PROOF`, `SOURCE`, `WITNESS`, `REPRO`, `TREE`.
- **فصل النطاق (domain separation) إلزامي**: يمنع إعادة استخدام hash نوع كإثبات لنوع آخر. `0x00` فاصل آمن لأن كل الحقول السابقة ASCII أبجدي-رقمي.
- **hash المصادر الخام استثناء:** `raw_hash = keccak256(bytes كما وصلت من الشبكة)` — بلا فصل نطاق وبلا إعادة تسلسل (D-11). أي إعادة تسلسل للـJSON الخام تكسر التطابق مع المزوّد.

### 3.4.1 استبعاد غلاف JSON-RPC (إلزامي)

**الهاش يغطي حمولة `result` وحدها. غلاف JSON-RPC مستبعَد.**

استجابة الـRPC هي `{"jsonrpc":"2.0","id":N,"result":{…}}`. الحقل `id` **يتغيّر بين نداءين بالضرورة** — هو معرّف مراسلة، لا جزء من الـtrace. إدخاله في الهاش يجعل نداءين لنفس المعاملة يعطيان hashين مختلفين، وهو ما يبدو `NON_DETERMINISTIC_TRACE` وليس كذلك.

```text
keccak(الاستجابة كاملة)   →  يتغيّر مع كل نداء        ✗
keccak(حمولة result)      →  ثابت لنفس المعاملة      ✓
```

**هذه ليست ملاحظة نظرية.** أداة فحص المزوّد كانت تهشّ الاستجابة كاملة، فأسقطت أول endpoint حقيقي يدعم `debug_trace` بـ`P3 = FAIL` كاذب. الـmock لم يكشفها لأنه كان يردّ `id` ثابتًا — درس في أن الـmock يخفي بالضبط ما لم تفكّر فيه.

**الأثر على D-11:** `raw_hash` لأي `RawSource` يُحسب على بايتات **حمولة `result`** كما وصلت، لا على بايتات الاستجابة كاملة. الغلاف يُسجَّل منفصلًا إن لزم، ولا يدخل أي هاش.

**الأثر على الـfixtures (08):** `sources/*.raw` تُخزَّن بحمولة `result` معزولة. تخزين الغلاف يجعل كل التقاط فريدًا بلا معنى، ويكسر V3 بشكل زائف.

### 3.5 الربط الذاتي

```text
canonical_subject = document \ { "proof_id", "proof_hash" }
proof_hash        = H(PROOF, canonical_subject)
proof_id          = "EVMX-" + أول 40 حرفًا من proof_hash (20 بايت) بأحرف صغيرة
```

الحقلان مستثنيان من حساب الـhash، وهذا الاستثناء **جزء من المواصفة** لا تفصيلة تنفيذ. 20 بايت اختيار مقصود: كافية ضد التصادم العملي، وقصيرة كفاية للاقتباس البشري، والـhash الكامل محفوظ دائمًا.

### 3.6 متجهات اختبار إلزامية

الـverifier يفشل البناء لو لم تمر كل الحالات دي. تعيش في `tests/fixtures/canon/`.

| # | المدخل | النوع | الـcanonical المتوقع |
|---|---|---|---|
| CV-01 | `"0x01"` | QUANTITY | `"0x1"` |
| CV-02 | `"0x0"` | QUANTITY | `"0x0"` |
| CV-03 | `"0x00000000"` | QUANTITY | `"0x0"` |
| CV-04 | `"0X1F"` | QUANTITY | `"0x1f"` |
| CV-05 | `"0x"` | QUANTITY | **ERROR** `E_CANON_EMPTY_QUANTITY` |
| CV-06 | `"0x4"` | DATA32 (slot) | `"0x0000…0004"` (64 رقمًا) |
| CV-07 | `"0x"` | DATA32 (value) | `"0x0000…0000"` (64 صفرًا) |
| CV-08 | `"0xAbCd…"` EIP-55 | ADDRESS | نفسه بأحرف صغيرة |
| CV-09 | `"0x"` | DATA (calldata) | `"0x"` |
| CV-10 | `"0xabc"` | DATA | **ERROR** `E_CANON_ODD_LENGTH` |
| CV-11 | `{"b":1,"a":2}` | OBJECT | `{"a":2,"b":1}` |
| CV-12 | `{"a":1,"a":2}` | OBJECT | **ERROR** `E_CANON_DUPLICATE_KEY` |
| CV-13 | `{"x":null}` | OBJECT | **ERROR** `E_CANON_NULL` |
| CV-14 | `{"x":1.0}` | NUMBER | **ERROR** `E_CANON_FLOAT` |
| CV-15 | `{"x":01}` | NUMBER | **ERROR** `E_CANON_LEADING_ZERO` |
| CV-16 | `"مرحبا"` | STRING | بايتات UTF-8 خام. **ممنوع** تحويل الحرف إلى escape من صورة `backslash-u-0645` |
| CV-17 | سلسلة تحتوي بايت التحكم U+0007 | STRING | يُهرَّب إلى `backslash-u-0007` بأحرف صغيرة (لا يوجد اختصار قياسي له) |
| CV-18 | مستند كامل | ROUND-TRIP | `parse(write(parse(x))) == write(parse(x))` بايت-ببايت |

---

## 4. الـWriter

- **لا نستخدم `serde_json::to_string` لإنتاج الصيغة النهائية.** نكتب writer صغير في `evmx-core` يطبّق C-1..C-11 مباشرة.
- `serde_json` يُستخدم للقراءة (بـparser صارم يرفض تكرار المفاتيح) ولأغراض غير canonical.
- الـwriter مغطى بـCV-01..CV-18 + اختبار round-trip على كل fixture في الـregistry.

---

## 5. الـSchema — `evmxproof v1`

```jsonc
{
  "evmxproof": "1",                 // major format version
  "canon_version": "1",

  "producer": {
    "tool": "evmx",
    "version": "0.5.0",
    "engine": "revm/42.0.1",
    "detector_set": "1"
  },

  "subject": {
    "chain_id": "0x1",                          // QUANTITY
    "tx_hash": "0x…",                           // DATA32
    "tx_index": "0x2a",                         // QUANTITY
    "block": {
      "number": "0x…", "hash": "0x…", "parent_hash": "0x…",
      "state_root": "0x…", "receipts_root": "0x…",
      "timestamp": "0x…", "gas_limit": "0x…",
      "base_fee_per_gas": "0x…",
      "excess_blob_gas": "0x…",
      "prevrandao": "0x…",                      // DATA32
      "coinbase": "0x…",
      "beacon_block_root": "0x…"                // EIP-4788، يُحذف قبل تفعيله
    },
    "hardfork": "PRAGUE"                        // spec id صريح، ممنوع "LATEST"
  },

  "sources": [
    {
      "id": "S1",
      "method": "debug_traceTransaction",
      "tracer": "callTracer",
      "params_hash": "0x…",
      "raw_hash": "0x…",                        // keccak(bytes كما وصلت)
      "client": "Geth/v1.16.0-stable",          // من web3_clientVersion
      "provider_fingerprint": "0x…"             // keccak(host) — لا URL أبدًا
    }
  ],

  "claim": {
    "id": "C1",
    "detector": "reentrancy.classic",
    "detector_version": "1",
    "statement": "…",                            // جملة واحدة، وصفية، بلا مبالغة
    "scope": "SINGLE_TRANSACTION"
  },

  "evidence": [
    {
      "id": "E1",
      "kind": "EXTERNAL_CALL",
      "source": "S1",                            // أي RawSource اشتُقّ منه
      "authority": "TRACE_DERIVED",              // RPC_DERIVED | TRACE_DERIVED | REPLAY_DERIVED
      "derivation": "frames[3].children[0]",     // مسار حتمي قابل لإعادة الحساب
      "data": { }
    }
  ],

  "witness": {
    "block_number": "0x…",                       // الحالة عند N-1
    "accounts": {
      "0x…": { "balance": "0x…", "nonce": "0x…", "code_hash": "0x…", "code": "0x…" }
    },
    "storage": {
      "0x…": { "0x…64hex": "0x…64hex" }          // DATA32 → DATA32
    },
    "block_hashes": { "0x…": "0x…" },             // لـBLOCKHASH opcode
    "witness_hash": "0x…"                         // H(WITNESS, witness \ witness_hash)
  },

  "reproduction": {
    "class": "FAITHFUL",                          // FAITHFUL | SYNTHETIC
    "pre_tx_execution": "REPLAY_PREFIX",          // REPLAY_PREFIX | STATE_OVERRIDE
    "engine": "revm/42.0.1",
    "tx_env": { "caller": "0x…", "to": "0x…", "value": "0x…", "data": "0x…",
                "gas_limit": "0x…", "gas_price": "0x…", "nonce": "0x…",
                "access_list": [], "blob_hashes": [] },
    "overrides": { },                             // يجب أن يكون غائبًا في FAITHFUL
    "expected": { },                              // ما تتنبأ به الـclaim
    "observed": { },                              // ما حدث فعلًا
    "matched": true,
    "determinism_passes": 2,
    "result_hash": "0x…"                          // H(REPRO, {expected, observed, tx_env, witness_hash})
  },

  "verification": {
    "mode": "OFFLINE_STRICT",
    "checks": [
      { "id": "V1", "name": "CANONICAL_FORM",     "status": "PASS" }
    ]
  },

  "verdict": {
    "value": "PROOF_VERIFIED",
    "semantics": "1",
    "reasons": [ ]
  },

  "proof_hash": "0x…",
  "proof_id": "EVMX-…"
}
```

**قواعد التوافق:**
- `evmxproof` major مختلف ⇒ الـverifier **يرفض** ولا يحاول. لا "best effort".
- إضافة حقل جديد = major جديد، ما لم يكن الحقل في مجموعة الامتدادات المعلنة (لا توجد في v1 — v1 مغلقة عمدًا).
- حقل غير معروف في مستند v1 ⇒ **رفض** `E_UNKNOWN_FIELD`. الصرامة هنا مقصودة: مستند فيه حقل مجهول قد يكون محاولة تهريب دلالة (07 §5).

---

## 6. الـVerdict

### 6.1 القاموس (D-07)

| القيمة | المعنى الدقيق |
|---|---|
| `PATTERN_CANDIDATE` | detector أطلق إشارة. **لم تُجرَّب** إعادة الإنتاج. مخرج v0.4 |
| `PROOF_VERIFIED` | أُعيد إنتاج السلوك حتميًا عند نفس الـblock من witness موثّق، وكل الفحوص نجحت |
| `REPRODUCTION_FAILED` | الـreplay اشتغل، والنتيجة **لا** تطابق ما تتنبأ به الـclaim |
| `REJECTED` | الأدلة نفسها تناقض الـclaim بنيويًا (لا حاجة لـreplay) |
| `INCONCLUSIVE` | لم نستطع الحسم: أدلة ناقصة، تعارض، witness ناقص، بيئة ناقصة، أو trace أكبر من الحد |

`CONFIRMED` **غير موجودة في المفردات**. الاسم كان يوحي بادعاء أوسع من المُثبَت.

### 6.2 جملة النطاق (`verdict.semantics = "1"`) — يطبعها الـverifier إجباريًا

> `PROOF_VERIFIED` تعني: السلوك الموصوف في الـclaim أُعيد إنتاجه حتميًا عند الـblock المسجَّل، بالبيئة المسجَّلة، من الـwitness المسجَّل.
> **لا** تعني أن العقد قابل للاستغلال في حالات أخرى، ولا عند blocks أخرى، ولا أن الاستغلال مربح، ولا أن الأموال في خطر الآن.

### 6.3 دالة القرار (جدول الحقيقة الكامل)

تُنفَّذ كدالة نقية وتُختبر بكل صف:

| # | الشرط (أول تطابق يفوز) | Verdict | reason code |
|---|---|---|---|
| 1 | `evidence` فارغة أو ناقص عنصر إلزامي للـdetector | `INCONCLUSIVE` | `E_INCOMPLETE` |
| 2 | تعارض بين مصدرين على نفس الهدف | `INCONCLUSIVE` | `E_CONFLICT` |
| 3 | نفي بنيوي (مثلًا R6 مكسور، أو `GUARD_DETECTED`) | `REJECTED` | `R_STRUCTURAL` |
| 4 | لم تُطلَب/لم تُجرَّب إعادة الإنتاج | `PATTERN_CANDIDATE` | — |
| 5 | الـreplay فشل تقنيًا (`WitnessMiss`، خطأ محرك) | `INCONCLUSIVE` | `R_ERROR` |
| 6 | `determinism_passes < 2` أو اختلف `result_hash` بين التشغيلتين | `INCONCLUSIVE` | `R_NONDETERMINISTIC` |
| 7 | `class == SYNTHETIC` | `INCONCLUSIVE` | `R_SYNTHETIC` |
| 8 | البيئة ناقصة (أي حقل إلزامي في `subject.block` غائب) | `INCONCLUSIVE` | `ENV_INCOMPLETE` |
| 9 | `matched == false` | `REPRODUCTION_FAILED` | — |
| 10 | أي فحص V غير `PASS` وغير قابل للتخطي | `INCONCLUSIVE` | `V_FAILED(<id>)` |
| 11 | ما عدا ذلك | `PROOF_VERIFIED` | — |

**INV-1 مطبَّق هنا:** لا يوجد مسار يصل للصف 11 دون المرور بـ1 و2 و10. `PROOF_VERIFIED` بلا أدلة مطابقة **غير قابل للتمثيل** في الدالة.

---

## 7. `evmx verify` — معنى كل ✓ بالضبط

| ID | الفحص | يتحقق من | يحتاج شبكة | قابل للتخطي |
|---|---|---|---|---|
| **V1** | `CANONICAL_FORM` | الملف يُحلَّل تحت v1، وإعادة كتابته canonical تعطي **نفس البايتات**؛ لا مفاتيح مكررة، لا `null`، لا حقول مجهولة | لا | لا |
| **V2** | `SUBJECT_BINDING` | `tx_hash` ينتمي للـblock المذكور، وترابط `parent_hash`/`state_root` متسق | نعم (`--online`) | نعم → `SKIPPED(OFFLINE)` |
| **V3** | `SOURCE_INTEGRITY` | `keccak(bytes)` لكل ملف في `.evmxsources/` = `raw_hash` المسجَّل | لا | نعم → `SKIPPED(SLIM_PROFILE)` |
| **V4** | `EVIDENCE_DERIVATION` | كل عنصر evidence يُعاد اشتقاقه من مصدره عبر `derivation` ويطابق `data` | لا (يحتاج V3 ناجحًا) | نعم → `SKIPPED(NO_SOURCES)` |
| **V5** | `WITNESS_CONSISTENCY` | الـwitness متسق ذاتيًا (`code_hash == keccak(code)`، `witness_hash` صحيح)، و**online**: يطابق `eth_getProof`/`eth_getStorageAt` عند N-1 | جزئيًا | الجزء الشبكي فقط |
| **V6** | `REPRODUCTION` | إعادة تشغيل الـreplay من الـwitness تعطي **نفس** `result_hash` | لا | لا |
| **V7** | `VERDICT_FUNCTION` | إعادة حساب دالة §6.3 من `evidence` + `reproduction` + `checks` تعطي نفس `verdict.value` و`reasons` | لا | لا |
| **V8** | `PROOF_BINDING` | `proof_hash = H(PROOF, doc \ {proof_id, proof_hash})` و`proof_id` مشتق منه | لا | لا |

**قواعد الإخراج:**
- `PROOF VALID` تُطبع فقط لو كل الفحوص غير القابلة للتخطي = `PASS`.
- كل فحص `SKIPPED` **يُطبع بسببه**. ممنوع إخفاؤه.
- `--strict` يحوّل أي `SKIPPED` إلى فشل. مفيد في CI.
- في كل الحالات تُطبع جملة النطاق §6.2.

```text
$ evmx verify incident.evmxproof

  V1 CANONICAL_FORM      PASS
  V2 SUBJECT_BINDING     SKIPPED  (offline mode — أعد التشغيل بـ--online)
  V3 SOURCE_INTEGRITY    PASS     (12 مصدرًا)
  V4 EVIDENCE_DERIVATION PASS     (5/5 عناصر أُعيد اشتقاقها)
  V5 WITNESS_CONSISTENCY PASS     (الجزء الشبكي: SKIPPED)
  V6 REPRODUCTION        PASS     (result_hash مطابق)
  V7 VERDICT_FUNCTION    PASS
  V8 PROOF_BINDING       PASS

  VERDICT: PROOF_VERIFIED     EVMX-9f2c…
  النطاق: أُعيد إنتاج السلوك عند block 19,483,102 بالبيئة المسجَّلة.
          هذا ليس ادعاءً بقابلية الاستغلال في حالات أخرى.
```

---

## 8. ما الذي **لا** يدخل الـartifact

| ممنوع | السبب |
|---|---|
| أي طابع زمني للتشغيل (`generated_at`) | يكسر `same input → same hash` |
| `run_id` أو أي معرّف جلسة | نفس السبب (04 §3) |
| URL المزوّد، مفاتيح، headers | تسريب أسرار (07 §3) |
| مسارات ملفات على جهاز المستخدم | تسريب + كسر الحتمية |
| أسماء دوال/عقود مشتقة من مصادر خارجية | labels غير موثوقة (07 INV-6) — تُعرض في العرض البشري فقط |
| أي نص مولَّد بـAI | INV-9 |
| درجة خطورة (severity) رقمية | حكم تقديري لا يُثبَت؛ خارج نطاق الـproof |
