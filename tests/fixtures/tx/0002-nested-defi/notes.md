# 0002 — nested-defi

> توثيق ملاحظات فقط. **لا يحتوي هذا الملف أي verdict ولا قيمة متوقَّعة.**

## لماذا هذه الـfixture موجودة

swap على AMM بتداخل حقيقي: 21 إطارًا، أقصى عمق نداءات 4، وثلاثة أنواع إطارات معًا (`CALL=9`, `DELEGATECALL=6`, `STATICCALL=6`). هي أهم fixture لاختبار الـparser لأنها تجمع كل ما تفشل فيه القراءات الساذجة في مكان واحد.

## `DELEGATECALL` — الملاحظة المعمارية الأهم

في الـtrace ستة إطارات `DELEGATECALL`، كلها بالشكل:

```
[STATICCALL  ] 0xd227d3… → 0xa0b869…      ← عقد proxy
  [DELEGATECALL] 0xa0b869… → 0x435068…    ← الكود الفعلي (implementation)
```

`callTracer` يعطي حقلين فقط لكل إطار: `from` و`to`. لا يوجد حقل صريح لسياق التخزين. لكن السياق **قابل للاشتقاق بلا مصدر إضافي**:

```text
DELEGATECALL       →  address = from      code_address = to
CALL / STATICCALL  →  address = to        code_address = to
CALLCODE           →  address = from      code_address = to
```

في المثال أعلاه: الكود المنفَّذ يخصّ `0x435068…`، بينما التخزين المقروء والمكتوب يخصّ `0xa0b869…`.

**الأثر:** parser يساوي بين العنوانين سيسند كل عمليات التخزين لعنوان الـimplementation. أي detector يقارن العناوين بعد ذلك يعمل على بيانات خاطئة — وهذا مصدر false positives موصوف مسبقًا في `03 §4`. هذه الـfixture هي الدليل الحقيقي الذي يجعل تلك الفقرة قابلة للاختبار بدل أن تكون تحذيرًا نظريًا.

## نمط callback موجود هنا أيضًا

```
[CALL] 0xae2fc4… → 0x1f2f10…   sel=0x2b66d227
  [CALL] 0x1f2f10… → 0xd227d3…  sel=0x128acb08
    [CALL] 0xd227d3… → 0x1f2f10…  sel=0xfa461e33   ← عودة إلى عنوان سلف
```

التنفيذ يعود إلى `0x1f2f10…` وهو عنوان إطار سلف. العدّ المنهجي (`tools/fixture-verify-offline.ps1`):

| القياس | العدد |
|---|---|
| عودات بنفس `(address, code_address, selector)` — **R2** | **0** |
| عودات إلى عنوان سلف بـselector مختلف | **2** — `#0 → #5` و`#0 → #14`، كلاهما عند `0x1f2f10d1…` |

الملاحظة مسجَّلة هنا لأنها تخصّ نفس فئة الأنماط الموصوفة في `0003/notes.md`. **لا يُستنتج من وجودها ولا من غيابها أي حكم** — راجع `detector_known_negative_reason` في `metadata.json` لحدود ما فُحص فعلًا.

## ما تختبره هذه الـfixture

- التفريق بين `address` و`code_address` عبر `DELEGATECALL`.
- تداخل حتى عمق 4 وترتيب الأشقاء.
- `STATICCALL` كنوع مستقل لا يُدمج مع `CALL`.
- `value = "0x0"` مقابل قيمة غير صفرية في الجذر (`0x2b`).
