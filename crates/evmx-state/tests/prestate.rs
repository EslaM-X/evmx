//! قراءة `prestateTracer` على الـfixtures الأربع المجمَّدة.
//!
//! ## منهج هذا الملف
//!
//! الأرقام المتوقَّعة هنا **لا تُكتب يدويًا من ذاكرة**: تُشتق من الدليل الخام
//! بقارئ ثانٍ مستقل (`serde_json`) ثم تُقارَن بمخرَج قارئنا. اتفاق تطبيقين
//! على الدليل نفسه أقوى من ثقة تطبيق واحد بنفسه — نفس منهج «Already
//! initialized» في `evmx-trace/tests/fixture_0004.rs`.
//!
//! الاختبارات البنيوية (الصور المختصرة، الحقول المجهولة) تعمل على مدخلات
//! **مُصنَّعة**، وهي موسومة بذلك في أسمائها ووثائقها. لا اختبار مُصنَّع يُحتسب
//! تحققًا على mainnet.

use evmx_core::{Address, B256};
use evmx_state::data32::decode_hex_bytes;
use evmx_state::diff::{Delta, Presence};
use evmx_state::{StateError, normalize_data32, parse_prestate_diff};
use std::path::PathBuf;

const FIXTURES: [&str; 4] = [
    "0001-simple-transfer",
    "0002-nested-defi",
    "0003-large-trace",
    "0004-nested-revert",
];

fn read_s5(fixture: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx")
        .join(fixture)
        .join("sources/S5.raw");
    std::fs::read_to_string(path).unwrap()
}

fn address(hex: &str) -> Address {
    hex.parse().unwrap()
}

// ═══════════════════════════════════════════════ أدلة حقيقية من mainnet

/// كل الأدلة تُقرأ، وعدد الحسابات يطابق قارئًا مستقلًا.
#[test]
fn all_four_fixtures_parse_and_agree_with_an_independent_reader() {
    for fixture in FIXTURES {
        let raw = read_s5(fixture);
        let diff = parse_prestate_diff(&raw).unwrap_or_else(|e| panic!("{fixture}: {e}"));

        let other: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let mut expected = std::collections::BTreeSet::new();
        for side in ["pre", "post"] {
            if let Some(map) = other.get(side).and_then(serde_json::Value::as_object) {
                expected.extend(map.keys().cloned());
            }
        }
        assert_eq!(diff.len(), expected.len(), "{fixture}: عدد الحسابات");
        assert!(!diff.is_empty(), "{fixture}: دليل غير فارغ");
    }
}

/// **دلالة `Unchanged` بدقة**: لا تغيير **مُبلَّغًا عنه**، لا «مؤكَّد أنه لم يتغيّر».
///
/// الفرق يظهر في الواجهة نفسها: [`Delta::reported_after`] تعطي `None` لأن
/// الدليل لم يقل شيئًا عن الحالة اللاحقة، ومن يريد قيمة رغم ذلك يستدعي
/// [`Delta::after_assuming_complete_post`] فيكون قد أقرّ بالافتراض.
#[test]
fn absence_from_post_means_no_reported_change_not_proven_equality() {
    let diff = parse_prestate_diff(&read_s5("0001-simple-transfer")).unwrap();
    let account = diff
        .accounts
        .values()
        .find(|a| matches!(a.nonce, Some(Delta::Unchanged(_))))
        .expect("حساب واحد على الأقل بلا تغيير nonce مُبلَّغ عنه");
    let nonce = account.nonce.as_ref().unwrap();

    assert!(nonce.before().is_some(), "pre بلّغ عن القيمة السابقة");
    assert_eq!(
        nonce.reported_after(),
        None,
        "post لم يبلّغ عن قيمة لاحقة — والدالة تقول ذلك بدل أن تخترع واحدة"
    );
    assert!(!nonce.has_effective_change(), "لا تغيير مُبلَّغًا عنه");
    assert!(!nonce.is_reported_in_both());

    // وتحت افتراض تمام التقرير — وتحته وحده — القيمة اللاحقة هي السابقة.
    assert_eq!(
        nonce.after_assuming_complete_post(),
        nonce.before().unwrap()
    );
}

/// `docs/10 §S-5` — حساب في `post` بلا نظير في `pre`.
///
/// النموذج لا يفترض تقابلًا واحدًا لواحد، ولا يخترع حالة سابقة له.
#[test]
fn account_present_only_in_post_is_represented_as_such() {
    let diff = parse_prestate_diff(&read_s5("0003-large-trace")).unwrap();
    let post_only: Vec<_> = diff
        .accounts
        .values()
        .filter(|a| a.presence == Presence::PostOnly)
        .collect();

    assert_eq!(post_only.len(), 1, "0003 يحوي حسابًا واحدًا في post وحده");
    let account = post_only[0];
    let balance = account.balance.as_ref().expect("رصيد مُبلَّغ عنه");
    assert_eq!(balance.before(), None, "لا حالة سابقة في الدليل");
    assert!(matches!(balance, Delta::AfterOnly(_)));
    assert!(
        !balance.has_effective_change(),
        "لا ندّعي تغيّرًا بلا معرفة السابق"
    );
}

/// `docs/10 §S-8` — `post` **يحمل** `code` و`codeHash` عند تغيّر الشفرة فعلًا.
///
/// هذا يبطل التعميم الأول («`post` لا يحمل شفرة إطلاقًا») الذي قيس على `0002`
/// وحدها.
#[test]
fn code_appears_in_post_when_it_actually_changes() {
    let diff = parse_prestate_diff(&read_s5("0004-nested-revert")).unwrap();
    let account = diff
        .account(&address("0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1"))
        .expect("الحساب موجود في الجانبين");

    let Some(Delta::AfterOnly(code)) = &account.code else {
        panic!("متوقَّع code في post وحده، وُجد {:?}", account.code);
    };
    assert_eq!(code.len(), 23, "طول الشفرة كما في الدليل");
    assert!(account.code_hash.is_some());

    // نفس الحساب: رصيد مذكور في pre وغائب عن post ⇒ لا تغيير مُبلَّغًا عنه.
    assert!(matches!(account.balance, Some(Delta::Unchanged(_))));
    // وnonce مذكور في الجانبين بقيمتين مختلفتين ⇒ تغيير مشهود.
    assert!(
        account
            .nonce
            .as_ref()
            .is_some_and(Delta::has_effective_change)
    );
}

/// **ظهور `code` في `post` ليس إنشاء حساب ولا نشر عقد.**
///
/// `0004` تعطي الحالة التي تثبت ذلك بلا جدل: الحساب `0x1e2b35d8…` موجود في
/// `pre` — أي أنه كان قائمًا قبل المعاملة — ومع ذلك تظهر له `code` في `post`
/// وحدها. والشفرة نفسها 23 بايت بالبادئة `0xef0100`، أي **delegation
/// designator** لا شفرة عقد منشور (`docs/10 §S-8`).
///
/// أي أن الاستنتاج `AfterOnly(code) ⇒ contract creation` **مكذَّب بدليل حقيقي**،
/// لا مرفوض بالحذر فقط.
#[test]
fn post_only_code_is_not_account_or_contract_creation() {
    let diff = parse_prestate_diff(&read_s5("0004-nested-revert")).unwrap();
    let account = diff
        .account(&address("0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1"))
        .unwrap();

    // 1) الحساب كان قائمًا: مذكور في pre برصيد وnonce.
    assert_eq!(account.presence, Presence::Both, "ليس حسابًا جديدًا");
    assert!(account.balance.as_ref().unwrap().before().is_some());
    assert!(account.nonce.as_ref().unwrap().before().is_some());

    // 2) الشفرة ظهرت في post وحدها، والدليل صامت عن سابقها.
    let code = account.code.as_ref().unwrap();
    assert_eq!(code.before(), None);
    assert!(code.reported_after().is_some());

    // 3) وما ظهر ليس شفرة عقد: مفوِّض EIP-7702 بطول 23 بايت.
    let bytes = code.reported_after().unwrap();
    assert_eq!(bytes.len(), 23);
    assert_eq!(&bytes[..3], &[0xef, 0x01, 0x00], "بادئة المفوِّض");

    // 4) والنموذج لا يصدر أي حكم من هذا: لا حالة اسمها «أُنشئ».
    assert!(!code.has_effective_change(), "لا ادعاء تغيّر بلا سابق");
}

/// حارس مفرداتي: لا مفردة إنشاء في الـcrate إطلاقًا.
///
/// اختبار غير معتاد، وسببه أن الخطر هنا **تسمية** لا منطق: أول من يضيف
/// `AccountCreated` أو `is_created` سيحوّل وصفًا إلى حكم بسطر واحد، ولن يكسر
/// أي اختبار سلوكي. هذا الاختبار يكسر.
///
/// المطابقة حساسة لحالة الأحرف عمدًا: `CREATE2` بالحروف الكبيرة اسم opcode في
/// نص توضيحي، لا ادعاء عن حساب.
#[test]
fn the_model_has_no_creation_vocabulary() {
    const SOURCES: [(&str, &str); 8] = [
        ("lib.rs", include_str!("../src/lib.rs")),
        ("diff.rs", include_str!("../src/diff.rs")),
        ("data32.rs", include_str!("../src/data32.rs")),
        ("error.rs", include_str!("../src/error.rs")),
        ("quantity.rs", include_str!("../src/quantity.rs")),
        ("facts.rs", include_str!("../src/facts.rs")),
        ("crosscheck.rs", include_str!("../src/crosscheck.rs")),
        ("erc20.rs", include_str!("../src/erc20.rs")),
    ];
    const FORBIDDEN: [&str; 8] = [
        "Created",
        "created",
        "Creation",
        "creation",
        "Deployed",
        "deployed",
        "Deployment",
        "deployment",
    ];

    for (name, text) in SOURCES {
        for token in FORBIDDEN {
            assert!(
                !text.contains(token),
                "{name}: مفردة إنشاء {token:?} — النموذج يصف الدليل ولا يحكم بإنشاء"
            );
        }
    }
}

/// `docs/10 §S-3` — `nonce` عدد و`balance` سلسلة في الكائن نفسه.
#[test]
fn mixed_encodings_in_one_object_are_read_correctly() {
    let diff = parse_prestate_diff(&read_s5("0001-simple-transfer")).unwrap();
    let with_both = diff
        .accounts
        .values()
        .find(|a| a.balance.is_some() && a.nonce.is_some())
        .expect("حساب يحمل الحقلين معًا");

    // القيمتان قُرئتا بترميزين مختلفين ووصلتا إلى نوعين مختلفين بلا خلط.
    assert!(
        !with_both
            .balance
            .as_ref()
            .unwrap()
            .after_assuming_complete_post()
            .is_zero()
    );
    assert!(
        *with_both
            .nonce
            .as_ref()
            .unwrap()
            .after_assuming_complete_post()
            > 0
    );
}

/// `docs/10 §S-6` — **البيانات الحقيقية كانت canonical أصلًا، فلم تختبر التطبيع.**
///
/// الاسم مقصود بطوله: هذا الاختبار **ليس** تحققًا من التطبيع. يمر على الـ51
/// مفتاحًا وقيمة ويثبت أنها كلها 32 بايت كاملة، وأن التطبيع عليها **دالة
/// هوية** — أي أن مساره الفعلي (المحاذاة والتبطين) لم يُنفَّذ ولا مرة على
/// بيانات mainnet. التحقق منه في الاختبارات المُصنَّعة أدناه وحدها.
#[test]
fn real_storage_values_were_already_canonical_so_they_do_not_test_normalization() {
    let mut seen = 0usize;
    for fixture in FIXTURES {
        let raw = read_s5(fixture);
        let root: serde_json::Value = serde_json::from_str(&raw).unwrap();
        for side in ["pre", "post"] {
            let Some(accounts) = root.get(side).and_then(serde_json::Value::as_object) else {
                continue;
            };
            for account in accounts.values() {
                let Some(storage) = account
                    .get("storage")
                    .and_then(serde_json::Value::as_object)
                else {
                    continue;
                };
                for (slot, value) in storage {
                    let value = value.as_str().unwrap();
                    assert_eq!(slot.len(), 66, "{fixture}: المفتاح مبطّن أصلًا");
                    assert_eq!(value.len(), 66, "{fixture}: القيمة مبطّنة أصلًا");
                    assert_eq!(
                        normalize_data32(slot, "t", "k").unwrap(),
                        slot.parse::<B256>().unwrap()
                    );
                    assert_eq!(
                        normalize_data32(value, "t", "v").unwrap(),
                        value.parse::<B256>().unwrap()
                    );
                    seen += 1;
                }
            }
        }
    }
    assert_eq!(seen, 51, "عدد قيم الـstorage عبر الأدلة الأربع");
}

// ═══════════════════════════════════════════ مدخلات مُصنَّعة — حرّاس مُطلَقة

/// **دلالة `Changed`**: مُبلَّغ عنه في الجانبين، وليس بالضرورة مختلفًا.
///
/// الاسم يصف موضع القيمتين في الدليل لا العلاقة بينهما. مدخل مُصنَّع لأن
/// أدلتنا الأربع لا تحوي حالة `pre == post` مُبلَّغًا عنها — ولو حواها client
/// آخر لوجب أن تُحفظ لا أن تُطوى.
#[test]
fn synthetic_changed_means_reported_in_both_not_necessarily_different() {
    let raw = r#"{
        "pre":{"0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"nonce":5}},
        "post":{"0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"nonce":5}}}"#;
    let diff = parse_prestate_diff(raw).unwrap();
    let nonce = diff
        .account(&address("0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1"))
        .unwrap()
        .nonce
        .as_ref()
        .unwrap();

    assert_eq!(
        nonce,
        &Delta::Changed {
            before: 5,
            after: 5
        }
    );
    assert!(nonce.is_reported_in_both(), "مُبلَّغ عنه في الجانبين");
    assert!(!nonce.has_effective_change(), "ولا تغيّر فعلي رغم ذلك");
    assert_eq!(nonce.reported_after(), Some(&5));
}

/// **الحارس في حالة الإطلاق**: `nonce` كسلسلة hex يُرفض، ولا يُقبل «احتياطًا».
#[test]
fn synthetic_nonce_as_hex_string_is_rejected() {
    let raw = r#"{"pre":{"0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"nonce":"0x81"}}}"#;
    match parse_prestate_diff(raw) {
        Err(StateError::UnexpectedFieldForm {
            field, expected, ..
        }) => {
            assert_eq!(field, "nonce");
            assert_eq!(expected, "عدد JSON عشري");
        }
        other => panic!("متوقَّع رفض صريح، وُجد {other:?}"),
    }
}

/// حقل غير مرصود في حساب يوقف القراءة بدل أن يُتجاهل.
#[test]
fn synthetic_unknown_account_field_stops_the_read() {
    let raw = r#"{"pre":{"0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"selfDestructed":true}}}"#;
    match parse_prestate_diff(raw) {
        Err(StateError::UnknownField { key, .. }) => assert_eq!(key, "selfDestructed"),
        other => panic!("متوقَّع UnknownField، وُجد {other:?}"),
    }
}

/// مفتاح غير مرصود في الجذر كذلك.
#[test]
fn synthetic_unknown_root_key_stops_the_read() {
    match parse_prestate_diff(r#"{"pre":{},"config":{}}"#) {
        Err(StateError::UnknownField { key, at, .. }) => {
            assert_eq!(key, "config");
            assert_eq!(at, "root");
        }
        other => panic!("متوقَّع UnknownField، وُجد {other:?}"),
    }
}

/// **تصادم بعد التطبيع** — مفتاحان **مختلفان نصًا** لعنوان واحد.
///
/// الاختبار يثبت السلسلة كاملة: نصّان مختلفان ⇒ عنوان canonical واحد ⇒ خطأ.
/// ولذلك يؤكد أن المفتاحين **ليسا** متطابقين حرفيًا (وإلا لكان قارئ JSON هو
/// من رفضهما، ولما أثبت الاختبار ما يدّعيه).
#[test]
fn synthetic_different_textual_keys_for_one_address_collide() {
    let lower = "0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1";
    let upper = "0x1E2B35D80CAF1057EC93AD254F48B9EA5198CAA1";
    assert_ne!(lower, upper, "المفتاحان مختلفان نصًا — شرط صحة الاختبار");
    assert_eq!(
        address(lower),
        address(upper),
        "ويعطيان العنوان نفسه بعد التطبيع"
    );

    let raw = format!(r#"{{"pre":{{"{lower}":{{"nonce":1}},"{upper}":{{"nonce":2}}}}}}"#);
    match parse_prestate_diff(&raw) {
        Err(StateError::CanonicalKeyCollision {
            at, first, second, ..
        }) => {
            assert_eq!(at, "pre");
            assert_eq!(first, lower);
            assert_eq!(second, upper);
        }
        other => panic!("متوقَّع CanonicalKeyCollision، وُجد {other:?}"),
    }
}

/// والتكرار **الحرفي** خطأ آخر من مصدر آخر — تمييزٌ يمنع اختبارًا يمر بالخطأ.
#[test]
fn synthetic_literal_duplicate_key_is_a_different_error() {
    let raw = r#"{"pre":{
        "0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"nonce":1},
        "0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"nonce":2}}}"#;
    assert!(
        matches!(parse_prestate_diff(raw), Err(StateError::Canon(_))),
        "التكرار الحرفي يرصده قارئ JSON قبل الوصول إلى التطبيع"
    );
}

/// وينطبق المنطق نفسه على slotين أحدهما مختصر والآخر مبطَّن.
#[test]
fn synthetic_storage_slot_forms_collide_after_normalization() {
    let raw = r#"{"pre":{"0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"storage":{
        "0x4":"0x0000000000000000000000000000000000000000000000000000000000000001",
        "0x0000000000000000000000000000000000000000000000000000000000000004":"0x0000000000000000000000000000000000000000000000000000000000000002"
    }}}}"#;
    match parse_prestate_diff(raw) {
        Err(StateError::CanonicalKeyCollision { at, first, .. }) => {
            assert!(at.ends_with(".storage"));
            assert_eq!(first, "0x4");
        }
        other => panic!("متوقَّع CanonicalKeyCollision، وُجد {other:?}"),
    }
}

// ───────────────────────────── تطبيع DATA32: الحالات الست، كلها مُصنَّعة

/// صورة مختصرة تُبطَّن إلى 32 بايت.
#[test]
fn synthetic_short_form_pads_to_32_bytes() {
    let padded = normalize_data32("0x01", "t", "f").unwrap();
    assert_eq!(padded.len(), 32);
    assert_eq!(padded[31], 1, "المحاذاة يمينية");
    assert!(padded[..31].iter().all(|b| *b == 0));
}

/// الأصفار البادئة لا تغيّر القيمة، والصور الثلاث متطابقة.
#[test]
fn synthetic_leading_zeros_are_equivalent() {
    let full = "0x0000000000000000000000000000000000000000000000000000000000000001";
    for form in ["0x1", "0x01", "0x0001", "0x000001", full] {
        assert_eq!(
            normalize_data32(form, "t", "f").unwrap(),
            normalize_data32(full, "t", "f").unwrap(),
            "{form}"
        );
    }
}

/// 64 رمزًا hex تمر كما هي.
#[test]
fn synthetic_full_64_hex_is_unchanged() {
    let full = format!("0x{}", "ab".repeat(32));
    assert_eq!(
        normalize_data32(&full, "t", "f").unwrap(),
        full.parse::<B256>().unwrap()
    );
}

/// وأكثر من 64 رمزًا يُرفض ولا يُقصّ.
#[test]
fn synthetic_over_64_hex_is_rejected() {
    assert!(matches!(
        normalize_data32(&format!("0x{}", "f".repeat(65)), "t", "f"),
        Err(StateError::ValueTooWide { .. })
    ));
}

/// رمز غير hex يُرفض.
#[test]
fn synthetic_invalid_hex_digit_is_rejected() {
    for bad in ["0xzz", "0x1g", "0x 1"] {
        assert!(
            matches!(
                normalize_data32(bad, "t", "f"),
                Err(StateError::InvalidHex { .. })
            ),
            "{bad}"
        );
    }
}

/// وغياب البادئة `0x` يُرفض كذلك — لا تخمين لترميز المصدر.
#[test]
fn synthetic_missing_0x_prefix_is_rejected() {
    assert!(matches!(
        normalize_data32("04", "t", "f"),
        Err(StateError::InvalidHex { .. })
    ));
}

/// **متجهات `05 §3.2` الأربعة الخاصة بهاتين الدالتين — بأرقامها.**
///
/// `05 §4` يشترط أن يمر كل متجه `CV` باختبار، ولم يكن أيٌّ منها مغطى بشفرة
/// Rust قبل هذا الملف. الأربعة أدناه تخص `DATA32` و`DATA` تحديدًا؛ الباقي
/// (QUANTITY، ADDRESS، قواعد الكائنات) خارج مسؤولية هذه الـcrate.
///
/// وهي معًا تحسم أن **الطول الفردي ليس خطأً في ذاته**: `CV-06` يقبله في
/// `DATA32` لأنها كمية محاذاة يمينًا، و`CV-10` يرفضه في `DATA` لأنها تسلسل
/// بايتات. الخطأ هو تطبيق قاعدة أحد النوعين على الآخر.
#[test]
fn canon_vectors_cv06_cv07_cv09_cv10() {
    // CV-06 · "0x4" كـDATA32 (slot) ⇒ مبطَّن إلى 64 رقمًا.
    let cv06 = normalize_data32("0x4", "t", "slot").expect("CV-06 حالة قبول مقصودة");
    assert_eq!(
        format!("{cv06:?}"),
        "0x0000000000000000000000000000000000000000000000000000000000000004"
    );

    // CV-07 · "0x" كـDATA32 (قيمة) ⇒ 64 صفرًا، لا خطأ.
    let cv07 = normalize_data32("0x", "t", "value").expect("CV-07");
    assert_eq!(cv07, B256::ZERO);

    // CV-09 · "0x" كـDATA (calldata) ⇒ فارغ، لا خطأ.
    assert!(decode_hex_bytes("0x", "t", "code").unwrap().is_empty());

    // CV-10 · "0xabc" كـDATA ⇒ خطأ طول فردي.
    assert!(
        matches!(
            decode_hex_bytes("0xabc", "t", "code"),
            Err(StateError::InvalidHex { .. })
        ),
        "CV-10: نصف بايت = اقتطاع لا اختصار"
    );

    // والزوجي يمر: بادئة المفوِّض من 0004.
    assert_eq!(decode_hex_bytes("0xef0100", "t", "code").unwrap().len(), 3);
}

/// دلالات [`Delta`] الثلاث — الفرق بينها هو الفرق بين وصف ودعوى.
#[test]
fn delta_semantics_are_explicit() {
    let changed = Delta::Changed {
        before: 1u64,
        after: 2,
    };
    let unchanged = Delta::Unchanged(7u64);
    let after_only = Delta::AfterOnly(9u64);

    assert_eq!(changed.before(), Some(&1));
    assert_eq!(changed.reported_after(), Some(&2));
    assert!(changed.has_effective_change());
    assert!(changed.is_reported_in_both());

    assert_eq!(unchanged.before(), Some(&7));
    assert_eq!(unchanged.reported_after(), None);
    assert_eq!(*unchanged.after_assuming_complete_post(), 7);
    assert!(!unchanged.has_effective_change());
    assert!(!unchanged.is_reported_in_both());

    // الحالة السابقة غير معروفة ⇒ لا ندّعي تغيّرًا.
    assert_eq!(after_only.before(), None);
    assert_eq!(after_only.reported_after(), Some(&9));
    assert!(!after_only.has_effective_change());
    assert!(!after_only.is_reported_in_both());
}
