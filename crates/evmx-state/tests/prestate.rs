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
//! **مُصنَّعة**، وهي موسومة كذلك في أسمائها ووثائقها.

use evmx_core::{Address, B256};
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

/// **جوهر `D-f`**: غياب الحقل من `post` يعني «لم يتغيّر»، لا «صفر».
///
/// في `0001` حساب المستقبِل يحمل `nonce` في `pre` ولا يحمله في `post` —
/// النموذج يجب أن يعطي `Unchanged` بقيمته السابقة، لا `0` ولا `None`.
#[test]
fn absence_from_post_reads_as_unchanged_not_zero() {
    let diff = parse_prestate_diff(&read_s5("0001-simple-transfer")).unwrap();
    let account = diff
        .accounts
        .values()
        .find(|a| matches!(a.nonce, Some(Delta::Unchanged(_))))
        .expect("حساب واحد على الأقل بـnonce غير متغيّر");

    match &account.nonce {
        Some(Delta::Unchanged(value)) => {
            assert_eq!(account.nonce.as_ref().unwrap().after(), value, "بعد = قبل");
            assert!(!account.nonce.as_ref().unwrap().is_changed());
        }
        other => panic!("متوقَّع Unchanged، وُجد {other:?}"),
    }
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
    assert!(
        account
            .balance
            .as_ref()
            .is_some_and(|d| d.before().is_none()),
        "الحالة السابقة غير مذكورة في الدليل — ولا تُخترع"
    );
    assert!(matches!(account.balance, Some(Delta::AfterOnly(_))));
}

/// `docs/10 §S-8` — `post` **يحمل** `code` و`codeHash` عند تغيّر الشفرة فعلًا.
///
/// هذا يبطل التعميم الأول («`post` لا يحمل شفرة إطلاقًا») الذي قيس على `0002`
/// وحدها. في `0004` يظهر الحساب `0x1e2b35…` في `pre` بلا `code` وفي `post`
/// بـ`code` طوله 23 بايت — فيكون `code` عندنا `AfterOnly` و`balance`
/// `Unchanged` في الحساب نفسه.
#[test]
fn code_appears_in_post_when_it_actually_changes() {
    let diff = parse_prestate_diff(&read_s5("0004-nested-revert")).unwrap();
    let account = diff
        .account(&address("0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1"))
        .expect("الحساب موجود في الجانبين");

    assert_eq!(account.presence, Presence::Both);

    let Some(Delta::AfterOnly(code)) = &account.code else {
        panic!("متوقَّع code في post وحده، وُجد {:?}", account.code);
    };
    assert_eq!(code.len(), 23, "طول الشفرة كما في الدليل");
    assert!(account.code_hash.is_some());

    // نفس الحساب: رصيد مذكور في pre وغائب عن post ⇒ لم يتغيّر.
    assert!(matches!(account.balance, Some(Delta::Unchanged(_))));
    // وnonce مذكور في الجانبين ⇒ تغيّر مشهود.
    assert!(account.nonce.as_ref().is_some_and(Delta::is_changed));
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
    assert!(!with_both.balance.as_ref().unwrap().after().is_zero());
    assert!(*with_both.nonce.as_ref().unwrap().after() > 0);
}

/// **الحارس في حالة الإطلاق**: `nonce` كسلسلة hex يُرفض، ولا يُقبل «احتياطًا».
///
/// مدخل **مُصنَّع**: لم يُرصد client يعطي هذا الشكل. الرفض هنا هو ما يجعل
/// اختلافًا مستقبليًا يظهر كاكتشاف بدل أن يمرّ صامتًا.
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

/// صورتان نصيتان لعنوان واحد لا تُدمجان بصمت.
#[test]
fn synthetic_duplicate_address_spellings_are_not_merged() {
    let raw = r#"{"pre":{
        "0x1e2b35d80caf1057ec93ad254f48b9ea5198caa1":{"nonce":1},
        "0x1E2B35D80CAF1057EC93AD254F48B9EA5198CAA1":{"nonce":2}}}"#;
    assert!(
        matches!(parse_prestate_diff(raw), Err(StateError::Canon(_))),
        "تكرار عنوان يُرفض"
    );
}

/// `docs/10 §S-6` — التطبيع **دالة هوية** على كل بيانات mainnet لدينا.
///
/// الاختبار يمر على الـ51 مفتاحًا وقيمة عبر الأربع، ويثبت أمرين: أن كلها
/// مبطّنة 32 بايت أصلًا، وأن تطبيعنا لا يغيّرها. أي أن معيار `v0.3-5`
/// **لا يختبره دليل حقيقي**، وهذا الاختبار هو ما يوثّق ذلك بدل ادعاء العكس.
#[test]
fn normalization_is_the_identity_on_every_real_storage_value() {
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

/// معيار `v0.3-5` — **بنيوي فقط**: لا دليل mainnet يحوي صورة مختصرة.
#[test]
fn synthetic_short_and_padded_forms_normalize_equal() {
    let full = "0x0000000000000000000000000000000000000000000000000000000000000004";
    for form in ["0x4", "0x04", "0x004", full] {
        assert_eq!(
            normalize_data32(form, "t", "f").unwrap(),
            normalize_data32(full, "t", "f").unwrap(),
            "{form}"
        );
    }
    // القيمة الحدّية: 32 بايت كاملة من الآحاد تُقبل، وبايت إضافي يُرفض.
    let max = format!("0x{}", "f".repeat(64));
    assert!(normalize_data32(&max, "t", "f").is_ok());
    assert!(matches!(
        normalize_data32(&format!("0x{}", "f".repeat(65)), "t", "f"),
        Err(StateError::ValueTooWide { .. })
    ));
    assert!(matches!(
        normalize_data32("4", "t", "f"),
        Err(StateError::InvalidHex { .. })
    ));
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
    assert_eq!(*changed.after(), 2);
    assert!(changed.is_changed());

    assert_eq!(unchanged.before(), Some(&7));
    assert_eq!(*unchanged.after(), 7);
    assert!(!unchanged.is_changed());

    // الحالة السابقة غير معروفة ⇒ لا ندّعي تغيّرًا.
    assert_eq!(after_only.before(), None);
    assert_eq!(*after_only.after(), 9);
    assert!(!after_only.is_changed());
}
