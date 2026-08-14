//! تقاطعات offline على الـfixtures الأربع + حرّاس الحدود.
//!
//! ## ما تثبته هذه الملفات مجتمعةً
//!
//! أن المصادر الثلاثة داخل كل fixture **متسقة فيما بينها**. لا أكثر. الثلاثة
//! من الـclient نفسه في اللحظة نفسها، فاتفاقها ينفي تناقضًا داخليًا ولا ينفي
//! خطأً مشتركًا. الصحة المستقلة تحتاج `eth_getBalance` من مزوّد — `v0.3-b`
//! المحجوبة على `OQ-01`.

use evmx_state::crosscheck::{
    BalanceOutcome, DeltaDirection, NonceAgreement, check_balance, check_nonce,
};
use evmx_state::erc20::{LogReading, TRANSFER_TOPIC0, read_logs};
use evmx_state::{ReceiptFacts, StateError, TransactionFacts, parse_prestate_diff};
use std::path::PathBuf;

const FIXTURES: [&str; 4] = [
    "0001-simple-transfer",
    "0002-nested-defi",
    "0003-large-trace",
    "0004-nested-revert",
];

fn source(fixture: &str, name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tx")
        .join(fixture)
        .join("sources")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

struct Bundle {
    diff: evmx_state::StateDiff,
    tx: TransactionFacts,
    receipt: ReceiptFacts,
}

fn bundle(fixture: &str) -> Bundle {
    Bundle {
        diff: parse_prestate_diff(&source(fixture, "S5.raw")).unwrap(),
        tx: TransactionFacts::parse(&source(fixture, "S1.raw")).unwrap(),
        receipt: ReceiptFacts::parse(&source(fixture, "S2.raw")).unwrap(),
    }
}

// ═══════════════════════════════════════════════ النونس على أدلة حقيقية

/// `S1` و`S5` يتفقان على الحالة السابقة، و`post = pre + 1`، في الأربع.
#[test]
fn nonce_cross_check_agrees_on_all_four() {
    for fixture in FIXTURES {
        let b = bundle(fixture);
        let check = check_nonce(&b.diff, &b.tx);
        let pre = check.prestate_pre.expect("المُرسِل في pre");
        assert_eq!(check.tx_nonce, pre, "{fixture}: S1 مقابل S5.pre");
        assert_eq!(
            check.agreement,
            NonceAgreement::Agree { next: pre + 1 },
            "{fixture}"
        );
    }
}

/// **الترميز يتباين بين المصدرين** — نفس القيمة، شكلان.
///
/// `S1.nonce` سلسلة hex و`S5.pre.nonce` عدد JSON (`docs/10 §S-3`). القارئان
/// منفصلان بالبناء، والاختبار يثبت أنهما يصلان إلى العدد نفسه.
#[test]
fn nonce_encoding_differs_between_sources_but_the_value_agrees() {
    let raw_s1: serde_json::Value =
        serde_json::from_str(&source("0001-simple-transfer", "S1.raw")).unwrap();
    let raw_s5: serde_json::Value =
        serde_json::from_str(&source("0001-simple-transfer", "S5.raw")).unwrap();

    let s1_nonce = raw_s1["nonce"].as_str().expect("S1: سلسلة");
    assert!(s1_nonce.starts_with("0x"));
    let from = raw_s1["from"].as_str().unwrap();
    assert!(
        raw_s5["pre"][from]["nonce"].is_number(),
        "S5: عدد JSON لا سلسلة"
    );

    let b = bundle("0001-simple-transfer");
    assert_eq!(
        b.tx.nonce,
        u64::from_str_radix(s1_nonce.trim_start_matches("0x"), 16).unwrap()
    );
    assert_eq!(check_nonce(&b.diff, &b.tx).prestate_pre, Some(b.tx.nonce));
}

/// **الفحص مربوط بالمُرسِل، لا invariant عام** — و`0004` تثبت الفرق.
///
/// `docs/10 §7.6`: ثلاث fixtures فيها حساب واحد بتغيّر nonce، و`0004` فيها
/// اثنان. الثاني `0x1e2b35d8…` سلطة تفويض EIP-7702 لا المُرسِل — ويؤكده
/// `authorizationList` في المعاملة نفسها بنونس `0x81` = 129، وهو **نفس**
/// قيمة `pre` لذلك الحساب.
///
/// النموذج يذكره ولا يحاكمه: `other_reported_changes` بيانات بلا حكم.
#[test]
fn nonce_check_is_bound_to_the_sender_not_a_general_invariant() {
    for fixture in [
        "0001-simple-transfer",
        "0002-nested-defi",
        "0003-large-trace",
    ] {
        let b = bundle(fixture);
        assert!(
            check_nonce(&b.diff, &b.tx)
                .other_reported_changes
                .is_empty(),
            "{fixture}: المُرسِل وحده"
        );
    }

    let b = bundle("0004-nested-revert");
    let check = check_nonce(&b.diff, &b.tx);
    assert_eq!(check.agreement, NonceAgreement::Agree { next: 214628 });
    assert_eq!(
        check.other_reported_changes.len(),
        1,
        "حساب ثانٍ بتغيّر nonce ليس المُرسِل"
    );

    let authority = check.other_reported_changes[0];
    assert_ne!(authority, check.sender);

    // ويؤكده مصدر ثالث مستقل: authorizationList في المعاملة.
    let s1: serde_json::Value =
        serde_json::from_str(&source("0004-nested-revert", "S1.raw")).unwrap();
    assert_eq!(s1["type"].as_str(), Some("0x4"), "معاملة SetCode");
    let auth_nonce = s1["authorizationList"][0]["nonce"].as_str().unwrap();
    let pre = b
        .diff
        .account(&authority)
        .unwrap()
        .nonce
        .as_ref()
        .unwrap()
        .before()
        .copied()
        .unwrap();
    assert_eq!(
        u64::from_str_radix(auth_nonce.trim_start_matches("0x"), 16).unwrap(),
        pre,
        "نونس التفويض = الحالة السابقة للسلطة"
    );
}

// ═══════════════════════════════════════════════ الرصيد على أدلة حقيقية

/// المعادلة تغلق بفارق **صفر** في الأربع.
#[test]
fn balance_equation_closes_on_all_four() {
    for fixture in FIXTURES {
        let b = bundle(fixture);
        let check = check_balance(&b.diff, &b.tx, &b.receipt).unwrap();
        assert_eq!(check.outcome, BalanceOutcome::Closed, "{fixture}");
        assert_eq!(
            check.pre - check.post,
            check.fee + check.value_transferred,
            "{fixture}: pre − post = fee + value"
        );
    }
}

/// المعاملة الفاشلة تدفع غازها ولا تنقل قيمتها.
#[test]
fn failed_transaction_pays_gas_but_transfers_no_value() {
    let b = bundle("0004-nested-revert");
    assert!(!b.receipt.succeeded);
    let check = check_balance(&b.diff, &b.tx, &b.receipt).unwrap();
    assert!(check.fee > evmx_core::U256::ZERO, "الفشل لا يعني غازًا صفرًا");
    assert_eq!(check.value_transferred, evmx_core::U256::ZERO);
    assert_eq!(check.outcome, BalanceOutcome::Closed);
}

/// **حدّ الدليل**: أدلتنا لا تميّز بين صيغتي المعادلة للمعاملة الفاشلة.
///
/// الصيغة المنفَّذة تطرح القيمة عند الفشل. الصيغة الساذجة تُبقيها. الاثنتان
/// تعطيان النتيجة نفسها هنا لأن `0004` قيمتها **صفر** — أي أن الفرع
/// `succeeded == false && value > 0` **غير مُختبَر بدليل حقيقي**، ويبقى
/// مغطى بمدخل مُصنَّع وحده.
///
/// الاختبار يثبّت الحدّ نفسه حتى لا يُقرأ الأخضر أوسع مما يستحق.
#[test]
fn our_evidence_cannot_discriminate_the_two_failure_formulas() {
    let b = bundle("0004-nested-revert");
    assert!(!b.receipt.succeeded);
    assert_eq!(
        b.tx.value,
        evmx_core::U256::ZERO,
        "قيمة المعاملة الفاشلة صفر ⇒ الصيغتان متطابقتان على هذا الدليل"
    );
}

// ═══════════════════════════════════════════ ERC-20 على أدلة حقيقية

/// ثابت `topic0` مُتحقَّق منه بحساب keccak من التوقيع النصي.
#[test]
fn transfer_topic0_matches_keccak_of_the_signature() {
    let computed = alloy_primitives::keccak256("Transfer(address,address,uint256)");
    assert_eq!(computed, TRANSFER_TOPIC0);
}

/// تسعة مرشَّحين عبر `0002` و`0003`، كلها بالشكل المقيس.
#[test]
fn erc20_candidates_on_real_receipts() {
    let expected: [(&str, usize, usize); 4] = [
        ("0001-simple-transfer", 0, 0),
        ("0002-nested-defi", 6, 4),
        ("0003-large-trace", 18, 5),
        ("0004-nested-revert", 0, 0),
    ];
    let mut total = 0;
    for (fixture, logs, transfers) in expected {
        let b = bundle(fixture);
        assert_eq!(b.receipt.logs.len(), logs, "{fixture}: عدد الأحداث");

        let readings = read_logs(&b.receipt);
        assert_eq!(readings.tag(), "UNTRUSTED_INTERPRETATION");

        let found = readings
            .interpretation()
            .iter()
            .filter(|r| matches!(r, LogReading::Erc20TransferCandidate(_)))
            .count();
        assert_eq!(found, transfers, "{fixture}: مرشَّحو التحويل");

        // ولا شكل غير مقيس في أي دليل حقيقي.
        assert!(
            !readings
                .interpretation()
                .iter()
                .any(|r| matches!(r, LogReading::TransferTopicUnmeasuredShape { .. })),
            "{fixture}"
        );
        total += found;
    }
    assert_eq!(total, 9);
}

/// **معادلة الرصيد لا تُسمّى invariant** — حارس تسمية.
///
/// المعادلة صحيحة تحت نموذج «المُرسِل دافع صافٍ» وحده. عقد يرسل ETH إلى
/// المُرسِل في المعاملة نفسها يكسرها بلا خطأ في أي مصدر. تسميتها invariant
/// تحوّل نموذجًا افتراضيًا إلى قانون، فيُقرأ الانحراف عطلًا بدل أن يُقرأ حالة
/// خارج النموذج.
///
/// الفحص على الشفرة دون التعليقات — التوثيق يذكر الكلمة بالضرورة كي ينفيها.
#[test]
fn the_balance_equation_is_never_named_an_invariant() {
    let code: String = include_str!("../src/crosscheck.rs")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    for banned in ["invariant", "Invariant", "INVARIANT"] {
        assert!(
            !code.contains(banned),
            "crosscheck.rs: {banned:?} يرفع نموذج تدفق إلى قانون"
        );
    }
    assert!(
        code.contains("pub struct BalanceCheck"),
        "الفلترة لم تُفرغ الملف"
    );
}

/// الغلاف لا يملك مهربًا — الوصول يمر باسم يقول ما هو.
///
/// الفحص على **الشفرة دون التعليقات**، بخلاف الحارس المفرداتي في
/// `prestate.rs` الذي يفحص النص كاملًا. السبب أن المطلوبين مختلفان: هناك
/// نمنع **ادعاء** إنشاء ولو في نثر، وهنا نمنع **دالة** تهريب — وتوثيق
/// غيابها يذكر أسماءها بالضرورة. أول صياغة لهذا الاختبار فشلت على شرح
/// غياب المهارب نفسه.
#[test]
fn untrusted_interpretation_has_no_escape_hatch() {
    let code: String = include_str!("../src/erc20.rs")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    for hatch in ["into_inner", "Deref", "AsRef", "Borrow"] {
        assert!(
            !code.contains(hatch),
            "erc20.rs: {hatch:?} يحوّل التفسير إلى قيمة بلا اسم"
        );
    }
    // وللتأكد أن الفلترة لم تُفرغ الملف: الشفرة نفسها ما زالت هناك.
    assert!(code.contains("pub fn interpretation"));
}

// ═════════════════════════════════════════ حرّاس مُصنَّعة في حالة الإطلاق

fn synthetic(pre_balance: &str, post_balance: &str, nonce: u64) -> String {
    format!(
        r#"{{"pre":{{"0x8863786bebe8eb9659df00b49f8f1eeec7e2c8c1":{{"balance":"{pre_balance}","nonce":{nonce}}}}},
            "post":{{"0x8863786bebe8eb9659df00b49f8f1eeec7e2c8c1":{{"balance":"{post_balance}","nonce":{}}}}}}}"#,
        nonce + 1
    )
}

fn synthetic_tx(nonce: u64, value: &str) -> String {
    format!(
        r#"{{"from":"0x8863786bebe8eb9659df00b49f8f1eeec7e2c8c1","nonce":"0x{nonce:x}","value":"{value}"}}"#
    )
}

fn synthetic_receipt(status: &str, gas: &str, price: &str) -> String {
    format!(r#"{{"status":"{status}","gasUsed":"{gas}","effectiveGasPrice":"{price}","logs":[]}}"#)
}

/// **`D-23` بعينه**: عدم إغلاق المعادلة **مخرَج**، والدالة تعيد `Ok`.
#[test]
fn synthetic_unexplained_delta_is_an_outcome_never_an_error() {
    // نقص 1000، والرسوم 100 والقيمة 0 ⇒ 900 غير مفسَّرة.
    let diff = parse_prestate_diff(&synthetic("0x3e8", "0x0", 5)).unwrap();
    let tx = TransactionFacts::parse(&synthetic_tx(5, "0x0")).unwrap();
    let receipt = ReceiptFacts::parse(&synthetic_receipt("0x1", "0xa", "0xa")).unwrap();

    let check = check_balance(&diff, &tx, &receipt).expect("لا خطأ — النتيجة مخرَج");
    match check.outcome {
        BalanceOutcome::UnexplainedDelta {
            expected,
            observed_decrease,
            magnitude,
            direction,
        } => {
            assert_eq!(expected, evmx_core::U256::from(100));
            assert_eq!(observed_decrease, evmx_core::U256::from(1000));
            assert_eq!(magnitude, evmx_core::U256::from(900));
            assert_eq!(direction, DeltaDirection::ObservedExceedsExpected);
        }
        other => panic!("متوقَّع UnexplainedDelta، وُجد {other:?}"),
    }
}

/// وارتفاع الرصيد يُسمّى ولا يُبتلع — فرع غير مرصود في أدلتنا.
#[test]
fn synthetic_balance_increase_is_named_not_swallowed() {
    let diff = parse_prestate_diff(&synthetic("0x64", "0xc8", 5)).unwrap();
    let tx = TransactionFacts::parse(&synthetic_tx(5, "0x0")).unwrap();
    let receipt = ReceiptFacts::parse(&synthetic_receipt("0x1", "0xa", "0xa")).unwrap();

    match check_balance(&diff, &tx, &receipt).unwrap().outcome {
        BalanceOutcome::UnexplainedIncrease {
            expected_decrease,
            increase,
        } => {
            assert_eq!(expected_decrease, evmx_core::U256::from(100));
            assert_eq!(increase, evmx_core::U256::from(100));
        }
        other => panic!("متوقَّع UnexplainedIncrease، وُجد {other:?}"),
    }
}

/// **الفرع الذي لا يميّزه دليلنا**: فشل بقيمة غير صفرية.
///
/// مُصنَّع بالكامل. لولا طرح القيمة عند الفشل لظهر فارق قدره 500.
#[test]
fn synthetic_failed_transaction_with_value_does_not_deduct_it() {
    let diff = parse_prestate_diff(&synthetic("0x3e8", "0x384", 5)).unwrap(); // نقص 100
    let tx = TransactionFacts::parse(&synthetic_tx(5, "0x1f4")).unwrap(); // قيمة 500
    let receipt = ReceiptFacts::parse(&synthetic_receipt("0x0", "0xa", "0xa")).unwrap();

    let check = check_balance(&diff, &tx, &receipt).unwrap();
    assert_eq!(check.value_transferred, evmx_core::U256::ZERO);
    assert_eq!(check.outcome, BalanceOutcome::Closed);
}

/// غياب رصيد المُرسِل خطأ — الفحص لم يجرِ، وهو غير عدم الإغلاق.
#[test]
fn synthetic_missing_sender_balance_is_an_error_not_a_delta() {
    let diff = parse_prestate_diff(r#"{"pre":{}}"#).unwrap();
    let tx = TransactionFacts::parse(&synthetic_tx(5, "0x0")).unwrap();
    let receipt = ReceiptFacts::parse(&synthetic_receipt("0x1", "0xa", "0xa")).unwrap();
    assert!(matches!(
        check_balance(&diff, &tx, &receipt),
        Err(StateError::SenderBalanceMissing { .. })
    ));
}

/// تعارض بين `S1` و`S5` على الحالة السابقة يُسمّى ولا يُرجَّح أحدهما.
#[test]
fn synthetic_nonce_pre_mismatch_is_reported() {
    let diff = parse_prestate_diff(&synthetic("0x64", "0x0", 5)).unwrap();
    let tx = TransactionFacts::parse(&synthetic_tx(9, "0x0")).unwrap();
    assert_eq!(
        check_nonce(&diff, &tx).agreement,
        NonceAgreement::PreMismatch { tx: 9, prestate: 5 }
    );
}

/// وقفزة غير الواحد تُسمّى كذلك.
#[test]
fn synthetic_nonce_post_jump_is_reported() {
    let raw = r#"{"pre":{"0x8863786bebe8eb9659df00b49f8f1eeec7e2c8c1":{"nonce":5}},
                  "post":{"0x8863786bebe8eb9659df00b49f8f1eeec7e2c8c1":{"nonce":9}}}"#;
    let diff = parse_prestate_diff(raw).unwrap();
    let tx = TransactionFacts::parse(&synthetic_tx(5, "0x0")).unwrap();
    assert_eq!(
        check_nonce(&diff, &tx).agreement,
        NonceAgreement::PostUnexpected { pre: 5, post: 9 }
    );
}

/// **`topic0` نفسه لا يكفي**: أربعة topics شكل ERC-721، ولا يُفكّ كـERC-20.
#[test]
fn synthetic_four_topic_transfer_is_not_decoded_as_erc20() {
    let t = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    let a = "0x0000000000000000000000001111111111111111111111111111111111111111";
    let raw = format!(
        r#"{{"status":"0x1","gasUsed":"0xa","effectiveGasPrice":"0xa","logs":[
            {{"address":"0x2222222222222222222222222222222222222222",
              "topics":["{t}","{a}","{a}","{a}"],"data":"0x"}}]}}"#
    );
    let receipt = ReceiptFacts::parse(&raw).unwrap();
    match &read_logs(&receipt).interpretation()[0] {
        LogReading::TransferTopicUnmeasuredShape { topics, data_len } => {
            assert_eq!(*topics, 4);
            assert_eq!(*data_len, 0);
        }
        other => panic!("ممنوع الفكّ بلا شكل مقيس، وُجد {other:?}"),
    }
}

/// `status` خارج المجموعة المرصودة يوقف القراءة.
#[test]
fn synthetic_unmeasured_status_stops_the_read() {
    match ReceiptFacts::parse(&synthetic_receipt("0x2", "0xa", "0xa")) {
        Err(StateError::UnexpectedValue { field, value, .. }) => {
            assert_eq!(field, "status");
            assert_eq!(value, "0x2");
        }
        other => panic!("متوقَّع UnexpectedValue، وُجد {other:?}"),
    }
}

/// `CV-05` — `"0x"` ككمية خطأ، لا صفر.
#[test]
fn canon_vector_cv05_empty_quantity_is_an_error() {
    assert!(matches!(
        TransactionFacts::parse(
            r#"{"from":"0x8863786bebe8eb9659df00b49f8f1eeec7e2c8c1","nonce":"0x","value":"0x0"}"#
        ),
        Err(StateError::InvalidHex { .. })
    ));
}
