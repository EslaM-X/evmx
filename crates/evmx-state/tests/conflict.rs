//! `EVIDENCE_CONFLICT` — `INV-5` مُختبَرة في **حالة إطلاقها**، لا صمتها.
//!
//! ## أقصى ادعاء تثبته هذه الاختبارات
//!
//! أن قاعدة التعارض **تُطلق حين تختلف الشهادتان**، و**لا تُطلق حين تتفقان**،
//! وأن التعارض **لا يُبتلع ولا يُحسم** — الشهادتان تخرجان منه كاملتين، ولا
//! طريق في النوع إلى قيمة واحدة.
//!
//! ## ولماذا الضبط الموجب شرطٌ لا زينة
//!
//! `docs/09 §المراجعة`: حارسان مرّا سنةً مُختبَرين في حالة **صمتهما فقط** —
//! لو انقلب شرطهما لظلّت كل الاختبارات خضراء. ودالة تعيد `Conflict` دائمًا
//! تجتاز كل اختبار تعارض في الدنيا.
//!
//! لذلك كل اختبار إطلاق هنا يقابله اختبار عدم إطلاق **على الدليل الحقيقي
//! نفسه**، والفرق بينهما **طفرة واحدة مسمّاة**.
//!
//! ## والقيم من mainnet لا من الذاكرة
//!
//! الشهادة «الأولى» تُقرأ من `S5` المجمَّد لـ`0002` بقارئنا. والثانية تُبنى
//! منها بطفرة **صريحة**. فما يُختبَر تعارضٌ على قيمة حقيقية، لا على رقمين
//! مخترعين.
//!
//! ## وما **لا** تثبته
//!
//! لا تثبت أن سلّم `D-04` لا يحسم التعارض على مصادر **مختلفة الرتبة**:
//! `RpcDerived` غير موجود بعد (خطوة 3). المُثبَت هنا أن الاختلاف يعطي
//! `Conflict` بصرف النظر عن `derivation`، وأن النوع نفسه لا يعرض فائزًا.

use evmx_core::{Address, B256, U256};
use evmx_state::conflict::{AgreedValue, Comparison, EvidenceTarget, StateEvidence, compare};
use evmx_state::diff::{EvidenceSource, Provenance};
use evmx_state::parse_prestate_diff;
use std::path::PathBuf;

/// الحساب والـslot اللذان تحقّقا خارجيًا من مزوّدَين ومنهجَين (`14 §2` · `§7`).
const ACCOUNT: &str = "0x7adbfd873084db714a57ed648ee69aa4627cb998";
const SLOT: &str = "0x395aaa0e57aeb06cd2b291563efa05f86115ef2122aeedb5d3ab91c884c66a4c";

fn prestate_provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::TraceDerived {
            tracer: "prestateTracer",
        },
        derivation: "S5.pre[account].storage[slot]",
    }
}

/// مصدر ثانٍ **مسمّى تسميةً مختلفة** — ليثبت أن الحكم لا يتعلق بتطابق الوصف.
fn second_provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::TraceDerived {
            tracer: "prestateTracer",
        },
        derivation: "S5.pre re-read by an independent path",
    }
}

/// قيمة الـslot الحقيقية، مقروءة من الدليل المجمَّد لا مكتوبة يدويًا.
fn real_slot_value() -> B256 {
    let raw = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/tx/0002-nested-defi/sources/S5.raw"),
    )
    .unwrap();
    let diff = parse_prestate_diff(&raw).unwrap();
    let account: Address = ACCOUNT.parse().unwrap();
    let slot: B256 = SLOT.parse().unwrap();
    *diff
        .account(&account)
        .expect("الحساب في الدليل المجمَّد")
        .storage
        .get(&slot)
        .expect("الـslot في الدليل المجمَّد")
        .before()
        .expect("قيمة pre")
}

fn storage_evidence(value: B256, provenance: Provenance) -> StateEvidence {
    StateEvidence::Storage {
        address: ACCOUNT.parse().unwrap(),
        slot: SLOT.parse().unwrap(),
        value,
        provenance,
    }
}

/// طفرة صريحة: قلب البايت الأخير. **هذا هو التعارض المُصنَّع** — معيار v0.3-4.
fn mutate(value: B256) -> B256 {
    let mut bytes = value.0;
    bytes[31] ^= 0x01;
    B256::from(bytes)
}

// ══════════════════════════ الضبط: الاتفاق على دليل حقيقي

/// **بلا هذا الاختبار لا معنى لبقية الملف.**
///
/// دالةٌ تعيد `Conflict` دائمًا تجتاز كل اختبار تعارض. وهذا يثبت أنها **لا**
/// تفعل: القيمة الحقيقية نفسها من مصدرين ⇒ `Agreed`، والقيمة المُعادة هي
/// المقروءة من mainnet.
#[test]
fn identical_real_values_agree_and_do_not_conflict() {
    let v = real_slot_value();
    let outcome = compare(
        &storage_evidence(v, prestate_provenance()),
        &storage_evidence(v, second_provenance()),
    );

    match outcome {
        Comparison::Agreed { value, sources } => {
            assert_eq!(value, AgreedValue::Storage(v));
            assert_ne!(
                sources[0].derivation, sources[1].derivation,
                "المصدران متمايزان، فالاتفاق ليس مقارنة الشيء بنفسه"
            );
        }
        other => panic!("متوقَّع Agreed على قيمة حقيقية واحدة، وُجد {other:?}"),
    }
}

// ══════════════════════════ الإطلاق: طفرة واحدة

/// **جوهر `INV-5`.** الفرق عن الاختبار السابق **طفرة بايت واحد**.
#[test]
fn one_mutated_byte_turns_agreement_into_conflict() {
    let v = real_slot_value();
    let outcome = compare(
        &storage_evidence(v, prestate_provenance()),
        &storage_evidence(mutate(v), second_provenance()),
    );
    assert!(
        outcome.is_conflict(),
        "طفرة بايت واحد يجب أن تُنتج تعارضًا، وُجد {outcome:?}"
    );
}

/// والتعارض **يحمل الشهادتين كاملتين** — `docs/02`: «يُسجَّل في الـartifact
/// كدليل». تعارضٌ يبتلع أحد طرفيه ليس دليلًا.
#[test]
fn the_conflict_carries_both_testimonies_and_names_no_winner() {
    let v = real_slot_value();
    let mutated = mutate(v);
    let outcome = compare(
        &storage_evidence(v, prestate_provenance()),
        &storage_evidence(mutated, second_provenance()),
    );

    let c = outcome.conflict().expect("تعارض");
    assert_eq!(
        c.target(),
        EvidenceTarget::Storage {
            address: ACCOUNT.parse().unwrap(),
            slot: SLOT.parse().unwrap(),
        }
    );
    assert_eq!(c.left(), &storage_evidence(v, prestate_provenance()));
    assert_eq!(c.right(), &storage_evidence(mutated, second_provenance()));

    let [a, b] = c.sources();
    assert_ne!(a.derivation, b.derivation, "المصدران محفوظان متمايزين");
}

/// **والتعارض متماثل**: عكس ترتيب الشهادتين لا يغيّر الحكم.
///
/// لو كان في التنفيذ أثرٌ لأفضلية موضعية لظهر هنا.
#[test]
fn conflict_is_symmetric_position_carries_no_authority() {
    let v = real_slot_value();
    let left = storage_evidence(v, prestate_provenance());
    let right = storage_evidence(mutate(v), second_provenance());

    assert!(compare(&left, &right).is_conflict());
    assert!(compare(&right, &left).is_conflict());
}

// ══════════════════════════ ما ليس تعارضًا

/// هدفان مختلفان ⇒ `DifferentTargets`، **لا** تعارض.
///
/// خلطهما يضخّم عدّ التعارضات بحوادث برمجية، فيبدو النظام أكثر حذرًا مما هو.
#[test]
fn different_targets_are_not_reported_as_a_conflict() {
    let v = real_slot_value();
    let storage = storage_evidence(v, prestate_provenance());
    let nonce = StateEvidence::Nonce {
        address: ACCOUNT.parse().unwrap(),
        value: 7,
        provenance: second_provenance(),
    };
    assert_eq!(compare(&storage, &nonce), Comparison::DifferentTargets);

    let other_slot = StateEvidence::Storage {
        address: ACCOUNT.parse().unwrap(),
        slot: B256::ZERO,
        value: mutate(v),
        provenance: second_provenance(),
    };
    assert_eq!(
        compare(&storage, &other_slot),
        Comparison::DifferentTargets,
        "slot مختلف ليس تعارضًا مهما اختلفت القيمة"
    );
}

// ══════════════════════════ الأنواع الأخرى

/// القاعدة نفسها على `Balance` و`Nonce` — والضبط الموجب معها.
#[test]
fn the_rule_holds_for_balance_and_nonce_with_their_own_controls() {
    let addr: Address = ACCOUNT.parse().unwrap();

    let bal = |v: u64, p: Provenance| StateEvidence::Balance {
        address: addr,
        value: U256::from(v),
        provenance: p,
    };
    assert!(
        !compare(
            &bal(100, prestate_provenance()),
            &bal(100, second_provenance())
        )
        .is_conflict()
    );
    assert!(
        compare(
            &bal(100, prestate_provenance()),
            &bal(101, second_provenance())
        )
        .is_conflict()
    );

    let non = |v: u64, p: Provenance| StateEvidence::Nonce {
        address: addr,
        value: v,
        provenance: p,
    };
    assert!(!compare(&non(5, prestate_provenance()), &non(5, second_provenance())).is_conflict());
    assert!(compare(&non(5, prestate_provenance()), &non(6, second_provenance())).is_conflict());
}

// ══════════════════════════ التعارض مخرَج لا خطأ

/// `compare` **لا تعيد `Result`**، فلا يمرّ التعارض عبر `?` ولا يُبتلع
/// بـ`unwrap_or`. الاختبار يثبّت التوقيع: الحكم قيمة تُطابَق، لا خطأ يُمرَّر.
///
/// هذه سنّة `UNEXPLAINED_DELTA` (`D-23`): «عدم الإغلاق يعيد `Ok`».
#[test]
fn a_conflict_is_an_outcome_not_an_error() {
    let v = real_slot_value();
    let outcome: Comparison = compare(
        &storage_evidence(v, prestate_provenance()),
        &storage_evidence(mutate(v), second_provenance()),
    );

    // لا `?` ولا `unwrap`: الحكم وصل كقيمة كاملة.
    let extracted = match &outcome {
        Comparison::Agreed { value, .. } => Some(*value),
        // **لا سبيل إلى قيمة من هنا** — وهذا هو المقصود.
        Comparison::Conflict(_) | Comparison::DifferentTargets => None,
    };
    assert!(
        extracted.is_none(),
        "التعارض لا يُنتج قيمة، ولا حتى بالاختيار الضمني"
    );
    assert!(outcome.is_conflict());
}
