//! `RpcDerived` — سلّم `D-04` **لا يحسم التعارض**، والمفتاح لا يمرّ من النوع.
//!
//! ## الاختبار الذي كان مستحيلًا قبل هذا الملف
//!
//! `tests/conflict.rs` سجّل حدَّه بنصّه: «**لا تثبت** أن السلّم لا يحسم التعارض
//! على مصادر **مختلفة الرتبة**: `RpcDerived` غير موجود بعد». وقد وُجد الآن،
//! فيصير الادعاء قابلًا للاختبار — وهو أهم ما في `INV-5`.
//!
//! فالخطر الحقيقي ليس أن يخلط أحدٌ بين مصدرين متساويين، بل أن يرى مصدرًا
//! «أعلى» فيرجّحه. وهذا بالضبط ما تمنعه هذه الاختبارات.
//!
//! ## والمفتاح: حارس في حالة إطلاقه
//!
//! انكشف مفتاحان في هذا المشروع بالفعل. والحارس هنا يُختبَر بعناوين **بشكل
//! العناوين الحقيقية** التي يسكنها المفتاح — المسار في Tenderly، و`/v2/` في
//! Alchemy — بمفاتيح **مُصطنعة ظاهرة الاصطناع**.
//!
//! ويُختبَر معه ما هو أدقّ: أن **رسالة الرفض نفسها لا تُعيد كتابة المدخل**.
//! حارسٌ يرفض المفتاح ثم يطبعه في السجل لم يمنع شيئًا.

use evmx_core::{Address, B256};
use evmx_state::conflict::{Comparison, StateEvidence, compare};
use evmx_state::diff::{EvidenceSource, Provenance};
use evmx_state::provenance::{BlockRef, ProviderIdentity, ProviderIdentityError, RpcMethod};

const ACCOUNT: &str = "0x7adbfd873084db714a57ed648ee69aa4627cb998";
const SLOT: &str = "0x395aaa0e57aeb06cd2b291563efa05f86115ef2122aeedb5d3ab91c884c66a4c";

/// الكتلة `N−1` لـ`0002` — المقارنة التي تحققت خارجيًا (`14 §2`).
const N_MINUS_1: u64 = 25_748_712;

fn rpc_provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::RpcDerived {
            method: RpcMethod::GetStorageAt,
            block: BlockRef::number(N_MINUS_1),
            provider: ProviderIdentity::new("tenderly", "mainnet.gateway.tenderly.co").unwrap(),
        },
        derivation: "eth_getStorageAt(address, slot, N−1)",
    }
}

fn trace_provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::TraceDerived {
            tracer: "prestateTracer",
        },
        derivation: "S5.pre[account].storage[slot]",
    }
}

fn storage(value: u8, provenance: Provenance) -> StateEvidence {
    let mut bytes = [0u8; 32];
    bytes[31] = value;
    StateEvidence::Storage {
        address: ACCOUNT.parse::<Address>().unwrap(),
        slot: SLOT.parse::<B256>().unwrap(),
        value: B256::from(bytes),
        provenance,
    }
}

// ══════════════════════ `INV-5` عبر رتبتين مختلفتين

/// **أهم اختبار في هذا الملف.**
///
/// `RpcDerived` أعلى رتبةً من `TraceDerived` في سلّم `D-04`. ومع ذلك، اختلافهما
/// يعطي `Conflict` — **لا يفوز الأعلى**.
///
/// لو نُفِّذ الحسم بالرتبة لسقط هذا الاختبار وحده، ومرّ كل ما عداه.
#[test]
fn a_higher_rung_does_not_win_a_disagreement() {
    let outcome = compare(
        &storage(1, rpc_provenance()),
        &storage(2, trace_provenance()),
    );
    assert!(
        outcome.is_conflict(),
        "الرتبة الأعلى لا ترجّح عند الاختلاف — وُجد {outcome:?}"
    );

    // والعكس بالترتيب المعكوس: الموضع لا يحمل سلطةً كذلك.
    assert!(
        compare(
            &storage(2, trace_provenance()),
            &storage(1, rpc_provenance())
        )
        .is_conflict()
    );
}

/// وعند التعارض **لا يوجد مصدر استشهاد أصلًا** — ولو كان أحد الطرفين `RpcDerived`.
#[test]
fn no_citation_source_exists_for_a_conflict() {
    let outcome = compare(
        &storage(1, rpc_provenance()),
        &storage(2, trace_provenance()),
    );
    assert_eq!(
        outcome.citation_source(),
        None,
        "التعارض لا يُنتج راويًا، فضلًا عن قيمة"
    );
}

/// **والضبط الموجب للسلّم**: عند الاتفاق يُستشهد بالأعلى — وهذا استعماله
/// المشروع الوحيد.
///
/// بلا هذا الاختبار قد يكون `citation_source` معطَّلًا دائمًا، فيمرّ الاختباران
/// أعلاه بلا معنى.
#[test]
fn the_ladder_applies_only_inside_agreement() {
    let outcome = compare(
        &storage(7, rpc_provenance()),
        &storage(7, trace_provenance()),
    );
    let cited = outcome.citation_source().expect("اتفاقٌ له راوٍ");
    assert!(
        matches!(cited.source, EvidenceSource::RpcDerived { .. }),
        "عند الاتفاق يُستشهد بالدرجة الأعلى، وُجد {:?}",
        cited.source
    );

    // والاستشهاد **اختيار راوٍ لا اختيار قيمة**: القيمة واحدة أصلًا.
    match outcome {
        Comparison::Agreed { value, .. } => {
            let mut expected = [0u8; 32];
            expected[31] = 7;
            assert_eq!(
                value,
                evmx_state::AgreedValue::Storage(B256::from(expected))
            );
        }
        other => panic!("متوقَّع Agreed، وُجد {other:?}"),
    }
}

// ══════════════════════ حارس المفتاح

/// المضيف المجرَّد يُقبل — الضبط الموجب للحارس.
#[test]
fn a_bare_host_is_accepted() {
    let id = ProviderIdentity::new("tenderly", "mainnet.gateway.tenderly.co").unwrap();
    assert_eq!(id.name(), "tenderly");
    assert_eq!(id.endpoint_host(), "mainnet.gateway.tenderly.co");
}

/// وكل ما يشبه عنوانًا يُرفض — **بأشكال العناوين الحقيقية** التي يسكنها المفتاح.
///
/// المفاتيح هنا مُصطنعة وظاهرة الاصطناع.
#[test]
fn anything_shaped_like_a_url_is_refused() {
    const FAKE: &str = "MOCKKEYmockkeyMOCK";
    let refused: [String; 6] = [
        format!("https://mainnet.gateway.tenderly.co/{FAKE}"),
        format!("mainnet.gateway.tenderly.co/{FAKE}"),
        format!("https://eth-mainnet.g.alchemy.com/v2/{FAKE}"),
        format!("user:{FAKE}@mainnet.gateway.tenderly.co"),
        format!("mainnet.gateway.tenderly.co?key={FAKE}"),
        format!("mainnet.gateway.tenderly.co#{FAKE}"),
    ];

    for host in refused {
        let err = ProviderIdentity::new("tenderly", host.clone())
            .expect_err(&format!("كان يجب رفض {host:?}"));
        assert!(matches!(err, ProviderIdentityError::NotABareHost(_)));
    }
}

/// **وأدقّ من الرفض: الرسالة لا تُعيد كتابة المدخل.**
///
/// حارسٌ يرفض المفتاح ثم يطبعه في رسالة الخطأ ينقل التسريب من الحقل إلى
/// السجل. هذا الاختبار يثبّت المفاضلة المسجَّلة في `ProviderIdentityError`:
/// تشخيصٌ أضعف، مقصودًا، وثمنه معلوم.
#[test]
fn the_refusal_message_never_echoes_the_input() {
    const FAKE: &str = "MOCKKEYmockkeyMOCK";
    let host = format!("https://mainnet.gateway.tenderly.co/{FAKE}");
    let err = ProviderIdentity::new("tenderly", host.clone()).unwrap_err();
    let message = err.to_string();

    assert!(
        !message.contains(FAKE),
        "رسالة الخطأ سرّبت المفتاح: {message}"
    );
    assert!(
        !message.contains(&host),
        "رسالة الخطأ أعادت كتابة العنوان كاملًا: {message}"
    );
    assert!(
        !message.is_empty(),
        "الرفض يجب أن يبقى مفهومًا رغم كتمان المدخل"
    );
}

/// الاسم أو المضيف الفارغ يُرفض بحالتين مسمّاتين — لا برسالة عامة.
#[test]
fn empty_name_and_empty_host_are_named_separately() {
    assert_eq!(
        ProviderIdentity::new("", "host.example").unwrap_err(),
        ProviderIdentityError::EmptyName
    );
    assert_eq!(
        ProviderIdentity::new("tenderly", "   ").unwrap_err(),
        ProviderIdentityError::EmptyHost
    );
}

// ══════════════════════ الكتلة المرجعية

/// `N−1` تُشتق ولا تُكتب، و**الكتلة صفر لا سابق لها**.
#[test]
fn the_previous_block_is_derived_and_genesis_has_none() {
    let n = BlockRef::number(25_748_713);
    assert_eq!(n.previous().map(BlockRef::get), Some(N_MINUS_1));
    assert_eq!(BlockRef::number(0).previous(), None);
}

/// أسماء الطرق تطابق ما يُرسَل على السلك.
#[test]
fn rpc_method_names_match_the_wire() {
    assert_eq!(RpcMethod::GetStorageAt.as_str(), "eth_getStorageAt");
    assert_eq!(RpcMethod::GetBalance.as_str(), "eth_getBalance");
    assert_eq!(
        RpcMethod::GetTransactionCount.as_str(),
        "eth_getTransactionCount"
    );
}

/// والكتلة **جزء من هوية الدليل**: دليلان بالطريقة نفسها عند كتلتين مختلفتين
/// ليسا المصدر نفسه.
///
/// هذا هو `H-a` مُعبَّرًا عنه في النوع: «عند N» ليست لحظة ما لم تُسمَّ.
#[test]
fn the_block_is_part_of_the_source_identity() {
    let at_n_minus_1 = rpc_provenance().source;
    let at_n = EvidenceSource::RpcDerived {
        method: RpcMethod::GetStorageAt,
        block: BlockRef::number(N_MINUS_1 + 1),
        provider: ProviderIdentity::new("tenderly", "mainnet.gateway.tenderly.co").unwrap(),
    };
    assert_ne!(at_n_minus_1, at_n, "كتلتان مختلفتان ⇒ مصدران مختلفان");
}
