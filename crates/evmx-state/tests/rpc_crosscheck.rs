//! `v0.3-b` معيار 1 — **أول تحقق خارجي داخل الشفرة**.
//!
//! `prestate.pre` لكل slot ↔ `eth_getStorageAt` عند **N−1** من مزوّد مستقل.
//!
//! ## ما يميّز هذا الملف عن كل ما سبقه
//!
//! كل تقاطعاتنا حتى `v0.3-a` كانت **داخلية**: `S1` و`S2` و`S5` من الـclient
//! نفسه في اللحظة نفسها (`10 §6`). اتفاقها ينفي تناقضًا داخليًا ولا ينفي خطأً
//! مشتركًا.
//!
//! هنا الطرف الثاني **مزوّد مختلف، بعد شهور، بطريقة مختلفة**. فالاتفاق شهادة
//! على الحالة لا على اتساق القارئ.
//!
//! ## ولا شبكة في هذا الاختبار
//!
//! `docs/03`: `evmx-state` ممنوعة من الشبكة. الردود التُقطت مرة واحدة
//! بـ`tools/capture-rpc-storage.ps1` وجُمِّدت، وهذا الملف يقرأ المجمَّد.
//!
//! وأثره أن الاختبار يعاد تشغيله **بلا مفتاح ولا اتصال** — وهو شرط أن يكون
//! دليلًا لا حدثًا.
//!
//! ## والنطاق مقيَّد كما في `06 v0.3-b`
//!
//! **دليلان من أربعة**. `0001` و`0004` بلا slots في `pre`، فلا يقيس المعيار
//! عليهما شيئًا — ويثبّت اختبارٌ هنا أنهما **لا يُلتقطان ولا يُحسبان**، حتى لا
//! يُقرأ «4/4 أخضر» أقوى مما هو.

use evmx_core::{Address, B256};
use evmx_state::conflict::{Comparison, StateEvidence, compare};
use evmx_state::diff::{EvidenceSource, Provenance};
use evmx_state::provenance::{BlockRef, ProviderIdentity, RpcMethod};
use evmx_state::{normalize_data32, parse_prestate_diff};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// الأدلة التي **يقيس** المعيار عليها. `0001` و`0004` ليسا منها — راجع
/// [`the_two_slotless_fixtures_are_not_captured_and_not_counted`].
const MEASURED: [&str; 2] = ["0002-nested-defi", "0003-large-trace"];

const EXPECTED_TOTAL: usize = 21;

fn repo(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn capture_dir() -> PathBuf {
    repo("tests/fixtures/rpc/storage-at-n-minus-1")
}

fn json(path: PathBuf) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("تعذّرت قراءة {}: {e}", path.display())),
    )
    .unwrap()
}

fn manifest() -> serde_json::Value {
    json(capture_dir().join("manifest.json"))
}

/// هوية المزوّد كما سُجِّلت في الدليل — **الاسم والمضيف فقط**.
fn provider() -> ProviderIdentity {
    let m = manifest();
    ProviderIdentity::new(
        m["provider"]["name"].as_str().unwrap(),
        m["provider"]["endpoint_host"].as_str().unwrap(),
    )
    .expect("الدليل المجمَّد يحمل مضيفًا مجرَّدًا لا عنوانًا")
}

/// `(حساب, slot) -> قيمة` من `prestate.pre` المجمَّد.
fn frozen_pre(fixture: &str) -> Vec<(Address, B256, B256)> {
    let raw = std::fs::read_to_string(
        repo("tests/fixtures/tx")
            .join(fixture)
            .join("sources/S5.raw"),
    )
    .unwrap();
    let diff = parse_prestate_diff(&raw).unwrap();
    let mut out = Vec::new();
    for (address, account) in &diff.accounts {
        for (slot, delta) in &account.storage {
            if let Some(value) = delta.before() {
                out.push((*address, *slot, *value));
            }
        }
    }
    out.sort();
    out
}

/// `(حساب, slot) -> قيمة` من الردود المجمَّدة، **مطبَّعة بنفس القاعدة**.
///
/// التطبيع على الطرفين مقصود: `DATA32` كمية محاذاة يمينًا (`05 §3.2` · `CV-06`)،
/// فمقارنة الصور الخام تخلط اختلاف **التمثيل** باختلاف **القيمة**.
fn rpc_readings(fixture: &str) -> Vec<(Address, B256, B256)> {
    let payload = json(capture_dir().join(format!("{fixture}.json")));
    let mut out = Vec::new();
    for entry in payload["entries"].as_array().unwrap() {
        let address: Address = entry["address"].as_str().unwrap().parse().unwrap();
        let slot = normalize_data32(entry["slot"].as_str().unwrap(), fixture, "slot").unwrap();
        let value = normalize_data32(entry["result"].as_str().unwrap(), fixture, "result").unwrap();
        out.push((address, slot, value));
    }
    out.sort();
    out
}

fn block_of(fixture: &str) -> u64 {
    let payload = json(capture_dir().join(format!("{fixture}.json")));
    payload["block"].as_u64().unwrap()
}

fn rpc_evidence(address: Address, slot: B256, value: B256, block: u64) -> StateEvidence {
    StateEvidence::Storage {
        address,
        slot,
        value,
        provenance: Provenance {
            source: EvidenceSource::RpcDerived {
                method: RpcMethod::GetStorageAt,
                block: BlockRef::number(block),
                provider: provider(),
            },
            derivation: "eth_getStorageAt(address, slot, N−1)",
        },
    }
}

fn frozen_evidence(address: Address, slot: B256, value: B256) -> StateEvidence {
    StateEvidence::Storage {
        address,
        slot,
        value,
        provenance: Provenance {
            source: EvidenceSource::TraceDerived {
                tracer: "prestateTracer",
            },
            derivation: "S5.pre[account].storage[slot]",
        },
    }
}

// ═════════════════════════════ المعيار

/// **معيار `v0.3-b` رقم 1.**
///
/// 21 slot، كلها `Agreed`. وأي `Conflict` هنا **يوقف ولا يُعدَّل له متوقَّع**:
/// التحقيق يبدأ من الكتلة المرجعية، ثم التطبيع، ثم الردّ، ثم الدليل.
#[test]
fn every_frozen_slot_agrees_with_an_independent_provider_at_n_minus_1() {
    let mut agreed = 0usize;
    let mut conflicts = Vec::new();

    for fixture in MEASURED {
        let block = block_of(fixture);
        let frozen = frozen_pre(fixture);
        let rpc = rpc_readings(fixture);

        for ((fa, fs, fv), (ra, rs, rv)) in frozen.iter().zip(rpc.iter()) {
            assert_eq!((fa, fs), (ra, rs), "{fixture}: الترتيب غير متطابق");
            match compare(
                &rpc_evidence(*ra, *rs, *rv, block),
                &frozen_evidence(*fa, *fs, *fv),
            ) {
                Comparison::Agreed { .. } => agreed += 1,
                Comparison::Conflict(c) => conflicts.push(format!(
                    "{fixture} {fa:?} slot {fs:?}: مجمَّد={fv:?} · rpc={rv:?} · {:?}",
                    c.target()
                )),
                Comparison::DifferentTargets => {
                    panic!("{fixture}: هدفان مختلفان — خلل في المزاوجة لا تعارض")
                }
            }
        }
    }

    assert!(
        conflicts.is_empty(),
        "تعارض على {} من {EXPECTED_TOTAL} — يوقف ويُحقَّق، ولا يُعدَّل المتوقَّع:\n{}",
        conflicts.len(),
        conflicts.join("\n")
    );
    assert_eq!(agreed, EXPECTED_TOTAL, "عدد المتفق عليها");
}

/// والالتقاط يغطي **الـslots المجمَّدة بعينها** — لا أقل ولا أكثر.
///
/// بلا هذا الاختبار قد يمرّ التقاطٌ لثلاثة slots ويبدو نجاحًا: العدّ وحده لا
/// يكشف تغطيةً منتقاة.
#[test]
fn the_capture_covers_exactly_the_frozen_slots() {
    for fixture in MEASURED {
        let frozen: BTreeSet<_> = frozen_pre(fixture)
            .into_iter()
            .map(|(a, s, _)| (a, s))
            .collect();
        let captured: BTreeSet<_> = rpc_readings(fixture)
            .into_iter()
            .map(|(a, s, _)| (a, s))
            .collect();
        assert_eq!(
            frozen, captured,
            "{fixture}: مجموعة الـslots الملتقَطة تخالف المجمَّدة"
        );
    }
}

/// والكتلة المستعلَم عنها هي **N−1** لكل دليل — مشتقّة من `S1` لا مكتوبة.
///
/// هذا هو `H-a` مفحوصًا لا مفترضًا: خطأ كتلة واحدة يُبطل المقارنة كلها.
#[test]
fn the_queried_block_is_exactly_n_minus_one() {
    for fixture in MEASURED {
        let s1: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                repo("tests/fixtures/tx")
                    .join(fixture)
                    .join("sources/S1.raw"),
            )
            .unwrap(),
        )
        .unwrap();
        let n = u64::from_str_radix(
            s1["blockNumber"].as_str().unwrap().trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let expected = BlockRef::number(n).previous().unwrap().get();
        assert_eq!(
            block_of(fixture),
            expected,
            "{fixture}: الكتلة المستعلَم عنها"
        );
    }
}

/// وعند الاتفاق يُستشهد بـ`RpcDerived` — الدرجة الأعلى المتاحة (`D-04`).
#[test]
fn the_cited_source_is_the_rpc_rung_on_every_agreement() {
    for fixture in MEASURED {
        let block = block_of(fixture);
        for ((fa, fs, fv), (_, _, rv)) in frozen_pre(fixture).iter().zip(rpc_readings(fixture)) {
            let outcome = compare(
                &rpc_evidence(*fa, *fs, rv, block),
                &frozen_evidence(*fa, *fs, *fv),
            );
            let cited = outcome.citation_source().expect("اتفاق");
            assert!(
                matches!(cited.source, EvidenceSource::RpcDerived { .. }),
                "{fixture}: الاستشهاد يجب أن يكون بالدرجة الأعلى"
            );
        }
    }
}

// ═════════════════════════════ الضبط

/// **بلا هذا الاختبار لا معنى للأخضر أعلاه.**
///
/// مقارنةٌ تعيد `Agreed` دائمًا تجتاز كل ما سبق. وهذا يثبت أنها لا تفعل:
/// طفرة بايت واحد على القيمة المقروءة من المزوّد ⇒ `Conflict` في كل الـ21.
#[test]
fn a_single_flipped_byte_would_have_been_caught_in_all_twenty_one() {
    let mut caught = 0usize;
    for fixture in MEASURED {
        let block = block_of(fixture);
        for ((fa, fs, fv), (_, _, rv)) in frozen_pre(fixture).iter().zip(rpc_readings(fixture)) {
            let mut bytes = rv.0;
            bytes[31] ^= 0x01;
            let outcome = compare(
                &rpc_evidence(*fa, *fs, B256::from(bytes), block),
                &frozen_evidence(*fa, *fs, *fv),
            );
            if outcome.is_conflict() {
                caught += 1;
            }
        }
    }
    assert_eq!(
        caught, EXPECTED_TOTAL,
        "الطفرة يجب أن تُكتشف في كل الـ{EXPECTED_TOTAL}"
    );
}

/// و`0001` و`0004` **لا يُلتقطان ولا يُحسبان**.
///
/// المعيار لا يقول عنهما شيئًا (صفر slots في `pre`). ووجود ملف التقاط لهما
/// كان سيُدخلهما في العدّ ويجعل «4/4» يبدو تغطيةً كاملة.
#[test]
fn the_two_slotless_fixtures_are_not_captured_and_not_counted() {
    for fixture in ["0001-simple-transfer", "0004-nested-revert"] {
        assert!(
            frozen_pre(fixture).is_empty(),
            "{fixture}: متوقَّع صفر slots في pre"
        );
        assert!(
            !capture_dir().join(format!("{fixture}.json")).exists(),
            "{fixture}: لا يُلتقط — المعيار لا يقيس عليه"
        );
    }

    let listed = manifest()["fixtures"].as_array().unwrap().len();
    assert_eq!(
        listed,
        MEASURED.len(),
        "الـmanifest يسرد الأدلة المقيسة وحدها"
    );
}

/// وهوية المزوّد المسجَّلة **مضيف مجرَّد** — لا عنوان، فلا مفتاح.
#[test]
fn the_recorded_provider_identity_carries_no_url() {
    let m = manifest();
    let host = m["provider"]["endpoint_host"].as_str().unwrap();
    assert!(!host.contains('/'), "المضيف المسجَّل يحوي مسارًا");
    assert!(!host.contains("://"), "المضيف المسجَّل يحوي مخطَّطًا");
    // والبناء نفسه يرفض ما ليس مضيفًا مجرَّدًا — لو تسرّب عنوان لفشل هنا.
    provider();
}
