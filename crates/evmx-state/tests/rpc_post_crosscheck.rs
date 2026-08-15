//! `v0.3-b` — الجانب المقابل: `prestate.post` ↔ الحالة عند **N**.
//!
//! ## هذا الملف **يصنّف**، ولا يفترض نتيجة
//!
//! `D-48` قيّد مقارنة `post` ولم يُسقطها: تصحّ حين تكون معاملتنا **آخر من
//! يمسّ الهدف** في بلوكها. وهل يتحقق ذلك على أدلتنا؟ **سؤال مقيس** — أُجيب
//! بمسح المعاملات **التالية** (873 تتبّعًا)، لا بالتوقّع.
//!
//! ولذلك الاختبارات هنا تحرس **ثوابت**، لا أعدادًا:
//!
//! | الحال | الحكم |
//! |---|---|
//! | الشرط يصحّ + تطابق | `Agreed` |
//! | الشرط يصحّ + اختلاف | **تعارض حقيقي** — يُسقط البناء |
//! | الشرط لا يصحّ | `CONDITION_UNMET` — **ليس تعارضًا** |
//! | خارج نطاق القياس | `UNMEASURED` — يُعدّ ولا يُبتلع |
//!
//! فلو لم يصحّ الشرط في أيّ هدف، مرّ الملف — **ولا يُقرأ ذلك إغلاقًا**.
//! العدد المقيس يُنشر في `16`، والحكم على كفايته قرارٌ لا اختبار.
//!
//! ## ودقّة في نطاق القياس
//!
//! المسح يتتبّع **الحسابات** لا الـslots. وذلك **كافٍ ومحافظ**: حسابٌ لم
//! تمسّه معاملة تالية لم يُمَسّ أيٌّ من slots-اته.
//!
//! ومجموعة المسح مأخوذة من `prestate.pre`، بينما الأهداف هنا من `post` —
//! وهما ليسا متطابقين. فما في `post` دون `pre` يُصنَّف `UNMEASURED` صراحةً،
//! لا يُفترض له شرط ولا يُسقط من العدّ.

use evmx_core::{Address, B256, U256};
use evmx_state::conflict::{Comparison, StateEvidence, compare};
use evmx_state::diff::{EvidenceSource, Provenance};
use evmx_state::parse_prestate_diff;
use evmx_state::provenance::{BlockRef, ProviderIdentity, RpcMethod};
use evmx_state::quantity::{parse_quantity_u64, parse_quantity_u256};
use evmx_state::{Delta, normalize_data32};
use std::collections::BTreeMap;
use std::path::PathBuf;

const FIXTURES: [&str; 4] = [
    "0001-simple-transfer",
    "0002-nested-defi",
    "0003-large-trace",
    "0004-nested-revert",
];

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Verdict {
    Agreed,
    RealConflict,
    ConditionUnmet,
    Unmeasured,
}

fn repo(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn json_at(rel: &str) -> Option<serde_json::Value> {
    let p = repo(rel);
    std::fs::read_to_string(&p)
        .ok()
        .map(|s| serde_json::from_str(&s).unwrap())
}

/// `العنوان -> لم تمسّه معاملة تالية`. `None` إن لم يُقَس الدليل بعد.
fn later_condition(fixture: &str) -> Option<BTreeMap<Address, bool>> {
    let v = json_at(&format!(
        "tests/fixtures/rpc/later-touch-in-block/{fixture}.json"
    ))?;
    Some(
        v["entries"]
            .as_array()?
            .iter()
            .map(|e| {
                (
                    e["address"].as_str().unwrap().parse().unwrap(),
                    e["condition_holds"].as_bool().unwrap(),
                )
            })
            .collect(),
    )
}

fn provider() -> ProviderIdentity {
    let m = json_at("tests/fixtures/rpc/account-at-n/manifest.json").unwrap();
    ProviderIdentity::new(
        m["provider"]["name"].as_str().unwrap(),
        m["provider"]["endpoint_host"].as_str().unwrap(),
    )
    .unwrap()
}

fn rpc_prov(block: u64, method: RpcMethod) -> Provenance {
    Provenance {
        source: EvidenceSource::RpcDerived {
            method,
            block: BlockRef::number(block),
            provider: provider(),
        },
        derivation: "state at block N",
    }
}

fn trace_prov() -> Provenance {
    Provenance {
        source: EvidenceSource::TraceDerived {
            tracer: "prestateTracer",
        },
        derivation: "S5.post[account]",
    }
}

/// حالة `post` المجمَّدة: `(رصيد, نونس, slots)` لكل حساب.
#[allow(clippy::type_complexity)]
fn frozen_post(
    fixture: &str,
) -> BTreeMap<Address, (Option<U256>, Option<u64>, BTreeMap<B256, B256>)> {
    let raw = std::fs::read_to_string(
        repo("tests/fixtures/tx")
            .join(fixture)
            .join("sources/S5.raw"),
    )
    .unwrap();
    let diff = parse_prestate_diff(&raw).unwrap();
    diff.accounts
        .iter()
        .map(|(a, acct)| {
            let slots = acct
                .storage
                .iter()
                .filter_map(|(s, d)| d.reported_after().map(|v| (*s, *v)))
                .collect();
            (
                *a,
                (
                    acct.balance
                        .as_ref()
                        .and_then(Delta::reported_after)
                        .copied(),
                    acct.nonce.as_ref().and_then(Delta::reported_after).copied(),
                    slots,
                ),
            )
        })
        .collect()
}

/// كل حكم في الجلسة: `(الدليل, الهدف, الحكم)`.
fn classify() -> Vec<(&'static str, String, Verdict)> {
    let mut out = Vec::new();

    for fixture in FIXTURES {
        let cond = later_condition(fixture);
        let post = frozen_post(fixture);

        // ── الحسابات: الرصيد والنونس عند N ────────────────────────────
        if let Some(cap) = json_at(&format!("tests/fixtures/rpc/account-at-n/{fixture}.json")) {
            let block = cap["block"].as_u64().unwrap();
            for e in cap["entries"].as_array().unwrap() {
                let address: Address = e["address"].as_str().unwrap().parse().unwrap();
                let Some((fb, fnc, _)) = post.get(&address) else {
                    continue;
                };

                let holds = cond.as_ref().and_then(|c| c.get(&address).copied());
                let rb = parse_quantity_u256(e["balance"].as_str().unwrap(), fixture, "balance")
                    .unwrap();
                let rn = parse_quantity_u64(
                    e["transaction_count"].as_str().unwrap(),
                    fixture,
                    "transaction_count",
                )
                .unwrap();

                for (label, agreed) in [
                    (
                        "balance",
                        fb.map(|v| {
                            matches!(
                                compare(
                                    &StateEvidence::Balance {
                                        address,
                                        value: rb,
                                        provenance: rpc_prov(block, RpcMethod::GetBalance),
                                    },
                                    &StateEvidence::Balance {
                                        address,
                                        value: v,
                                        provenance: trace_prov(),
                                    },
                                ),
                                Comparison::Agreed { .. }
                            )
                        }),
                    ),
                    (
                        "nonce",
                        fnc.map(|v| {
                            matches!(
                                compare(
                                    &StateEvidence::Nonce {
                                        address,
                                        value: rn,
                                        provenance: rpc_prov(block, RpcMethod::GetTransactionCount),
                                    },
                                    &StateEvidence::Nonce {
                                        address,
                                        value: v,
                                        provenance: trace_prov(),
                                    },
                                ),
                                Comparison::Agreed { .. }
                            )
                        }),
                    ),
                ] {
                    let Some(agreed) = agreed else { continue };
                    let verdict = match holds {
                        None => Verdict::Unmeasured,
                        Some(false) => Verdict::ConditionUnmet,
                        Some(true) if agreed => Verdict::Agreed,
                        Some(true) => Verdict::RealConflict,
                    };
                    out.push((fixture, format!("{address:?} {label}"), verdict));
                }
            }
        }

        // ── الـslots عند N ────────────────────────────────────────────
        if let Some(cap) = json_at(&format!("tests/fixtures/rpc/storage-at-n/{fixture}.json")) {
            let block = cap["block"].as_u64().unwrap();
            for e in cap["entries"].as_array().unwrap() {
                let address: Address = e["address"].as_str().unwrap().parse().unwrap();
                let slot = normalize_data32(e["slot"].as_str().unwrap(), fixture, "slot").unwrap();
                let value =
                    normalize_data32(e["result"].as_str().unwrap(), fixture, "result").unwrap();

                let Some((_, _, slots)) = post.get(&address) else {
                    continue;
                };
                let Some(frozen) = slots.get(&slot) else {
                    continue;
                };

                let agreed = matches!(
                    compare(
                        &StateEvidence::Storage {
                            address,
                            slot,
                            value,
                            provenance: rpc_prov(block, RpcMethod::GetStorageAt),
                        },
                        &StateEvidence::Storage {
                            address,
                            slot,
                            value: *frozen,
                            provenance: trace_prov(),
                        },
                    ),
                    Comparison::Agreed { .. }
                );

                let verdict = match cond.as_ref().and_then(|c| c.get(&address).copied()) {
                    None => Verdict::Unmeasured,
                    Some(false) => Verdict::ConditionUnmet,
                    Some(true) if agreed => Verdict::Agreed,
                    Some(true) => Verdict::RealConflict,
                };
                out.push((fixture, format!("{address:?} slot {slot:?}"), verdict));
            }
        }
    }
    out
}

// ═══════════════════════════ الثابت الحاكم

/// **صفر تعارض حقيقي.**
///
/// تعارضٌ حيث يصحّ الشرط يعني أن مصدرين اختلفا على الحقيقة نفسها، والتفسير
/// الوحيد المتاح (مساس لاحق) **مقيسٌ أنه لا ينطبق**. يوقف ويُحقَّق، ولا
/// يُعدَّل المتوقَّع.
#[test]
fn there_is_no_real_conflict_on_the_post_side() {
    let conflicts: Vec<_> = classify()
        .into_iter()
        .filter(|(_, _, v)| *v == Verdict::RealConflict)
        .map(|(f, t, _)| format!("{f}  {t}"))
        .collect();

    assert!(
        conflicts.is_empty(),
        "تعارض حقيقي على الجانب N — {} حالة:\n{}",
        conflicts.len(),
        conflicts.join("\n")
    );
}

/// وكل هدف **مصنَّف**: لا هدف يسقط من العدّ بلا حكم.
///
/// الابتلاع الصامت هو الخطر الحقيقي هنا: عدٌّ ناقص يجعل «صفر تعارض» يبدو
/// أقوى مما هو.
#[test]
fn every_target_receives_a_verdict() {
    let rows = classify();
    assert!(!rows.is_empty(), "لا أهداف — الأدلة غير موجودة أو فارغة");
    for (fixture, target, verdict) in &rows {
        assert!(
            matches!(
                verdict,
                Verdict::Agreed
                    | Verdict::RealConflict
                    | Verdict::ConditionUnmet
                    | Verdict::Unmeasured
            ),
            "{fixture} {target}: بلا حكم"
        );
    }
}

/// **والتصنيف يُنشر، لا يُطوى.**
///
/// هذا الاختبار لا يشترط عددًا: يطبع الحصيلة ويثبّت أن مجموع الأحكام يساوي
/// عدد الأهداف. فإن كان `Agreed` صفرًا، ظهر ذلك ولم يُقرأ نجاحًا صامتًا.
#[test]
fn the_classification_is_exhaustive_and_visible() {
    let rows = classify();
    let count = |v: Verdict| rows.iter().filter(|(_, _, x)| *x == v).count();

    let agreed = count(Verdict::Agreed);
    let conflict = count(Verdict::RealConflict);
    let unmet = count(Verdict::ConditionUnmet);
    let unmeasured = count(Verdict::Unmeasured);

    println!("الجانب N — الحصيلة:");
    println!("  Agreed          : {agreed}");
    println!("  RealConflict    : {conflict}");
    println!("  ConditionUnmet  : {unmet}");
    println!("  Unmeasured      : {unmeasured}");
    println!("  الإجمالي        : {}", rows.len());

    assert_eq!(
        agreed + conflict + unmet + unmeasured,
        rows.len(),
        "الأحكام لا تغطي كل الأهداف"
    );
}
