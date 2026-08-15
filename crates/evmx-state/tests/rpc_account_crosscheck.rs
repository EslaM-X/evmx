//! `v0.3-b` — تقاطع `eth_getBalance` و`eth_getTransactionCount` عند **N−1**.
//!
//! ## الفرق الجوهري عن تقاطع الـstorage
//!
//! في `rpc_crosscheck.rs` طابقت **21 من 21** بلا استثناء. وهنا **لا يُتوقَّع
//! تطابق الجميع** — والسبب ليس عطلًا:
//!
//! `eth_getBalance(addr, N−1)` يعطي الرصيد عند **بداية البلوك**، و
//! `prestate.pre` يعطيه **قبل معاملتنا مباشرةً**. فإن مسّت الحسابَ معاملةٌ
//! أسبق في البلوك، فالقيمتان **جوابان لسؤالين مختلفين**.
//!
//! واختلافهما حينئذ **ليس `EVIDENCE_CONFLICT`**: التعارض أن يختلف مصدران على
//! **الحقيقة نفسها**، وهذان لا يتكلمان عنها. تسميته تعارضًا خطأ تصنيف يضخّم
//! عدّ التعارضات بحوادث معروفة السبب.
//!
//! ## ولذلك الشرط **مقيس ومجمَّد**، لا مفترض
//!
//! `tests/fixtures/rpc/prior-touch-in-block/` يسجّل لكل حساب: هل مسّته معاملة
//! أسبق؟ مقيسًا بـ`prestateTracer` و`diffMode:false` على المعاملات
//! `0..txIndex-1` — **480 تتبّعًا** عبر الأدلة الأربعة.
//!
//! وهذا `D-49` مطبَّقًا على الحسابات بعد الـslots.
//!
//! ## والادعاء الذي يحرسه هذا الملف
//!
//! **صفر اختلاف غير مفسَّر.** أي حساب يصحّ فيه الشرط ويختلف رصيده = تعارض
//! حقيقي يوقف البناء. وأي اختلاف يجب أن يقابله لمسٌ **مقيس** لا تخمين.

use evmx_core::{Address, U256};
use evmx_state::conflict::{Comparison, StateEvidence, compare};
use evmx_state::diff::{EvidenceSource, Provenance};
use evmx_state::parse_prestate_diff;
use evmx_state::provenance::{BlockRef, ProviderIdentity, RpcMethod};
use evmx_state::quantity::{parse_quantity_u64, parse_quantity_u256};
use std::collections::BTreeMap;
use std::path::PathBuf;

const FIXTURES: [&str; 4] = [
    "0001-simple-transfer",
    "0002-nested-defi",
    "0003-large-trace",
    "0004-nested-revert",
];

/// كل الحسابات في `prestate.pre` عبر الأدلة الأربعة.
const EXPECTED_ACCOUNTS: usize = 19;

fn repo(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn json(path: PathBuf) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("تعذّرت قراءة {}: {e}", path.display())),
    )
    .unwrap()
}

fn account_capture(fixture: &str) -> serde_json::Value {
    json(repo("tests/fixtures/rpc/account-at-n-minus-1").join(format!("{fixture}.json")))
}

fn prior_touch(fixture: &str) -> serde_json::Value {
    json(repo("tests/fixtures/rpc/prior-touch-in-block").join(format!("{fixture}.json")))
}

fn provider() -> ProviderIdentity {
    let m = json(repo(
        "tests/fixtures/rpc/account-at-n-minus-1/manifest.json",
    ));
    ProviderIdentity::new(
        m["provider"]["name"].as_str().unwrap(),
        m["provider"]["endpoint_host"].as_str().unwrap(),
    )
    .expect("مضيف مجرَّد لا عنوان")
}

/// `(الرصيد, النونس)` من `prestate.pre` المجمَّد.
fn frozen(fixture: &str) -> BTreeMap<Address, (Option<U256>, Option<u64>)> {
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
            (
                *a,
                (
                    acct.balance.as_ref().and_then(|d| d.before()).copied(),
                    acct.nonce.as_ref().and_then(|d| d.before()).copied(),
                ),
            )
        })
        .collect()
}

/// `العنوان -> هل يصحّ الشرط` — مقيسًا لا مفترضًا.
fn condition(fixture: &str) -> BTreeMap<Address, bool> {
    prior_touch(fixture)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["address"].as_str().unwrap().parse().unwrap(),
                e["condition_holds"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn rpc_provenance(fixture: &str, method: RpcMethod) -> Provenance {
    let block = account_capture(fixture)["block"].as_u64().unwrap();
    Provenance {
        source: EvidenceSource::RpcDerived {
            method,
            block: BlockRef::number(block),
            provider: provider(),
        },
        derivation: "eth_getBalance / eth_getTransactionCount at N−1",
    }
}

fn trace_provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::TraceDerived {
            tracer: "prestateTracer",
        },
        derivation: "S5.pre[account]",
    }
}

/// كل صف: `(الدليل, العنوان, يصحّ الشرط, رصيدٌ متفق, نونسٌ متفق)`.
fn rows() -> Vec<(&'static str, Address, bool, bool, bool)> {
    let mut out = Vec::new();
    for fixture in FIXTURES {
        let froz = frozen(fixture);
        let cond = condition(fixture);
        let bal_prov = rpc_provenance(fixture, RpcMethod::GetBalance);
        let non_prov = rpc_provenance(fixture, RpcMethod::GetTransactionCount);

        for entry in account_capture(fixture)["entries"].as_array().unwrap() {
            let address: Address = entry["address"].as_str().unwrap().parse().unwrap();
            let (fb, fn_) = froz
                .get(&address)
                .copied()
                .unwrap_or_else(|| panic!("{fixture}: {address:?} غائب عن pre"));

            let rb = parse_quantity_u256(entry["balance"].as_str().unwrap(), fixture, "balance")
                .unwrap();
            let rn = parse_quantity_u64(
                entry["transaction_count"].as_str().unwrap(),
                fixture,
                "transaction_count",
            )
            .unwrap();

            let bal_ok = matches!(
                compare(
                    &StateEvidence::Balance {
                        address,
                        value: rb,
                        provenance: bal_prov.clone(),
                    },
                    &StateEvidence::Balance {
                        address,
                        value: fb.expect("رصيد في pre"),
                        provenance: trace_provenance(),
                    },
                ),
                Comparison::Agreed { .. }
            );

            let non_ok = matches!(
                compare(
                    &StateEvidence::Nonce {
                        address,
                        value: rn,
                        provenance: non_prov.clone(),
                    },
                    &StateEvidence::Nonce {
                        address,
                        value: fn_.expect("نونس في pre"),
                        provenance: trace_provenance(),
                    },
                ),
                Comparison::Agreed { .. }
            );

            let holds = *cond
                .get(&address)
                .unwrap_or_else(|| panic!("{fixture}: {address:?} غائب عن قياس الشرط"));
            out.push((fixture, address, holds, bal_ok, non_ok));
        }
    }
    out
}

// ═══════════════════════════ الادعاء المركزي

/// **حيثما يصحّ الشرط، يتفق الرصيد. بلا استثناء.**
///
/// وأي استثناء هنا **تعارض حقيقي**: مصدران يختلفان على الحقيقة نفسها، والشرط
/// الذي يفسّر الاختلاف مقيسٌ أنه لا ينطبق. يوقف ويُحقَّق، ولا يُعدَّل المتوقَّع.
#[test]
fn balance_agrees_on_every_account_where_the_condition_holds() {
    let all = rows();
    let mut checked = 0usize;
    let mut unexplained = Vec::new();

    for (fixture, address, holds, bal_ok, _) in &all {
        if *holds {
            checked += 1;
            if !bal_ok {
                unexplained.push(format!("{fixture} {address:?}"));
            }
        }
    }

    assert!(
        unexplained.is_empty(),
        "اختلاف رصيد حيث يصحّ الشرط — تعارض حقيقي على {} حساب:\n{}",
        unexplained.len(),
        unexplained.join("\n")
    );
    assert!(checked >= 11, "عدد الحسابات المفحوصة: {checked}");
}

/// **وكل اختلاف يقابله لمسٌ مقيس.** صفر اختلاف غير مفسَّر.
///
/// هذا نظير الاختبار السابق من الجهة الأخرى: الأول يمنع اختلافًا بلا تفسير،
/// وهذا يمنع تفسيرًا بلا قياس.
#[test]
fn every_balance_mismatch_is_explained_by_a_measured_prior_touch() {
    for (fixture, address, holds, bal_ok, _) in rows() {
        if !bal_ok {
            assert!(
                !holds,
                "{fixture} {address:?}: اختلاف بلا لمسٍ مقيس — لا يُفسَّر بالتخمين"
            );
        }
    }
}

/// **والشرط كافٍ لا لازم** — وهذا مقيس لا مفترض.
///
/// ثلاثة حسابات لمستها معاملات أسبق **وطابق رصيدها**: اللمس لا يستلزم تغيّر
/// الرصيد (نداء لا ينقل ETH). ولولا هذا الاختبار لانزلق الفهم إلى «الشرط
/// يكافئ التطابق»، وهو أقوى مما قِيس.
#[test]
fn the_condition_is_sufficient_but_not_necessary() {
    let touched_yet_equal = rows()
        .iter()
        .filter(|(_, _, holds, bal_ok, _)| !holds && *bal_ok)
        .count();
    assert!(
        touched_yet_equal > 0,
        "لا حالة تفرّق بين الكفاية واللزوم — التمييز غير مُختبَر"
    );
}

/// **والـcoinbase لا يصحّ فيه الشرط أبدًا** — تنبّؤ قبل القياس، ثم مقيس.
///
/// كل معاملة في البلوك تدفع للـcoinbase. فوجوده في `pre` مع فهرس معاملة أكبر
/// من صفر يعني حتمًا أن معاملة أسبق مسّته.
#[test]
fn the_coinbase_can_never_satisfy_the_condition() {
    let mut seen = 0usize;
    for fixture in FIXTURES {
        let touch = prior_touch(fixture);
        let coinbase = touch["coinbase"].as_str().unwrap_or("").to_lowercase();
        let tx_index = touch["tx_index"].as_u64().unwrap();
        for e in touch["entries"].as_array().unwrap() {
            if e["address"].as_str().unwrap().to_lowercase() == coinbase && tx_index > 0 {
                seen += 1;
                assert!(
                    !e["condition_holds"].as_bool().unwrap(),
                    "{fixture}: الـcoinbase عند فهرس {tx_index} لا يمكن ألا يُمَس"
                );
            }
        }
    }
    assert!(seen >= 3, "الـcoinbase حاضر في ثلاثة أدلة على الأقل");
}

/// و`nonce` يتفق في الجميع — **ملاحظة لا قاعدة**.
///
/// النونس لا يتغيّر إلا حين **يُرسل** الحساب معاملة، وهو أندر بكثير من مسّه.
/// فاتفاقه حتى حيث يسقط شرط الرصيد **خاصية هذه الأدلة**، ولا يُرفع إلى ضمانة:
/// حسابٌ أرسل معاملتين في بلوك واحد سيكسره.
#[test]
fn nonce_agrees_on_every_account_here_which_is_an_observation_not_a_rule() {
    let all = rows();
    let disagreed: Vec<_> = all
        .iter()
        .filter(|(_, _, _, _, non_ok)| !non_ok)
        .map(|(f, a, ..)| format!("{f} {a:?}"))
        .collect();
    assert!(
        disagreed.is_empty(),
        "اختلاف نونس:\n{}",
        disagreed.join("\n")
    );
    assert_eq!(all.len(), EXPECTED_ACCOUNTS);
}

// ═══════════════════════════ الضبط

/// **بلا هذا لا معنى للأخضر:** طفرة على الرصيد المقروء تُكتشف في كل حساب
/// يصحّ فيه الشرط.
#[test]
fn a_flipped_balance_would_be_caught_wherever_the_condition_holds() {
    let mut caught = 0usize;
    let mut applicable = 0usize;

    for fixture in FIXTURES {
        let froz = frozen(fixture);
        let cond = condition(fixture);
        let prov = rpc_provenance(fixture, RpcMethod::GetBalance);

        for entry in account_capture(fixture)["entries"].as_array().unwrap() {
            let address: Address = entry["address"].as_str().unwrap().parse().unwrap();
            if !cond[&address] {
                continue;
            }
            applicable += 1;
            let fb = froz[&address].0.expect("رصيد");
            let mutated = fb + U256::from(1u8);
            if compare(
                &StateEvidence::Balance {
                    address,
                    value: mutated,
                    provenance: prov.clone(),
                },
                &StateEvidence::Balance {
                    address,
                    value: fb,
                    provenance: trace_provenance(),
                },
            )
            .is_conflict()
            {
                caught += 1;
            }
        }
    }
    assert_eq!(caught, applicable, "الطفرة تُكتشف في كل حساب مفحوص");
    assert!(applicable >= 11);
}

/// والتغطية **أربعة أدلة من أربعة** — بخلاف تقاطع الـstorage.
///
/// `0001` و`0004` بلا slots فلم يقيس المعيار الأول عليهما شيئًا، **ولهما
/// حسابات برصيد ونونس**. فحدّ «دليلان من أربعة» كان خاصًّا بالـstorage وحده،
/// ولا يُنقل إلى هنا.
#[test]
fn the_account_cross_check_covers_all_four_fixtures() {
    for fixture in FIXTURES {
        let n = account_capture(fixture)["entries"]
            .as_array()
            .unwrap()
            .len();
        assert!(n > 0, "{fixture}: متوقَّع حسابات في pre");
    }
    assert_eq!(rows().len(), EXPECTED_ACCOUNTS);
}
