//! مسبار توافق **Base Mainnet** — قياسٌ فقط، خارج المنتج.
//!
//! # ما يقيسه
//!
//! هل يخدم المزوّد (مثلًا QuickNode Base Mainnet) `structLogs` بالشكل الذي
//! تفترضه `evmx-trace`؟ والقياس يمرّ بـ**مسارنا الحقيقي**
//! (`LiveEndpoint::verify` ثم `fetch`) لا بمحاكاةٍ له — فيختبر الحارس
//! وهويّة الشبكة والإحضار معًا، وهي عين الطريقة التي دخلت بها Arbitrum
//! (`probe_arbitrum.rs`).
//!
//! **Base Mainnet — `EIP-155`، `ChainId = 8453` (`0x2105`).**
//!
//! # التشغيل
//!
//! ```bash
//! EVMX_RPC_URL=https://…quicknode…          \
//! EVMX_BASE_TX=0x…        (هاشُ معاملة Base حقيقي — ولا افتراضي)  \
//! cargo test -p evmx-rpc --features live --test probe_base -- --ignored --nocapture
//! ```
//!
//! ولا هاشَ **افتراضيًّا** في أي حال: معاملةٌ مُخترَعة من الذاكرة ليست قياسًا
//! (درس `docs/24 §9`). **ويجب أن تكون المعاملة على Base Mainnet** وليست على
//! شبكة أخرى، وإلا رفضها حارسُ هويّة الشبكة (`ChainMismatch`) — وهذا صوابٌ
//! مقصود: القياس يثبتُ الشبكة، فلا يُقاس شيءٌ على غير Base.
//!
//! # ولماذا `#[ignore]`
//!
//! `INV-6`: دورة الاختبار تعمل بلا شبكة. وهذا استطلاعٌ يدويّ لا جزءٌ منها.

#![cfg(feature = "live")]

use evmx_rpc::{ChainId, LiveEndpoint, ProviderError, TraceProvider};

/// Base Mainnet — `EIP-155`.
const BASE_MAINNET: ChainId = ChainId(8453);

/// الحقول الستّة التي تفترضها `evmx-trace::timeline`.
const REQUIRED: [&str; 6] = ["pc", "op", "depth", "stack", "memory", "storage"];

/// ما يفهمه `timeline.rs` من أكواد العمليات.
const KNOWN_OPS: [&str; 14] = [
    "CALL",
    "CALLCODE",
    "DELEGATECALL",
    "STATICCALL",
    "CREATE",
    "CREATE2",
    "SLOAD",
    "SSTORE",
    "RETURN",
    "REVERT",
    "STOP",
    "SELFDESTRUCT",
    "INVALID",
    "SELFBALANCE",
];

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// **القياس الحاسم للخطر الأول: هل `structLogs` مخدوم أصلًا على Base؟**
#[test]
#[ignore = "يحتاج شبكة — EVMX_RPC_URL + EVMX_BASE_TX"]
fn base_struct_logs_compatibility() {
    let Some(url) = env("EVMX_RPC_URL") else {
        panic!("EVMX_RPC_URL غير مضبوط — نقطة نهاية Base Mainnet")
    };
    let Some(tx_hex) = env("EVMX_BASE_TX") else {
        panic!("EVMX_BASE_TX غير مضبوط — ولا هاشَ افتراضيًّا")
    };
    let tx = tx_hex.parse().expect("هاش معاملة صالح");

    // ═══ (أ) هويّة الشبكة — بالحارس، لا بالتصريح
    let endpoint = LiveEndpoint::new(&url).expect("نقطة نهاية");
    println!("\n=== المضيف: {} ===\n", endpoint.host());

    let provider = match endpoint.verify(BASE_MAINNET) {
        Ok(p) => {
            println!("  [أ] هويّة الشبكة  ✅  العقدة تخدم 8453 (Base Mainnet) فعلًا");
            p
        }
        Err(ProviderError::ChainMismatch {
            declared, actual, ..
        }) => panic!(
            "العقدة تخدم {actual} لا {declared} — ليست Base Mainnet (اختر معاملة على Base)"
        ),
        Err(e) => panic!("تعذّر قياس الشبكة: {e}"),
    };

    // ═══ (ب) هل يُخدَم struct logger أصلًا؟
    let raw = match provider.fetch(tx) {
        Ok(r) => {
            println!("  [ب] struct logger  ✅  الأثر أُحضِر ({} بايت)", r.payload.len());
            r
        }
        Err(ProviderError::TracingUnsupported { method, .. }) => {
            println!("  [ب] struct logger  ❌  المزوّد لا يخدم {method}");
            println!("\n  ⟶ الخطر الأول متحقّق. يتوقّف التوسّع إلى Base هنا.\n");
            panic!("TracingUnsupported — نتيجةٌ مقيسة لا عطب");
        }
        Err(e) => panic!("تعذّر الإحضار: {e}"),
    };

    // ═══ (ج) الحقول الستّة
    let root: serde_json::Value = serde_json::from_str(&raw.payload).expect("حمولة مقروءة");
    let Some(steps) = root.get("structLogs").and_then(|v| v.as_array()) else {
        println!("  [ج] structLogs     ❌  الحقل غائب عن الحمولة");
        println!(
            "      المفاتيح الموجودة: {:?}",
            root.as_object().map(|o| o.keys().collect::<Vec<_>>())
        );
        panic!("لا structLogs — نتيجةٌ مقيسة");
    };
    println!("  [ج] structLogs     ✅  {} خطوة", steps.len());
    assert!(!steps.is_empty(), "أثرٌ بلا خطوات لا يُقاس عليه");

    println!("\n  الحقول المطلوبة — أول خطوة وآخر خطوة:");
    let mut missing: Vec<&str> = Vec::new();
    for f in REQUIRED {
        let in_first = steps[0].get(f).is_some();
        let in_last = steps[steps.len() - 1].get(f).is_some();
        // `memory`/`storage` قد تغيبان عن خطواتٍ بعينها بحكم المعنى، فيُفحص
        // وجودُهما في **أي** خطوة لا في كلٍّ.
        let anywhere = steps.iter().any(|s| s.get(f).is_some());
        println!(
            "    {f:<9} أولى={:<5} أخيرة={:<5} في أيٍّ={}",
            in_first, in_last, anywhere
        );
        if !anywhere {
            missing.push(f);
        }
    }

    // ═══ (د) أكواد العمليات غير المعروفة
    let mut ops: std::collections::BTreeMap<String, usize> = Default::default();
    for s in steps {
        if let Some(op) = s.get("op").and_then(|v| v.as_str()) {
            *ops.entry(op.to_owned()).or_default() += 1;
        }
    }
    let unknown: Vec<_> = ops
        .iter()
        .filter(|(op, _)| !KNOWN_OPS.contains(&op.as_str()))
        .collect();
    println!("\n  [د] أكواد العمليات: {} مختلفًا", ops.len());
    println!(
        "      منها خارج قائمة `timeline.rs` (متوقَّع — القائمة للنداءات والتخزين فقط): {}",
        unknown.len()
    );
    for (op, n) in ops
        .iter()
        .filter(|(o, _)| o.starts_with("ARB") || o.contains("STYLUS") || o.starts_with("UNKNOWN"))
    {
        println!("      ⚠ {op}: {n}");
    }

    // ═══ (هـ) إطاراتٌ صامتة — تُقاس لا تُفترض
    let mut calls = 0usize;
    let mut silent = 0usize;
    for (i, s) in steps.iter().enumerate() {
        let Some(op) = s.get("op").and_then(|v| v.as_str()) else {
            continue;
        };
        if !matches!(op, "CALL" | "STATICCALL" | "DELEGATECALL" | "CALLCODE") {
            continue;
        }
        calls += 1;
        let d = s.get("depth").and_then(|v| v.as_u64()).unwrap_or(0);
        let deeper = steps
            .get(i + 1)
            .and_then(|n| n.get("depth"))
            .and_then(|v| v.as_u64())
            .is_some_and(|nd| nd > d);
        if !deeper {
            silent += 1;
        }
    }
    println!("\n  [هـ] نداءات: {calls} · **صامتة** (لا خطوة أعمق بعدها): {silent}");
    println!("       والصامت ليس «بلا وصول للتخزين» — هو **مجهول** (`INV-2`).");

    // ═══ الحكم
    println!("\n  ═══ الحصيلة ═══");
    if missing.is_empty() {
        println!("  الحقول الستّة كلها حاضرة ⟶ الخطر الأول منتفٍ (قياس Base سليم).");
    } else {
        println!("  حقولٌ غائبة تمامًا: {missing:?} ⟶ الخطر الأول متحقّق جزئيًّا.");
    }
    println!("  ويتلو هذا القياسَ قرارُ التوسّع في الـengine — لا يسبقه شيء.\n");

    assert!(missing.is_empty(), "حقولٌ مفقودة: {missing:?}");
}
