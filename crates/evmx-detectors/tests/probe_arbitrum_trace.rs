//! **هل تبني `evmx-trace` خطًّا زمنيًّا من أثر Arbitrum؟** — قياسٌ فقط.
//!
//! يقرأ أثرًا محفوظًا محليًّا (لا شبكة، فيُعاد تشغيله كما هو)، ويُمرّره على
//! نفس المسار الذي تمرّ به أدلة إيثيريوم: `timeline_from_struct_logs` ثم
//! `index_frames` ثم الكاشفان.
//!
//! ```bash
//! EVMX_ARB_PAYLOAD=…/arb_payload.json EVMX_ARB_TX=…/arb_tx.json \
//! cargo test -p evmx-detectors --test probe_arbitrum_trace -- --ignored --nocapture
//! ```
//!
//! ولا مسارَ افتراضيًّا: الملفّان خارج المستودع عمدًا — هذا استطلاع، لا دليل
//! مجمَّد. وتجميدُ fixture قرارٌ لم يُتّخذ بعد.

use evmx_core::Address;
use evmx_detectors::reentrancy::{
    ReentrancyClassic, ReentrancyCrossFunction, index_frames, scan_cross_function, scan_reentry,
};
use evmx_detectors::Detector;
use evmx_trace::timeline::{AccessKind, timeline_from_struct_logs};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[test]
#[ignore = "يحتاج أثرًا محفوظًا — EVMX_ARB_PAYLOAD + EVMX_ARB_TX"]
fn arbitrum_trace_builds_a_timeline() {
    let payload_path = env("EVMX_ARB_PAYLOAD").expect("EVMX_ARB_PAYLOAD");
    let tx_path = env("EVMX_ARB_TX").expect("EVMX_ARB_TX");

    let raw = std::fs::read_to_string(&payload_path).expect("حمولة");
    let tx: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&tx_path).expect("معاملة")).unwrap();
    let root: Address = tx["to"].as_str().expect("to").parse().expect("عنوان");

    println!("\n=== Arbitrum عبر مسار الأدلة نفسه ===\n");
    println!("  الجذر   {root:?}");
    println!("  الحمولة {} بايت", raw.len());

    // ═══ (١) بناء الخط الزمني — وهو الاختبار الحقيقي
    let t = match timeline_from_struct_logs(&raw, root, 5_000_000) {
        Ok(t) => t,
        Err(e) => {
            println!("\n  ❌ فشل البناء: {e:?}");
            panic!("لم يُبنَ الخط الزمني — نتيجةٌ مقيسة");
        }
    };
    println!("\n  [١] بناء الخط الزمني  ✅");
    println!("      خطوات  {}", t.steps);
    println!("      أحداث  {}", t.events.len());

    // ═══ (٢) تركيب الأحداث
    let (mut enters, mut exits, mut loads, mut stores) = (0, 0, 0, 0);
    for e in &t.events {
        match e.kind {
            AccessKind::CallEnter { .. } => enters += 1,
            AccessKind::CallExit { .. } => exits += 1,
            AccessKind::SLoad { .. } => loads += 1,
            AccessKind::SStore { .. } => stores += 1,
        }
    }
    println!("\n  [٢] الأحداث: دخول={enters} خروج={exits} قراءة={loads} كتابة={stores}");

    // ═══ (٣) الأطر والهويّات
    let frames = index_frames(&t);
    let known = frames
        .iter()
        .filter(|f| {
            matches!(
                f.identity.selector,
                evmx_trace::timeline::SelectorEvidence::Known(_)
            )
        })
        .count();
    println!(
        "\n  [٣] أطر={} · مُحدِّدها معروف={} · بلا مُحدِّد={}",
        frames.len(),
        known,
        frames.len() - known
    );

    // ═══ (٤) المسح والحكم — بالكاشفَين
    let same = scan_reentry(&frames);
    let cross = scan_cross_function(&frames);
    println!(
        "\n  [٤] أزواج: نفس الهوية={} (متعذّر={}) · متقاطعة={} (متعذّر={})",
        same.pairs.len(),
        same.undecidable,
        cross.pairs.len(),
        cross.undecidable
    );

    println!("\n  الأحكام:");
    println!("    reentrancy.classic         {:?}", ReentrancyClassic.run(&t));
    println!(
        "    reentrancy.cross_function  {:?}",
        ReentrancyCrossFunction.run(&t)
    );

    println!("\n  ═══ الحصيلة: المسار يعمل على Arbitrum بلا تعديل ═══\n");
    assert!(!t.events.is_empty(), "خطٌّ زمنيّ بلا أحداث");
}
