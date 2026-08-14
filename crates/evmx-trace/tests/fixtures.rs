//! v0.1 — هل يعيد parser الـRust إنتاج الحقائق المجمَّدة من المصادر الخام؟
//!
//! المرجع هو `tests/fixtures/` المجمَّدة. هذه الاختبارات تقرأ منها ولا تكتب فيها،
//! ولا تلمس الشبكة. لا يوجد `MockProvider` هنا لأن `evmx-rpc` لم تُنشأ بعد:
//! القراءة المباشرة من القرص **هي** المحاكاة في هذه المرحلة، وإضافة الواجهة الآن
//! تجريد لكود يُستخدم مرة واحدة.
//!
//! **القاعدة:** أي اختلاف بين Rust والقيم المجمَّدة يوقف العمل للتحقيق.
//! لا يُعدَّل `expected/` ولا `measurements/` لإرضاء الشفرة.

use evmx_core::{Address, FrameKind};
use evmx_trace::parse_call_tracer;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

struct Fixture {
    name: &'static str,
    call_tracer: String,
    receipt: serde_json::Value,
    derived: serde_json::Value,
}

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/tx")
}

fn load(name: &'static str) -> Fixture {
    let dir = fixtures_root().join(name);
    let read = |rel: &str| {
        std::fs::read_to_string(dir.join(rel))
            .unwrap_or_else(|e| panic!("تعذّرت قراءة {name}/{rel}: {e}"))
    };
    Fixture {
        name,
        call_tracer: read("sources/S4.raw"),
        receipt: serde_json::from_str(&read("sources/S2.raw")).unwrap(),
        derived: serde_json::from_str(&read("measurements/derived.json")).unwrap(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("0x{:x}", Sha256::digest(bytes))
}

fn hex_u64(v: &serde_json::Value) -> u64 {
    let s = v.as_str().expect("قيمة hex نصية");
    u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("hex صالح")
}

/// كل التأكيدات المشتركة، مطبَّقة على fixture واحدة.
fn check_common(fx: &Fixture) {
    let tree = parse_call_tracer(&fx.call_tracer)
        .unwrap_or_else(|e| panic!("{}: فشل الـparser: {e}", fx.name));
    let d = &fx.derived["trace"];

    // 1. البايتات الـcanonical — الاختبار الأهم.
    // هاش أنتجته أداة PowerShell مستقلة قبل وجود أي Rust. تطابقهما يعني أن
    // قواعد docs/05 §3 نُفِّذت مرتين بشكل مستقل ووصلتا لنفس البايتات.
    let canonical = evmx_core::JsonValue::parse_strict(&fx.call_tracer)
        .unwrap()
        .to_canonical();
    assert_eq!(
        sha256_hex(canonical.as_bytes()),
        d["canonical_trace_hash"].as_str().unwrap(),
        "{}: البايتات الـcanonical لا تطابق الهاش المجمَّد",
        fx.name
    );

    // 2. بنية الشجرة
    assert_eq!(
        tree.len() as u64,
        d["frames"].as_u64().unwrap(),
        "{}: عدد الإطارات",
        fx.name
    );
    assert_eq!(
        u64::from(tree.max_depth()),
        d["max_call_depth"].as_u64().unwrap(),
        "{}: أقصى عمق",
        fx.name
    );

    // 3. توزيع الأنواع
    let mut actual: BTreeMap<&str, u64> = BTreeMap::new();
    for f in &tree.frames {
        *actual.entry(f.kind.as_str()).or_default() += 1;
    }
    let expected: BTreeMap<&str, u64> = d["frame_types"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_u64().unwrap()))
        .collect();
    assert_eq!(actual, expected, "{}: توزيع أنواع الإطارات", fx.name);

    // 4. سياق التخزين مقابل الكود — قاعدة docs/03 §4
    let split = tree
        .frames
        .iter()
        .filter(|f| f.code_address != Some(f.address))
        .count();
    assert_eq!(
        split as u64,
        d["frames_with_address_ne_code_address"].as_u64().unwrap(),
        "{}: إطارات address ≠ code_address",
        fx.name
    );
    for f in &tree.frames {
        if f.kind.borrows_caller_storage() {
            assert_eq!(
                f.address, f.from,
                "{}: DELEGATECALL يستعير تخزين المتصل",
                fx.name
            );
            assert_eq!(f.code_address, f.to, "{}: الكود من الهدف", fx.name);
        } else if f.to.is_some() {
            assert_eq!(Some(f.address), f.code_address, "{}: نداء عادي", fx.name);
        }
    }

    // 5. تقاطع مصادر: عدد الأحداث في الشجرة = عددها في الإيصال (تأكيد A7)
    let receipt_logs = fx.receipt["logs"].as_array().unwrap().len();
    assert_eq!(
        tree.total_logs(),
        receipt_logs,
        "{}: عدد الأحداث مقابل الإيصال",
        fx.name
    );
    assert_eq!(
        tree.total_logs() as u64,
        d["total_logs"].as_u64().unwrap(),
        "{}: عدد الأحداث مقابل القياس",
        fx.name
    );

    // 6. تقاطع مصادر: غاز الجذر = غاز الإيصال (تأكيد A5)
    assert_eq!(
        tree.frame(tree.root).gas_used,
        hex_u64(&fx.receipt["gasUsed"]),
        "{}: غاز الجذر مقابل الإيصال",
        fx.name
    );

    // 7. لا إطار فاشل، والإيصال يوافق (تأكيد A10/A11)
    assert!(
        !tree.frames.iter().any(evmx_core::Frame::is_failed),
        "{}: لا يُتوقَّع إطار فاشل",
        fx.name
    );
    assert_eq!(
        fx.receipt["status"].as_str().unwrap(),
        "0x1",
        "{}: حالة الإيصال",
        fx.name
    );

    // 8. رتابة الغاز للعقد **غير الجذرية** فقط — التصحيح الموثَّق في docs/02 §3
    assert!(
        tree.nonroot_gas_violations().is_empty(),
        "{}: انتهاك رتابة الغاز في عقدة غير جذرية: {:?}",
        fx.name,
        tree.nonroot_gas_violations()
    );

    // 9. غاز أبناء الجذر — يُقارَن بالقياس لا بافتراض اتجاه
    let root = tree.frame(tree.root);
    let child_sum: u64 = root.children.iter().map(|c| tree.frame(*c).gas_used).sum();
    let excess = i128::from(child_sum) - i128::from(root.gas_used);
    assert_eq!(
        excess,
        fx.derived["gas"]["root_excess"].as_i64().unwrap().into(),
        "{}: فارق غاز الجذر",
        fx.name
    );
}

/// أشكال إعادة الدخول البنيوية — R1..R3 فقط.
/// R4..R6 تحتاج `AccessTimeline` وغير موجودة، فلا تُستنتج ولا تُقارَب هنا.
fn check_reentrancy_shape(fx: &Fixture) {
    let tree = parse_call_tracer(&fx.call_tracer).unwrap();
    let (mut r2, mut callbacks) = (0u64, 0u64);
    for f in &tree.frames {
        for anc in tree.ancestors(f.id) {
            let a = tree.frame(anc);
            if a.address == f.address && a.code_address == f.code_address {
                if a.selector() == f.selector() {
                    r2 += 1;
                } else {
                    callbacks += 1;
                }
            }
        }
    }
    let shape = &fx.derived["reentrancy_shape"];
    assert_eq!(
        r2,
        shape["r2_same_address_code_selector"].as_u64().unwrap(),
        "{}: عدد حالات R2",
        fx.name
    );
    assert_eq!(
        callbacks,
        shape["callback_pairs_different_selector"].as_u64().unwrap(),
        "{}: عدد أزواج الـcallback",
        fx.name
    );
}

// ── 0001: الحد الأدنى ────────────────────────────────────────────────────────

#[test]
fn fixture_0001_simple_transfer() {
    let fx = load("0001-simple-transfer");
    check_common(&fx);
    check_reentrancy_shape(&fx);

    let tree = parse_call_tracer(&fx.call_tracer).unwrap();
    assert_eq!(tree.len(), 1);
    let root = tree.frame(0);
    assert_eq!(root.kind, FrameKind::Call);
    assert!(root.children.is_empty());
    // حالة DATA الفارغة — docs/05 §3.2، تأكيد A4
    assert!(root.input.is_empty());
    assert!(root.output.is_empty());
}

// ── 0002: التداخل و DELEGATECALL ─────────────────────────────────────────────

#[test]
fn fixture_0002_nested_defi() {
    let fx = load("0002-nested-defi");
    check_common(&fx);
    check_reentrancy_shape(&fx);

    let tree = parse_call_tracer(&fx.call_tracer).unwrap();
    let delegates: Vec<_> = tree
        .frames
        .iter()
        .filter(|f| f.kind == FrameKind::DelegateCall)
        .collect();
    assert_eq!(delegates.len(), 6, "ستة إطارات DELEGATECALL");

    // التأكيد المعماري الأهم: الكود والتخزين عنوانان مختلفان فعلًا.
    let proxy: Address = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
        .parse()
        .unwrap();
    for f in &delegates {
        assert_ne!(Some(f.address), f.code_address);
        assert_eq!(
            f.address, proxy,
            "التخزين على الـproxy لا على الـimplementation"
        );
    }

    assert_eq!(
        tree.frames
            .iter()
            .filter(|f| f.kind == FrameKind::StaticCall)
            .count(),
        6,
        "STATICCALL نوع مستقل لا يُدمج مع CALL"
    );
}

// ── 0003: الحجم والعمق وأشكال الـcallback ────────────────────────────────────

#[test]
fn fixture_0003_large_trace() {
    let fx = load("0003-large-trace");
    check_common(&fx);
    check_reentrancy_shape(&fx);

    let tree = parse_call_tracer(&fx.call_tracer).unwrap();
    assert_eq!(tree.len(), 33);
    assert_eq!(tree.max_depth(), 7);
    // الوجه المقابل لـ0002: لا فصل بين العنوانين هنا إطلاقًا
    assert!(
        tree.frames
            .iter()
            .all(|f| f.code_address == Some(f.address))
    );

    // الجذر يتجاوزه أبناؤه — الحالة التي صحّحت المواصفة
    let root = tree.frame(tree.root);
    let child_sum: u64 = root.children.iter().map(|c| tree.frame(*c).gas_used).sum();
    assert!(child_sum > root.gas_used, "التجاوز عند الجذر واقع لا افتراض");
    assert_eq!(child_sum - root.gas_used, 24_977);
    // ومع ذلك لا انتهاك في أي عقدة غير جذرية
    assert!(tree.nonroot_gas_violations().is_empty());
}

// ── حتمية عبر الـfixtures الثلاث ─────────────────────────────────────────────

#[test]
fn parsing_is_deterministic() {
    for name in [
        "0001-simple-transfer",
        "0002-nested-defi",
        "0003-large-trace",
    ] {
        let fx = load(name);
        let a = parse_call_tracer(&fx.call_tracer).unwrap();
        let b = parse_call_tracer(&fx.call_tracer).unwrap();
        assert_eq!(a, b, "{name}: تحليلان لنفس المدخل يجب أن يتطابقا");
    }
}
