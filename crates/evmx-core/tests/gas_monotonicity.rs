//! F-5 — `nonroot_gas_violations` مُختبَرة في حالة **إطلاقها**.
//!
//! ## لماذا وُجد هذا الملف
//!
//! مراجعة v0.2 (`docs/09`) وجدت أن هذه الدالة تُؤكَّد **فارغة** على الـfixtures
//! المجمَّدة ولا يُبنى لها انتهاك قط. حارس لا يُختبَر إلا في صمته قد يكون معطلًا
//! ولن يظهر ذلك.
//!
//! وهي بالذات الدالة التي وُلدت من تصحيح invariant خاطئ في `docs/02 §3`:
//! الصيغة الأولى اشترطت الرتابة **لكل عقدة** بما فيها الجذر، وأثبتت fixture
//! `0003` خطأها (أبناء الجذر يتجاوزونه بـ24,977). لو انقلب شرط الدالة اليوم
//! لظلّت كل اختبارات الـfixtures خضراء، لأن أيًّا منها لا يحتوي انتهاكًا.
//!
//! الأشجار هنا مُصنَّعة عمدًا: الغرض اختبار المنطق لا وصف mainnet.

use evmx_core::{
    Address, Bytes, ExecutionTree, Frame, FrameId, FrameKind, FrameStatus, TraceLog, U256,
};

fn addr(byte: u8) -> Address {
    Address::from([byte; 20])
}

/// إطار بأقل ما يلزم — لا شيء هنا يُقرأ إلا `gas_used` والبنية.
fn frame(id: FrameId, parent: Option<FrameId>, depth: u16, gas_used: u64) -> Frame {
    Frame {
        id,
        parent,
        depth,
        kind: FrameKind::Call,
        from: addr(0xaa),
        to: Some(addr(0xbb)),
        address: addr(0xbb),
        code_address: Some(addr(0xbb)),
        value: U256::ZERO,
        input: Bytes::new(),
        output: Bytes::new(),
        gas: gas_used,
        gas_used,
        status: FrameStatus::Success,
        children: Vec::new(),
        logs: Vec::<TraceLog>::new(),
    }
}

fn tree(frames: Vec<Frame>) -> ExecutionTree {
    ExecutionTree { frames, root: 0 }
}

/// شجرة سليمة: كل أب يستوعب أبناءه.
#[test]
fn healthy_tree_reports_nothing() {
    let mut root = frame(0, None, 0, 1000);
    let mut mid = frame(1, Some(0), 1, 600);
    let leaf_a = frame(2, Some(1), 2, 200);
    let leaf_b = frame(3, Some(1), 2, 300);
    mid.children = vec![2, 3];
    root.children = vec![1];
    let t = tree(vec![root, mid, leaf_a, leaf_b]);
    assert!(t.nonroot_gas_violations().is_empty());
}

/// **الاختبار الذي كان ناقصًا**: انتهاك حقيقي في عقدة غير جذرية يُكتشَف.
#[test]
fn violation_in_a_non_root_node_is_detected() {
    let mut root = frame(0, None, 0, 1000);
    // الأب يستهلك 500، وأبناؤه يستهلكون 300 + 400 = 700 — مستحيل
    let mut mid = frame(1, Some(0), 1, 500);
    let leaf_a = frame(2, Some(1), 2, 300);
    let leaf_b = frame(3, Some(1), 2, 400);
    mid.children = vec![2, 3];
    root.children = vec![1];
    let t = tree(vec![root, mid, leaf_a, leaf_b]);

    let violations = t.nonroot_gas_violations();
    assert_eq!(violations, vec![1], "العقدة رقم 1 تنتهك الرتابة");
}

/// عقدتان تنتهكان ⇒ الاثنتان تُبلَّغان، بترتيب الإطارات.
#[test]
fn every_violating_node_is_reported() {
    let mut root = frame(0, None, 0, 10_000);
    let mut a = frame(1, Some(0), 1, 100);
    let a_child = frame(2, Some(1), 2, 500);
    let mut b = frame(3, Some(0), 1, 100);
    let b_child = frame(4, Some(3), 2, 700);
    a.children = vec![2];
    b.children = vec![4];
    root.children = vec![1, 3];
    let t = tree(vec![root, a, a_child, b, b_child]);
    assert_eq!(t.nonroot_gas_violations(), vec![1, 3]);
}

/// **استثناء الجذر مقصود ومُختبَر**: تجاوز عند الجذر لا يُبلَّغ.
///
/// هذه هي الحالة التي أثبتتها fixture `0003` من mainnet: الجذر يبلّغ محاسبة
/// المعاملة كاملة، فمجموع أبنائه قد يتجاوزه. تُنمذَج هنا بالأرقام نفسها.
#[test]
fn root_excess_is_excluded_by_design() {
    let mut root = frame(0, None, 0, 400_850);
    let child_a = frame(1, Some(0), 1, 73_700);
    let child_b = frame(2, Some(0), 1, 352_127);
    root.children = vec![1, 2];
    let t = tree(vec![root, child_a, child_b]);

    let child_sum: u64 = t
        .frame(0)
        .children
        .iter()
        .map(|c| t.frame(*c).gas_used)
        .sum();
    assert_eq!(child_sum, 425_827);
    assert_eq!(child_sum - t.frame(0).gas_used, 24_977, "أرقام 0003 نفسها");
    assert!(
        t.nonroot_gas_violations().is_empty(),
        "الجذر مستثنى — لولا ذلك لفشلت fixture صحيحة من mainnet"
    );
}

/// المساواة ليست انتهاكًا: الشرط `>` لا `>=`.
#[test]
fn exact_equality_is_not_a_violation() {
    let mut root = frame(0, None, 0, 1000);
    let mut mid = frame(1, Some(0), 1, 500);
    let leaf = frame(2, Some(1), 2, 500);
    mid.children = vec![2];
    root.children = vec![1];
    let t = tree(vec![root, mid, leaf]);
    assert!(t.nonroot_gas_violations().is_empty());
}

/// ورقة بلا أبناء لا تُفحَص أصلًا — لا قسمة على فراغ ولا إيجابية كاذبة.
#[test]
fn childless_nodes_are_not_flagged() {
    let mut root = frame(0, None, 0, 10);
    let leaf = frame(1, Some(0), 1, 999_999);
    root.children = vec![1];
    let t = tree(vec![root, leaf]);
    // الجذر يتجاوزه ابنه لكنه مستثنى، والورقة بلا أبناء
    assert!(t.nonroot_gas_violations().is_empty());
}
