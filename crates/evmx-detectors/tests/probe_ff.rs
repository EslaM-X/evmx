//! مسبار `F-f` — **قياسٌ فقط، لا مُنتَج.**
//!
//! السؤال المقيس: البوابة في `docs/06 §209` تشترط
//! «`PATTERN_CANDIDATE` + **مجموعة الأدلة المتوقعة بالضبط**»، وتقول:
//! «أي انحراف = `FAIL`، حتى لو الـverdict صح والأدلة ناقصة».
//!
//! فهل التثبيت القائم — وهو **علاقاتٌ داخل الإشارة** (`e3.old == e2.value`
//! وأخواتها) — يحدّد **مجموعةً واحدة**، أم **فئةً** من المجموعات؟
//!
//! والقياس: عدّ السلاسل التي تُنتج إشارةً متماسكة تمامًا كالتي تُرجعها
//! الأداة. فإن كانت أكثر من واحدة، فالعلاقات لا تميّز بينها، ولا يكشف أيُّ
//! اختبارٍ قائم اختيارًا مختلفًا للسلسلة.

use evmx_core::{Address, B256};
use evmx_detectors::reentrancy::{
    IndexedFrame, PairingRule, index_frames, scan_cross_function, scan_reentry,
};
use evmx_trace::timeline::{
    AccessKind, AccessTimeline, CallKind, ExitOutcome, timeline_from_struct_logs,
};
use std::io::Read;
use std::path::PathBuf;

/// التسع التي تُنتج إشارة، وبأي قاعدة — مقيسة من `docs/21` والاختبارات.
const POSITIVES: [(&str, &[PairingRule]); 9] = [
    ("9201-visor-finance", &[PairingRule::SameIdentity]),
    ("9202-nft-trader", &[PairingRule::CrossFunction]),
    ("9204-curve", &[PairingRule::CrossFunction]),
    (
        "9205-chainpaint",
        &[PairingRule::SameIdentity, PairingRule::CrossFunction],
    ),
    ("9206-lendf-me", &[PairingRule::CrossFunction]),
    ("9207-dfx-finance", &[PairingRule::CrossFunction]),
    ("9208-revest", &[PairingRule::SameIdentity]),
    (
        "9211-n00dleswap",
        &[PairingRule::SameIdentity, PairingRule::CrossFunction],
    ),
    ("9212-hypebears", &[PairingRule::SameIdentity]),
];

fn timeline(f: &str) -> AccessTimeline {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/memory-traces")
        .join(f);
    let mut raw = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(base.join("S7.raw.gz")).unwrap())
        .read_to_string(&mut raw)
        .unwrap();
    let s1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(base.join("S1.raw")).unwrap()).unwrap();
    timeline_from_struct_logs(&raw, s1["to"].as_str().unwrap().parse().unwrap(), 5_000_000).unwrap()
}

#[derive(Debug, Clone, Copy)]
struct Chain {
    addr: Address,
    slot: B256,
    read: usize,
    call: usize,
    write: usize,
}

fn collect(t: &AccessTimeline) -> Vec<Chain> {
    let ev = &t.events;
    let mut out = Vec::new();
    for (read, e) in ev.iter().enumerate() {
        let AccessKind::SLoad { addr, slot, .. } = &e.kind else {
            continue;
        };
        let Some(rel) = ev.iter().skip(read + 1).position(|x| {
            matches!(&x.kind, AccessKind::SStore { addr: a, slot: s, .. } if a == addr && s == slot)
        }) else {
            continue;
        };
        let write = read + 1 + rel;
        let Some(crel) = ev[read + 1..write]
            .iter()
            .position(|x| matches!(&x.kind, AccessKind::CallEnter { from, .. } if from == addr))
        else {
            continue;
        };
        out.push(Chain {
            addr: *addr,
            slot: *slot,
            read,
            call: read + 1 + crel,
            write,
        });
    }
    out
}

fn covering(c: &Chain, frames: &[IndexedFrame], pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    pairs
        .iter()
        .filter(|(oi, ii)| {
            let (o, i) = (&frames[*oi], &frames[*ii]);
            c.addr == o.identity.address && c.read >= o.enter_at && c.call <= i.enter_at
        })
        .copied()
        .collect()
}

fn exited_reverted(
    t: &AccessTimeline,
    frame: evmx_trace::timeline::TimelineFrameId,
    at: usize,
) -> bool {
    t.events
        .iter()
        .skip(at + 1)
        .find(|e| e.frame == frame && matches!(e.kind, AccessKind::CallExit { .. }))
        .is_some_and(|e| {
            matches!(
                e.kind,
                AccessKind::CallExit {
                    outcome: ExitOutcome::Reverted
                }
            )
        })
}

fn negated(t: &AccessTimeline, c: &Chain) -> bool {
    let AccessKind::CallEnter { kind, .. } = &t.events[c.call].kind else {
        unreachable!()
    };
    if *kind == CallKind::StaticCall
        && !t.events[c.read + 1..c.write].iter().any(|e| {
            matches!(&e.kind, AccessKind::CallEnter { from, kind: CallKind::Call, .. }
                     if *from == c.addr)
        })
    {
        return true;
    }
    if exited_reverted(t, t.events[c.call].frame, c.call) {
        return true;
    }
    let set_before = t.events[..c.call].iter().any(|e| {
        matches!(&e.kind, AccessKind::SStore { addr, slot, new, .. }
                 if *addr == c.addr && *slot == c.slot && !new.is_zero())
    });
    let cleared_after = t.events[c.call..].iter().any(|e| {
        matches!(&e.kind, AccessKind::SStore { addr, slot, new, .. }
                 if *addr == c.addr && *slot == c.slot && new.is_zero())
    });
    set_before && cleared_after
}

/// هل تُنتج هذه السلسلة إشارةً **تُرضي كلّ العلاقات المُثبَّتة** في الاختبارات؟
fn yields_coherent_finding(
    t: &AccessTimeline,
    c: &Chain,
    frames: &[IndexedFrame],
    cov: &[(usize, usize)],
) -> bool {
    let AccessKind::SStore { old, new, .. } = &t.events[c.write].kind else {
        unreachable!()
    };
    let AccessKind::SLoad {
        value: read_value, ..
    } = &t.events[c.read].kind
    else {
        unreachable!()
    };
    // `e3.old == Some(e2.value)` و`e3.new != e2.value`
    if *old != Some(*read_value) || new == read_value {
        return false;
    }
    // `R6 = Found` على أيّ زوج مُغطٍّ — أي `e5.stale_value == e2.value`
    cov.iter().any(|(_, ii)| {
        let inner = &frames[*ii];
        let Some(end) = inner.exit_at else {
            return false;
        };
        for e in &t.events[inner.enter_at..=end] {
            match &e.kind {
                AccessKind::SStore { addr, slot, .. } if *addr == c.addr && *slot == c.slot => {
                    return false;
                }
                AccessKind::SLoad { addr, slot, value } if *addr == c.addr && *slot == c.slot => {
                    return value == read_value;
                }
                _ => {}
            }
        }
        false
    })
}

/// **كم مجموعةَ أدلةٍ متماسكة تحتمِلها كل حادثة؟**
#[test]
fn how_many_coherent_evidence_sets_does_each_incident_admit() {
    println!("\n=== بدائلُ مجموعة الأدلة — لكل حادثة إيجابية ===\n");
    println!(
        "{:<10} {:<8} {:>8} {:>10} {:>9} {:>8}",
        "الدليل", "قاعدة", "سلاسل", "متماسكة", "عناوين", "خانات"
    );
    println!("{}", "-".repeat(60));

    let mut unique = 0usize;
    let mut ambiguous = 0usize;

    for (name, rules) in POSITIVES {
        let t = timeline(name);
        let frames = index_frames(&t);
        let chains = collect(&t);

        for rule in rules {
            let scan = match rule {
                PairingRule::SameIdentity => scan_reentry(&frames),
                PairingRule::CrossFunction => scan_cross_function(&frames),
            };
            let pairs: Vec<(usize, usize)> = scan.pairs.clone();

            let mut coherent = Vec::new();
            for c in &chains {
                if negated(&t, c) {
                    continue;
                }
                let cov = covering(c, &frames, &pairs);
                if cov.is_empty() {
                    continue;
                }
                if yields_coherent_finding(&t, c, &frames, &cov) {
                    coherent.push(*c);
                }
            }

            let addrs: std::collections::BTreeSet<_> = coherent.iter().map(|c| c.addr).collect();
            let slots: std::collections::BTreeSet<_> =
                coherent.iter().map(|c| (c.addr, c.slot)).collect();

            if coherent.len() <= 1 {
                unique += 1;
            } else {
                ambiguous += 1;
            }

            println!(
                "{:<10} {:<8} {:>8} {:>10} {:>9} {:>8}",
                name.split('-').next().unwrap(),
                if matches!(rule, PairingRule::SameIdentity) {
                    "classic"
                } else {
                    "cross"
                },
                chains.len(),
                coherent.len(),
                addrs.len(),
                slots.len()
            );
        }
    }

    println!("{}", "-".repeat(60));
    println!("\nمجموعةٌ واحدة ممكنة: {unique}  ·  أكثر من واحدة: {ambiguous}");
    println!(
        "\nحيث «متماسكة > 1» فالعلاقات المُثبَّتة تصف فئة، لا مجموعةً بعينها:\n\
         فاختيارُ سلسلةٍ أخرى من الفئة يمرّ بكل الـassertions القائمة.\n"
    );
}

// ═══════════════════════ ما الذي اختارته الأداة فعلًا؟

/// **الدليل المختار لكل مرشّح — لتُقارن به المراجع الخارجية.**
///
/// و`9201` هنا **معايرة**: حقيقته الخارجية معروفة سلفًا (خزنة
/// `0x10c509aa…` والخانة `2`)، فإن أخرجها المسبار صحّ الباقي.
#[test]
fn dump_the_chosen_evidence_of_each_candidate() {
    use evmx_detectors::{Detector, Outcome};
    use evmx_detectors::reentrancy::{ReentrancyClassic, ReentrancyCrossFunction};

    let cands: [(&str, bool); 5] = [
        ("9201-visor-finance", false),
        ("9205-chainpaint", true),
        ("9207-dfx-finance", true),
        ("9208-revest", false),
        ("9212-hypebears", false),
    ];

    println!("\n=== الدليل المختار — لكل مرشّح ===\n");
    for (name, cross) in cands {
        let t = timeline(name);
        let out = if cross {
            ReentrancyCrossFunction.run(&t)
        } else {
            ReentrancyClassic.run(&t)
        };
        let Outcome::PatternCandidate(f) = out else {
            println!("{name}: لا إشارة!");
            continue;
        };
        println!("--- {name}  [{}]", f.detector);
        println!("  E2  addr  {:?}", f.e2.addr);
        println!("      slot  {:?}", f.e2.slot);
        println!("      value {:?}", f.e2.value);
        println!("  E1  from  {:?}", f.e1.from);
        println!("      to    {:?}", f.e1.to);
        println!("      value {:?}", f.e1.value);
        println!("  E3  old   {:?}", f.e3.old);
        println!("      new   {:?}", f.e3.new);
        println!("  E4  lineage {} إطارًا", f.e4.lineage.len());
        println!("  E5  stale {:?}", f.e5.stale_value);
        println!();
    }
}

/// **البدائل المتماسكة بقيمها** — لتُقارن كلٌّ منها بالمرجع الخارجي.
#[test]
fn dump_the_alternatives_of_each_candidate() {
    let cands: [(&str, PairingRule); 4] = [
        ("9205-chainpaint", PairingRule::CrossFunction),
        ("9207-dfx-finance", PairingRule::CrossFunction),
        ("9208-revest", PairingRule::SameIdentity),
        ("9212-hypebears", PairingRule::SameIdentity),
    ];
    println!("\n=== البدائل المتماسكة بقيمها ===\n");
    for (name, rule) in cands {
        let t = timeline(name);
        let frames = index_frames(&t);
        let scan = match rule {
            PairingRule::SameIdentity => scan_reentry(&frames),
            PairingRule::CrossFunction => scan_cross_function(&frames),
        };
        let pairs: Vec<(usize, usize)> = scan.pairs.clone();
        println!("--- {name}");
        let mut n = 0;
        for c in &collect(&t) {
            if negated(&t, c) {
                continue;
            }
            let cov = covering(c, &frames, &pairs);
            if cov.is_empty() || !yields_coherent_finding(&t, c, &frames, &cov) {
                continue;
            }
            let AccessKind::SLoad { value, .. } = &t.events[c.read].kind else {
                continue;
            };
            let AccessKind::SStore { new, .. } = &t.events[c.write].kind else {
                continue;
            };
            n += 1;
            let dec = |b: &B256| {
                let s = format!("{b:?}").trim_start_matches("0x").to_string();
                u128::from_str_radix(&s[s.len().saturating_sub(20)..], 16)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|_| "—".into())
            };
            if n <= 12 {
                println!(
                    "  #{n:<3} slot {:?}  {} -> {}",
                    c.slot,
                    dec(value),
                    dec(new)
                );
            }
        }
        println!("  المجموع: {n}\n");
    }
}

/// **أي الخانات قابلة للربط الحسابي؟**
///
/// خانة متغيّر عادي = فهرس تصريحه (رقم صغير) — لا تُشتق بـkeccak.
/// خانة mapping/array = `keccak256(...)` — تُشتق، فتُربط بمفتاحها علنًا.
#[test]
fn which_slots_are_computationally_bindable() {
    use evmx_detectors::{Detector, Outcome};
    use evmx_detectors::reentrancy::{ReentrancyClassic, ReentrancyCrossFunction};

    println!("\n=== قابلية الربط الحسابي للخانة ===\n");
    println!("{:<10} {:<8} {:<12}الخانة", "الدليل", "قاعدة", "التصنيف");
    let sep = "-".repeat(84);
    println!("{sep}");
    let (mut plain, mut derived) = (0usize, 0usize);

    for (name, rules) in POSITIVES {
        let t = timeline(name);
        for rule in rules {
            let out = match rule {
                PairingRule::SameIdentity => ReentrancyClassic.run(&t),
                PairingRule::CrossFunction => ReentrancyCrossFunction.run(&t),
            };
            let Outcome::PatternCandidate(f) = out else {
                continue;
            };
            // رقمٌ صغير ⇒ فهرس تصريح؛ وإلا فمشتقّ من keccak.
            let bytes: [u8; 32] = f.e2.slot.into();
            let small = bytes[..28].iter().all(|b| *b == 0);
            if small {
                plain += 1;
            } else {
                derived += 1;
            }
            println!(
                "{:<10} {:<8} {:<12} {:?}",
                name.split('-').next().unwrap(),
                if matches!(rule, PairingRule::SameIdentity) { "classic" } else { "cross" },
                if small { "عادية" } else { "مشتقّة" },
                f.e2.slot
            );
        }
    }
    let sep = "-".repeat(84);
    println!("{sep}");
    println!("\nعادية (غير قابلة للربط الحسابي): {plain}  ·  مشتقّة (قابلة): {derived}\n");
}

/// **بند `1037`** — كل عمليات الخانة 8 على `FNFTHandler` في معاملتنا.
#[test]
fn revest_slot_eight_full_history() {
    let t = timeline("9208-revest");
    let target: Address = "0xe952bda8c06481506e4731c4f54ced2d4ab81659".parse().unwrap();
    let slot8: B256 =
        "0x0000000000000000000000000000000000000000000000000000000000000008".parse().unwrap();
    let dec = |b: &B256| {
        let s = format!("{b:?}");
        u128::from_str_radix(&s[s.len() - 20..], 16).map(|v| v.to_string()).unwrap_or("—".into())
    };
    println!("\n=== 9208: كل عمليات (FNFTHandler, slot 8) ===\n");
    let mut n = 0;
    for (i, e) in t.events.iter().enumerate() {
        match &e.kind {
            AccessKind::SLoad { addr, slot, value } if *addr == target && *slot == slot8 => {
                n += 1;
                println!("  [{i:>6}] SLOAD   = {}", dec(value));
            }
            AccessKind::SStore { addr, slot, old, new } if *addr == target && *slot == slot8 => {
                n += 1;
                println!(
                    "  [{i:>6}] SSTORE  {} -> {}",
                    old.as_ref().map(dec).unwrap_or("?".into()),
                    dec(new)
                );
            }
            _ => {}
        }
    }
    println!("\n  المجموع: {n} عملية على الخانة 8\n");

    // وأي خانة أخرى على نفس العقد تحمل قيمًا حول 1036/1037؟
    println!("=== أي خانة على FNFTHandler قيمتها 1030..1045 ===\n");
    for (i, e) in t.events.iter().enumerate() {
        let (slot, v, tag) = match &e.kind {
            AccessKind::SLoad { addr, slot, value } if *addr == target => (slot, value, "SLOAD "),
            AccessKind::SStore { addr, slot, new, .. } if *addr == target => (slot, new, "SSTORE"),
            _ => continue,
        };
        if let Ok(x) = dec(v).parse::<u128>()
            && (1030..=1045).contains(&x)
        {
            println!("  [{i:>6}] {tag} slot {slot:?} = {x}");
        }
    }
    println!();
}

/// **`9201`** — كل نشاط التخزين، لمقارنته بالتحليل المنشور.
#[test]
fn visor_full_storage_activity() {
    let t = timeline("9201-visor-finance");
    let dec = |b: &B256| {
        let s = format!("{b:?}");
        u128::from_str_radix(&s[s.len() - 30..], 16).map(|v| v.to_string()).unwrap_or("—".into())
    };
    println!("\n=== 9201: كل عمليات التخزين ===\n");
    for (i, e) in t.events.iter().enumerate() {
        match &e.kind {
            AccessKind::SLoad { addr, slot, value } => {
                println!("  [{i:>5}] SLOAD  {addr:?} slot {slot:?} = {}", dec(value))
            }
            AccessKind::SStore { addr, slot, old, new } => println!(
                "  [{i:>5}] STORE  {addr:?} slot {slot:?}  {} -> {}",
                old.as_ref().map(dec).unwrap_or("?".into()),
                dec(new)
            ),
            _ => {}
        }
    }
    println!("\n=== الأطر ===\n");
    for f in index_frames(&t).iter() {
        println!(
            "  {:?} addr {:?} sel {:?}",
            f.id, f.identity.address, f.identity.selector
        );
    }
    println!();
}

/// **`9201`** — لماذا لم تُلتقط سلسلة `RewardsHypervisor`؟
#[test]
fn visor_why_the_real_chain_is_absent() {
    let t = timeline("9201-visor-finance");
    let rh: Address = "0x3a84ad5d16adbe566baa6b3dafe39db3d5e261e5".parse().unwrap();

    println!("\n=== نداءات الأطر (CallEnter) ===\n");
    for (i, e) in t.events.iter().enumerate() {
        if let AccessKind::CallEnter { from, to, selector, kind, .. } = &e.kind {
            println!("  [{i:>4}] {kind:?}  {from:?} -> {to:?}  sel {selector:?}");
        }
    }

    println!("\n=== هل يوجد CallEnter صادر من RewardsHypervisor؟ ===\n");
    let calls: Vec<usize> = t
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(&e.kind, AccessKind::CallEnter { from, .. } if *from == rh))
        .map(|(i, _)| i)
        .collect();
    println!("  المواضع: {calls:?}");

    println!("\n=== كل السلاسل الملتقطة (قبل أي تقييد) ===\n");
    for (n, c) in collect(&t).iter().enumerate() {
        println!(
            "  #{n}  addr {:?}  slot {:?}  read[{}] call[{}] write[{}]",
            c.addr, c.slot, c.read, c.call, c.write
        );
    }

    println!("\n=== أزواج إعادة الدخول المرصودة ===\n");
    let frames = index_frames(&t);
    for (o, i) in scan_reentry(&frames).pairs.iter() {
        println!(
            "  outer {:?} ({:?})  <-  inner {:?}",
            frames[*o].identity.address, frames[*o].identity.selector, frames[*i].identity.address
        );
    }
    println!();
}

/// **الأربعة المتبقّية** — ما اختاره الـdetector، وكل بدائلها.
#[test]
fn dump_remaining_four_with_alternatives() {
    use evmx_detectors::{Detector, Outcome};
    use evmx_detectors::reentrancy::ReentrancyCrossFunction;
    use std::collections::BTreeSet;

    let cands: [(&str, PairingRule); 4] = [
        ("9202-nft-trader", PairingRule::CrossFunction),
        ("9204-curve", PairingRule::CrossFunction),
        ("9206-lendf-me", PairingRule::CrossFunction),
        ("9211-n00dleswap", PairingRule::CrossFunction),
    ];
    let dec = |b: &B256| {
        let s = format!("{b:?}");
        u128::from_str_radix(&s[s.len() - 30..], 16).map(|v| v.to_string()).unwrap_or("كبيرة".into())
    };

    for (name, rule) in cands {
        let t = timeline(name);
        let frames = index_frames(&t);
        let pairs: Vec<(usize, usize)> = scan_cross_function(&frames).pairs.clone();

        println!("\n=== {name} ===");
        if let Outcome::PatternCandidate(f) = ReentrancyCrossFunction.run(&t) {
            println!("  المختار:  {:?}", f.e2.addr);
            println!("            slot {:?}", f.e2.slot);
            println!("            {} -> {}", dec(&f.e2.value), dec(&f.e3.new));
            println!("            نداء إلى {:?}", f.e1.to);
        }
        let mut seen = BTreeSet::new();
        for c in &collect(&t) {
            if negated(&t, c) {
                continue;
            }
            let cov = covering(c, &frames, &pairs);
            if cov.is_empty() || !yields_coherent_finding(&t, c, &frames, &cov) {
                continue;
            }
            let AccessKind::SLoad { value, .. } = &t.events[c.read].kind else { continue };
            let AccessKind::SStore { new, .. } = &t.events[c.write].kind else { continue };
            seen.insert((format!("{:?}", c.addr), format!("{:?}", c.slot), dec(value), dec(new)));
        }
        println!("  البدائل المتمايزة ({}):", seen.len());
        for (a, s, o, n) in seen.iter().take(8) {
            println!("    {a}  slot {s}");
            println!("      {o} -> {n}");
        }
        let _ = rule;
    }
    println!();
}

/// **`9206`** — الهكس الكامل لأدلة الإشارة، بلا اقتطاع.
#[test]
fn lendf_me_exact_evidence_hex() {
    use evmx_detectors::{Detector, Outcome};
    use evmx_detectors::reentrancy::ReentrancyCrossFunction;

    let t = timeline("9206-lendf-me");
    let Outcome::PatternCandidate(f) = ReentrancyCrossFunction.run(&t) else {
        panic!("متوقَّع إشارة")
    };
    println!("\n=== 9206 — الأدلة بالهكس الكامل ===\n");
    println!("  E2.addr   {:?}", f.e2.addr);
    println!("  E2.slot   {:?}", f.e2.slot);
    println!("  E2.value  {:?}", f.e2.value);
    println!("  E3.addr   {:?}", f.e3.addr);
    println!("  E3.slot   {:?}", f.e3.slot);
    println!("  E3.old    {:?}", f.e3.old);
    println!("  E3.new    {:?}", f.e3.new);
    println!("  E5.stale  {:?}", f.e5.stale_value);
    println!();
    println!("  هل الكتابة غيّرت الحالة؟  {}", if Some(f.e3.new) == f.e3.old { "لا — كتابة بلا أثر" } else { "نعم" });
    println!("  E3.new == E2.value ؟      {}", f.e3.new == f.e2.value);
    println!();

    // وكم إشارة من التسع تحمل كتابةً بلا أثر؟
    use evmx_detectors::reentrancy::ReentrancyClassic;
    println!("=== كتابةٌ بلا أثر عبر التسع كلها ===\n");
    let mut noop = 0;
    for (name, rules) in POSITIVES {
        let t = timeline(name);
        for rule in rules {
            let out = match rule {
                PairingRule::SameIdentity => ReentrancyClassic.run(&t),
                PairingRule::CrossFunction => ReentrancyCrossFunction.run(&t),
            };
            if let Outcome::PatternCandidate(f) = out {
                let flat = Some(f.e3.new) == f.e3.old;
                if flat {
                    noop += 1;
                }
                println!(
                    "  {:<10} {:<8} {}",
                    name.split('-').next().unwrap(),
                    if matches!(rule, PairingRule::SameIdentity) { "classic" } else { "cross" },
                    if flat { "!! بلا أثر" } else { "غيّرت" }
                );
            }
        }
    }
    println!("\n  المجموع بلا أثر: {noop}\n");
}
