//! محاكاةُ `F-c` — **قياسٌ لا تعديل**. لا يُمَسّ `src/`.
//!
//! # المسألة
//!
//! `R5` اليوم يقبل أيَّ `SSTORE` على الهدف. و`D-59` يقول إنه يجب أن يشترط
//! **تغييرًا فعليًا** (`old != new`).
//!
//! و`299` كتابةً من `2,579` لا تغيّر شيئًا — **لكن هذا وحده لا يثبت شيئًا
//! عن الأحكام**. المقياس الصحيح: كم حكمًا يتغيّر.
//!
//! # ولماذا المعايرة أولًا
//!
//! المحاكاة تُعيد بناء المسار خارج `src/`. فإن خالفته في تفصيل، صار الفارق
//! المقيس فارقَ **تنفيذين** لا فارقَ **دلالتين**.
//!
//! فتُشغَّل أولًا بالدلالة **القائمة**، ويجب أن تطابق حكم المنفِّذ الحقيقي
//! على كل دليل وكل قاعدة. وعندها فقط يُقلب الشرط.

use evmx_core::{Address, B256};
use evmx_detectors::reentrancy::{
    IndexedFrame, PairingRule, ReentrancyClassic, ReentrancyCrossFunction, index_frames,
    scan_cross_function, scan_reentry,
};
use evmx_detectors::{Detector, Outcome};
use evmx_trace::timeline::{
    AccessKind, AccessTimeline, CallKind, ExitOutcome, timeline_from_struct_logs,
};
use std::io::Read;
use std::path::PathBuf;

const FIXTURES: [&str; 19] = [
    "0002-nested-defi",
    "0003-large-trace",
    "9101-same-pair-callback",
    "9102-same-pair-with-chains",
    "9103-same-pair-surviving-chain",
    "9104-proxy-selector-narrows",
    "9105-v4-candidate",
    "9201-visor-finance",
    "9202-nft-trader",
    "9203-jaypeggers",
    "9204-curve",
    "9205-chainpaint",
    "9206-lendf-me",
    "9207-dfx-finance",
    "9208-revest",
    "9209-rugged-art",
    "9210-peapods",
    "9211-n00dleswap",
    "9212-hypebears",
];

fn timeline(f: &str) -> Option<AccessTimeline> {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/memory-traces")
        .join(f);
    if !base.join("S7.raw.gz").exists() {
        return None;
    }
    let mut raw = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(base.join("S7.raw.gz")).ok()?)
        .read_to_string(&mut raw)
        .ok()?;
    let s1p = if base.join("S1.raw").exists() {
        base.join("S1.raw")
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/tx")
            .join(f)
            .join("sources/S1.raw")
    };
    let s1: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(s1p).ok()?).ok()?;
    timeline_from_struct_logs(&raw, s1["to"].as_str()?.parse::<Address>().ok()?, 5_000_000).ok()
}

// ═══════════════════════ إعادة بناء المسار — بمعامل واحد يتغيّر

#[derive(Debug, Clone, Copy)]
struct Chain {
    addr: Address,
    slot: B256,
    read: usize,
    call: usize,
    write: usize,
}

/// `R5`: هل تُعَدّ هذه الكتابة؟
///
/// * القائم: أيّ `SSTORE` على الهدف.
/// * و`F-c`: ما غيّر الحالة فعلًا.
///
/// و`old = None` تعني **لا سابق معروف داخل الأثر** — فلا يُقال إنها لم
/// تغيّر شيئًا، ولا يُخترع لها سابق. تُعَدّ كتابةً في الحالتين.
fn counts_as_write(old: &Option<B256>, new: &B256, effective_only: bool) -> bool {
    if !effective_only {
        return true;
    }
    match old {
        Some(prev) => prev != new,
        None => true,
    }
}

fn collect(t: &AccessTimeline, effective_only: bool) -> Vec<Chain> {
    let ev = &t.events;
    let mut out = Vec::new();
    for (read, e) in ev.iter().enumerate() {
        let AccessKind::SLoad { addr, slot, .. } = &e.kind else {
            continue;
        };
        let Some(rel) = ev.iter().skip(read + 1).position(|x| {
            matches!(&x.kind, AccessKind::SStore { addr: a, slot: s, old, new }
                     if a == addr && s == slot && counts_as_write(old, new, effective_only))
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

fn covering(chain: &Chain, frames: &[IndexedFrame], pairs: &[(usize, usize)]) -> Vec<(usize, usize)> {
    pairs
        .iter()
        .filter(|(oi, ii)| {
            let (o, i) = (&frames[*oi], &frames[*ii]);
            chain.addr == o.identity.address
                && chain.read >= o.enter_at
                && chain.call <= i.enter_at
        })
        .copied()
        .collect()
}

fn exited_reverted(t: &AccessTimeline, frame: evmx_trace::timeline::TimelineFrameId, at: usize) -> bool {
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

/// النفي الصريح. **و`guard_detected` لا يُمَسّ**: `F-c` عن `R5` وحده.
fn negate(t: &AccessTimeline, c: &Chain) -> Option<&'static str> {
    let AccessKind::CallEnter { kind, .. } = &t.events[c.call].kind else {
        unreachable!()
    };
    if *kind == CallKind::StaticCall {
        let any = t.events[c.read + 1..c.write].iter().any(|e| {
            matches!(&e.kind, AccessKind::CallEnter { from, kind: CallKind::Call, .. }
                     if *from == c.addr)
        });
        if !any {
            return Some("ONLY_STATIC_CALLS_BETWEEN");
        }
    }
    if exited_reverted(t, t.events[c.call].frame, c.call) {
        return Some("EXTERNAL_CALL_REVERTED");
    }
    let set_before = t.events[..c.call].iter().any(|e| {
        matches!(&e.kind, AccessKind::SStore { addr, slot, new, .. }
                 if *addr == c.addr && *slot == c.slot && !new.is_zero())
    });
    let cleared_after = t.events[c.call..].iter().any(|e| {
        matches!(&e.kind, AccessKind::SStore { addr, slot, new, .. }
                 if *addr == c.addr && *slot == c.slot && new.is_zero())
    });
    (set_before && cleared_after).then_some("GUARD_DETECTED")
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum R6 {
    Found,
    Absent(&'static str),
    Undetermined(&'static str),
}

fn r6(t: &AccessTimeline, c: &Chain, inner: &IndexedFrame) -> R6 {
    let AccessKind::SStore { old, .. } = &t.events[c.write].kind else {
        unreachable!()
    };
    let Some(prior) = old else {
        return R6::Undetermined("PRIOR_VALUE_UNKNOWN");
    };
    let Some(end) = inner.exit_at else {
        return R6::Undetermined("INNER_SPAN_OPEN");
    };
    for e in &t.events[inner.enter_at..=end] {
        match &e.kind {
            AccessKind::SStore { addr, slot, .. } if *addr == c.addr && *slot == c.slot => {
                return R6::Absent("WRITTEN_BEFORE_READ");
            }
            AccessKind::SLoad { addr, slot, value } if *addr == c.addr && *slot == c.slot => {
                return if value == prior {
                    R6::Found
                } else {
                    R6::Absent("VALUE_DIFFERS")
                };
            }
            _ => {}
        }
    }
    R6::Absent("NO_READ_OF_TARGET")
}

fn best(t: &AccessTimeline, c: &Chain, frames: &[IndexedFrame], cov: &[(usize, usize)]) -> R6 {
    let mut fallback = None;
    for (_, ii) in cov {
        let out = r6(t, c, &frames[*ii]);
        match out {
            R6::Found => return out,
            R6::Undetermined(_) => fallback = Some(out),
            R6::Absent(_) => {
                if fallback.is_none() {
                    fallback = Some(out)
                }
            }
        }
    }
    fallback.expect("قائمة غير فارغة")
}

type Scoped = (Chain, Option<Vec<(usize, usize)>>);

/// الحكم — بنفس ترتيب `evaluate` في `src/`.
fn verdict(t: &AccessTimeline, rule: PairingRule, effective_only: bool) -> String {
    let frames = index_frames(t);
    let scan = match rule {
        PairingRule::SameIdentity => scan_reentry(&frames),
        PairingRule::CrossFunction => scan_cross_function(&frames),
    };

    let mut scoped: Vec<Scoped> = Vec::new();
    for c in collect(t, effective_only) {
        if scan.pairs.is_empty() {
            scoped.push((c, None));
        } else {
            let cov = covering(&c, &frames, &scan.pairs);
            if !cov.is_empty() {
                scoped.push((c, Some(cov)));
            }
        }
    }
    if scoped.is_empty() {
        return "NoFinding(NO_READ_CALL_WRITE_STRUCTURE)".into();
    }

    let (mut negated, mut undet, mut found, mut unevaluated) = (Vec::new(), Vec::new(), false, 0usize);
    for (c, cov) in &scoped {
        if let Some(r) = negate(t, c) {
            negated.push(r);
            continue;
        }
        let Some(cov) = cov else {
            unevaluated += 1;
            continue;
        };
        match best(t, c, &frames, cov) {
            R6::Found => found = true,
            R6::Absent(d) => negated.push(d),
            R6::Undetermined(d) => undet.push(d),
        }
    }

    if found {
        return "PatternCandidate".into();
    }
    if unevaluated > 0 {
        return if scan.undecidable > 0 {
            format!("Inconclusive(SELECTOR_UNAVAILABLE·{unevaluated})")
        } else {
            format!("Inconclusive(NO_REENTRY_PAIR·{unevaluated})")
        };
    }
    if let Some(d) = undet.first() {
        return format!("Inconclusive({d})");
    }
    format!("NoFinding({})", negated.first().copied().unwrap_or("?"))
}

/// حكمُ المنفِّذ الحقيقي، مختزَلًا إلى النص نفسه — للمقارنة.
fn real(t: &AccessTimeline, rule: PairingRule) -> String {
    let o = match rule {
        PairingRule::SameIdentity => ReentrancyClassic.run(t),
        PairingRule::CrossFunction => ReentrancyCrossFunction.run(t),
    };
    match o {
        Outcome::PatternCandidate(_) => "PatternCandidate".into(),
        Outcome::NoFinding { reason } => {
            let s = format!("{reason:?}");
            let name = s.split_whitespace().next().unwrap_or("?").to_owned();
            let detail = if s.contains("NoReadOfTarget") {
                "NO_READ_OF_TARGET"
            } else if s.contains("WrittenBeforeRead") {
                "WRITTEN_BEFORE_READ"
            } else if s.contains("ValueDiffers") {
                "VALUE_DIFFERS"
            } else {
                ""
            };
            match name.as_str() {
                "NoReadCallWriteStructure" => "NoFinding(NO_READ_CALL_WRITE_STRUCTURE)".into(),
                "ExternalCallReverted" => "NoFinding(EXTERNAL_CALL_REVERTED)".into(),
                "OnlyStaticCallsBetween" => "NoFinding(ONLY_STATIC_CALLS_BETWEEN)".into(),
                "GuardDetected" => "NoFinding(GUARD_DETECTED)".into(),
                "NoStaleReadInInner" => format!("NoFinding({detail})"),
                other => format!("NoFinding({other})"),
            }
        }
        Outcome::Inconclusive { reason } => {
            let s = format!("{reason:?}");
            let n: usize = s
                .split("surviving_chains: ")
                .nth(1)
                .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|d| d.parse().ok())
                .unwrap_or(0);
            if s.starts_with("SelectorUnavailable") {
                format!("Inconclusive(SELECTOR_UNAVAILABLE·{n})")
            } else if s.starts_with("NoReentryPair") {
                format!("Inconclusive(NO_REENTRY_PAIR·{n})")
            } else if s.contains("InnerSpanOpen") {
                "Inconclusive(INNER_SPAN_OPEN)".into()
            } else {
                "Inconclusive(PRIOR_VALUE_UNKNOWN)".into()
            }
        }
    }
}

// ═══════════════════════ (١) المعايرة

/// **المحاكاة تطابق المنفِّذ على الدلالة القائمة** — وإلا فالقياس بلا معنى.
#[test]
fn the_simulation_reproduces_the_real_verdicts_before_any_change() {
    let mut checked = 0usize;
    for f in FIXTURES {
        let Some(t) = timeline(f) else { continue };
        for rule in [PairingRule::SameIdentity, PairingRule::CrossFunction] {
            let sim = verdict(&t, rule, false);
            let got = real(&t, rule);
            assert_eq!(sim, got, "{f} · {rule:?}");
            checked += 1;
        }
    }
    assert!(checked >= 34, "فُحص {checked}");
    println!("معايرة: {checked} حكمًا مطابقًا");
}

// ═══════════════════════ (٢) الفارق

#[test]
fn the_effective_change_diff() {
    println!(
        "\n{:<32}{:<10}{:<40}بـeffective-change",
        "الدليل", "القاعدة", "القائم"
    );
    let sep = "─".repeat(118);
    println!("{sep}");

    let (mut same, mut changed) = (0usize, 0usize);
    let mut transitions: Vec<String> = Vec::new();

    for f in FIXTURES {
        let Some(t) = timeline(f) else { continue };
        for rule in [PairingRule::SameIdentity, PairingRule::CrossFunction] {
            let before = verdict(&t, rule, false);
            let after = verdict(&t, rule, true);
            let tag = if rule == PairingRule::SameIdentity {
                "classic"
            } else {
                "cross"
            };
            if before == after {
                same += 1;
            } else {
                changed += 1;
                println!("{f:<32}{tag:<10}{before:<40}{after}");
                transitions.push(format!("{f}·{tag}: {before} ⟶ {after}"));
            }
        }
    }

    println!("\nثابت: {same} · متغيّر: {changed}");

    // وأثرُ الشرط على السلاسل نفسها — لا الأحكام وحدها.
    let (mut c_before, mut c_after) = (0usize, 0usize);
    for f in FIXTURES {
        let Some(t) = timeline(f) else { continue };
        c_before += collect(&t, false).len();
        c_after += collect(&t, true).len();
    }
    println!("سلاسل قبل التقييد: {c_before} ⟶ {c_after}");
}

// ═══════════════════════ (٣) الدليلان المباشران

#[test]
fn the_two_direct_cases() {
    for f in ["9202-nft-trader", "9205-chainpaint"] {
        let Some(t) = timeline(f) else { continue };
        println!("\n── {f}");
        let all = collect(&t, false);
        let eff = collect(&t, true);
        println!("   سلاسل: {} ⟶ {}", all.len(), eff.len());

        // كم سلسلة كتابتها عاطلة؟
        let noop = all
            .iter()
            .filter(|c| {
                matches!(&t.events[c.write].kind,
                         AccessKind::SStore { old, new, .. } if *old == Some(*new))
            })
            .count();
        println!("   منها كتابتها لا تغيّر شيئًا: {noop}");

        for rule in [PairingRule::SameIdentity, PairingRule::CrossFunction] {
            let tag = if rule == PairingRule::SameIdentity {
                "classic"
            } else {
                "cross"
            };
            println!(
                "   {tag:<8}{}  ⟶  {}",
                verdict(&t, rule, false),
                verdict(&t, rule, true)
            );
        }
    }
}

/// **الإحصاء الخام لـ`D-59`** — كم `SSTORE`، وكم منها بلا أثر؟
#[test]
fn raw_noop_sstore_census() {
    let mut total = 0usize;
    let mut noop = 0usize;
    let mut unknown = 0usize;
    println!("\n=== SSTORE بلا أثر — عبر الأدلة التسعة عشر ===\n");
    println!("{:<34} {:>8} {:>8}", "الدليل", "SSTORE", "بلا أثر");
    println!("{}", "-".repeat(52));
    for f in FIXTURES {
        let Some(t) = timeline(f) else { continue };
        let (mut n, mut z) = (0usize, 0usize);
        for e in &t.events {
            if let AccessKind::SStore { old, new, .. } = &e.kind {
                n += 1;
                match old {
                    Some(p) => {
                        if p == new {
                            z += 1
                        }
                    }
                    None => unknown += 1,
                }
            }
        }
        total += n;
        noop += z;
        println!("{f:<34} {n:>8} {z:>8}");
    }
    println!("{}", "-".repeat(52));
    println!("\n  المجموع: {total} SSTORE · {noop} بلا أثر · {unknown} بلا سابقٍ معروف");
    if total > 0 {
        println!("  النسبة: {:.1}%\n", 100.0 * noop as f64 / total as f64);
    }
}
