# EVMX — Proof Engine

**EVMX makes EVM security claims reproducible, evidence-backed, and independently verifiable.**

A security finding today is usually a PDF, a screenshot, or a paragraph of prose. You cannot re-run it. You cannot check it. You have to trust whoever wrote it.

EVMX replaces that with an artifact:

```text
transaction hash
      ↓
execution tree + state diff          ← derived, every item cites its source
      ↓
claim + evidence                     ← a detector may only say CANDIDATE
      ↓
reproduction on a recorded witness   ← re-executed, not asserted
      ↓
.evmxproof                           ← canonical bytes, content-addressed
      ↓
evmx verify --offline                ← anyone, no network, no trust in us
```

If the verdict says `PROOF_VERIFIED`, you can re-derive that verdict yourself from the file alone.

---

## Status

**Pre-implementation. Zero lines of Rust.**

The architecture, threat model, proof format, and milestone criteria are written and reviewed. One question blocks the freeze — which RPC endpoint can actually serve what EVMX needs — and it is being answered with a tool, not an opinion:

| | |
|---|---|
| Architecture | `ARCHITECTURE REVIEW — ROUND 2` |
| Blocker | `OQ-01` — provider capability, see [docs/provider-eval.md](docs/provider-eval.md) |
| Scope | v0.1 → v0.5 |
| Implementation | starts only after `ARCHITECTURE FROZEN` |

Writing the design before the code is the point, not a delay. A tool whose output is supposed to be *proof* cannot discover its own determinism rules halfway through.

---

## What makes it different

**The verdict is computed, never read.** `evmx verify` recomputes the decision function from the evidence and compares it to the stored verdict. Editing the verdict field in a proof file makes the file invalid, not more convincing.

**Proofs are self-contained.** Each artifact embeds the state witness it was produced from. Verification runs offline: no RPC, no archive node, no dependency on the original provider still existing.

**Canonical bytes.** Same input produces the same bytes and the same hash, on any machine. The serialization rules are a versioned specification with their own test vectors — including the boring questions like whether `0x01` or `0x1` is canonical, and why a storage slot is always 32 bytes even when the node returns four.

**Detectors cannot promote themselves.** A detector's ceiling is `PATTERN_CANDIDATE`. Only the proof engine can go beyond it, and only by re-executing.

**Ambiguity is a result.** Conflicting evidence resolves to `INCONCLUSIVE`, never to a guess. So does a non-deterministic replay, an incomplete environment, or a trace too large to process.

**No AI in the verdict path.** Not as a policy preference — as a structural invariant. An LLM may explain a finished proof to a human; it may never contribute to one.

---

## Verdict vocabulary

| Verdict | Meaning |
|---|---|
| `PATTERN_CANDIDATE` | A detector fired. Reproduction was not attempted. |
| `PROOF_VERIFIED` | The behavior was reproduced deterministically at the recorded block, in the recorded environment, from the recorded witness. |
| `REPRODUCTION_FAILED` | The replay ran and did not match the claim. |
| `REJECTED` | The evidence structurally contradicts the claim. |
| `INCONCLUSIVE` | Not decidable: incomplete evidence, conflict, missing witness, or resource limit. |

There is no `CONFIRMED`. The word implied a broader claim than anything actually proven.

`PROOF_VERIFIED` does **not** mean a contract is exploitable in other states, at other blocks, or profitably. The verifier prints that scope statement on every run, including successful ones. A tool that hides its limits is lying by omission.

---

## What this is not

- Not a scanner that reports 30 vulnerability classes. It ships with one detector, deliberately.
- Not a replacement for an audit.
- Not a claim that a single RPC provider tells the truth. With one source, a consistently dishonest provider is undetectable — a structural limit, stated in every proof, and the reason multi-client differential testing exists on the roadmap.
- Not cryptographically signed. Hashes protect against accidental tampering and lazy forgery, not against someone who owns the file and rebuilds it.

---

## Documentation

| Document | Answers |
|---|---|
| [PROJECT_MAP](docs/PROJECT_MAP.md) | Decisions, risks, open questions, freeze gate |
| [01 — Tech stack](docs/01-tech-stack.md) | Pinned versions, per-crate dependency matrix, banned list |
| [02 — System flow](docs/02-system-flow.md) | Stage by stage, with explicit failure conditions |
| [03 — Architecture](docs/03-architecture.md) | Crate boundaries, traits, data models |
| [04 — Logging](docs/04-logging.md) | Structured tracing, secret-leak prevention |
| [05 — Proof format](docs/05-proof-format.md) | Canonicalization, schema, verdict truth table, verification checks |
| [06 — Milestones](docs/06-milestones.md) | v0.1→v0.5 with measurable success criteria |
| [07 — Threat model](docs/07-threat-model.md) | Trust boundaries, attack scenarios, invariants |
| [08 — Fixtures registry](docs/08-fixtures-registry.md) | Regression corpus as a first-class asset |

Documentation is currently written in Arabic with English technical terms; all identifiers, schemas, and code are English. English translation is scheduled for the first public release.

---

## Provider capability check

The one tool that exists today. It decides whether an RPC endpoint can serve EVMX, and it refuses to guess:

```bash
powershell -ExecutionPolicy Bypass -File .\tools\rpc-provider-check.ps1 -Name "candidate"
```

Five mandatory capabilities, one measurement, four possible states per check (`PASS` / `FAIL` / `INCONCLUSIVE` / `SKIPPED`). A single failed mandatory capability rejects the endpoint regardless of price. The archive test cannot be satisfied by a claim — it requires two values that can only differ if the node genuinely serves historical state.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
`SPDX-License-Identifier: MIT OR Apache-2.0`

Copyright (c) 2026 Eslam Hesham Ramadan Ebady.

---

## Disclaimer

EVMX is an independent project. **It is not affiliated with, sponsored by, or endorsed by the Ethereum Foundation**, nor by any client team, RPC provider, or organization named in this repository. References to Ethereum clients, specifications, and tooling are technical references only.

Provider evaluation results published here describe **a specific endpoint at a specific time under specific parameters**, and nothing more. They are not a rating of any company or product.
