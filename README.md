# EVMX — Proof Engine

**Evidence-backed EVM transaction security analysis, with honest uncertainty.**

EVMX takes a transaction hash and returns a verdict you can check. Not a score,
not a confidence percentage — a named pattern, the five pieces of evidence that
establish it, and their exact positions in the execution trace.

And when the evidence does not support a verdict, it says so, and says why.

```
transaction hash ──► execution trace ──► typed evidence ──► verdict ──► report
```

---

## What it detects, exactly

Two detectors today, both for reentrancy, both defined in terms of trace
structure rather than heuristics:

| Detector | Pairing rule |
|---|---|
| `reentrancy.classic` | the same contract re-entered through **the same function** |
| `reentrancy.cross_function` | the same contract and code, re-entered through **a different function** |

A finding requires six conditions (`R1`..`R6`) and produces five pieces of
evidence (`E1`..`E5`) — **all five or nothing**. A finding missing any one of
them is not constructed at all; that is enforced by the type system, not by a
runtime check.

| | Evidence |
|---|---|
| `E1` | the external call — who called whom, with what value |
| `E2` | the storage read that preceded it — contract, slot, value |
| `E3` | the write that followed — before and after |
| `E4` | the re-entry pair, with the full frame lineage between them |
| `E5` | the **stale read** inside the inner frame |

---

## Three outcomes, never two

Most tools answer *vulnerable* or *not vulnerable*. EVMX has a third answer, and
treats it as a first-class result rather than a failure:

| Verdict | Meaning |
|---|---|
| `PATTERN_CANDIDATE` | the structure is present, with its evidence |
| `NO_FINDING` | the pattern did not hold — **on named grounds** |
| `INCONCLUSIVE` | **the evidence does not support a verdict** — and here is precisely why |

`INCONCLUSIVE` is not hedging. It carries a named cause (`SELECTOR_UNAVAILABLE`,
`STALE_READ_UNDETERMINED`, …) and, where one exists, **what would lift it** —
for example: re-capture the trace with memory enabled, and the selector becomes
readable.

This follows one rule applied everywhere in the engine:

> **"We do not know" is never collapsed into "there is nothing."**

---

## What it does *not* claim

These limits are enforced in the output, not buried in a footnote.

- **`NO_FINDING` is not a clean bill of health.** One pattern was examined.
  Other patterns, and vulnerabilities of entirely different classes, are outside
  what was checked.
- **A finding is a *structure*, not a loss.** EVMX reports that a
  read → call → write chain with a stale read occurred. It does not establish
  that funds moved, or that the contract is exploitable.
- **No aggregate verdict exists.** Detectors are reported independently. Where
  they disagree, that disagreement is information; the report type has no field
  in which a combined score could be stored.
- **Provenance is part of the result.** Every report states the chain, the
  endpoint **host** (never the URL, never a key), and whether the trace came
  from a live query or recorded evidence.

---

## Networks

| Network | Status |
|---|---|
| Ethereum | supported |
| Arbitrum One | supported — after a documented compatibility measurement |

Each network is admitted only after its trace shape, storage semantics, frame
semantics, precompile behaviour and payload limits are measured, not assumed.
The Arbitrum measurement is written up in
[`docs/24`](docs/24-multi-network-arbitrum.md), including what was **not**
measured: Stylus (WASM) contracts remain an unmeasured boundary — neither
claimed as supported nor treated as a defect.

Chain identity is verified, never declared: live endpoints are checked with
`eth_chainId` before a single trace is fetched, and recorded evidence carries
its chain in its manifest so a fixture cannot be opened under the wrong network.

---

## Using it

```bash
# machine-readable
POST /v1/analyze     {"chain":"ethereum","tx_hash":"0x…"}   ⟶ application/json

# the same analysis, rendered for a human
POST /v1/report      {"chain":"ethereum","tx_hash":"0x…"}   ⟶ text/html
POST /v1/report/ar                                          ⟶ text/html (Arabic)
```

Both routes are one analysis in two representations — a test asserts that every
detector name and every reason code present in the JSON also appears in the
rendered page. The renderer may add words; it can never drop a verdict.

The HTML report is **self-contained**: no scripts, no fonts, no external assets.
It opens identically a year later, offline.

---

## Reproducibility

Findings are not reproducible in principle — they are reproducible in fact.

- **19 frozen fixtures**, each a real mainnet transaction with its trace hashed
  and its provenance recorded.
- **351 tests**, no network required. Live-network tests exist and are
  `#[ignore]`d by default: a test whose result depends on network conditions
  tests the network, not the code.
- **Guards are proven by mutation.** Each is broken deliberately, the failing
  tests are recorded, and the file is restored and byte-compared. A guard no
  test can break is not a guard.

---

## Status

The core is closed and tagged. The `detector_known_positive` gate stands at
**2 of 3**: two historical incidents are anchored to independent published
sources at the level of the specific contract, variable and values. No third
case in the current corpus meets that bar, and none was manufactured to reach
the number — see [`docs/23`](docs/23-ff-gate-closure.md).

That gap is a corpus limit, and it is published rather than papered over. It is
also the shortest honest summary of how this project is built.

---

## Licence

Dual-licensed under Apache-2.0 or MIT.
