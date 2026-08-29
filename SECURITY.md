# Security Policy

EVMX is a security-analysis tool, and it is held to a security bar both in what
it *claims* and in how it is *built and maintained*. This policy describes how to
report a vulnerability and what is in scope.

---

## Reporting a vulnerability

**Please do not open a public issue for a vulnerability.** To report a security
problem responsibly:

- **Privately**, using [GitHub Security Advisories "Report a vulnerability"](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/reporting-a-security-vulnerability)
  on this repository.
- Or, if you cannot use GitHub, email the maintainer directly (the maintainer is
  listed in the [README](README.md#credits)) and do not disclose the details
  publicly.

### What to include

- The affected version / commit.
- A minimal, reproducible description.
- The impact you believe the issue has (and the evidence for that belief).
- Any proof-of-concept, *without* causing harm to third parties.

The project's own rule applies on the reporter side too: state what you **know**,
separate it from what you **infer**, and do not overstate severity.

---

## Our response commitments

We aim to:

1. **Acknowledge** the report within 3 business days.
2. **Assess** and respond with a triage decision in a timely manner.
3. **Coordinate** a fix and disclosure plan before any public announcement.
4. **Give credit** for valid reports, consistent with your disclosure
   preferences.

---

## Scope and boundaries

The following are **in scope** (input-sensitive and security-relevant):

- Code in `crates/` — parsing, decoding, trace reconstruction, state, detectors,
  report rendering, RPC layer.
- Any code path that consumes untrusted input (transaction hashes, traces,
  JSON, recorded evidence).

The following are **out of "engine" scope** and treated as operational concerns:

- A provider failing to expose trace capability — this is a *measured*
  limitation, not a defect, and the engine models it as such.
- The security posture of the RPC endpoints you choose to query. EVMX records an
  endpoint's **host** and never a key; do not share keys with us or paste them
  into issues.

---

## Supported versions

| Version | Status |
|---|---|
| `main` (development) | actively supported |
| Tagged releases | supported for the duration of the current release cycle |

For critical security issues we will make a best-effort backport where it does
not violate the project's design contract (`#![deny]`-level honesty about what is
and is not known).
