# Threat model

## What utility-pki is for

It answers one question: does this negotiated TLS session, and this peer key, satisfy
the profile a standard sets? A wrong answer is a security bug in every crate that relies
on it.

## Threats and defences

| Threat | Defence |
|---|---|
| A profile allows what its standard forbids (transcription error) | Every profile names its source clause and where it was transcribed from; `Status::Transcribed` until verified against the primary text (ROADMAP M1); tests pin the behaviour each consumer relies on |
| A caller misreads "empty list" as "nothing allowed" or the reverse | Documented on `Profile`; tested (OCPP profiles do not restrict suites) |
| The check passes because the caller did not report a value | A restricted group or peer key that is not reported is a violation (`GroupUnknown`, `PeerKeyUnknown`), never a pass |
| Two profiles conflict on one device | `common_suites` makes the intersection explicit; an empty intersection is visible |

## Out of scope

- **Performing TLS.** The TLS library negotiates; this crate judges the result.
- **Certificate path validation and revocation.** The profile says whether revocation is
  required; checking a CRL or OCSP response is the TLS stack's job.
- **Properties a session check cannot see** (renegotiation intervals, record size, key
  usage extensions) are listed in `Profile::notes` for people, not enforced.
