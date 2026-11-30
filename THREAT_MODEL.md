# Threat model

utility-pki judges three things against a profile:

- a TLS configuration, with `audit`;
- a negotiated session, with `check`;
- a certificate, with `check_certificate`.

It also writes OpenSSL configuration, with `openssl`. A wrong answer weakens every
system that relies on it, so the threats below are about wrong answers and hostile input.

## Assets and trust boundaries

| Asset | Why it matters |
|---|---|
| The accept/refuse decision | Integrators refuse sessions and certificates on it |
| The profile rules | Every consumer inherits a wrong rule |
| The MP-ID and endpoint URI read from a certificate | AS4 routing and partner identity rest on them |
| The exported OpenSSL configuration | It decides what a server offers |
| The integrator's process | It parses certificates from untrusted peers |

The certificate bytes come from an untrusted peer. Profiles are compiled-in data that
maintainers edit. Fuzzing and CI tooling are outside the published crate.

## Security requirements

Code, tests and CI cite these identifiers.

| ID | Requirement | Verified by |
|---|---|---|
| SR-001 | The DER reader never panics or reads out of bounds, and has bounded depth; it is fuzzed | `tests/certificates.rs::no_panic_on_hostile_input_sr_001`, `fuzz/`, the `panic_free` CI job |
| SR-002 | Only one strict-DER X.509 certificate is accepted: minimal definite lengths, no trailing bytes, DER BOOLEAN, INTEGER, BIT STRING and named-bit lists, UTCTime through 2049, and CN, O and OU as UTF8String, PrintableString or IA5String | `strict_der_sr_002`, `key_usage_must_be_a_der_named_bit_list`, `context_tags_are_not_directory_strings`, `der.rs` unit tests |
| SR-003 | An unknown key, curve, signature algorithm or extension is a finding that carries its OID | `tr_03109_4_a_2_no_other_extensions_sr_003`, `sr_003_unknown_curve_and_explicit_parameters`, `unknown_signature_algorithm_carries_its_oid_sr_003`, `rsassa_pss_must_use_one_hash_throughout` |
| SR-004 | Wildcards are checked in every rfc822Name, dNSName and URI entry, and every URI is counted | `cp_a_7_1_no_wildcards_sr_004`, `rzu_as4_5_2_exactly_one_endpoint_uri_sr_004` |
| SR-005 | `mp_id()` is `None` unless there is exactly one OU, and AS4 reports any other count | `cp_tab_23_mp_id_in_exactly_one_ou_sr_005` |
| SR-006 | The production SM-PKI profiles reject `O = SM-Test-PKI-DE` and any other organisation | `cp_tab_20_production_pki_only_sr_006` |
| SR-007 | The OpenSSL export writes only names from a pinned, verified table; an unknown item, or a profile without versions, is an error; free text appears only as one comment line | `tests/openssl.rs`, `just openssl` |
| SR-008 | Each encoded certificate rule has a fixture that breaks only that rule, and a test named after its table | `tests/certificates.rs`, `tests/data/gen.sh` |
| SR-009 | Finding messages escape every non-printable and non-ASCII character from the certificate | `findings_escape_certificate_strings_sr_009` |
| SR-010 | A report that dropped findings is `truncated()` and never `is_ok()` | `every_rule_failing_at_once_is_reported_or_truncated_sr_010` |
| SR-011 | No runtime dependency with any feature; the fuzz crate is not published; `cargo deny` runs in CI | `just deps`, the `deny` CI job |

## Threats and defences

| Threat | Defence |
|---|---|
| A profile allows what its standard forbids | Every rule cites document, version and table; tests pin each table; unverifiable rules are left out, never guessed |
| "Empty list" read as "anything allowed" | `Allowed::Any` must be written out; an empty `Only` allows nothing |
| A TLS 1.2 code point accepted in TLS 1.3, or the reverse | Rules are per version; `audit` judges each offered item against every enabled version it applies to (`NotAllowedWith`) |
| A check passes because a value was not reported | A restricted value left as `None` is a violation, never a pass |
| A forbidden suite is offered but never negotiated in tests | `audit` checks the configured offer, not only the negotiated session |
| A hostile certificate crashes the parser | SR-001 |
| A crafted certificate is read differently from the TLS library | SR-002 |
| An unknown algorithm or extension passes | SR-003 |
| A wildcard or second endpoint hides in the SubjectAltName | SR-004 |
| An ambiguous subject yields the wrong MP-ID | SR-005 |
| A test-PKI certificate is accepted in production | SR-006 |
| The OpenSSL export silently weakens a configuration | SR-007 |
| Certificate strings forge log lines | SR-009 |
| A report hides findings beyond its capacity | SR-010 |
| A dependency compromises the build | SR-011 |

## Out of scope

- **Doing TLS.** The TLS library negotiates; this crate judges the result.
- **Signatures, chains and revocation.** The PKI stack verifies them; the certificate
  check judges one certificate's content.
- **Rules no handshake or certificate shows**, such as session lifetime timers, separate
  key pairs per purpose and CRL timing. They are profile data or listed in `notes`, and
  they are not enforced.
