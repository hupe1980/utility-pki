# Security policy

utility-pki decides whether a TLS configuration, session or certificate is acceptable under
BDEW AS4, BSI TR-03116-3 or BSI TR-02102-2. Each of these is a security bug:

- a profile that accepts what its standard forbids;
- a check that can be bypassed;
- input that makes the DER reader panic or misread a certificate;
- an OpenSSL export that weakens a configuration.

The [threat model](THREAT_MODEL.md) lists the requirements these rest on.

## Reporting

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/hupe1980/utility-pki/security/advisories/new)
rather than a public issue. Include the input bytes (hex) if you can.

## Supported versions

Until 1.0, only the latest release receives fixes.
