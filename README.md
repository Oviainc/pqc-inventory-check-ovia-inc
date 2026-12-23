# Post-Quantum Inventory Check, an OVIA original

Build the post-quantum migration register from an inventory of TLS endpoints, certificates and keys, with harvest-now-decrypt-later exposure counted separately.

Sample output, on the bundled mixed estate sample (trimmed):

```text
edge-gateway-1 [endpoint] -> HNDL-EXPOSED
   - key exchange: HNDL-EXPOSED -- classical key exchange only: traffic is harvest-now-decrypt-later exposed
   - certificate signature: CURVE-256 -- 256-bit curve signature: outside the CNSA 2.0 path; CA keys hit the Mar 15, 2027 Google deadline
api-2 [endpoint] -> CLASSICAL-SIG
   - key exchange: MIGRATING -- hybrid or mixed groups incl. ML-KEM
   - certificate signature: CLASSICAL-SIG -- RSA signature (3072): classical, migration-deadline driven
```

Run it: `python3 pqc_inventory_check.py --inventory samples/mixed-estate.json`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the post-quantum inventory checker, built by OVIA from the CVE watch and the December 2026 deadline record: given an operator-supplied inventory of TLS endpoints, certificates, SSH host keys and signing keys, it builds the post-quantum exposure register an estate migrates against. The checker never connects to an endpoint and never reads raw key material; findings are counts, categories and a register, built from algorithm names only.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

December 2026 turned post-quantum migration from a roadmap item into a dated register: the NSA transition release of December 2, 2026 put 256-bit curves outside the CNSA 2.0 approved path, Cloudflare pulled full post-quantum completion forward to 2027, and Google set March 15, 2027 as the end of acceptance for ECDSA P-256 CA keys. The checker was built in December 2026 so an estate can answer, from its own inventory, which endpoints, certificates and keys carry harvest-now-decrypt-later exposure, which sit on a 256-bit curve, and which fields the inventory never recorded. UNKNOWN never counts as a pass.

# Post-Quantum Inventory Check

Copyright (c) 2026 OVIA. All rights reserved.
Developed and owned by OVIA. OVIA retains all licensing rights.

An inventory-side checker: given an operator-supplied inventory of TLS endpoints, certificates, SSH host keys and signing keys, the tool builds the post-quantum exposure register an estate migrates against — key-exchange state per endpoint, signature state per certificate and key, 256-bit curve exposure counted separately, and ML-KEM / ML-DSA readiness flagged where the inventory states it. The tool never connects to an endpoint and never reads raw key material: findings are counts, categories and a register, built from algorithm names only.

## Run

```
python3 pqc_inventory_check.py --inventory estate.json
python3 pqc_inventory_check.py --inventory estate.csv --json
```

Exit codes: 1 when the worst verdict is HNDL-EXPOSED or CURVE-256, 0 otherwise, 2 on usage or read errors.

## Verdicts

- **HNDL-EXPOSED** — classical key exchange only: traffic can be harvested now and decrypted later.
- **CURVE-256** — a 256-bit curve (P-256, Brainpool P256r1) on a certificate, key or SSH host key: outside the CNSA 2.0 approved path, and CA keys on P-256 hit the Google/Chrome deadline of Mar 15, 2027.
- **CLASSICAL-SIG** — RSA, ECDSA P-384/P-521 or EdDSA signatures: sound today, migration-deadline driven.
- **MIGRATING** — hybrid or mixed key exchange including ML-KEM.
- **PQ-READY** — the inventory states post-quantum algorithms.
- **UNKNOWN** — the inventory does not record the field. UNKNOWN never counts as a pass.

## Deadline evidence

NSA post-quantum transition release (Dec 2, 2026): the release names no vulnerable algorithm; 256-bit curves sit outside the CNSA 2.0 approved path while P-384 and P-521 survive as classical stopgaps. Cloudflare pulled full post-quantum completion forward to 2027. Anthropic and OpenAI's joint cryptography statement puts migration in H1 2027. Google ends acceptance of ECDSA P-256 CA keys on Mar 15, 2027 (Google's own Dec 3, 2026 post; a secondary guide printed Mar 17 and the date is corrected here at source). The passport register (unmitigatedrisk.com) counts 942 certificates across the ICAO master lists and Germany's Dec 3 list, with 14 issuer codes holding only a 256-bit root — a passport issued in 2026 must still verify in 2036.

## Limits

Readiness is judged only from what the inventory states; the checker cannot observe a live negotiation. An estate inventory built from guesses produces a register of guesses, and the UNKNOWN verdict exists to keep unrecorded fields visible instead of silent.

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

## Licensing

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
