#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""Post-quantum inventory checker (OVIA).

Builds the cryptographic exposure register an estate migrates against:
TLS endpoints and certificates, key-exchange groups actually negotiated,
SSH host keys, and 256-bit curve exposure (P-256, Brainpool P256r1) across
certificates and keys, with ML-KEM / ML-DSA readiness flagged where the
supplied inventory makes readiness observable.

The checker reads an operator-supplied inventory file (JSON or CSV). The
tool never connects to an endpoint and never handles raw key material:
findings are counts, categories and a register, built from algorithm and
parameter names only.

Deadline evidence carried in the report header:
- NSA post-quantum transition release (Dec 2, 2026, via HN Dec 3): the
  release names no vulnerable algorithm; 256-bit curves sit outside the
  CNSA 2.0 approved path, while P-384 and P-521 survive as classical
  stopgaps.
- Cloudflare pulled full post-quantum completion forward to 2027
  (HN Dec 4, 2026).
- Anthropic and OpenAI joint cryptography statement: migration in
  H1 2027 (HN Dec 6, 2026).
- Google / Chrome: CA keys using ECDSA P-256 stop being accepted
  Mar 15, 2027 (Google post, Dec 3, 2026; date corrected at source --
  a secondary guide printed Mar 17).
- Passport register (unmitigatedrisk.com, HN Dec 13, 2026): 942
  certificates across the ICAO master lists and Germany's Dec 3 list
  (30 lists); 14 issuer codes hold only a 256-bit root, and a passport
  issued in 2026 must still verify in 2036.

Standing caveats: readiness is judged only from what the inventory
states. An endpoint whose negotiated groups are not recorded returns
UNKNOWN, never a pass. Classical signatures (RSA, ECDSA, Ed25519) are
all forgeable by a future cryptographically relevant quantum computer;
the register separates harvest-now-decrypt-later exposure (key
exchange) from signature exposure (migration deadline driven), because
the two run on different clocks.
"""
import argparse
import csv
import io
import json
import sys

PQ_KEX = {"mlkem768", "ml-kem-768", "mlkem1024", "ml-kem-1024",
          "x25519mlkem768", "x25519-mlkem768", "secp256r1mlkem768",
          "secp384r1mlkem1024", "mlkem"}
CLASSICAL_KEX = {"x25519", "secp256r1", "p-256", "p256", "secp384r1",
                 "secp521r1", "ffdhe2048", "ffdhe3072", "ffdhe4096",
                 "rsa", "ecdh", "dhe", "ecdhe"}
CURVE_256 = {"p-256", "secp256r1", "prime256v1", "nistp256",
             "brainpoolp256r1", "bp256", "256"}
PQ_SIG = {"ml-dsa", "mldsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
          "slh-dsa", "falcon", "sphincs+"}

HEADER = ("Post-quantum inventory check -- deadlines: NSA transition "
          "release Dec 2, 2026 (256-bit curves outside the CNSA 2.0 "
          "path); Cloudflare full post-quantum by 2027; Anthropic + "
          "OpenAI migration H1 2027; Google/Chrome ends P-256 CA keys "
          "Mar 15, 2027; passport register: 942 certificates, 14 "
          "issuer codes with only a 256-bit root.")

CAVEAT = ("Standing caveat: the register is built only from the "
          "inventory supplied. Unrecorded fields return UNKNOWN, never "
          "a pass. No raw key material is read or reported. A PQ-READY "
          "line means the inventory states a post-quantum algorithm; "
          "the checker cannot observe a live negotiation.")


def norm(v):
    return str(v or "").strip().lower().replace("_", "-").replace(" ", "")


def is_pq_kex(group):
    return norm(group) in PQ_KEX


def is_classical_kex(group):
    return norm(group) in CLASSICAL_KEX


def key_exchange_state(groups):
    """Return (state, detail) for a list of negotiated groups."""
    if not groups:
        return "UNKNOWN", "no negotiated groups recorded"
    if any(is_pq_kex(g) for g in groups):
        hybrid = any(is_classical_kex(g) for g in groups) or any(
            ("x25519" in norm(g) or "secp" in norm(g))
            and "mlkem" in norm(g) for g in groups)
        if hybrid:
            return "MIGRATING", "hybrid or mixed groups incl. ML-KEM"
        return "PQ-READY", "post-quantum key exchange only"
    return "HNDL-EXPOSED", ("classical key exchange only: traffic is "
                            "harvest-now-decrypt-later exposed")


def curve_of(text):
    t = norm(text)
    for c in ("brainpoolp256r1", "secp256r1", "prime256v1", "nistp256",
              "p-256"):
        if c in t:
            return "256"
    if "p-384" in t or "secp384r1" in t or "nistp384" in t:
        return "384"
    if "p-521" in t or "secp521r1" in t or "nistp521" in t:
        return "521"
    if "25519" in t:
        return "25519"
    return ""


def signature_state(sig_alg, key_type):
    text = norm((sig_alg or "") + " " + (key_type or ""))
    if any(p in text for p in PQ_SIG):
        return "PQ-READY", "post-quantum signature stated"
    curve = curve_of(text)
    if curve == "256":
        return ("CURVE-256", "256-bit curve signature: outside the "
                "CNSA 2.0 path; CA keys hit the Mar 15, 2027 Google "
                "deadline")
    if "rsa" in text:
        import re
        m = re.search(r"(\d{3,4})", sig_alg or "") or \
            re.search(r"(\d{3,4})", key_type or "")
        bits = m.group(1) if m else ""
        return ("CLASSICAL-SIG", "RSA signature (%s): classical, "
                "migration-deadline driven" % (bits or "size unrecorded"))
    if "ecdsa" in text or curve in ("384", "521"):
        return ("CLASSICAL-SIG", "ECDSA %s signature: classical "
                "stopgap, migration-deadline driven"
                % ("P-" + curve if curve else ""))
    if "ed25519" in text or "ed448" in text:
        return ("CLASSICAL-SIG", "EdDSA signature: classical, "
                "migration-deadline driven")
    if not text:
        return "UNKNOWN", "no signature algorithm recorded"
    return "UNKNOWN", "signature algorithm not recognised: %s" % text


def check_item(item):
    kind = norm(item.get("type") or "endpoint")
    name = item.get("name") or item.get("host") or "(unnamed)"
    findings = []
    worst = "PQ-READY"
    rank = {"PQ-READY": 0, "MIGRATING": 1, "CLASSICAL-SIG": 2,
            "CURVE-256": 3, "HNDL-EXPOSED": 4, "UNKNOWN": 1}

    def bump(state):
        nonlocal worst
        if rank.get(state, 1) > rank.get(worst, 0):
            worst = state

    if kind in ("endpoint", "tls-endpoint", "tls", "service"):
        state, detail = key_exchange_state(item.get("kex_groups") or
                                           item.get("groups") or [])
        findings.append("key exchange: %s -- %s" % (state, detail))
        bump(state)
        s_state, s_detail = signature_state(item.get("cert_sig_alg"),
                                            item.get("cert_key_type"))
        findings.append("certificate signature: %s -- %s"
                        % (s_state, s_detail))
        bump(s_state)
    elif kind in ("certificate", "cert", "ca"):
        s_state, s_detail = signature_state(item.get("sig_alg") or
                                            item.get("cert_sig_alg"),
                                            item.get("key_type") or
                                            item.get("cert_key_type"))
        findings.append("signature: %s -- %s" % (s_state, s_detail))
        bump(s_state)
        curve = curve_of((item.get("sig_alg") or "") + " " +
                         (item.get("key_type") or ""))
        if curve == "256":
            findings.append("256-bit curve present on a certificate: "
                            "counted in the CURVE-256 register")
    elif kind in ("ssh-host", "ssh", "host-key"):
        kt = norm(item.get("key_type") or "")
        if "ecdsa" in kt:
            curve = curve_of(kt)
            state = "CURVE-256" if curve == "256" else "CLASSICAL-SIG"
            findings.append("SSH host key: %s -- ECDSA host key%s"
                            % (state, " on a 256-bit curve"
                               if curve == "256" else ""))
            bump(state)
        elif "ed25519" in kt:
            findings.append("SSH host key: CLASSICAL-SIG -- Ed25519 "
                            "host key: classical, migration driven")
            bump("CLASSICAL-SIG")
        elif "rsa" in kt:
            findings.append("SSH host key: CLASSICAL-SIG -- RSA host "
                            "key: classical, migration driven")
            bump("CLASSICAL-SIG")
        elif any(p in kt for p in PQ_SIG):
            findings.append("SSH host key: PQ-READY -- post-quantum "
                            "host key stated")
        elif not kt:
            findings.append("SSH host key: UNKNOWN -- no key type "
                            "recorded")
            bump("UNKNOWN")
        else:
            findings.append("SSH host key: UNKNOWN -- key type not "
                            "recognised: %s" % kt)
            bump("UNKNOWN")
    elif kind in ("key", "signing-key"):
        s_state, s_detail = signature_state(item.get("sig_alg"),
                                            item.get("key_type"))
        findings.append("key: %s -- %s" % (s_state, s_detail))
        bump(s_state)
    else:
        findings.append("UNKNOWN -- item type not recognised: %s"
                        % kind)
        bump("UNKNOWN")
    return {"name": name, "type": kind, "verdict": worst,
            "findings": findings}


def load_inventory(path):
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    if path.endswith(".csv") or raw.lstrip().startswith("name,"):
        return list(csv.DictReader(io.StringIO(raw)))
    data = json.loads(raw)
    if isinstance(data, dict):
        return data.get("items") or data.get("inventory") or []
    return data


def run(items):
    results = [check_item(it) for it in items]
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    worst = "PQ-READY"
    order = ["HNDL-EXPOSED", "CURVE-256", "CLASSICAL-SIG", "UNKNOWN",
             "MIGRATING", "PQ-READY"]
    for state in order:
        if counts.get(state):
            worst = state
            break
    return {"checker": "pqc-inventory-check", "header": HEADER,
            "items": results, "counts": counts, "verdict": worst,
            "exit": 1 if worst in ("HNDL-EXPOSED", "CURVE-256") else 0,
            "caveat": CAVEAT}


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Post-quantum inventory check from an operator-"
                    "supplied inventory (JSON or CSV).")
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        items = load_inventory(args.inventory)
    except Exception as exc:
        print("Error: cannot read inventory: %s" % exc)
        return 2
    if not isinstance(items, list) or not items:
        print("Error: inventory holds no items.")
        return 2
    report = run(items)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(HEADER)
        print("=" * 60)
        for r in report["items"]:
            print("%s [%s] -> %s" % (r["name"], r["type"], r["verdict"]))
            for f in r["findings"]:
                print("   - %s" % f)
        print("=" * 60)
        print("Summary: %d item(s) checked." % len(report["items"]))
        for state, n in sorted(report["counts"].items()):
            print("  %s: %d" % (state, n))
        print("Overall: %s" % report["verdict"])
        print(CAVEAT)
    return report["exit"]


if __name__ == "__main__":
    sys.exit(main())
