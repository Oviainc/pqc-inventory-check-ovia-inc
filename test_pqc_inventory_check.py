#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Developed and owned by OVIA. OVIA retains all licensing rights.
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "pqc_inventory_check.py")
sys.path.insert(0, HERE)
import pqc_inventory_check as pq


def item(**kw):
    base = {"name": "t", "type": "endpoint", "kex_groups": [],
            "cert_sig_alg": "", "cert_key_type": ""}
    base.update(kw)
    return pq.check_item(base)


class TestKex(unittest.TestCase):
    def test_classical_only_hndl(self):
        self.assertEqual(pq.key_exchange_state(["x25519"])[0],
                         "HNDL-EXPOSED")

    def test_p256_group_hndl(self):
        self.assertEqual(pq.key_exchange_state(["secp256r1"])[0],
                         "HNDL-EXPOSED")

    def test_mlkem_only_ready(self):
        self.assertEqual(pq.key_exchange_state(["mlkem768"])[0],
                         "PQ-READY")

    def test_hybrid_name_migrating(self):
        self.assertEqual(pq.key_exchange_state(["X25519MLKEM768"])[0],
                         "MIGRATING")

    def test_mixed_groups_migrating(self):
        self.assertEqual(pq.key_exchange_state(["x25519", "mlkem768"])[0],
                         "MIGRATING")

    def test_empty_groups_unknown(self):
        self.assertEqual(pq.key_exchange_state([])[0], "UNKNOWN")

    def test_none_groups_unknown(self):
        self.assertEqual(pq.key_exchange_state(None)[0], "UNKNOWN")


class TestSignatures(unittest.TestCase):
    def test_p256_curve256(self):
        self.assertEqual(pq.signature_state("ECDSA P-256", "")[0],
                         "CURVE-256")

    def test_secp256r1_curve256(self):
        self.assertEqual(pq.signature_state("secp256r1", "")[0],
                         "CURVE-256")

    def test_brainpool_curve256(self):
        self.assertEqual(pq.signature_state("brainpoolP256r1", "")[0],
                         "CURVE-256")

    def test_p384_classical_stopgap(self):
        state, detail = pq.signature_state("ECDSA P-384", "")
        self.assertEqual(state, "CLASSICAL-SIG")
        self.assertIn("stopgap", detail)

    def test_rsa_bits_parsed_once(self):
        state, detail = pq.signature_state("RSA 3072", "RSA 3072")
        self.assertEqual(state, "CLASSICAL-SIG")
        self.assertIn("3072", detail)
        self.assertNotIn("30723072", detail)

    def test_mldsa_ready(self):
        self.assertEqual(pq.signature_state("ML-DSA-65", "")[0],
                         "PQ-READY")

    def test_slh_dsa_ready(self):
        self.assertEqual(pq.signature_state("SLH-DSA", "")[0],
                         "PQ-READY")

    def test_ed25519_classical(self):
        self.assertEqual(pq.signature_state("Ed25519", "")[0],
                         "CLASSICAL-SIG")

    def test_empty_unknown(self):
        self.assertEqual(pq.signature_state("", "")[0], "UNKNOWN")

    def test_unrecognised_unknown(self):
        self.assertEqual(pq.signature_state("GOST-3410", "")[0],
                         "UNKNOWN")


class TestItems(unittest.TestCase):
    def test_endpoint_worst_wins(self):
        r = item(kex_groups=["x25519"], cert_sig_alg="ECDSA P-256")
        self.assertEqual(r["verdict"], "HNDL-EXPOSED")

    def test_endpoint_hybrid_migrating_but_classical_sig(self):
        r = item(kex_groups=["X25519MLKEM768"],
                 cert_sig_alg="RSA 2048", cert_key_type="RSA 2048")
        self.assertEqual(r["verdict"], "CLASSICAL-SIG")

    def test_endpoint_fully_pq(self):
        r = item(kex_groups=["mlkem1024"], cert_sig_alg="ML-DSA-87")
        self.assertEqual(r["verdict"], "PQ-READY")

    def test_endpoint_missing_data_unknown(self):
        self.assertEqual(item()["verdict"], "UNKNOWN")

    def test_certificate_p256(self):
        r = pq.check_item({"name": "ca", "type": "certificate",
                           "sig_alg": "ECDSA P-256",
                           "key_type": "EC P-256"})
        self.assertEqual(r["verdict"], "CURVE-256")

    def test_ssh_ecdsa_256(self):
        r = pq.check_item({"name": "h", "type": "ssh-host",
                           "key_type": "ecdsa-sha2-nistp256"})
        self.assertEqual(r["verdict"], "CURVE-256")

    def test_ssh_ecdsa_384(self):
        r = pq.check_item({"name": "h", "type": "ssh-host",
                           "key_type": "ecdsa-sha2-nistp384"})
        self.assertEqual(r["verdict"], "CLASSICAL-SIG")

    def test_ssh_ed25519(self):
        r = pq.check_item({"name": "h", "type": "ssh-host",
                           "key_type": "ssh-ed25519"})
        self.assertEqual(r["verdict"], "CLASSICAL-SIG")

    def test_ssh_missing_unknown(self):
        r = pq.check_item({"name": "h", "type": "ssh-host",
                           "key_type": ""})
        self.assertEqual(r["verdict"], "UNKNOWN")

    def test_unknown_type(self):
        r = pq.check_item({"name": "x", "type": "widget"})
        self.assertEqual(r["verdict"], "UNKNOWN")


class TestRunAndCli(unittest.TestCase):
    def test_run_counts(self):
        rep = pq.run([{"name": "a", "type": "endpoint",
                       "kex_groups": ["x25519"]}])
        self.assertEqual(rep["verdict"], "HNDL-EXPOSED")
        self.assertEqual(rep["exit"], 1)

    def test_run_all_ready_exit0(self):
        rep = pq.run([{"name": "a", "type": "certificate",
                       "sig_alg": "ML-DSA-65"}])
        self.assertEqual(rep["exit"], 0)

    def test_header_carries_corrected_date(self):
        self.assertIn("Mar 15, 2027", pq.HEADER)
        self.assertNotIn("Mar 17", pq.HEADER)

    def test_header_carries_passport_register(self):
        self.assertIn("942", pq.HEADER)
        self.assertIn("14", pq.HEADER)

    def test_no_key_material_fields(self):
        rep = pq.run([{"name": "a", "type": "key",
                       "sig_alg": "RSA 2048", "key_type": "RSA 2048"}])
        blob = json.dumps(rep)
        self.assertNotIn("PRIVATE KEY", blob)

    def test_cli_mixed_sample(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory",
             os.path.join(HERE, "samples", "mixed-estate.json")],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 1)
        self.assertIn("HNDL-EXPOSED", out.stdout)

    def test_cli_ready_sample_exit0(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory",
             os.path.join(HERE, "samples", "pq-ready-estate.json")],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)

    def test_cli_json_parseable(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--json", "--inventory",
             os.path.join(HERE, "samples", "mixed-estate.json")],
            capture_output=True, text=True)
        rep = json.loads(out.stdout)
        self.assertEqual(rep["counts"]["CURVE-256"], 2)

    def test_cli_missing_file_exit2(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory", "/nonexistent.json"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)


class TestGuards(unittest.TestCase):
    def test_no_network_or_subprocess_capability(self):
        with open(SCRIPT) as fh:
            src = fh.read()
        for banned in ("import socket", "import urllib", "import http",
                       "import subprocess", "import requests",
                       "os.system", "ssl"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
