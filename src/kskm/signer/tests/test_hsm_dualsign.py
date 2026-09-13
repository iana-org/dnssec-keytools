"""
End-to-end dual-sign test using a real HSM (Luna or SoftHSM).

Set TEST_KSRSIGNER_CONFIG to a ksrsigner-dualsign.yaml for the target HSM:

  SoftHSM:  TEST_KSRSIGNER_CONFIG=testing/softhsm/ksrsigner-dualsign.yaml
  Luna:     TEST_KSRSIGNER_CONFIG=testing/luna/ksrsigner-dualsign.yaml

The config file defines the HSM module, PIN, key entries (including HSM labels),
ksk_policy, schema, and algorithm_rollover.  The test generates ephemeral RSA-1536
and EC P-256 KSK session objects, dual-signs a synthetic 9-bundle KSR, deletes
the keys, and verifies all signatures in software.
"""

import os
import unittest

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from kskm.common.config import KSKMConfig
from kskm.common.data import AlgorithmDNSSEC, FlagsDNSKEY, Key
from kskm.common.dnssec import public_key_to_dnssec_key
from kskm.common.ecdsa_utils import ECCurve, KSKM_PublicKey_ECDSA
from kskm.common.parse_utils import parse_datetime
from kskm.common.rsa_utils import KSKM_PublicKey_RSA
from kskm.common.signature import validate_signatures
from kskm.keymaster.delete import key_delete
from kskm.keymaster.keygen import generate_ec_key, generate_rsa_key
from kskm.ksr import Request
from kskm.ksr.data import RequestBundle
from kskm.misc.hsm import KSKM_P11, init_pkcs11_modules
from kskm.signer import sign_bundles

__author__ = "ft"

FLAGS_ZSK = FlagsDNSKEY.ZONE.value
FLAGS_KSK = FlagsDNSKEY.SEP.value | FlagsDNSKEY.ZONE.value


def _make_rsa_zsk(ttl: int, key_identifier: str) -> Key:
    """Return a throw-away RSA-2048 DNSKEY record for use as a ZSK."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n_int = priv.public_key().public_numbers().n
    n_bytes = n_int.to_bytes((n_int.bit_length() + 7) // 8, "big")
    pubkey = KSKM_PublicKey_RSA(
        bits=len(n_bytes) * 8,
        exponent=65537,
        n=n_bytes,
        algorithm=AlgorithmDNSSEC.RSASHA256,
    ).encode_public_key()
    return public_key_to_dnssec_key(
        public_key=pubkey,
        key_identifier=key_identifier,
        algorithm=AlgorithmDNSSEC.RSASHA256,
        flags=FLAGS_ZSK,
        ttl=ttl,
    )


def _make_ec_zsk(ttl: int, key_identifier: str) -> Key:
    """Return a throw-away EC P-256 DNSKEY record for use as a ZSK."""
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    ec_point = b"\x04" + nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
    pubkey = KSKM_PublicKey_ECDSA(
        bits=256,
        q=ec_point,
        curve=ECCurve.P256,
        algorithm=AlgorithmDNSSEC.ECDSAP256SHA256,
    ).encode_public_key()
    return public_key_to_dnssec_key(
        public_key=pubkey,
        key_identifier=key_identifier,
        algorithm=AlgorithmDNSSEC.ECDSAP256SHA256,
        flags=FLAGS_ZSK,
        ttl=ttl,
    )


class TestHSMDualSign(unittest.TestCase):
    """Generate ephemeral KSKs in an HSM, dual-sign a KSR, verify signatures in software."""

    _RSA_KSK_KEY = "test_rsa_ksk"
    _EC_KSK_KEY = "test_ec_ksk"
    _RSA_ZSK_ID = "test_rsa_zsk"
    _EC_ZSK_ID = "test_ec_zsk"

    def setUp(self) -> None:
        self.p11modules: KSKM_P11 = KSKM_P11([])

        if not os.environ.get("TEST_KSRSIGNER_CONFIG"):
            self.skipTest("TEST_KSRSIGNER_CONFIG not set")

        with open(os.environ["TEST_KSRSIGNER_CONFIG"], "rb") as f:
            self.config = KSKMConfig.from_yaml(f)

        self.p11modules = init_pkcs11_modules(self.config, rw_session=True)
        print(f"\nHSM config: {os.environ['TEST_KSRSIGNER_CONFIG']}")

        rsa_key_cfg = self.config.ksk_keys[self._RSA_KSK_KEY]
        self._rsa_label = rsa_key_cfg.label
        self._ec_label = self.config.ksk_keys[self._EC_KSK_KEY].label
        rsa_bits = rsa_key_cfg.rsa_size or 2048

        rsa_ksk = generate_rsa_key(
            FLAGS_KSK, rsa_bits, self.p11modules, label=self._rsa_label, token=False
        )
        assert (
            rsa_ksk is not None
        ), f"Failed to generate RSA-{rsa_bits} session key ({self._rsa_label})"
        print(f"Generated RSA-{rsa_bits} session key: label={rsa_ksk.label}")

        ec_ksk = generate_ec_key(
            FLAGS_KSK, ECCurve.P256, self.p11modules, label=self._ec_label, token=False
        )
        assert (
            ec_ksk is not None
        ), f"Failed to generate EC P-256 session key ({self._ec_label})"
        print(f"Generated EC P-256 session key:  label={ec_ksk.label}")

        ttl = self.config.ksk_policy.ttl
        self.zsk_keys = {
            _make_rsa_zsk(ttl, self._RSA_ZSK_ID),
            _make_ec_zsk(ttl, self._EC_ZSK_ID),
        }

    def tearDown(self) -> None:
        for label in (self._rsa_label, self._ec_label):
            key_delete(label, self.p11modules, force=True)
            print(f"Deleted session key: label={label}")
        for module in self.p11modules:
            module.close()

    def test_dual_sign_rsa1536_and_ec_p256(self) -> None:
        """Dual-sign a 9-bundle KSR with RSA-1536 and EC P-256 KSKs, validate all signatures."""
        inception = parse_datetime("2026-01-01T00:00:00+00:00")
        expiration = parse_datetime("2026-01-22T00:00:00+00:00")
        request = Request(
            id="test-dualsign-01",
            serial=1,
            domain=".",
            bundles=[
                RequestBundle(
                    id=f"test_{i}",
                    inception=inception,
                    expiration=expiration,
                    keys=self.zsk_keys,
                    signatures=set(),
                    signers=None,
                )
                for i in range(1, 10)
            ],
            zsk_policy=self.config.ksk_policy.signature_policy,
            timestamp=None,
        )

        response_bundles = list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("test"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )
        print(f"Signed {len(response_bundles)} bundles")

        assert len(response_bundles) == 9
        for bundle in response_bundles:
            validate_signatures(bundle)
            assert (
                len(bundle.signatures) == 2
            ), f"Expected 2 signatures in bundle {bundle.id}, got {len(bundle.signatures)}"
            sig_algs = {sig.algorithm for sig in bundle.signatures}
            assert AlgorithmDNSSEC.RSASHA256 in sig_algs
            assert AlgorithmDNSSEC.ECDSAP256SHA256 in sig_algs
