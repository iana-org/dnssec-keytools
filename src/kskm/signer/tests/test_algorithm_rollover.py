"""
Tests for the KSK algorithm rollover signing scenarios (RSA to EC).

These tests only work if SOFTHSM2_MODULE and SOFTHSM2_CONF are set.
Set SOFTHSM2_MODULE to the SoftHSM PKCS#11 library and SOFTHSM2_CONF to the
configuration file with test keys loaded via 'make softhsm' in testing/softhsm/.

Keys used:
  RSA5  -- stand-in for KSK-2024 (current RSA KSK, 1536-bit RSA)
  EC2   -- stand-in for KSK-2027 (new ECDSA KSK)
  RSA1  -- stand-in for the RSA ZSK
"""

import io
import os
import unittest
from typing import Any

import pytest

from kskm.common.data import AlgorithmDNSSEC, FlagsDNSKEY, Key
from kskm.common.dnssec import public_key_to_dnssec_key
from kskm.common.parse_utils import parse_datetime, signature_policy_from_dict
from kskm.common.signature import validate_signatures
from kskm.ksr import Request
from kskm.ksr.data import RequestBundle
from kskm.misc.hsm import get_p11_key, init_pkcs11_modules
from kskm.signer import sign_bundles
from kskm.skr.data import ResponseBundle

__author__ = "ft"

_TEST_SOFTHSM2 = bool(
    os.environ.get("SOFTHSM2_MODULE") and os.environ.get("SOFTHSM2_CONF")
)

FLAGS_ZSK = FlagsDNSKEY.ZONE.value
FLAGS_KSK = FlagsDNSKEY.SEP.value | FlagsDNSKEY.ZONE.value

_RSA_ZSK_POLICY: dict[str, Any] = {
    "PublishSafety": "P10D",
    "RetireSafety": "P10D",
    "MaxSignatureValidity": "P20D",
    "MinSignatureValidity": "P15D",
    "MaxValidityOverlap": "P5D",
    "MinValidityOverlap": "P5D",
    "SignatureAlgorithm": {
        "attrs": {"algorithm": "8"},
        "value": {"RSA": {"attrs": {"size": "2048", "exponent": "65537"}, "value": ""}},
    },
}

_ALL_SCHEMAS = """
schemas:
  # CC-to-DD: slot 1 RSA-only; slots 2-9 dual-sign, ECDSA not published
  cc-to-dd:
    1: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    2: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    3: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    4: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    5: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    6: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    7: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    8: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    9: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
  # DD-to-EE: slot 1 RSA-only; slots 2-9 publish and dual-sign both KSKs
  dd-to-ee:
    1: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    2: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    3: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    4: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    5: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    6: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    7: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    8: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    9: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
  # EE-to-FF: all 9 slots publish and dual-sign both KSKs (stable double-signing phase)
  ee-to-ff:
    1: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    2: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    3: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    4: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    5: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    6: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    7: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    8: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    9: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
"""


def _get_test_config():
    """Load the SoftHSM ksrsigner.yaml and merge in rollover schemas."""
    softhsm_dir = os.path.join(os.path.dirname(__file__), "../../../../testing/softhsm")
    _cfg_fn = os.path.join(softhsm_dir, "ksrsigner.yaml")

    with open(_cfg_fn) as fd:
        conf = io.StringIO(fd.read() + _ALL_SCHEMAS + "algorithm_rollover: true\n")
    from kskm.common.config import KSKMConfig

    return KSKMConfig.from_yaml(conf)


class AlgorithmRollover_Baseclass:
    """Shared setup for algorithm rollover tests using SoftHSM."""

    @pytest.fixture()
    def p11modules_fixture(self):
        self.p11modules = init_pkcs11_modules(self.config)
        yield
        for this in self.p11modules:
            this.close()

    def setup_method(self) -> None:
        self.config = _get_test_config()
        self.zsk_policy = signature_policy_from_dict(_RSA_ZSK_POLICY)
        self.inception = parse_datetime("2018-01-01T00:00:00+00:00")
        self.expiration = parse_datetime("2018-01-22T00:00:00+00:00")

    def _p11_to_dnskey(
        self,
        key_name: str,
        algorithm: AlgorithmDNSSEC,
        flags: int = FLAGS_KSK,
    ) -> Key:
        """Load a key from SoftHSM and return it as a DNSSEC Key."""
        if not self.p11modules:
            pytest.skip("No HSM config")
        p11_key = get_p11_key(key_name, self.p11modules, public=True)
        if not p11_key or not p11_key.public_key:
            pytest.fail(f"Key {key_name!r} not found in HSM")
        return public_key_to_dnssec_key(
            public_key=p11_key.public_key,
            key_identifier=key_name,
            algorithm=algorithm,
            flags=flags,
            ttl=self.config.ksk_policy.ttl,
        )

    def _make_request(self, zsk_keys: set[Key], num_bundles: int = 9) -> Request:
        """Build a Request with the given ZSK keys repeated across all bundles."""
        bundles: list[RequestBundle] = []
        for i in range(num_bundles):
            bundle = RequestBundle(
                id=f"test_{i + 1}",
                inception=self.inception,
                expiration=self.expiration,
                keys=zsk_keys,
                signatures=set(),
                signers=None,
            )
            bundles.append(bundle)
        return Request(
            id="test-req-01",
            serial=1,
            domain=".",
            bundles=bundles,
            zsk_policy=self.zsk_policy,
            timestamp=None,
        )


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_CC_to_DD(AlgorithmRollover_Baseclass):
    """Phase CC-to-DD: RSA KSK-2024 (RSA5) publishes and signs all slots.
    ECDSA KSK-2027 (EC2) signs slots 2-9 but its DNSKEY is not published.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        """Sign 9 bundles with the cc-to-dd schema and return them."""
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(zsk_keys={self.rsa_zsk})
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("cc-to-dd"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_phase_cc_forward_published_keyset(
        self, bundles: list[ResponseBundle]
    ) -> None:
        """All 9 bundles must contain exactly the RSA KSK + RSA ZSK in the published keyset.

        ksk_2027 (EC2) signs but must not appear in bundle.keys for any bundle.
        """
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5}

        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: expected keys {expected_keys}, got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_phase_cc_forward_signatures(self, bundles: list[ResponseBundle]) -> None:
        """Slot 1 carries only the RSA signature; slots 2-9 carry RSA + ECDSA signatures.

        All signatures must cryptographically validate.
        """
        for bundle in bundles:
            validate_signatures(bundle, allow_sign_only=True)

        slot1_sig_ids = {sig.key_identifier for sig in bundles[0].signatures}
        assert slot1_sig_ids == {"RSA5"}

        for bundle in bundles[1:]:
            sig_ids = {sig.key_identifier for sig in bundle.signatures}
            assert sig_ids == {
                "RSA5",
                "EC2",
            }, f"Bundle {bundle.id}: expected {{RSA5, EC2}}, got {sig_ids}"


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_DD_to_EE(AlgorithmRollover_Baseclass):
    """Phase DD-to-EE: both RSA KSK-2024 (RSA5) and ECDSA KSK-2027 (EC2) are published.
    Slot 1 carries RSA only; slots 2-9 publish and dual-sign both KSKs.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        """Sign 9 bundles with the dd-to-ee schema and return them."""
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(zsk_keys={self.rsa_zsk})
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("dd-to-ee"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_phase_dd_forward_published_keyset(
        self, bundles: list[ResponseBundle]
    ) -> None:
        """Slot 1 must contain RSA KSK + RSA ZSK; slots 2-9 must add the ECDSA KSK.

        ksk_2027 (EC2) must appear in bundle.keys for slots 2-9.
        """
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        ksk_ec2 = self._p11_to_dnskey("EC2", AlgorithmDNSSEC.ECDSAP256SHA256)

        assert len(bundles) == 9
        assert bundles[0].keys == {self.rsa_zsk, ksk_rsa5}, (
            f"Bundle {bundles[0].id}: slot 1 expected RSA-only keyset, got {bundles[0].keys}"
        )

        expected_keys = {self.rsa_zsk, ksk_rsa5, ksk_ec2}
        for bundle in bundles[1:]:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: expected keys {expected_keys}, got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_phase_dd_forward_signatures(self, bundles: list[ResponseBundle]) -> None:
        """Slot 1 carries only the RSA signature; slots 2-9 carry RSA + ECDSA signatures.

        All signatures must cryptographically validate. Both KSKs are published so
        allow_sign_only is not needed.
        """
        for bundle in bundles:
            validate_signatures(bundle)

        slot1_sig_ids = {sig.key_identifier for sig in bundles[0].signatures}
        assert slot1_sig_ids == {"RSA5"}

        for bundle in bundles[1:]:
            sig_ids = {sig.key_identifier for sig in bundle.signatures}
            assert sig_ids == {
                "RSA5",
                "EC2",
            }, f"Bundle {bundle.id}: expected {{RSA5, EC2}}, got {sig_ids}"


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_EE_to_FF(AlgorithmRollover_Baseclass):
    """Phase EE-to-FF: all 9 slots publish and dual-sign both KSKs.

    This is the stable double-signing phase where both KSK-2024 (RSA5) and
    KSK-2027 (EC2) are published and sign every bundle. Distinct from DD-to-EE
    where slot 1 was RSA-only; here every slot carries the full dual-signed keyset.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        """Sign 9 bundles with the ee-to-ff schema and return them."""
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(zsk_keys={self.rsa_zsk})
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("ee-to-ff"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_phase_ee_forward_published_keyset(
        self, bundles: list[ResponseBundle]
    ) -> None:
        """All 9 bundles must contain RSA KSK + ECDSA KSK + RSA ZSK."""
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        ksk_ec2 = self._p11_to_dnskey("EC2", AlgorithmDNSSEC.ECDSAP256SHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5, ksk_ec2}

        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: expected keys {expected_keys}, got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_phase_ee_forward_signatures(self, bundles: list[ResponseBundle]) -> None:
        """All 9 bundles carry RSA + ECDSA signatures; all must cryptographically validate."""
        for bundle in bundles:
            validate_signatures(bundle)

        for bundle in bundles:
            sig_ids = {sig.key_identifier for sig in bundle.signatures}
            assert sig_ids == {
                "RSA5",
                "EC2",
            }, f"Bundle {bundle.id}: expected {{RSA5, EC2}}, got {sig_ids}"
