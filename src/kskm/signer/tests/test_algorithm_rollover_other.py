"""
Tests for extension, backout, and fast-forward algorithm rollover scenarios.

These cover the non-primary transitions from the KSK Algorithm Rollover Scheme:
  CC->CC  extension (and DD->CC backout): RSA-only stable state
  DD->DD  extension (and EE->DD backout): dual-sign, RSA-only DNSKEY publication
  EE->EE  extension:                      dual publish and dual sign, all slots
  FF->GG  fast-forward:                   ECDSA-only, all RSA removed

These tests are structurally redundant with the forward-transition tests in
test_algorithm_rollover.py, but are included for completeness.

Keys used:
  RSA5  -- stand-in for KSK-2024 (current RSA KSK, 1536-bit RSA)
  EC2   -- stand-in for KSK-2027 (new ECDSA KSK)
  RSA1  -- stand-in for the RSA ZSK (RSA phases)
  EC1   -- stand-in for the ECDSA ZSK (FF->GG phase)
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

_ECDSA_ZSK_POLICY: dict[str, Any] = {
    "PublishSafety": "P10D",
    "RetireSafety": "P10D",
    "MaxSignatureValidity": "P20D",
    "MinSignatureValidity": "P15D",
    "MaxValidityOverlap": "P5D",
    "MinValidityOverlap": "P5D",
    "SignatureAlgorithm": {
        "attrs": {"algorithm": "13"},
        "value": {"ECDSA": {"attrs": {"size": "256"}, "value": ""}},
    },
}

_ALL_SCHEMAS = """
schemas:
  # RSA-only: covers CC->CC extension and DD->CC backout
  rsa-only:
    1: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    2: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    3: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    4: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    5: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    6: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    7: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    8: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    9: {publish: ksk_RSA1536, sign: ksk_RSA1536}
  # DD stable: covers DD->DD extension and EE->DD backout
  # (same structure as the forward cc-to-dd schema)
  dd-stable:
    1: {publish: ksk_RSA1536, sign: ksk_RSA1536}
    2: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    3: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    4: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    5: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    6: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    7: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    8: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
    9: {publish: ksk_RSA1536, sign: [ksk_RSA1536, ksk_EC2]}
  # EE stable: covers EE->EE extension
  # (same structure as the forward ee-to-ff schema)
  ee-stable:
    1: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    2: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    3: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    4: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    5: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    6: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    7: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    8: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
    9: {publish: [ksk_RSA1536, ksk_EC2], sign: [ksk_RSA1536, ksk_EC2]}
  # FF->GG fast-forward: ECDSA-only, all RSA removed
  ff-to-gg:
    1: {publish: ksk_EC2, sign: ksk_EC2}
    2: {publish: ksk_EC2, sign: ksk_EC2}
    3: {publish: ksk_EC2, sign: ksk_EC2}
    4: {publish: ksk_EC2, sign: ksk_EC2}
    5: {publish: ksk_EC2, sign: ksk_EC2}
    6: {publish: ksk_EC2, sign: ksk_EC2}
    7: {publish: ksk_EC2, sign: ksk_EC2}
    8: {publish: ksk_EC2, sign: ksk_EC2}
    9: {publish: ksk_EC2, sign: ksk_EC2}
"""

_EXTRA_POLICY = """
request_policy:
  signature_check_expire_horizon: false
  enable_unsupported_ecdsa: true
  approved_algorithms: [RSASHA256, ECDSAP256SHA256]
  rsa_approved_key_sizes: [1536, 2048]
"""


def _get_test_config():
    """Load the SoftHSM ksrsigner.yaml and merge in all schemas and policy overrides."""
    softhsm_dir = os.path.join(os.path.dirname(__file__), "../../../../testing/softhsm")
    _cfg_fn = os.path.join(softhsm_dir, "ksrsigner.yaml")

    with open(_cfg_fn) as fd:
        conf = io.StringIO(
            fd.read() + _ALL_SCHEMAS + _EXTRA_POLICY + "algorithm_rollover: true\n"
        )
    from kskm.common.config import KSKMConfig

    return KSKMConfig.from_yaml(conf)


class AlgorithmRolloverOther_Baseclass:
    """Shared setup for extension/backout rollover tests using SoftHSM."""

    @pytest.fixture()
    def p11modules_fixture(self):
        self.p11modules = init_pkcs11_modules(self.config)
        yield
        for this in self.p11modules:
            this.close()

    def setup_method(self) -> None:
        self.config = _get_test_config()
        self.rsa_zsk_policy = signature_policy_from_dict(_RSA_ZSK_POLICY)
        self.ecdsa_zsk_policy = signature_policy_from_dict(_ECDSA_ZSK_POLICY)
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

    def _make_request(
        self, zsk_keys: set[Key], zsk_policy: Any, num_bundles: int = 9
    ) -> Request:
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
            zsk_policy=zsk_policy,
            timestamp=None,
        )


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_CC_to_CC(AlgorithmRolloverOther_Baseclass):
    """Phase CC->CC extension: RSA-only stable state, all 9 slots.

    This schema is used when the CC phase is extended by one quarter,
    delaying the introduction of ECDSA signatures.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(
            zsk_keys={self.rsa_zsk}, zsk_policy=self.rsa_zsk_policy
        )
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("rsa-only"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_published_keyset(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must contain only the RSA KSK and RSA ZSK."""
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5}
        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_signatures(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must carry only the RSA signature."""
        for bundle in bundles:
            validate_signatures(bundle)
        for bundle in bundles:
            assert {sig.key_identifier for sig in bundle.signatures} == {"RSA5"}, (
                f"Bundle {bundle.id}: got {bundle.signatures}"
            )


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_DD_to_CC(AlgorithmRolloverOther_Baseclass):
    """Phase DD->CC backout: remove ECDSA signatures, revert to RSA-only.

    This schema is used to back out of phase DD, removing ECDSA signatures
    and returning to a plain RSA-only state identical to CC->CC extension.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(
            zsk_keys={self.rsa_zsk}, zsk_policy=self.rsa_zsk_policy
        )
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("rsa-only"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_published_keyset(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must contain only the RSA KSK and RSA ZSK."""
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5}
        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_signatures(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must carry only the RSA signature."""
        for bundle in bundles:
            validate_signatures(bundle)
        for bundle in bundles:
            assert {sig.key_identifier for sig in bundle.signatures} == {"RSA5"}, (
                f"Bundle {bundle.id}: got {bundle.signatures}"
            )


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_DD_to_DD(AlgorithmRolloverOther_Baseclass):
    """Phase DD->DD extension: maintain dual-sign with RSA-only DNSKEY publication.

    This schema is also used for the EE->DD backout. It has the same structure
    as the CC->DD forward schema: RSA KSK published in all slots, ECDSA KSK
    signs slots 2-9 but its DNSKEY is not published.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(
            zsk_keys={self.rsa_zsk}, zsk_policy=self.rsa_zsk_policy
        )
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("dd-stable"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_published_keyset(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must contain only the RSA KSK and RSA ZSK (ECDSA not published)."""
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5}
        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_signatures(self, bundles: list[ResponseBundle]) -> None:
        """Slot 1 carries RSA only; slots 2-9 carry RSA + ECDSA (sign-only)."""
        for bundle in bundles:
            validate_signatures(bundle, allow_sign_only=True)
        assert {sig.key_identifier for sig in bundles[0].signatures} == {"RSA5"}
        for bundle in bundles[1:]:
            assert {sig.key_identifier for sig in bundle.signatures} == {
                "RSA5",
                "EC2",
            }, f"Bundle {bundle.id}: got {bundle.signatures}"


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_EE_to_DD(AlgorithmRolloverOther_Baseclass):
    """Phase EE->DD backout: remove ECDSA DNSKEY publication, keep dual-sign.

    Backs out from EE (dual publish+sign) to the DD state: ECDSA KSK signs
    slots 2-9 but its DNSKEY is removed from publication. Structurally
    identical to DD->DD extension.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(
            zsk_keys={self.rsa_zsk}, zsk_policy=self.rsa_zsk_policy
        )
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("dd-stable"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_published_keyset(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must contain only the RSA KSK and RSA ZSK (ECDSA removed)."""
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5}
        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_signatures(self, bundles: list[ResponseBundle]) -> None:
        """Slot 1 carries RSA only; slots 2-9 carry RSA + ECDSA (sign-only)."""
        for bundle in bundles:
            validate_signatures(bundle, allow_sign_only=True)
        assert {sig.key_identifier for sig in bundles[0].signatures} == {"RSA5"}
        for bundle in bundles[1:]:
            assert {sig.key_identifier for sig in bundle.signatures} == {
                "RSA5",
                "EC2",
            }, f"Bundle {bundle.id}: got {bundle.signatures}"


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_EE_to_EE(AlgorithmRolloverOther_Baseclass):
    """Phase EE->EE extension: maintain dual publish and dual sign in all slots.

    Used when EE is extended (e.g., while waiting for resolver trust anchor
    updates). Structurally identical to the EE->FF forward schema.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        self.rsa_zsk = self._p11_to_dnskey(
            "RSA1", AlgorithmDNSSEC.RSASHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(
            zsk_keys={self.rsa_zsk}, zsk_policy=self.rsa_zsk_policy
        )
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("ee-stable"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_published_keyset(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must contain RSA KSK + ECDSA KSK + RSA ZSK."""
        ksk_rsa5 = self._p11_to_dnskey("RSA5", AlgorithmDNSSEC.RSASHA256)
        ksk_ec2 = self._p11_to_dnskey("EC2", AlgorithmDNSSEC.ECDSAP256SHA256)
        expected_keys = {self.rsa_zsk, ksk_rsa5, ksk_ec2}
        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_signatures(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must carry RSA + ECDSA signatures."""
        for bundle in bundles:
            validate_signatures(bundle)
        for bundle in bundles:
            assert {sig.key_identifier for sig in bundle.signatures} == {
                "RSA5",
                "EC2",
            }, f"Bundle {bundle.id}: got {bundle.signatures}"


@pytest.mark.usefixtures("p11modules_fixture")
class Test_Phase_FF_to_GG(AlgorithmRolloverOther_Baseclass):
    """Phase FF->GG fast-forward: ECDSA-only, all RSA keys and signatures removed.

    Prepared during the EE ceremony for use in phase FF. Removes all RSA
    material from the root zone immediately after RSA KSK revocation rather
    than waiting through the full FF phase window. Uses an ECDSA ZSK (EC1)
    since RSA ZSKs will have been retired.
    """

    @pytest.fixture()
    def bundles(self) -> list[ResponseBundle]:
        self.ecdsa_zsk = self._p11_to_dnskey(
            "EC1", AlgorithmDNSSEC.ECDSAP256SHA256, flags=FLAGS_ZSK
        )
        request = self._make_request(
            zsk_keys={self.ecdsa_zsk}, zsk_policy=self.ecdsa_zsk_policy
        )
        return list(
            sign_bundles(
                request=request,
                schema=self.config.get_schema("ff-to-gg"),
                p11modules=self.p11modules,
                config=self.config,
                ksk_policy=self.config.ksk_policy,
            )
        )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_published_keyset(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must contain only the ECDSA KSK and ECDSA ZSK."""
        ksk_ec2 = self._p11_to_dnskey("EC2", AlgorithmDNSSEC.ECDSAP256SHA256)
        expected_keys = {self.ecdsa_zsk, ksk_ec2}
        assert len(bundles) == 9
        for bundle in bundles:
            assert bundle.keys == expected_keys, (
                f"Bundle {bundle.id}: got {bundle.keys}"
            )

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_signatures(self, bundles: list[ResponseBundle]) -> None:
        """All 9 slots must carry only the ECDSA signature."""
        for bundle in bundles:
            validate_signatures(bundle)
        for bundle in bundles:
            assert {sig.key_identifier for sig in bundle.signatures} == {"EC2"}, (
                f"Bundle {bundle.id}: got {bundle.signatures}"
            )
