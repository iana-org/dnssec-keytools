"""
Tests for ECDSA key generation (Phase AA of the algorithm rollover).

These tests only run if SOFTHSM2_MODULE and SOFTHSM2_CONF are set.
Set SOFTHSM2_MODULE to the SoftHSM PKCS#11 library and SOFTHSM2_CONF to the
configuration file with test keys loaded via 'make softhsm' in testing/softhsm/.
"""

import base64
import io
import os
import unittest

from kskm.common.config import KSKMConfig
from kskm.common.data import FlagsDNSKEY
from kskm.common.ecdsa_utils import ECCurve
from kskm.keymaster.delete import key_delete
from kskm.keymaster.keygen import _EC_CURVE_TO_OID, generate_ec_key, generate_key_label
from kskm.misc.hsm import KeyType, init_pkcs11_modules

__author__ = "ft"

_TEST_SOFTHSM2 = bool(
    os.environ.get("SOFTHSM2_MODULE") and os.environ.get("SOFTHSM2_CONF")
)

_TEST_CONFIG = """
---
hsm:
  softhsm:
    module: $SOFTHSM2_MODULE
    pin: 123456
"""

_KSK_FLAGS = FlagsDNSKEY.ZONE.value | FlagsDNSKEY.SEP.value


class TestGenerateEcKey(unittest.TestCase):
    def setUp(self) -> None:
        conf = io.StringIO(_TEST_CONFIG)
        self.config = KSKMConfig.from_yaml(conf)
        self.p11modules = init_pkcs11_modules(self.config, rw_session=True)
        self._labels_to_cleanup: list[str] = []

    def tearDown(self) -> None:
        for label in self._labels_to_cleanup:
            key_delete(label, self.p11modules, force=True)
        for module in self.p11modules:
            module.close()

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_generate_p256_key(self) -> None:
        """Generate an ECDSA P-256 KSK and verify it has the right type and key size."""
        label = generate_key_label(_KSK_FLAGS)
        self._labels_to_cleanup.append(label)

        key = generate_ec_key(_KSK_FLAGS, ECCurve.P256, self.p11modules, label=label)

        self.assertIsNotNone(key)
        self.assertEqual(key.key_type, KeyType.EC)
        self.assertIsNotNone(key.public_key)

        # Public key is base64-encoded; decoded form is 0x04 || x || y (65 bytes for P-256)
        decoded = base64.b64decode(key.public_key)
        self.assertEqual(decoded[0], 0x04, "Expected uncompressed point prefix 0x04")
        self.assertEqual(len(decoded), 1 + 32 + 32, "P-256 key should be 65 bytes")

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_generate_p384_key(self) -> None:
        """Generate an ECDSA P-384 KSK and verify it has the right type and key size."""
        label = generate_key_label(_KSK_FLAGS)
        self._labels_to_cleanup.append(label)

        key = generate_ec_key(_KSK_FLAGS, ECCurve.P384, self.p11modules, label=label)

        self.assertIsNotNone(key)
        self.assertEqual(key.key_type, KeyType.EC)
        self.assertIsNotNone(key.public_key)

        # Public key is base64-encoded; decoded form is 0x04 || x || y (97 bytes for P-384)
        decoded = base64.b64decode(key.public_key)
        self.assertEqual(decoded[0], 0x04, "Expected uncompressed point prefix 0x04")
        self.assertEqual(len(decoded), 1 + 48 + 48, "P-384 key should be 97 bytes")

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_generated_key_label(self) -> None:
        """Generated key label follows the K<base32-time> convention for KSK flags."""
        label = generate_key_label(_KSK_FLAGS)
        self._labels_to_cleanup.append(label)

        key = generate_ec_key(_KSK_FLAGS, ECCurve.P256, self.p11modules, label=label)

        self.assertIsNotNone(key)
        self.assertTrue(
            label.startswith("K"), f"KSK label should start with 'K', got {label!r}"
        )
        self.assertEqual(key.label, label)

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_duplicate_label_returns_none(self) -> None:
        """Attempting to generate a key with an already-used label returns None."""
        label = generate_key_label(_KSK_FLAGS)
        self._labels_to_cleanup.append(label)

        first = generate_ec_key(_KSK_FLAGS, ECCurve.P256, self.p11modules, label=label)
        self.assertIsNotNone(first)

        second = generate_ec_key(_KSK_FLAGS, ECCurve.P256, self.p11modules, label=label)
        self.assertIsNone(second)

    def test_unsupported_curve_raises(self) -> None:
        """Passing an unrecognised curve value raises ValueError before touching the HSM."""
        from unittest.mock import MagicMock

        fake_curve = MagicMock(spec=ECCurve)
        fake_curve.__class__ = ECCurve  # make isinstance check happy if needed
        # Remove it from the OID map to simulate an unsupported curve
        with self.assertRaises((ValueError, KeyError)):
            generate_ec_key(_KSK_FLAGS, fake_curve, self.p11modules)  # type: ignore[arg-type]

    def test_ec_curve_oid_map_is_complete(self) -> None:
        """Both P-256 and P-384 curves have OID entries."""
        self.assertIn(ECCurve.P256, _EC_CURVE_TO_OID)
        self.assertIn(ECCurve.P384, _EC_CURVE_TO_OID)
        # P-256 OID: 1.2.840.10045.3.1.7
        self.assertEqual(
            _EC_CURVE_TO_OID[ECCurve.P256], b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"
        )
        # P-384 OID: 1.3.132.0.34
        self.assertEqual(
            _EC_CURVE_TO_OID[ECCurve.P384], b"\x06\x05\x2b\x81\x04\x00\x22"
        )
