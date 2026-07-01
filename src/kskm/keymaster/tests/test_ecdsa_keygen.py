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
from unittest.mock import MagicMock

import pytest

from kskm.common.config import KSKMConfig
from kskm.common.data import FlagsDNSKEY
from kskm.common.ecdsa_utils import ECCurve
from kskm.keymaster.delete import key_delete
from kskm.keymaster.keygen import generate_ec_key, generate_key_label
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
    def test_generate_ec_key_sizes(self) -> None:
        """Generated EC key has the correct uncompressed point size for each supported curve."""
        cases = [
            (ECCurve.P256, 32),  # 0x04 || x(32) || y(32)
            (ECCurve.P384, 48),  # 0x04 || x(48) || y(48)
        ]
        for curve, coord_bytes in cases:
            with self.subTest(curve=curve.name):
                label = f"test-keygen-{curve.name}"
                self._labels_to_cleanup.append(label)
                key = generate_ec_key(_KSK_FLAGS, curve, self.p11modules, label=label)
                self.assertIsNotNone(key)
                self.assertEqual(key.key_type, KeyType.EC)
                decoded = base64.b64decode(key.public_key)
                self.assertEqual(
                    decoded[0], 0x04, "Expected uncompressed point prefix 0x04"
                )
                self.assertEqual(len(decoded), 1 + coord_bytes * 2)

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

    @unittest.skipUnless(_TEST_SOFTHSM2, "SOFTHSM2_MODULE and SOFTHSM2_CONF not set")
    def test_generate_ec_key_auto_label(self) -> None:
        """Generate an EC key without a label; the function must auto-generate one."""
        key = generate_ec_key(_KSK_FLAGS, ECCurve.P256, self.p11modules)

        self.assertIsNotNone(key)
        self.assertTrue(
            key.label.startswith("K"),
            f"Auto-generated KSK label should start with 'K', got {key.label!r}",
        )
        self._labels_to_cleanup.append(key.label)


def test_unsupported_curve_raises() -> None:
    """Passing an unrecognised curve value raises ValueError before touching the HSM."""
    fake_curve = MagicMock(spec=ECCurve)
    fake_curve.__class__ = ECCurve
    with pytest.raises(ValueError, match="Unsupported EC curve"):
        generate_ec_key(_KSK_FLAGS, fake_curve, [])  # type: ignore[arg-type]
