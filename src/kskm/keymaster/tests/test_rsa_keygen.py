"""
Tests for RSA key generation via the PKCS#11 HSM interface.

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
from kskm.keymaster.delete import key_delete
from kskm.keymaster.keygen import generate_rsa_key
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


class TestGenerateRsaKey(unittest.TestCase):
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
    def test_generate_rsa_1536_key(self) -> None:
        """Generate a 1536-bit RSA KSK with auto-generated label and verify key type and size."""
        key = generate_rsa_key(_KSK_FLAGS, 1536, self.p11modules)

        self.assertIsNotNone(key)
        self._labels_to_cleanup.append(key.label)
        self.assertEqual(key.key_type, KeyType.RSA)
        self.assertIsNotNone(key.public_key)
        # RFC 3110: 1 byte exp_len + 3 bytes exponent (65537) + 192 bytes modulus (1536 bits)
        decoded = base64.b64decode(key.public_key)
        self.assertEqual(len(decoded), 1 + 3 + 192)
