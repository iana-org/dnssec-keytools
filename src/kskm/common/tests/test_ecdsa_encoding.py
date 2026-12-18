"""Test ECDSA DNSKEY public key encoding (RFC 6605 section 4: x | y, no 0x04 prefix)."""

import base64
import unittest

from kskm.common.data import AlgorithmDNSSEC, FlagsDNSKEY, Key
from kskm.common.ecdsa_utils import ECCurve, KSKM_PublicKey_ECDSA

__author__ = "ft"

_FLAGS_KSK = FlagsDNSKEY.ZONE.value | FlagsDNSKEY.SEP.value


class Test_ECDSA_Encoding_P256(unittest.TestCase):
    def setUp(self) -> None:
        """Prepare test instance with a P-256 key"""
        self.algorithm = AlgorithmDNSSEC.ECDSAP256SHA256
        self.curve = ECCurve.P256
        self.bits = 256
        self.xy = bytes(range(64))  # x(32) | y(32)

    def _make_dnskey(self, public_key: bytes) -> Key:
        return Key(
            key_identifier="test",
            key_tag=1,
            ttl=3600,
            flags=_FLAGS_KSK,
            protocol=3,
            algorithm=self.algorithm,
            public_key=base64.b64encode(public_key),
        )

    def test_encode_bare_point(self) -> None:
        """Test that x | y is encoded unchanged"""
        pubkey = KSKM_PublicKey_ECDSA(bits=self.bits, q=self.xy, curve=self.curve, algorithm=self.algorithm)
        self.assertEqual(self.xy, base64.b64decode(pubkey.encode_public_key()))

    def test_encode_strips_prefix(self) -> None:
        """Test that the SEC 1 0x04 prefix is removed when encoding"""
        pubkey = KSKM_PublicKey_ECDSA(bits=self.bits, q=b"\x04" + self.xy, curve=self.curve, algorithm=self.algorithm)
        self.assertEqual(self.xy, base64.b64decode(pubkey.encode_public_key()))

    def test_decode_encode(self) -> None:
        """Test decoding and re-encoding a public key"""
        encoded = base64.b64encode(self.xy)
        pubkey = KSKM_PublicKey_ECDSA.decode_public_key(encoded, self.algorithm)
        self.assertEqual(self.bits, pubkey.bits)
        self.assertEqual(encoded, pubkey.encode_public_key())

    def test_dnskey_with_bare_point(self) -> None:
        """Test that a DNSKEY with x | y is accepted"""
        self.assertEqual(base64.b64encode(self.xy), self._make_dnskey(self.xy).public_key)

    def test_dnskey_with_prefix(self) -> None:
        """Test that a DNSKEY with the SEC 1 0x04 prefix is rejected"""
        prefixed = b"\x04" + self.xy
        with self.assertRaises(ValueError) as exc:
            self._make_dnskey(prefixed)
        # the validator derives the size as half of the key length, 0x04 byte included
        self.assertRegex(str(exc.exception), f".+Value error, Unexpected ECDSA key length {len(prefixed) * 8 // 2}.+")

    @property
    def curve_bits(self) -> int:
        return len(self.xy) * 8 // 2


class Test_ECDSA_Encoding_P384(Test_ECDSA_Encoding_P256):
    def setUp(self) -> None:
        """Prepare test instance with a P-384 key"""
        self.algorithm = AlgorithmDNSSEC.ECDSAP384SHA384
        self.curve = ECCurve.P384
        self.bits = 384
        self.xy = bytes(range(96))  # x(48) | y(48)


class Test_ECDSA_Encoding_Real_Key(unittest.TestCase):
    """Test with the SoftHSM key EC1, in both the SEC 1 (0x04 prefixed) and RFC 6605 encodings."""

    SEC1 = "BGuqYyOGr0p/uKXm0MmP4Cuiml/a8FCPRDLerVyBS4jHmJlKTJmYk/nCbOp936DSh5SMu6+2WYJUI6K5AYfXbTE="
    RFC6605 = "a6pjI4avSn+4pebQyY/gK6KaX9rwUI9EMt6tXIFLiMeYmUpMmZiT+cJs6n3foNKHlIy7r7ZZglQjorkBh9dtMQ=="

    def test_sec1_is_rfc6605_with_prefix(self) -> None:
        """Test that the two encodings differ by exactly the leading 0x04 byte"""
        self.assertEqual(b"\x04" + base64.b64decode(self.RFC6605), base64.b64decode(self.SEC1))

    def test_encode_removes_prefix(self) -> None:
        """Test that a SEC 1 encoded public key is encoded as RFC 6605 x | y"""
        pubkey = KSKM_PublicKey_ECDSA(
            bits=256,
            q=base64.b64decode(self.SEC1),
            curve=ECCurve.P256,
            algorithm=AlgorithmDNSSEC.ECDSAP256SHA256,
        )
        self.assertEqual(self.RFC6605.encode(), pubkey.encode_public_key())
