"""Test ECDSA DNSKEY encoding against the test vectors in RFC 6605 section 6."""

import base64
import hashlib
import struct
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from kskm.common.data import AlgorithmDNSSEC
from kskm.common.dnssec import calculate_key_tag, key_to_rdata, public_key_to_dnssec_key
from kskm.common.ecdsa_utils import ECCurve, KSKM_PublicKey_ECDSA
from kskm.misc import hsm

__author__ = "ft"

# dn2wire() only handles the root, so spell out the wire format of the RFC owner names
_OWNER = b"\x07example\x03net\x00"  # example.net.
_TYPE_A = 1
_CLASS_IN = 1
_WWW_A_RR = (  # www.example.net. 3600 IN A 192.0.2.1
    b"\x03www" + _OWNER + struct.pack("!HHIH", _TYPE_A, _CLASS_IN, 3600, 4) + bytes([192, 0, 2, 1])
)
# Both RFC RRSIGs are over the same RRset, so the data they sign only differs in the RRSIG header
_SIGNED_DATA_SUFFIX = _OWNER + _WWW_A_RR  # signer's name + RRset
_FLAGS_KSK = 257


class Test_RFC6605_P256(unittest.TestCase):
    def setUp(self) -> None:
        """Prepare test instance with the RFC 6605 section 6.1 vector"""
        self.algorithm = AlgorithmDNSSEC.ECDSAP256SHA256
        self.curve = ECCurve.P256
        self.ec_params = b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"  # OID 1.2.840.10045.3.1.7
        self.dnskey = "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=="
        self.key_tag = 55648
        self.ds_digest = hashlib.sha256
        self.ds = "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17"
        self.expiration = datetime(2010, 9, 9, 10, 4, 39, tzinfo=timezone.utc)
        self.inception = datetime(2010, 8, 12, 10, 4, 39, tzinfo=timezone.utc)
        self.rrsig = "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw=="

    def test_key_tag(self) -> None:
        """Test that the key tag matches the RFC"""
        key = public_key_to_dnssec_key(
            public_key=self.dnskey.encode(),
            key_identifier="example.net",
            algorithm=self.algorithm,
            flags=_FLAGS_KSK,
            ttl=3600,
        )
        self.assertEqual(self.key_tag, key.key_tag)
        self.assertEqual(self.key_tag, calculate_key_tag(key))

    def test_ds_digest(self) -> None:
        """Test that the DS digest matches the RFC"""
        key = public_key_to_dnssec_key(
            public_key=self.dnskey.encode(),
            key_identifier="example.net",
            algorithm=self.algorithm,
            flags=_FLAGS_KSK,
            ttl=3600,
        )
        self.assertEqual(self.ds, self.ds_digest(_OWNER + key_to_rdata(key)).hexdigest())

    def test_encode_public_key_from_sec1_point(self) -> None:
        """Test that a SEC 1 uncompressed point (0x04 | x | y) is encoded as the RFC 6605 x | y"""
        xy = base64.b64decode(self.dnskey)
        pubkey = KSKM_PublicKey_ECDSA(
            bits=len(xy) * 4,
            q=b"\x04" + xy,
            curve=self.curve,
            algorithm=self.algorithm,
        )
        self.assertEqual(self.dnskey.encode(), pubkey.encode_public_key())

    def test_hsm_ec_point_to_dnskey(self) -> None:
        """Test that a PKCS#11 CKA_EC_POINT ends up as the RFC 6605 DNSKEY public key"""
        point = b"\x04" + base64.b64decode(self.dnskey)
        # CKA_EC_POINT is the DER encoding (OCTET STRING) of the point
        der_point = b"\x04" + bytes([len(point)]) + point
        attributes = {
            hsm._p11.CKA_KEY_TYPE: [hsm._p11.CKK_EC],
            hsm._p11.CKA_EC_POINT: [list(der_point)],
            hsm._p11.CKA_EC_PARAMS: [list(self.ec_params)],
        }
        fake_p11 = SimpleNamespace(
            CKA_KEY_TYPE=hsm._p11.CKA_KEY_TYPE,
            CKA_EC_POINT=hsm._p11.CKA_EC_POINT,
            CKA_EC_PARAMS=hsm._p11.CKA_EC_PARAMS,
            CKK_EC=hsm._p11.CKK_EC,
            CKK_RSA=hsm._p11.CKK_RSA,
            getAttributeValue=lambda _session, _obj, attrs: attributes[attrs[0]],
        )
        with mock.patch.object(hsm, "_p11", fake_p11):
            res = hsm.KSKM_P11Module._p11_object_to_public_key(mock.Mock(), mock.Mock())
        self.assertEqual(self.dnskey.encode(), res)

    def test_verify_rrsig(self) -> None:
        """Test verifying the RFC RRSIG over www.example.net A"""
        rrsig_header = struct.pack(
            "!HBBIIIH",
            _TYPE_A,
            self.algorithm.value,
            3,  # labels
            3600,
            int(self.expiration.timestamp()),
            int(self.inception.timestamp()),
            self.key_tag,
        )
        pubkey = KSKM_PublicKey_ECDSA.decode_public_key(self.dnskey.encode(), self.algorithm)
        pubkey.verify_signature(base64.b64decode(self.rrsig), rrsig_header + _SIGNED_DATA_SUFFIX)


class Test_RFC6605_P384(Test_RFC6605_P256):
    def setUp(self) -> None:
        """Prepare test instance with the RFC 6605 section 6.2 vector"""
        self.algorithm = AlgorithmDNSSEC.ECDSAP384SHA384
        self.curve = ECCurve.P384
        self.ec_params = b"\x06\x05\x2b\x81\x04\x00\x22"  # OID 1.3.132.0.34
        self.dnskey = (
            "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8"
            "/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40"
        )
        self.key_tag = 10771
        self.ds_digest = hashlib.sha384
        self.ds = "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6"
        self.expiration = datetime(2010, 9, 9, 10, 20, 25, tzinfo=timezone.utc)
        self.inception = datetime(2010, 8, 12, 10, 20, 25, tzinfo=timezone.utc)
        self.rrsig = (
            "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz"
            "WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm"
        )
