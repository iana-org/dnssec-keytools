"""Various functions relating to the ECDSA algorithm."""

import base64
from enum import Enum
from typing import Any, Final, Self

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256, SHA384
from pydantic import Field, ValidationInfo, field_validator

from kskm.common.data import AlgorithmDNSSEC, AlgorithmPolicyECDSA
from kskm.common.public_key import KSKM_PublicKey

__author__ = "ft"


class ECCurve(Enum):
    """ECC Curves."""

    P256 = "secp256r1"
    P384 = "secp384r1"


class KSKM_PublicKey_ECDSA(KSKM_PublicKey):
    """A parsed DNSSEC ECDSA public key."""

    q: bytes = Field(repr=False)
    curve: ECCurve

    algorithm_to_hash: Final[dict[AlgorithmDNSSEC, SHA256 | SHA384]] = {
        AlgorithmDNSSEC.ECDSAP256SHA256: SHA256(),
        AlgorithmDNSSEC.ECDSAP384SHA384: SHA384(),
    }

    algorithm_to_curve: Final[dict[AlgorithmDNSSEC, ECCurve]] = {
        AlgorithmDNSSEC.ECDSAP256SHA256: ECCurve.P256,
        AlgorithmDNSSEC.ECDSAP384SHA384: ECCurve.P384,
    }

    @field_validator("algorithm")
    @classmethod
    def _check_algorithm(cls, value: AlgorithmDNSSEC) -> AlgorithmDNSSEC:
        if not is_algorithm_ecdsa(value):
            raise ValueError(f"Algorithm mismatch: Expected ECDSA, got {value}")
        return value

    @field_validator("curve", mode="after")
    @classmethod
    def _check_curve(cls, v: ECCurve, info: ValidationInfo) -> ECCurve:
        if v != algorithm_to_curve(info.data["algorithm"]):
            raise ValueError(f"Curve mismatch: Expected {algorithm_to_curve(info.data['algorithm'])}, got {v}")
        return v

    def __str__(self) -> str:
        """Return key as string."""
        return f"alg=EC bits={self.bits} curve={self.curve.value}"

    def to_cryptography_pubkey(self) -> ec.EllipticCurvePublicKey:
        """Convert an KSKM_PublicKey_ECDSA into a 'cryptography' ec.EllipticCurvePublicKey."""
        q = self.q
        curve: object
        if self.curve == ECCurve.P256:
            curve = ec.SECP256R1()
            if len(q) == (256 // 8) * 2:
                # q is the bare x and y point, have to add a prefix of 0x04 (SEC 1: complete point (x,y))
                q = b"\x04" + q
        elif self.curve == ECCurve.P384:
            curve = ec.SECP384R1()
            if len(q) == (384 // 8) * 2:
                # q is the bare x and y point, have to add a prefix of 0x04 (SEC 1: complete point (x,y))
                q = b"\x04" + q
        else:
            raise RuntimeError(f"Don't know which curve to use for {self.curve.name}")
        return ec.EllipticCurvePublicKey.from_encoded_point(curve, q)

    def verify_signature(self, signature: bytes, data: bytes) -> None:
        """Verify a signature over 'data' using the 'cryptography' library."""
        pubkey = self.to_cryptography_pubkey()
        # OpenSSL (which is at the bottom of 'cryptography' expects ECDSA signatures to
        # be in RFC3279 format (ASN.1 encoded).
        _r, _s = signature[: len(signature) // 2], signature[len(signature) // 2 :]
        r = int.from_bytes(_r, byteorder="big")
        s = int.from_bytes(_s, byteorder="big")
        signature = encode_dss_signature(r, s)
        _ec_alg = ec.ECDSA(algorithm=self.algorithm_to_hash[self.algorithm])
        pubkey.verify(signature, data, _ec_alg)

    def to_algorithm_policy(self) -> AlgorithmPolicyECDSA:
        """Return an algorithm policy instance for this key."""
        raise RuntimeError("Creating ECDSA AlgorithmPolicy not implemented")

    @classmethod
    def decode_public_key(cls, key: bytes, algorithm: AlgorithmDNSSEC) -> Self:
        """Parse bytes to the internal representation of an ECDSA key."""
        q = base64.b64decode(key)
        curve = algorithm_to_curve(algorithm)
        return cls(curve=curve, bits=get_ecdsa_pubkey_size(q), q=q, algorithm=algorithm)

    def encode_public_key(self) -> bytes:
        """
        Convert the internal representation for a public ECDSA key to bytes.

        RFC 6605 section 4: the DNSKEY public key is x | y with fixed-width coordinates, without
        the SEC 1 0x04 uncompressed-point indicator. Accept either form in self.q, emit the former.
        """
        q = self.q
        if q[:1] == b"\x04" and get_ecdsa_pubkey_size(q[1:]) == expected_ecdsa_key_size(self.algorithm):
            q = q[1:]
        return base64.b64encode(q)


def is_algorithm_ecdsa(alg: AlgorithmDNSSEC) -> bool:
    """Check if `alg' is one of the ECDSA algorithms."""
    return alg in [
        AlgorithmDNSSEC.ECDSAP256SHA256,
        AlgorithmDNSSEC.ECDSAP384SHA384,
    ]


def algorithm_to_curve(alg: AlgorithmDNSSEC) -> ECCurve:
    """Return EC Curve of ECDSA key."""
    if alg in KSKM_PublicKey_ECDSA.algorithm_to_curve:
        return KSKM_PublicKey_ECDSA.algorithm_to_curve[alg]
    raise ValueError("Unsupported algorithm")


def parse_signature_policy_ecdsa(data: dict[str, Any]) -> AlgorithmPolicyECDSA:
    """
    Parse ECDSA ZSK SignatureAlgorithm entries.

    The ZSK policy on a parsed KSR XML contains dicts assumed to look like this:

    {'attrs': {'algorithm': '13'},
     'value': {'ECDSA': {'attrs': {'size': '256'}, 'value': ''}}}
    """
    attr_alg = AlgorithmDNSSEC(int(data["attrs"]["algorithm"]))
    attrs = data["value"]["ECDSA"]["attrs"]
    return AlgorithmPolicyECDSA(
        algorithm=attr_alg,
        bits=int(attrs["size"]),
    )


def get_ecdsa_pubkey_size(public_key: bytes) -> int:
    """Return ECDSA public key size."""
    # pubkey is both x and y points concatenated, so divide by 2
    return len(public_key) * 8 // 2


def expected_ecdsa_key_size(algorithm: AlgorithmDNSSEC) -> int:
    """Return expected ECDSA public key size."""
    _expected = {
        AlgorithmDNSSEC.ECDSAP256SHA256: 256,
        AlgorithmDNSSEC.ECDSAP384SHA384: 384,
    }
    if algorithm not in _expected:
        raise ValueError(f"Unhandled ECDSA algorithm {algorithm}")
    return _expected[algorithm]
