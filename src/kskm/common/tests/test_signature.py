"""Unit tests for kskm.common.signature.validate_signatures."""

from datetime import datetime, timezone

import pytest

from kskm.common.data import AlgorithmDNSSEC, FlagsDNSKEY, Key, Signature, TypeDNSSEC
from kskm.common.signature import validate_signatures
from kskm.skr.data import ResponseBundle

__author__ = "ft"

_DT = datetime(2024, 1, 1, tzinfo=timezone.utc)
_FLAGS_KSK = FlagsDNSKEY.ZONE.value | FlagsDNSKEY.SEP.value
# Minimal 4-byte RSA public key (no ECDSA size validation triggered for RSASHA256)
_FAKE_RSA_KEY = b"\x00" * 4


def _make_key(identifier: str, key_tag: int = 12345) -> Key:
    return Key(
        key_identifier=identifier,
        key_tag=key_tag,
        ttl=172800,
        flags=_FLAGS_KSK,
        protocol=3,
        algorithm=AlgorithmDNSSEC.RSASHA256,
        public_key=_FAKE_RSA_KEY,
    )


def _make_sig(identifier: str, key_tag: int = 12345) -> Signature:
    return Signature(
        key_identifier=identifier,
        ttl=172800,
        type_covered=TypeDNSSEC.DNSKEY,
        algorithm=AlgorithmDNSSEC.RSASHA256,
        labels=0,
        original_ttl=172800,
        signature_expiration=_DT,
        signature_inception=_DT,
        key_tag=key_tag,
        signers_name=".",
        signature_data=b"",
    )


def _make_bundle(key_id: str, sig_id: str) -> ResponseBundle:
    return ResponseBundle(
        id="test-bundle",
        inception=_DT,
        expiration=_DT,
        keys={_make_key(key_id)},
        signatures={_make_sig(sig_id)},
    )


def test_validate_signatures_raises_when_sig_key_not_in_bundle() -> None:
    """With allow_sign_only=False, a signature whose key is absent raises ValueError."""
    bundle = _make_bundle("KEY1", "UNMATCHED_KEY")
    with pytest.raises(ValueError, match="No key with key_identifier UNMATCHED_KEY"):
        validate_signatures(bundle, allow_sign_only=False)


def test_validate_signatures_skips_sign_only_key() -> None:
    """With allow_sign_only=True, a signature without a matching key is silently skipped."""
    bundle = _make_bundle("KEY1", "SIGN_ONLY")
    # The unmatched signature is skipped; no key-coverage check in the other direction,
    # so the function returns True without error.
    result = validate_signatures(bundle, allow_sign_only=True)
    assert result is True
