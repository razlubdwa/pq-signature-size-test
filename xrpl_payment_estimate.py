"""Byte-size estimate of a minimal signed XRPL Payment.

This is a pure function of public-key and signature lengths. It does not
serialize a real transaction, talk to the network, or handle key material.

The model is the protocol-required fields of a single-signer Payment of
native XRP, plus SigningPubKey and TxnSignature as variable-length fields.
Optional wallet fields are counted separately and are not part of the minimum:

- Flags is 5 bytes when present (1-byte field ID + uint32).
- LastLedgerSequence is 6 bytes when present (2-byte field ID + uint32).

Together those two add 11 bytes. The ed25519 minimum is 171 bytes; with both
optional fields it is 182, which is the Stage 1 "~180 B" ballpark.
"""

from __future__ import annotations

# Field ID is one byte when both the type code and the field code are < 16.
# Length prefix follows the XRPL variable-length rules used by ripple-binary-codec:
# 1 byte for 0..192, 2 bytes for 193..12480, 3 bytes for 12481..918744.
_VL_ONE_BYTE_MAX = 192
_VL_TWO_BYTE_MAX = 12480
_VL_THREE_BYTE_MAX = 918744

ED25519_LIBRARY_PUBLIC_KEY_BYTES = 32
ED25519_XRPL_PUBLIC_KEY_BYTES = 33  # 0xED prefix + 32-byte key
ED25519_SIGNATURE_BYTES = 64

REQUIRED_FIELD_BYTES: dict[str, int] = {
    "TransactionType": 3,  # UInt16, type 1 field 2
    "Sequence": 5,  # UInt32, type 2 field 4
    "Fee": 9,  # native XRP Amount, type 6 field 8
    "Account": 22,  # AccountID, type 8 field 1: ID + length + 20
    "Destination": 22,  # AccountID, type 8 field 3
    "Amount": 9,  # native XRP Amount, type 6 field 1
}

OPTIONAL_FIELD_BYTES: dict[str, int] = {
    "Flags": 5,
    "LastLedgerSequence": 6,
}

FIXED_PAYMENT_BYTES = sum(REQUIRED_FIELD_BYTES.values())
VL_FIELD_ID_BYTES = 1


def encode_vl_length(length: int) -> bytes:
    """Return the XRPL variable-length prefix for a content length."""
    if length < 0:
        raise ValueError(f"length must be non-negative, got {length}")
    if length <= _VL_ONE_BYTE_MAX:
        return bytes((length,))
    if length <= _VL_TWO_BYTE_MAX:
        adjusted = length - 193
        return bytes((193 + (adjusted >> 8), adjusted & 0xFF))
    if length <= _VL_THREE_BYTE_MAX:
        adjusted = length - 12481
        return bytes(
            (
                241 + (adjusted >> 16),
                (adjusted >> 8) & 0xFF,
                adjusted & 0xFF,
            )
        )
    raise ValueError(f"VL length {length} exceeds XRPL maximum {_VL_THREE_BYTE_MAX}")


def vl_prefix_len(length: int) -> int:
    return len(encode_vl_length(length))


def vl_field_bytes(content_length: int) -> int:
    """Field ID + length prefix + content."""
    return VL_FIELD_ID_BYTES + vl_prefix_len(content_length) + content_length


def estimate_minimal_payment_bytes(signing_pubkey_bytes: int, txn_signature_bytes: int) -> int:
    """Bytes of a minimal signed native-XRP Payment using these VL payload sizes.

    ``signing_pubkey_bytes`` is the on-wire SigningPubKey content length
    (33 for ed25519, raw public-key length for the PQ estimates).
    ``txn_signature_bytes`` is the TxnSignature content length. For a variable
    signature, pass the median length from the measured trials.
    """
    if signing_pubkey_bytes < 0 or txn_signature_bytes < 0:
        raise ValueError("public key and signature lengths must be non-negative")
    return (
        FIXED_PAYMENT_BYTES
        + vl_field_bytes(signing_pubkey_bytes)
        + vl_field_bytes(txn_signature_bytes)
    )


def ratio_vs_ed25519(estimate_bytes: int, ed25519_bytes: int) -> float:
    if ed25519_bytes <= 0:
        raise ValueError("ed25519 estimate must be positive")
    return estimate_bytes / ed25519_bytes


def xrpl_ed25519_public_key_bytes(library_public_key_bytes: int) -> int:
    """Map a PyNaCl raw Ed25519 key length to the XRPL SigningPubKey length.

    XRPL prepends ``0xED`` to the 32-byte key. This function checks the length
    only; it does not accept or return key bytes.
    """
    if library_public_key_bytes != ED25519_LIBRARY_PUBLIC_KEY_BYTES:
        raise ValueError(
            "PyNaCl Ed25519 public key is "
            f"{library_public_key_bytes} bytes, expected {ED25519_LIBRARY_PUBLIC_KEY_BYTES}"
        )
    return ED25519_XRPL_PUBLIC_KEY_BYTES
