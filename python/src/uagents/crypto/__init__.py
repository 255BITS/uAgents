import base64
import hashlib
import json
import struct
from secrets import token_bytes
from typing import Tuple, Union

import bech32
import ecdsa
from coincurve import PrivateKey
from coincurve import ecdsa as secp256k1

from uagents.config import USER_PREFIX

SHA_LENGTH = 256


def _decode_bech32(value: str) -> Tuple[str, bytes]:
    prefix, data_base5 = bech32.bech32_decode(value)
    data = bytes(bech32.convertbits(data_base5, 5, 8, False))
    return prefix, data


def _encode_bech32(prefix: str, value: bytes) -> str:
    value_base5 = bech32.convertbits(value, 8, 5)
    return bech32.bech32_encode(prefix, value_base5)


def generate_user_address() -> str:
    return _encode_bech32(USER_PREFIX, token_bytes(32))


def is_user_address(address: str) -> bool:
    return address[0 : len(USER_PREFIX)] == USER_PREFIX


def _key_derivation_hash(prefix: str, index: int) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(prefix.encode())
    assert 0 <= index < SHA_LENGTH
    hasher.update(bytes([index]))
    return hasher.digest()


def _seed_hash(seed: str) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(seed.encode())
    return hasher.digest()


def derive_key_from_seed(seed, prefix, index) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(_key_derivation_hash(prefix, index))
    hasher.update(_seed_hash(seed))
    return hasher.digest()


def encode_length_prefixed(value: Union[str, int, bytes]) -> bytes:
    if isinstance(value, str):
        encoded = value.encode()
    elif isinstance(value, int):
        encoded = struct.pack(">Q", value)
    elif isinstance(value, bytes):
        encoded = value
    else:
        raise AssertionError()

    length = len(encoded)
    prefix = struct.pack(">Q", length)

    return prefix + encoded


class Identity:
    """An identity is a cryptographic keypair that can be used to sign messages."""

    def __init__(self, signing_key: Union[ecdsa.SigningKey, PrivateKey]):
        """Create an agent identity from a secp256k1 signing key."""
        if isinstance(signing_key, PrivateKey):
            self._sk = signing_key
            self._hashfunc = hashlib.sha256
        else:
            self._sk = PrivateKey(signing_key.to_string())
            self._hashfunc = signing_key.default_hashfunc
        public_key = self._sk.public_key.format(compressed=True)
        self._address = _encode_bech32("agent", public_key)
        self._pub_key = public_key.hex()

    @staticmethod
    def from_seed(seed: str, index: int) -> "Identity":
        """Create a new identity from a seed and index."""
        return Identity(PrivateKey(derive_key_from_seed(seed, "agent", index)))

    @staticmethod
    def generate() -> "Identity":
        """Generate a random new identity."""
        return Identity(PrivateKey())

    @staticmethod
    def from_string(private_key_hex: str) -> "Identity":
        """Create an identity from a hexadecimal private key."""
        raw_key = bytes.fromhex(private_key_hex)
        if len(raw_key) != 32:
            raise ecdsa.MalformedPointError("A secp256k1 private key must be 32 bytes")
        return Identity(PrivateKey(raw_key))

    @property
    def private_key(self) -> str:
        """Property to access the private key of the identity."""
        return self._sk.secret.hex()

    @property
    def address(self) -> str:
        """Property to access the address of the identity."""
        return self._address

    @property
    def pub_key(self) -> str:
        return self._pub_key

    def sign(self, data: bytes) -> str:
        """Sign the provided data."""
        return _encode_bech32(
            "sig", self._sign_digest(self._hashfunc(data).digest()[:32])
        )

    def sign_b64(self, data: bytes) -> str:
        raw_signature = self._sign_digest(self._hashfunc(data).digest()[:32])
        return base64.b64encode(raw_signature).decode()

    def _sign_digest(self, digest: bytes) -> bytes:
        if len(digest) > 32:
            raise ecdsa.BadDigestError("Digest exceeds the secp256k1 field length")
        der = self._sk.sign(digest.rjust(32, b"\x00"), hasher=None)
        return secp256k1.serialize_compact(secp256k1.der_to_cdata(der))

    def sign_digest(self, digest: bytes) -> str:
        """Sign the provided digest."""
        return _encode_bech32("sig", self._sign_digest(digest))

    def sign_registration(
        self,
        contract_address: str,
        timestamp: int,
        wallet_address: str,
    ) -> str:
        """Sign the registration data for the Almanac contract."""
        hasher = hashlib.sha256()
        hasher.update(encode_length_prefixed(contract_address))
        hasher.update(encode_length_prefixed(self.address))
        hasher.update(encode_length_prefixed(timestamp))
        hasher.update(encode_length_prefixed(wallet_address))
        return self.sign_digest(hasher.digest())

    def sign_arbitrary(self, data: bytes) -> Tuple[str, str]:
        # create the sign doc
        sign_doc = {
            "chain_id": "",
            "account_number": "0",
            "sequence": "0",
            "fee": {
                "gas": "0",
                "amount": [],
            },
            "msgs": [
                {
                    "type": "sign/MsgSignData",
                    "value": {
                        "signer": self.address,
                        "data": base64.b64encode(data).decode(),
                    },
                },
            ],
            "memo": "",
        }

        raw_sign_doc = json.dumps(
            sign_doc,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        signature = self.sign_b64(raw_sign_doc)
        enc_sign_doc = base64.b64encode(raw_sign_doc).decode()

        return enc_sign_doc, signature

    @staticmethod
    def verify_digest(address: str, digest: bytes, signature: str) -> bool:
        """Verify that the signature is correct for the provided signer address and digest."""
        pk_prefix, pk_data = _decode_bech32(address)
        sig_prefix, sig_data = _decode_bech32(signature)

        if pk_prefix != "agent":
            raise ValueError("Unable to decode agent address")

        if sig_prefix != "sig":
            raise ValueError("Unable to decode signature")

        # build the verifying key
        verifying_key = ecdsa.VerifyingKey.from_string(pk_data, curve=ecdsa.SECP256k1)

        return verifying_key.verify_digest(sig_data, digest)
