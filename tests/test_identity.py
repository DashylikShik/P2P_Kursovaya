import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from identity import (
    KEY_FILENAME, IdentityFileError, canonical_encode,
    load_or_create_identity, node_id_from_public_key,
    verify_node_id, verify_signature,
)


class IdentityTests(unittest.TestCase):
    def test_identity_persists_after_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            first = load_or_create_identity(Path(temp) / 'node_A')
            second = load_or_create_identity(Path(temp) / 'node_A')
            self.assertTrue(first.created)
            self.assertFalse(second.created)
            self.assertEqual(first.node_id, second.node_id)
            self.assertEqual(first.public_key_bytes, second.public_key_bytes)
            self.assertTrue((Path(temp) / 'node_A' / KEY_FILENAME).exists())

    def test_different_state_dirs_different_identities(self):
        with tempfile.TemporaryDirectory() as temp:
            a = load_or_create_identity(Path(temp) / 'A')
            b = load_or_create_identity(Path(temp) / 'B')
            self.assertNotEqual(a.node_id, b.node_id)

    def test_id_matches_sha256_raw_public_key(self):
        with tempfile.TemporaryDirectory() as temp:
            me = load_or_create_identity(temp)
            self.assertEqual(len(me.public_key_bytes), 32)
            self.assertEqual(len(me.node_id), 32)
            self.assertEqual(me.node_id, hashlib.sha256(me.public_key_bytes).digest())
            self.assertTrue(verify_node_id(me.node_id, me.public_key_bytes))

    def test_rejects_claimed_node_id_with_wrong_key(self):
        with tempfile.TemporaryDirectory() as temp:
            a = load_or_create_identity(Path(temp) / 'A')
            b = load_or_create_identity(Path(temp) / 'B')
            self.assertFalse(verify_node_id(a.node_id, b.public_key_bytes))
            self.assertFalse(verify_node_id(b'', a.public_key_bytes))

    def test_rejects_bad_public_key_length(self):
        for bad in (b'', b'abc', b'a' * 31, b'a' * 33):
            with self.assertRaises(ValueError):
                canonical_encode(bad)
        self.assertFalse(verify_node_id(b'\x00' * 32, b'abc'))

    def test_signature_valid_and_tampered_payload_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            a = load_or_create_identity(temp)
            message = b'hello DHT'
            sig = a.sign(message)
            self.assertTrue(verify_signature(a.public_key_bytes, message, sig))
            self.assertFalse(verify_signature(a.public_key_bytes, b'hello dht', sig))
            self.assertFalse(verify_signature(a.public_key_bytes, message, sig[:-1]))

    def test_signature_rejected_with_wrong_public_key(self):
        with tempfile.TemporaryDirectory() as temp:
            a = load_or_create_identity(Path(temp) / 'A')
            b = load_or_create_identity(Path(temp) / 'B')
            self.assertFalse(verify_signature(b.public_key_bytes, b'abc', a.sign(b'abc')))

    def test_corrupted_file_is_not_silently_replaced(self):
        with tempfile.TemporaryDirectory() as temp:
            place = Path(temp) / 'bad'
            place.mkdir()
            key_path = place / KEY_FILENAME
            key_path.write_bytes(b'NOT A PRIVATE KEY')
            with self.assertRaises(IdentityFileError):
                load_or_create_identity(place)
            self.assertEqual(key_path.read_bytes(), b'NOT A PRIVATE KEY')

    def test_other_key_algorithm_rejected(self):
        # A private key in a different format may be well-formed, yet wrong
        # for this protocol. Use a short Ed448 key if supported.
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / KEY_FILENAME
            key = Ed448PrivateKey.generate()
            path.write_bytes(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()))
            with self.assertRaises(IdentityFileError):
                load_or_create_identity(temp)

    def test_identity_repr_does_not_expose_private_pem(self):
        with tempfile.TemporaryDirectory() as temp:
            identity = load_or_create_identity(temp)
            self.assertNotIn('PRIVATE KEY', repr(identity))
            self.assertNotIn('BEGIN', repr(identity))

    def test_known_public_key_vector(self):
        # RFC 8032 Ed25519 test vector 1; validates our canonical encoding.
        seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc4'
                             '4449c5697b326919703bac031cae7f60')
        expected_public = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0'
                                         'ee172f3daa62325af021a68f707511a')
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw)
        self.assertEqual(public, expected_public)
        self.assertEqual(node_id_from_public_key(public), hashlib.sha256(expected_public).digest())


if __name__ == '__main__':
    unittest.main()
