"""Synthetic fixtures for the documented Telegram cipher inputs."""

from hashlib import sha1, sha256, sha512
from struct import pack
import unittest

import tgcryptors


class TelegramModeTests(unittest.TestCase):
    def test_mtproto_2_aes_ige_packet_in_both_directions(self) -> None:
        # Fixed synthetic inputs and ciphertexts produced by OpenSSL AES_ige_encrypt.
        auth_key = bytes(range(256))
        auth_key_id = sha1(auth_key).digest()[-8:]
        for x, expected_packet in (
            (
                0,
                "32d1586ea457dfc83a3c283274c1faf7f1f1b73f12857d598c4561dec15be051c"
                "034f4418510bc813df8e527e250968296940ec71cc3f20865f6df9322feebfb1bc"
                "4e469cbfaf8e4",
            ),
            (
                8,
                "32d1586ea457dfc8ab6c93b17ee6da2d7ad93864ceb756b5f1ab69452642ce5ca"
                "32c845c8d0740140e0ef81733f79a8ddade168f0c20f32cd94d8c0d56769fe122"
                "fe667df3e68e62",
            ),
        ):
            with self.subTest(direction=x):
                message_id = 0x6700000000000000 + (x != 0)
                # Salt, session ID, message ID, sequence, body length, boolTrue.
                message = pack("<qqqiiI", 0x76543210, 0x01234567, message_id, 1, 4, 0x997275B5)
                padded = message + bytes(range(12))
                msg_key = sha256(auth_key[88 + x : 120 + x] + padded).digest()[8:24]
                a = sha256(msg_key + auth_key[x : x + 36]).digest()
                b = sha256(auth_key[40 + x : 76 + x] + msg_key).digest()
                key = a[:8] + b[8:24] + a[24:]
                iv = b[:8] + a[8:24] + b[24:]

                packet = bytes.fromhex(expected_packet)
                encrypted = tgcryptors.ige256_encrypt(padded, key, iv)
                self.assertEqual(auth_key_id + msg_key + encrypted, packet)
                self.assertEqual(tgcryptors.ige256_decrypt(packet[24:], key, iv), padded)

    def test_passport_aes_cbc_random_prefix_fixture(self) -> None:
        # The prefix contents are fixed for this fixture. OpenSSL enc used -nopad.
        value = b"passport fixture value!"
        value_secret = b"\xfd" + bytes(range(1, 32))
        prefix_len = 32 + (-len(value) % 16)
        padded = bytes([prefix_len]) + bytes(range(1, prefix_len)) + value
        value_hash = sha256(padded).digest()
        self.assertEqual(
            value_hash.hex(),
            "64a100092a3b92c04dcd5e1c26a61c5fe574b4395c104c47f241831fe6d19f93",
        )
        material = sha512(value_secret + value_hash).digest()
        key, iv = material[:32], material[32:48]
        ciphertext = bytes.fromhex(
            "47deb099748a007f10adbec97a6aec5415da46eee7f9b860d03915084856d0d087"
            "9ed400beb21ce90feda76307e22a5a3aa2717b10009eb5747c62c34f85d65e"
        )
        self.assertEqual(tgcryptors.cbc256_encrypt(padded, key, iv), ciphertext)
        decoded = tgcryptors.cbc256_decrypt(ciphertext, key, iv)
        self.assertEqual(sha256(decoded).digest(), value_hash)
        self.assertEqual(decoded[decoded[0] :], value)
