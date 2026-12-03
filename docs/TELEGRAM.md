# Telegram cipher contracts

TgCryptoRust supplies AES-256 modes and a CDN IV-construction helper. A Telegram
client still supplies the correct keys, protocol framing, randomness, integrity
checks and session state. The same AES primitive appears in several Telegram
protocols with different derivations and validation rules.

| Use | Primitive | Parameters | Validation outside this library |
| --- | --- | --- | --- |
| MTProto 2 encrypted messages | AES-256-IGE | Direction-derived 32-byte key and 32-byte IV | Message key, framing, padding, session, message ID, sequence and replay checks |
| Stateful transport encryption | AES-256-CTR | Transport-derived 32-byte key, 16-byte counter and residual byte offset | Transport handshake/framing and the enclosing protocol's authentication |
| CDN file ranges | AES-256-CTR | Server key and IV with a range-specific 32-bit counter suffix | Plaintext SHA-256 against trusted origin-supplied `fileHash` ranges |
| Passport secure values | AES-256-CBC | Key/IV derived from the value secret and value hash | Random-prefix structure and SHA-256 of the complete padded plaintext |

The modes add no padding and provide no independent authenticity. A successful
decryption call means that the cipher operation completed; it does not approve
the resulting bytes for use by an application.

## IGE state and MTProto 2

IGE uses a 32-byte IV containing two 16-byte blocks:

```text
iv = previous_ciphertext || previous_plaintext
C[i] = AES(key, P[i] XOR C[i-1]) XOR P[i-1]
P[i] = AES_inverse(key, C[i] XOR P[i-1]) XOR C[i-1]
```

Both chaining blocks advance after each block. Reversing their order produces
different ciphertext. Rust `_into` APIs update their IV; Python one-shot IGE
functions use a private IV copy. `Ige256` retains both blocks between calls.
Use separate objects for encryption and decryption and a fresh derived IV for
each independent MTProto message.

For MTProto 2 client/server messages, client-to-server uses `x = 0` and
server-to-client uses `x = 8`. With a 256-byte Telegram authorization key and
the 16-byte `msg_key`, the SHA-256 derivation is as follows.

```text
a = SHA256(msg_key || auth_key[x : x+36])
b = SHA256(auth_key[40+x : 76+x] || msg_key)
aes_key = a[0:8] || b[8:24] || a[24:32]
aes_iv  = b[0:8] || a[8:24] || b[24:32]

msg_key = SHA256(auth_key[88+x : 120+x] || padded_plaintext)[8:24]
```

The MTProto message has an 8-byte `auth_key_id` (the final eight bytes of
`SHA1(auth_key)`) and a 16-byte `msg_key` followed by the IGE ciphertext.
The client passes only the ciphertext to IGE after removing the enclosing
transport framing. The encrypted plaintext
contains the salt, session ID, message ID, sequence number, body length, body,
and random padding. The padding is 12 through 1024 bytes, including enough
bytes to align the complete plaintext to 16 bytes. The serialized body length
must align to four bytes. Recompute `msg_key` over the entire decrypted
plaintext, including its padding.

On receive, validate framing and the authorization key selection before IGE
decryption. Verify the recomputed message key with a constant-time comparison
and validate decrypted lengths, padding, session and salt, message ID and time,
direction, sequence, and replay rules before dispatching the body. These checks
belong to the client. Secret Chat messages use a separate framing and direction
convention.

## Generic CTR and TgCrypto compatibility

Generic CTR encrypts successive big-endian 128-bit counter blocks. Its one-byte
`state` is the next offset within the current 16-byte keystream block, in
`0..15`. A partially consumed block retains its current counter; finishing that
block increments the counter with carry across all 16 bytes and resets the
offset to zero. Preserve both the counter and offset when splitting a stream.

Python CTR functions accept `bytes` or `bytearray` independently for data, key,
IV and state. Mutable IV/state advance in place; immutable IV/state make a
one-shot call. If only one carry argument is mutable, the caller must preserve
the other carry component itself. `Ctr256.update` keeps the complete carry
internally and expands its key once.

Mutable payloads are snapshotted before native processing. Buffer exports pin
mutable data and carry buffers until the operation/write-back ends; they
prevent resizing, not another thread overwriting existing bytes. Synchronize
shared carry buffers and avoid overlapping calls on a stream object.

The generic low-level API preserves TgCrypto's wrapping-counter behavior.
Callers must prevent counter-space exhaustion and must never use the same
key/counter keystream for different plaintexts. Backend acceleration and Rayon
parallelism do not change the stream's counter ordering.

## Obfuscated TCP transport

The client maintains separate CTR states for outgoing and incoming bytes.
TDLib takes the outgoing key and IV from `header[8:56]` and the incoming key
and IV from the same slice of the reversed 64-byte header. Each
slice starts with the 32-byte key and ends with the 16-byte IV. The proxy
variant also mixes the proxy secret into each key.

The outgoing CTR stream encrypts the entire 64-byte header. The client sends
the first 56 bytes of the original header followed by the last eight bytes of
the encrypted header. The next outgoing byte therefore starts at keystream
offset 64, and the incoming CTR state starts at offset zero. Continue each
stream across frames on that connection. `Ctr256` can maintain this state while
the client handles the header, transport flags, framing, and proxy handshake.
[TDLib obfuscated transport](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/mtproto/TcpTransport.cpp#L84-L142)

## CDN file ranges

Telegram CDN ranges have a specific IV rule. For an aligned starting byte
offset, retain the server IV's first 12 bytes and **replace** its last four
bytes with the big-endian integer `offset // 16`. Adding that number to the
original server IV tail is incorrect.

```python
import tgcryptors

def decrypt_cdn_range(ciphertext: bytes, key: bytes, server_iv: bytes,
                      offset: int) -> bytes:
    if offset + len(ciphertext) > 2**36:
        raise ValueError("CDN range exceeds its counter space")
    iv = tgcryptors.cdn256_iv(server_iv, offset)
    return tgcryptors.ctr256_decrypt(ciphertext, key, iv, b"\0")
```

`cdn256_iv` validates a 16-byte IV, a nonnegative aligned offset, and a block
index representable as `u32`: `0 <= offset < 2**36` and `offset % 16 == 0`.
The Rust helper returns `Result<[u8; 16], CdnOffsetError>`. Python raises
`ValueError` for invalid alignment/counter-domain/IV length and `OverflowError`
when an offset cannot be represented as an unsigned 64-bit integer.

The helper validates the starting offset. To stay within the counter space,
require `offset + len(ciphertext) <= 2**36` and apply Telegram's download
request limits separately. CTR can decrypt a partial final block. For a slice that
starts inside an AES block, decrypt from an aligned boundary and discard the
preceding plaintext bytes.

The example only performs decryption. Buffer the relevant plaintext range and
verify SHA-256 against authenticated origin-supplied `fileHash` metadata before
consuming it. Hash ranges and download chunks can have different boundaries;
an arbitrary chunk cannot be validated using a hash of a larger range alone.
Handle redirects, reuploads, hash retrieval and retries at the client layer.

## Passport CBC

Passport value encryption uses a random prefix followed by the value:

```text
padded_value = random_prefix || value
value_hash = SHA256(padded_value)
material = SHA512(value_secret || value_hash)
aes_key = material[0:32]
aes_iv  = material[32:48]
ciphertext = AES_256_CBC(aes_key, aes_iv, padded_value)
```

The prefix's first byte encodes its complete length, including that byte.
The documented prefix-length domain is 32 through 255. TDLib chooses the
shortest length of at least 32 bytes that aligns the complete plaintext to
16 bytes. That gives a prefix of 32–47 bytes, with random bytes after the
length byte. CBC processes those bytes as part of the plaintext.
[TDLib prefix generation](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/telegram/SecureStorage.cpp#L83-L89)

After decrypting, check the prefix length and payload bounds and verify the
SHA-256 of the complete padded value against its trusted hash before returning
the value. Deriving or wrapping the value secret with a password is a separate
operation; do not reuse the value-encryption derivation for it.

`Cbc256(key, iv).encrypt` and `.decrypt` amortize key expansion across aligned
chunks of one value. An invalid-length chunk leaves the stream state unchanged.
Use separate instances for the two directions; create a fresh instance with
the appropriate IV for each independent value. These stream methods neither
construct the Passport prefix nor verify its hash.

## Reference review and scope

The review inspected [WarpCrypto 2.2.0 at `d6adf6fd`](https://github.com/rjriajul/WarpCrypto/tree/d6adf6fd4d02b5881d8d6c5538c33444c23f5109)
for backend dispatch, stream/key reuse and API coverage. Its Apache-2.0 license
and NOTICE requirements apply to copied or derived source. The changes here
were implemented independently; WarpCrypto source was not copied. Its broader
MTProto packing/KDF surface does not establish complete protocol validation in
this library.

The development network proxy denied access to the live Telegram
specification pages. The protocol details were cross-checked against the TDLib
implementation at `d18edaa`.

- [IGE and generic AES modes](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/tdutils/td/utils/crypto.cpp#L476-L596)
- [MTProto 2 KDF](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/mtproto/KDF.cpp#L74-L104)
- [Client/server encrypted message layout](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/mtproto/Transport.cpp#L36-L75)
- [MTProto message authentication and padding](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/mtproto/Transport.cpp#L215-L290)
- [CDN counter construction](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/telegram/files/FileDownloader.cpp#L255-L265)
- [CDN hash verification](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/telegram/files/FileDownloader.cpp#L329-L382)
- [Passport secure storage](https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/telegram/SecureStorage.cpp#L340-L362)

See the published specifications for integration details.
[MTProto 2](https://core.telegram.org/mtproto/description),
[MTProto transports](https://core.telegram.org/mtproto/mtproto-transports),
[CDN](https://core.telegram.org/cdn), and
[Passport](https://core.telegram.org/passport/encryption).
See [SECURITY.md](../SECURITY.md) for implementation limits and
[AUDIT.md](AUDIT.md) for the local validation evidence.
