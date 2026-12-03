//! AES-256-CBC (Cipher Block Chaining) mode.
//!
//! Telegram uses this mode for passport credentials.

use crate::aes256::{ExpandedKey, AES_BLOCK_SIZE};
use aes::cipher::{consts::U16, BlockCipherEncBackend, BlockCipherEncClosure, BlockSizeUser};
use rayon::prelude::*;

const PARALLEL_THRESHOLD: usize = 256 * 1024; // 256 KB
const CHUNK_SIZE: usize = 64 * 1024; // 64 KB per thread

struct CbcEncrypt<'a> {
    data: &'a [[u8; AES_BLOCK_SIZE]],
    dest: &'a mut [[u8; AES_BLOCK_SIZE]],
    iv: &'a mut [u8; AES_BLOCK_SIZE],
}

impl BlockSizeUser for CbcEncrypt<'_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for CbcEncrypt<'_> {
    #[inline]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let mut chain = aes::Block::from(*self.iv);
        for (input, output) in self.data.iter().zip(self.dest) {
            for (byte, input_byte) in chain.iter_mut().zip(input) {
                *byte ^= input_byte;
            }
            backend.encrypt_block_inplace(&mut chain);
            output.copy_from_slice(&chain);
        }
        self.iv.copy_from_slice(&chain);
    }
}

/// Encrypt aligned data into `dest` and update `iv` to the last ciphertext block.
///
/// # Panics
///
/// Panics if the buffers differ in length or if `data` is not a multiple of 16 bytes.
pub fn cbc256_encrypt_into(data: &[u8], key: &[u8; 32], iv: &mut [u8; 16], dest: &mut [u8]) {
    // Empty input is a no-op and does not need an expanded key.
    if data.is_empty() {
        assert!(dest.is_empty(), "Source and destination lengths must match");
        return;
    }
    let ek = ExpandedKey::new_encrypt(key);
    cbc256_encrypt_into_ek(data, &ek, iv, dest);
}

/// Encrypt aligned data using a pre-expanded key and advance `iv`.
///
/// Retaining the key avoids expanding it for each block-aligned streaming chunk.
/// Empty input leaves `iv` unchanged. No padding or authentication is added.
///
/// # Panics
///
/// Panics before modifying `iv` or `dest` if the buffer lengths differ or the
/// input length is not a multiple of 16 bytes.
pub fn cbc256_encrypt_into_ek(data: &[u8], ek: &ExpandedKey, iv: &mut [u8; 16], dest: &mut [u8]) {
    let len = data.len();
    assert_eq!(len, dest.len(), "Source and destination lengths must match");
    if len == 0 {
        return;
    }
    assert!(
        len.is_multiple_of(AES_BLOCK_SIZE),
        "Data length must be a multiple of {AES_BLOCK_SIZE} bytes, got {len}",
    );

    // CBC encryption depends on the preceding block. Select the AES backend
    // once and keep the chaining block in the loop.
    ek.encrypt_with_backend(CbcEncrypt {
        data: data.as_chunks().0,
        dest: dest.as_chunks_mut().0,
        iv,
    });
}

/// Decrypt aligned data into `dest` and update `iv` to the last ciphertext block.
///
/// # Panics
///
/// Panics if the buffers differ in length or if `data` is not a multiple of 16 bytes.
pub fn cbc256_decrypt_into(data: &[u8], key: &[u8; 32], iv: &mut [u8; 16], dest: &mut [u8]) {
    if data.is_empty() {
        assert!(dest.is_empty(), "Source and destination lengths must match");
        return;
    }
    let dk = ExpandedKey::new_decrypt(key);
    cbc256_decrypt_into_ek(data, &dk, iv, dest);
}

/// Decrypt aligned data using a pre-expanded key and advance `iv`.
///
/// The next IV is the last input ciphertext block, including when large inputs
/// use parallel decryption. Empty input leaves `iv` unchanged. The caller must
/// validate the protocol's integrity checks before using decrypted plaintext.
///
/// # Panics
///
/// Panics before modifying `iv` or `dest` if the buffer lengths differ or the
/// input length is not a multiple of 16 bytes.
pub fn cbc256_decrypt_into_ek(data: &[u8], dk: &ExpandedKey, iv: &mut [u8; 16], dest: &mut [u8]) {
    let len = data.len();
    assert_eq!(len, dest.len(), "Source and destination lengths must match");
    if len == 0 {
        return;
    }
    assert!(
        len.is_multiple_of(AES_BLOCK_SIZE),
        "Data length must be a multiple of {AES_BLOCK_SIZE} bytes, got {len}",
    );

    if len < PARALLEL_THRESHOLD {
        cbc256_decrypt_internal(data, dest, dk, iv);
    } else {
        dest.par_chunks_mut(CHUNK_SIZE)
            .enumerate()
            .for_each(|(chunk_idx, dest_chunk)| {
                let start = chunk_idx * CHUNK_SIZE;
                let end = start + dest_chunk.len();
                let local_iv: &[u8] = if chunk_idx == 0 {
                    &*iv
                } else {
                    // CBC decryption needs the previous ciphertext block as the local IV.
                    &data[start - AES_BLOCK_SIZE..start]
                };
                cbc256_decrypt_internal(&data[start..end], dest_chunk, dk, local_iv);
            });
    }

    iv.copy_from_slice(&data[len - AES_BLOCK_SIZE..]);
}

/// Decrypt one aligned CBC slice.
///
/// `initial_iv` must be the ciphertext block that precedes `data`, or the
/// external IV for the first slice.
fn cbc256_decrypt_internal(data: &[u8], dest: &mut [u8], dk: &ExpandedKey, initial_iv: &[u8]) {
    // Decrypt independent blocks directly into dest, at the backend's batch
    // width. Finish CBC by XORing with the preceding ciphertext block.
    dk.decrypt_blocks(data, dest);
    let (first_block, remaining) = dest.split_at_mut(AES_BLOCK_SIZE);
    for (byte, &chain) in first_block.iter_mut().zip(initial_iv) {
        *byte ^= chain;
    }
    for (byte, &chain) in remaining.iter_mut().zip(data) {
        *byte ^= chain;
    }
}

/// Encrypt aligned data and return the ciphertext.
#[must_use]
pub fn cbc256_encrypt(data: &[u8], key: &[u8; 32], iv: &mut [u8; 16]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    cbc256_encrypt_into(data, key, iv, &mut out);
    out
}

/// Decrypt aligned data and return the plaintext.
#[must_use]
pub fn cbc256_decrypt(data: &[u8], key: &[u8; 32], iv: &mut [u8; 16]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    cbc256_decrypt_into(data, key, iv, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; 32] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(0x42))
    }

    fn test_iv() -> [u8; 16] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(0x24))
    }

    #[test]
    fn test_cbc256_roundtrip() {
        let key = test_key();
        let iv = test_iv();
        let data: Vec<u8> = (0..128).map(|i| (i & 0xff) as u8).collect();

        let mut enc_iv = iv;
        let encrypted = cbc256_encrypt(&data, &key, &mut enc_iv);

        let mut dec_iv = iv;
        let decrypted = cbc256_decrypt(&encrypted, &key, &mut dec_iv);

        assert_eq!(data, decrypted);
    }

    #[test]
    fn test_cbc256_large_roundtrip() {
        // Exercises the parallel decryption path.
        let key = test_key();
        let iv = test_iv();
        let data: Vec<u8> = (0..512 * 1024).map(|i| (i & 0xff) as u8).collect();

        let mut enc_iv = iv;
        let encrypted = cbc256_encrypt(&data, &key, &mut enc_iv);

        let mut dec_iv = iv;
        let decrypted = cbc256_decrypt(&encrypted, &key, &mut dec_iv);

        assert_eq!(data, decrypted);
        assert_eq!(enc_iv, dec_iv);
        assert_eq!(&dec_iv, encrypted.last_chunk::<16>().unwrap());
    }

    #[test]
    #[should_panic(expected = "multiple of 16 bytes")]
    fn test_cbc256_rejects_non_aligned_input() {
        let key = test_key();
        let mut iv = test_iv();
        let data = vec![0u8; 15];
        let mut out = vec![0u8; data.len()];

        cbc256_encrypt_into(&data, &key, &mut iv, &mut out);
    }
}
