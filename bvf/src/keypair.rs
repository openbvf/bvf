use crate::errors::BvfError;
use crate::locked::Locked;
use crate::private_key_store;
use crate::public_key_format;
use libsodium_rs::crypto_box;
use libsodium_rs::ensure_init;

/// An X25519 keypair. The private key is mlocked and zeroized on drop.
pub struct Keypair {
    /// Base64-encoded public key with checksum prefix, suitable for
    /// passing to [`Encrypter::new`](crate::Encrypter::new).
    pub public_key: String,
    private_key: Locked<Vec<u8>>,
}

impl Keypair {
    /// Generates a new X25519 keypair.
    ///
    /// # Panics
    /// Panics if libsodium fails to initialize.
    /// # Errors
    /// Returns [`BvfError::MemoryLockFailed`] if `mlock` fails.
    pub fn generate() -> Result<Keypair, BvfError> {
        ensure_init().expect("Failed to initialize libsodium");
        let kp = crypto_box::KeyPair::generate();
        Ok(Keypair {
            public_key: public_key_format::encode(kp.public_key.as_bytes()),
            private_key: Locked::new(kp.secret_key.as_bytes().to_vec())?,
        })
    }

    /// Encrypts this keypair's private key under `passphrase` for storage.
    ///
    /// # Errors
    /// Returns [`BvfError::EncryptionFailed`] if key derivation or encryption fails.
    /// Returns [`BvfError::MemoryLockFailed`] if `mlock` fails.
    pub fn export_encrypted_private_key(
        &self,
        passphrase: Locked<String>,
    ) -> Result<Vec<u8>, BvfError> {
        private_key_store::export(&self.private_key, passphrase)
    }
}
