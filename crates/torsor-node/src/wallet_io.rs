use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::Sha3_384;
use torsor_crypto::Network;
use zeroize::Zeroizing;

use crate::error::{NodeError, Result};

pub(crate) const WALLET_FORMAT_VERSION: u32 = 2;
pub(crate) const KDF_SALT_LEN: usize = 16;
pub(crate) const SAVE_SALT_LEN: usize = 32;
pub(crate) const AEAD_NONCE_LEN: usize = 12;
const MAX_WALLET_FILE_BYTES: u64 = 1_048_576; // 1 MiB ceiling against OOM on corrupted files

/// Encrypted on-disk representation of a Torsor HD wallet (`Argon2id` + per-save `HKDF-SHA3-384`
/// subkey + `AES-256-GCM` with full metadata AAD authentication, ADR-0003).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WalletFileOnDisk {
    pub version: u32,
    pub network: Network,
    pub kdf_salt_hex: String,
    pub save_salt_hex: String,
    pub aead_nonce_hex: String,
    pub ciphertext_hex: String,
    pub next_receive_index: u32,
    pub next_change_index: u32,
    pub next_vault_index: u32,
}

/// Drop guard that deletes a temporary wallet file if writing/renaming fails mid-flight.
struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub(crate) fn derive_encryption_key(
    passphrase: &str,
    salt: &[u8; KDF_SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>> {
    let params =
        Params::new(32 * 1024, 3, 1, Some(32)).map_err(|_| NodeError::WalletCryptoFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| NodeError::WalletCryptoFailed)?;
    Ok(key)
}

pub(crate) fn derive_per_save_key(
    passphrase_key: &[u8; 32],
    save_salt: &[u8; SAVE_SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha3_384>::new(Some(save_salt), passphrase_key);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(b"TORS-WALLET-SAVE-v2", subkey.as_mut())
        .map_err(|_| NodeError::WalletCryptoFailed)?;
    Ok(subkey)
}

pub(crate) fn build_wallet_aad(
    version: u32,
    network: Network,
    kdf_salt: &[u8; KDF_SALT_LEN],
    save_salt: &[u8; SAVE_SALT_LEN],
    next_receive: u32,
    next_change: u32,
    next_vault: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(80);
    aad.extend_from_slice(b"TORS-WALLET-AAD");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.push(network as u8);
    aad.extend_from_slice(kdf_salt);
    aad.extend_from_slice(save_salt);
    aad.extend_from_slice(&next_receive.to_le_bytes());
    aad.extend_from_slice(&next_change.to_le_bytes());
    aad.extend_from_slice(&next_vault.to_le_bytes());
    aad
}

pub(crate) fn decode_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(hex_str).map_err(|_| NodeError::WalletCryptoFailed)?;
    bytes.try_into().map_err(|_| NodeError::WalletCryptoFailed)
}

/// Safely open and read a regular wallet file up to `MAX_WALLET_FILE_BYTES` (no metadata TOCTOU).
pub(crate) fn load_wallet_file(path: &Path) -> Result<WalletFileOnDisk> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_WALLET_FILE_BYTES {
        return Err(NodeError::WalletCryptoFailed);
    }
    let mut raw = Vec::new();
    file.take(MAX_WALLET_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_WALLET_FILE_BYTES {
        return Err(NodeError::WalletCryptoFailed);
    }
    let disk: WalletFileOnDisk = serde_json::from_slice(&raw)?;
    if disk.version != WALLET_FORMAT_VERSION {
        return Err(NodeError::WalletCryptoFailed);
    }
    Ok(disk)
}

pub(crate) struct DecryptedWalletMaterial {
    pub kdf_salt: [u8; KDF_SALT_LEN],
    pub passphrase_key: Zeroizing<[u8; 32]>,
    pub seed: Zeroizing<[u8; 32]>,
}

pub(crate) fn decrypt_seed(
    disk: &WalletFileOnDisk,
    passphrase: &str,
) -> Result<DecryptedWalletMaterial> {
    let kdf_salt: [u8; KDF_SALT_LEN] = decode_fixed(&disk.kdf_salt_hex)?;
    let save_salt: [u8; SAVE_SALT_LEN] = decode_fixed(&disk.save_salt_hex)?;
    let nonce_bytes: [u8; AEAD_NONCE_LEN] = decode_fixed(&disk.aead_nonce_hex)?;
    let ciphertext =
        hex::decode(&disk.ciphertext_hex).map_err(|_| NodeError::WalletCryptoFailed)?;

    let passphrase_key = derive_encryption_key(passphrase, &kdf_salt)?;
    let save_key = derive_per_save_key(&passphrase_key, &save_salt)?;
    let aad = build_wallet_aad(
        disk.version,
        disk.network,
        &kdf_salt,
        &save_salt,
        disk.next_receive_index,
        disk.next_change_index,
        disk.next_vault_index,
    );

    let cipher =
        Aes256Gcm::new_from_slice(save_key.as_ref()).map_err(|_| NodeError::WalletCryptoFailed)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| NodeError::WalletCryptoFailed)?,
    );

    let seed = Zeroizing::new(
        <[u8; 32]>::try_from(plaintext.as_slice()).map_err(|_| NodeError::WalletCryptoFailed)?,
    );
    Ok(DecryptedWalletMaterial {
        kdf_salt,
        passphrase_key,
        seed,
    })
}

/// Atomically encrypt and persist wallet metadata.
/// When `allow_overwrite == false`, uses non-clobbering `hard_link` + unlink so concurrent
/// wallet creation/restore can never silently overwrite an existing seed file.
#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_wallet_file(
    path: &Path,
    network: Network,
    master_seed_bytes: &[u8; 32],
    kdf_salt: &[u8; KDF_SALT_LEN],
    passphrase_key: &[u8; 32],
    next_receive_index: u32,
    next_change_index: u32,
    next_vault_index: u32,
    allow_overwrite: bool,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let mut save_salt = [0u8; SAVE_SALT_LEN];
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    let mut tmp_rand = [0u8; 8];
    getrandom::getrandom(&mut save_salt).map_err(|_| NodeError::WalletCryptoFailed)?;
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| NodeError::WalletCryptoFailed)?;
    getrandom::getrandom(&mut tmp_rand).map_err(|_| NodeError::WalletCryptoFailed)?;

    let save_key = derive_per_save_key(passphrase_key, &save_salt)?;
    let aad = build_wallet_aad(
        WALLET_FORMAT_VERSION,
        network,
        kdf_salt,
        &save_salt,
        next_receive_index,
        next_change_index,
        next_vault_index,
    );

    let cipher =
        Aes256Gcm::new_from_slice(save_key.as_ref()).map_err(|_| NodeError::WalletCryptoFailed)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: master_seed_bytes.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| NodeError::WalletCryptoFailed)?;

    let disk = WalletFileOnDisk {
        version: WALLET_FORMAT_VERSION,
        network,
        kdf_salt_hex: hex::encode(kdf_salt),
        save_salt_hex: hex::encode(save_salt),
        aead_nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
        next_receive_index,
        next_change_index,
        next_vault_index,
    };
    let encoded = serde_json::to_vec_pretty(&disk)?;

    let tmp_path = parent.join(format!(".torsor-wallet-{}.tmp", hex::encode(tmp_rand)));
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    drop(file);

    if allow_overwrite {
        fs::rename(&tmp_path, path)?;
        guard.disarm();
    } else {
        match fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                guard.disarm();
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(NodeError::WalletAlreadyExists(path.display().to_string()));
            }
            Err(e) => return Err(NodeError::Io(e)),
        }
    }

    #[cfg(unix)]
    if let Ok(dir_handle) = File::open(parent) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}
