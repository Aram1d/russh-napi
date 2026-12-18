use crate::error::WrappedError;
use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;
use russh::keys::sk::SkKeyInfo;
use russh::keys::{HashAlg, PublicKeyBase64};

#[napi]
#[derive(Clone, Copy)]
pub enum HashAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl From<HashAlgorithm> for Option<HashAlg> {
    fn from(value: HashAlgorithm) -> Self {
        match value {
            HashAlgorithm::Sha1 => None,
            HashAlgorithm::Sha256 => Some(HashAlg::Sha256),
            HashAlgorithm::Sha512 => Some(HashAlg::Sha512),
        }
    }
}

#[napi]
#[derive(Clone)]
pub struct SshPublicKey {
    inner: russh::keys::PublicKey,
}

#[napi]
impl SshPublicKey {
    #[napi]
    pub fn algorithm(&self) -> String {
        self.inner.algorithm().to_string()
    }

    #[napi]
    pub fn fingerprint(&self) -> String {
        format!("{}", self.inner.fingerprint(HashAlg::Sha256))
    }

    #[napi]
    pub fn base64(&self) -> String {
        self.inner.public_key_base64()
    }

    #[napi]
    pub fn bytes(&self) -> Uint8Array {
        self.inner.public_key_bytes().into()
    }
}

impl From<russh::keys::PublicKey> for SshPublicKey {
    fn from(inner: russh::keys::PublicKey) -> Self {
        SshPublicKey { inner }
    }
}

#[napi]
#[derive(Clone)]
pub struct SshKeyPair {
    pub(crate) inner: russh::keys::PrivateKey,
}

#[napi]
impl SshKeyPair {
    #[napi]
    pub fn public_key(&self) -> SshPublicKey {
        self.inner.public_key().clone().into()
    }
}

#[napi]
pub fn parse_key(data: String, password: Option<String>) -> napi::Result<SshKeyPair> {
    russh::keys::decode_secret_key(&data, password.as_deref())
        .map_err(|e| WrappedError::from(russh::Error::from(e)).into())
        .map(|key| SshKeyPair { inner: key })
}

#[napi]
pub fn is_pageant_running() -> bool {
    #[cfg(windows)]
    return pageant::wmmessage::is_pageant_running();

    #[cfg(unix)]
    false
}

/// Parse a public key from OpenSSH format string (e.g., "ssh-ed25519 AAAA... comment")
#[napi]
pub fn parse_public_key(data: String) -> napi::Result<SshPublicKey> {
    russh::keys::PublicKey::from_openssh(&data)
        .map_err(|e| WrappedError::from(russh::Error::from(e)).into())
        .map(|key| SshPublicKey { inner: key })
}

impl SshPublicKey {
    pub fn inner(&self) -> &russh::keys::PublicKey {
        &self.inner
    }
}

/// A FIDO/U2F security key stub (`sk-ssh-ed25519@openssh.com` or
/// `sk-ecdsa-sha2-nistp256@openssh.com`), as written by `ssh-keygen -t ed25519-sk`
/// or `ssh-keygen -K`. It holds no private key material: only what is needed to
/// ask the authenticator to sign.
#[napi]
#[derive(Clone)]
pub struct SshSkKey {
    pub(crate) info: SkKeyInfo,
}

#[napi]
impl SshSkKey {
    #[napi]
    pub fn public_key(&self) -> SshPublicKey {
        self.info.public_key.clone().into()
    }

    #[napi]
    pub fn algorithm(&self) -> String {
        self.info.public_key.algorithm().to_string()
    }

    /// The FIDO application (relying party id), normally `ssh:`.
    #[napi]
    pub fn application(&self) -> String {
        // Never missing: `parse_sk_key` only gives `sk-*` keys, which all have one
        self.info.application().unwrap_or_default().to_owned()
    }

    /// Key flags from the stub (e.g. 0x04 = verify-required, 0x20 = resident).
    #[napi]
    pub fn flags(&self) -> u32 {
        self.info.flags as u32
    }

    /// The key handle / credential id.
    #[napi]
    pub fn key_handle(&self) -> Uint8Array {
        self.info.key_handle.as_bytes().to_vec().into()
    }
}

/// Parses an OpenSSH private key file holding a `sk-*` key.
///
/// Errors have a stable shape, like `parseKey`: `SkKey(NotSecurityKey(..))`,
/// `SkKey(PassphraseRequired)` or `SkKey(Key(..))` (for example a wrong passphrase).
#[napi]
pub fn parse_sk_key(data: String, password: Option<String>) -> napi::Result<SshSkKey> {
    SkKeyInfo::from_openssh(&data, password.as_deref().map(str::as_bytes))
        .map(|info| SshSkKey { info })
        .map_err(|e| napi::Error::new(napi::Status::GenericFailure, format!("SkKey({e:?})")))
}
