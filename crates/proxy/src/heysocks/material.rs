use std::io;
use std::sync::Mutex;

use indexmap::IndexMap;
use md5::{Digest, Md5};
use shadowsocks::crypto::CipherKind;
use shadowsocks::crypto::v1::Cipher;

use crate::ctx::BuildError;
use crate::util::lock;

const IDENTITY_SUFFIX: &str = "do not hack this protocol please";
const KEY_LEN: usize = 16;
const MAX_FAKE: usize = 128;

#[derive(Clone, Copy)]
pub(super) enum Net {
    Tcp,
    #[allow(dead_code, reason = "native UDP uses this in the UDP change")]
    Udp,
}

pub(crate) struct Material {
    key: [u8; 16],
    identity: [u8; 16],
    fake_tcp: Vec<u8>,
    fake_udp: Vec<u8>,
    session: Mutex<Vec<u8>>,
}

fn invalid(message: impl std::fmt::Display) -> BuildError {
    BuildError::invalid(format!("xhttp: {message}"))
}

/// OpenSSL `EVP_BytesToKey` with MD5, one round, no salt.
pub(super) fn kdf(password: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

pub(super) fn validate_session(blob: &[u8]) -> io::Result<()> {
    let Some((&declared, rest)) = blob.split_first() else {
        return Err(io::Error::other("xhttp: empty session blob"));
    };
    if usize::from(declared) != rest.len() {
        return Err(io::Error::other(format!(
            "xhttp: malformed session blob: declared={declared} actual={}",
            rest.len()
        )));
    }
    Ok(())
}

fn fake_entry(fake_net: &IndexMap<String, String>, network: &str) -> Result<Vec<u8>, BuildError> {
    let Some(value) = fake_net.get(network).filter(|v| !v.is_empty()) else {
        return Ok(Vec::new());
    };
    let bytes =
        hex::decode(value).map_err(|e| invalid(format!("decode fake-net[{network:?}]: {e}")))?;
    if bytes.len() > MAX_FAKE {
        return Err(invalid(format!(
            "fake-net[{network:?}] is {} bytes, max {MAX_FAKE}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

impl Material {
    /// `cipher` empty means `aes-128-ctr`.
    pub(crate) fn new(
        cipher: &str,
        password: &str,
        fake_net: &IndexMap<String, String>,
    ) -> Result<Material, BuildError> {
        if !cipher.is_empty() && !cipher.eq_ignore_ascii_case("aes-128-ctr") {
            return Err(invalid(format!("unsupported cipher {cipher:?}")));
        }
        let mut parts = password.split(':');
        let (Some(secret), Some(session)) = (parts.next(), parts.next()) else {
            return Err(invalid("password must contain key:session"));
        };
        if secret.is_empty() {
            return Err(invalid("empty password key part"));
        }
        if session.is_empty() {
            return Err(invalid("empty password session part"));
        }
        let blob =
            hex::decode(session).map_err(|e| invalid(format!("decode session blob: {e}")))?;
        validate_session(&blob).map_err(|e| BuildError::invalid(e.to_string()))?;
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&kdf(secret, KEY_LEN));
        let mut h = Md5::new();
        h.update(secret.as_bytes());
        h.update(IDENTITY_SUFFIX.as_bytes());
        Ok(Material {
            key,
            identity: h.finalize().into(),
            fake_tcp: fake_entry(fake_net, "tcp")?,
            fake_udp: fake_entry(fake_net, "udp")?,
            session: Mutex::new(blob),
        })
    }

    pub(super) fn identity(&self) -> [u8; 16] {
        self.identity
    }

    pub(super) fn session(&self) -> Vec<u8> {
        lock(&self.session).clone()
    }

    pub(super) fn set_session(&self, blob: Vec<u8>) -> io::Result<()> {
        validate_session(&blob)?;
        *lock(&self.session) = blob;
        Ok(())
    }

    pub(super) fn fake(&self, net: Net) -> &[u8] {
        match net {
            Net::Tcp => &self.fake_tcp,
            Net::Udp => &self.fake_udp,
        }
    }

    pub(super) fn ctr(&self, iv: &[u8]) -> io::Result<Cipher> {
        if iv.len() != 16 {
            return Err(io::Error::other(format!(
                "xhttp: invalid AES-CTR IV length {}, want 16",
                iv.len()
            )));
        }
        Ok(Cipher::new(CipherKind::AES_128_CTR, &self.key, iv))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const KDF16: &str = "2ab96390c7dbe3439de74d0c9b0b1767";
    const KDF32: &str = "2ab96390c7dbe3439de74d0c9b0b1767adf283c81bd98472fc6d3a561d8b792b";
    const IDENTITY: &str = "999a09724026b815281c9e3cca32fddd";

    pub(crate) fn golden() -> Material {
        let fake: IndexMap<String, String> = [("tcp", "474554"), ("udp", "deadbeef")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Material::new("aes-128-ctr", "hunter2:03aabbcc", &fake).unwrap()
    }

    #[test]
    fn kdf_matches_go() {
        assert_eq!(hex::encode(kdf("hunter2", 16)), KDF16);
        assert_eq!(hex::encode(kdf("hunter2", 32)), KDF32);
    }

    #[test]
    fn identity_matches_go() {
        assert_eq!(hex::encode(golden().identity()), IDENTITY);
    }

    #[test]
    fn material_errors() {
        let none = IndexMap::new();
        let err = |cipher: &str, pw: &str, fake: &IndexMap<String, String>| {
            Material::new(cipher, pw, fake).err().map(|e| e.to_string())
        };
        let has = |got: Option<String>, want: &str| {
            let got = got.unwrap();
            assert!(got.contains(want), "{got:?} lacks {want:?}");
        };
        has(
            err("", "k", &none),
            "xhttp: password must contain key:session",
        );
        has(err("", ":00", &none), "xhttp: empty password key part");
        has(err("", "k:", &none), "xhttp: empty password session part");
        has(err("", "k:zz", &none), "xhttp: decode session blob");
        has(
            err("", "k:0201", &none),
            "xhttp: malformed session blob: declared=2 actual=1",
        );
        has(
            err("aes-256-ctr", "k:00", &none),
            "xhttp: unsupported cipher \"aes-256-ctr\"",
        );
        let big: IndexMap<String, String> =
            [("tcp".to_owned(), "00".repeat(129))].into_iter().collect();
        has(err("", "k:00", &big), "is 129 bytes, max 128");
        assert!(err("", "k:00:extra", &none).is_none());
    }

    #[test]
    fn session_updates_are_validated() {
        let m = golden();
        assert!(m.set_session(vec![5, 1]).is_err());
        assert_eq!(m.session(), vec![3, 0xaa, 0xbb, 0xcc]);
        m.set_session(vec![1, 9]).unwrap();
        assert_eq!(m.session(), vec![1, 9]);
        assert!(m.ctr(&[0; 15]).is_err());
    }
}
