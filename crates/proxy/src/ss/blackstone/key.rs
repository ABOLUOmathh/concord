use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use md5::{Digest, Md5};

use crate::ctx::BuildError;

pub(crate) const MARKER: &str = "#BLACKSTONE";
pub(crate) const METHOD: &str = "2022-blake3-aes-128-gcm";

fn invalid(message: impl std::fmt::Display) -> BuildError {
    BuildError::invalid(format!("ss2022 BLACKSTONE: {message}"))
}

/// The password without [`MARKER`] when the marker selects BLACKSTONE.
pub(crate) fn strip_marker<'a>(
    cipher: &str,
    password: &'a str,
) -> Result<Option<&'a str>, BuildError> {
    let Some(rest) = password.strip_suffix(MARKER) else {
        return Ok(None);
    };
    if cipher != METHOD {
        return Err(invalid(format_args!(
            "{MARKER} marker is only supported with {METHOD}"
        )));
    }
    if rest.is_empty() {
        return Err(invalid(format_args!(
            "empty password before {MARKER} marker"
        )));
    }
    Ok(Some(rest))
}

pub(crate) struct BlackstoneKey {
    pub(super) master: [u8; 16],
    /// The iPSKs ahead of the master, in config order.
    pub(super) identities: Vec<[u8; 16]>,
    /// What each identity header carries: the BLAKE3 prefix of the key after its own.
    pub(super) eih_hashes: Vec<[u8; 16]>,
    /// MD5 of the master's base64, sent in the fixed request header.
    pub(super) digest: [u8; 16],
}

impl BlackstoneKey {
    pub(crate) fn new(cipher: &str, password: &str) -> Result<Self, BuildError> {
        if cipher != METHOD {
            return Err(invalid(format_args!("unsupported cipher {cipher:?}")));
        }
        if password.split(':').count() < 2 {
            return Err(invalid(
                "password must contain at least identityPSK:masterPSK",
            ));
        }
        let keys = password
            .split(':')
            .enumerate()
            .map(|(i, part)| {
                let bytes = STANDARD.decode(part).map_err(|_| {
                    invalid(format_args!("password component {i} is not strict Base64"))
                })?;
                <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| {
                    invalid(format_args!(
                        "password component {i} decoded to {} bytes, want 16",
                        bytes.len()
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let Some((master, identities)) = keys.split_last() else {
            return Err(invalid(
                "password must contain at least identityPSK:masterPSK",
            ));
        };
        let eih_hashes = keys
            .iter()
            .skip(1)
            .map(|key| {
                let mut hash = [0; 16];
                blake3::Hasher::new()
                    .update(key)
                    .finalize_xof()
                    .fill(&mut hash);
                hash
            })
            .collect();
        Ok(BlackstoneKey {
            master: *master,
            identities: identities.to_vec(),
            eih_hashes,
            digest: Md5::digest(STANDARD.encode(master)).into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(b: u8) -> String {
        STANDARD.encode([b; 16])
    }

    fn err(cipher: &str, password: &str) -> String {
        BlackstoneKey::new(cipher, password)
            .err()
            .expect("an error")
            .to_string()
    }

    #[test]
    fn strip_marker_takes_the_exact_suffix_only() {
        let p = format!("{}:{}", k(0x11), k(0x22));
        let marked = format!("{p}#BLACKSTONE");
        assert_eq!(strip_marker(METHOD, &marked).unwrap(), Some(p.as_str()));
        for other in ["#blackstone", "#TESTSTONE", "#BLACKSTONEX", ""] {
            let password = format!("{p}{other}");
            assert_eq!(strip_marker(METHOD, &password).unwrap(), None, "{other}");
        }
    }

    #[test]
    fn strip_marker_refuses_other_ciphers() {
        assert!(strip_marker("aes-128-gcm", "x#BLACKSTONE").is_err());
    }

    #[test]
    fn strip_marker_refuses_an_empty_password() {
        assert!(strip_marker(METHOD, "#BLACKSTONE").is_err());
    }

    #[test]
    fn key_reads_identity_and_master() {
        let key = BlackstoneKey::new(METHOD, &format!("{}:{}", k(0x11), k(0x22))).unwrap();
        assert_eq!(key.identities, [[0x11; 16]]);
        assert_eq!(key.master, [0x22; 16]);
    }

    #[test]
    fn key_needs_an_identity_psk() {
        assert!(err(METHOD, &k(0x22)).contains("identityPSK:masterPSK"));
    }

    #[test]
    fn key_refuses_bad_components() {
        let cases = [
            (format!("EREREREREREREREREREREQ:{}", k(0x22)), "component 0"),
            (
                format!("ERERERERERERERERERERER==:{}", k(0x22)),
                "component 0",
            ),
            (
                format!("{}:IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=", k(0x11)),
                "component 1",
            ),
        ];
        for (password, want) in cases {
            let got = err(METHOD, &password);
            assert!(got.contains(want), "{password}: {got}");
        }
    }

    #[test]
    fn key_refuses_other_ciphers() {
        let password = format!("{}:{}", k(0x11), k(0x22));
        assert!(BlackstoneKey::new("2022-blake3-aes-256-gcm", &password).is_err());
    }

    #[test]
    fn key_digest_is_md5_of_the_master_base64() {
        let key = BlackstoneKey::new(METHOD, &format!("{}:{}", k(0x11), k(0x22))).unwrap();
        assert_eq!(hex::encode(key.digest), "1823716aac3df7ace9715d679bc0318a");
    }
}
