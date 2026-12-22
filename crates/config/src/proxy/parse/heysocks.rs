use super::*;

/// Keys a server-injected node may carry for its TLS/XHTTP form; this core carries xstream over plain TCP.
const UNUSED_KEYS: &[&str] = &[
    "network",
    "tls",
    "alpn",
    "client-fingerprint",
    "servername",
    "xhttp-opts",
    "uuid",
    "certificate",
    "private-key",
    "clover",
    "encryption",
    "skip-cert-verify",
];

pub(super) fn heysocks_xhttp_opts(f: &mut Fields<'_>) -> R<HeySocksXhttpOpts> {
    for key in UNUSED_KEYS {
        if f.has(key) {
            f.note_skipped(
                key,
                "xhttp nodes carry xstream over plain TCP; their TLS/XHTTP form is not supported yet",
            );
        }
    }
    let (server, port) = server_port(f)?;
    Ok(HeySocksXhttpOpts {
        server,
        port,
        password: f.req_string("password")?,
        cipher: f.string("cipher")?,
        udp_over_tcp: f.boolean("udp-over-tcp")?,
        udp_over_tcp_version: u8::try_from(f.u32("udp-over-tcp-version")?).unwrap_or(0),
        padding_len: f.string("padding-len")?,
        fake_net: headers(f, "fake-net")?,
        e: f.boolean("e")?,
        h: f.string("h")?,
    })
}

pub(super) fn onesocks_opts(f: &mut Fields<'_>) -> R<OneSocksOpts> {
    f.ignore("h", "onesocks nodes never read option h");
    let (server, port) = server_port(f)?;
    Ok(OneSocksOpts {
        server,
        port,
        password: f.req_string("password")?,
        cipher: f.string("cipher")?,
        udp_over_tcp: f.boolean("udp-over-tcp")?,
        udp_over_tcp_version: f.u32("udp-over-tcp-version")?,
        padding_len: f.string("padding-len")?,
        e: f.boolean("e")?,
    })
}
