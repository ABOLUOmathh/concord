use super::*;

pub(super) fn heysocks_xhttp_opts(f: &mut Fields<'_>) -> R<HeySocksXhttpOpts> {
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
