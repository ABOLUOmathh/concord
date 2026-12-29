use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};

use concord_common::OutboundInfo;

const SERVER: &str = "<server>";

/// Why a delay test failed, fit for the log: no address of the node is left in it.
pub(crate) struct FailureNote {
    pub(crate) kind: &'static str,
    pub(crate) reason: String,
}

impl FailureNote {
    /// The test failed before it reached a node.
    pub(crate) fn unrouted(reason: impl Display) -> Self {
        Self {
            kind: "-",
            reason: redacted_reason(&reason.to_string(), ""),
        }
    }

    pub(crate) fn of(info: &OutboundInfo, reason: impl Display) -> Self {
        Self {
            kind: info.kind.wire_name(),
            reason: redacted_reason(&reason.to_string(), host(&info.addr)),
        }
    }
}

fn host(addr: &str) -> &str {
    match addr.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => addr.rsplit_once(':').map_or(addr, |(host, _)| host),
    }
}

/// The node's server and every IP address, with the port after either, read as `<server>`.
pub(crate) fn redacted_reason(reason: &str, server: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    let mut rest = reason;
    while !rest.is_empty() {
        let start = rest.find(|c: char| !is_separator(c)).unwrap_or(rest.len());
        let (gap, tail) = rest.split_at(start);
        out.push_str(gap);
        let end = tail.find(is_separator).unwrap_or(tail.len());
        let (token, after) = tail.split_at(end);
        let core = token.trim_end_matches([':', '.', ',']);
        if is_address(core, server) {
            out.push_str(SERVER);
            out.push_str(&token[core.len()..]);
        } else {
            out.push_str(&replace_whole(token, server));
        }
        rest = after;
    }
    out
}

fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '/' | '@' | '(' | ')' | '"' | '\'' | '<' | '>' | '=' | ',' | ';'
        )
}

fn is_address(token: &str, server: &str) -> bool {
    if token.parse::<IpAddr>().is_ok() || token.parse::<SocketAddr>().is_ok() {
        return true;
    }
    if server.is_empty() {
        return false;
    }
    let host = match token.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => token,
    };
    host.trim_start_matches('[').trim_end_matches(']') == server
}

/// Only where the server stands as a name of its own, so `a.test` leaves `a.test.cdn` alone.
fn replace_whole(token: &str, server: &str) -> String {
    if server.is_empty() {
        return token.to_string();
    }
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    while let Some(at) = rest.find(server) {
        let (before, found) = rest.split_at(at);
        let after = &found[server.len()..];
        let joined = |c: Option<char>| {
            c.is_some_and(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
        };
        if joined(before.chars().next_back()) || joined(after.chars().next()) {
            out.push_str(before);
            out.push_str(server);
        } else {
            out.push_str(before);
            out.push_str(SERVER);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::redacted_reason;

    #[test]
    fn a_reason_keeps_no_server_address() {
        assert_eq!(
            redacted_reason("connect to 1.2.3.4:443: connection refused", "1.2.3.4"),
            "connect to <server>: connection refused"
        );
        let host = redacted_reason("tls handshake with hk.example.net failed", "hk.example.net");
        assert_eq!(host, "tls handshake with <server> failed");
        let v6 = redacted_reason("[2001:db8::1]:8443 reset", "2001:db8::1");
        assert_eq!(v6, "<server> reset");
        let other = redacted_reason("dial tcp 10.0.0.7:80 and fe80::1 failed", "hk.example.net");
        assert_eq!(other, "dial tcp <server> and <server> failed");
        let url = redacted_reason("GET https://hk.example.net:8443/x failed", "hk.example.net");
        assert_eq!(url, "GET https://<server>/x failed");
    }

    #[test]
    fn a_reason_keeps_words_that_only_contain_the_server() {
        assert_eq!(
            redacted_reason("a.test.cdn refused a.test", "a.test"),
            "a.test.cdn refused <server>"
        );
        assert_eq!(redacted_reason("os error 111", ""), "os error 111");
    }
}
