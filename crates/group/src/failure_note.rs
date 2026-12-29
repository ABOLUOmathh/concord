use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};

use concord_common::OutboundInfo;

const SERVER: &str = "<server>";
const HOST: &str = "<host>";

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

/// The server, any IP address and its port read as `<server>`; another domain name as `<host>`.
pub(crate) fn redacted_reason(reason: &str, server: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    let mut rest = reason;
    while !rest.is_empty() {
        let start = rest.find(|c: char| !is_separator(c)).unwrap_or(rest.len());
        let (gap, tail) = rest.split_at(start);
        out.push_str(gap);
        let end = tail.find(is_separator).unwrap_or(tail.len());
        let (token, after) = tail.split_at(end);
        match address_span(token, server) {
            Some((from, to)) => {
                out.push_str(&token[..from]);
                out.push_str(SERVER);
                out.push_str(&token[to..]);
            }
            None => out.push_str(&redacted_names(token, server)),
        }
        rest = after;
    }
    out
}

fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '/' | '@' | '(' | ')' | '"' | '\'' | '<' | '>' | '=' | ',' | ';' | '{' | '}' | '|'
        )
}

fn address_span(token: &str, server: &str) -> Option<(usize, usize)> {
    let core = token.trim_end_matches([':', '.', ',']);
    if is_address(core, server) {
        return Some((0, core.len()));
    }
    let open = core.len() - core.trim_start_matches('[').len();
    let inner = core[open..].trim_end_matches([']', ':', '.', ',']);
    (!inner.is_empty() && is_address(inner, server)).then_some((open, open + inner.len()))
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
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .eq_ignore_ascii_case(server)
}

/// Each name in `token` on its own, so `a.test` inside `a.test.cdn` is not taken for the server.
fn redacted_names(token: &str, server: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    while !rest.is_empty() {
        let start = rest.find(is_name_char).unwrap_or(rest.len());
        let (gap, tail) = rest.split_at(start);
        out.push_str(gap);
        let end = tail.find(|c: char| !is_name_char(c)).unwrap_or(tail.len());
        let (run, after) = tail.split_at(end);
        let name = run.trim_end_matches('.');
        match name_label(name, server) {
            Some(label) => {
                out.push_str(label);
                out.push_str(&run[name.len()..]);
            }
            None => out.push_str(run),
        }
        rest = after;
    }
    out
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*')
}

fn name_label(name: &str, server: &str) -> Option<&'static str> {
    if (!server.is_empty() && name.eq_ignore_ascii_case(server)) || name.parse::<IpAddr>().is_ok() {
        return Some(SERVER);
    }
    is_domain(name).then_some(HOST)
}

fn is_domain(name: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name);
    let mut labels = name.split('.').rev();
    let top_level = labels.next().unwrap_or_default();
    let label =
        |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let mut rest = labels.peekable();
    rest.peek().is_some()
        && top_level.len() >= 2
        && top_level.bytes().all(|b| b.is_ascii_alphabetic())
        && rest.all(label)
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
    fn a_reason_keeps_no_name_the_node_is_reached_by() {
        let cert = redacted_reason(
            "certificate not valid for name \"sni.example.com\"; only for DnsName(\"*.cdn.example\")",
            "1.2.3.4",
        );
        assert_eq!(
            cert,
            "certificate not valid for name \"<host>\"; only for DnsName(\"<host>\")"
        );
        let listed = redacted_reason("tried [1.2.3.4:443, 5.6.7.8:443]", "hk.example.net");
        assert_eq!(listed, "tried [<server>, <server>]");
        let cased = redacted_reason("tls with HK.Example.NET failed", "hk.example.net");
        assert_eq!(cased, "tls with <server> failed");
        let joined = redacted_reason("addr:sni.example.com refused", "1.2.3.4");
        assert_eq!(joined, "addr:<host> refused");
    }

    #[test]
    fn a_reason_keeps_words_that_only_contain_the_server() {
        assert_eq!(
            redacted_reason("a.test.cdn refused a.test", "a.test"),
            "<host> refused <server>"
        );
        assert_eq!(redacted_reason("os error 111", ""), "os error 111");
    }
}
