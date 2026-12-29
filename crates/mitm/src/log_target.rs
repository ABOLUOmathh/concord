/// What a MITM log line names an exchange by: its host and path, with the query, the fragment
/// and every path segment that reads as an id left out.
pub(crate) fn log_target(url: &str) -> String {
    let Ok(parsed) = url::Url::parse(url) else {
        return "<url>".to_string();
    };
    let Some(host) = parsed.host_str() else {
        return "<url>".to_string();
    };
    let path: Vec<&str> = parsed
        .path()
        .split('/')
        .map(|segment| {
            if reads_as_id(segment) {
                "<id>"
            } else {
                segment
            }
        })
        .collect();
    format!("{host}{}", path.join("/"))
}

fn reads_as_id(segment: &str) -> bool {
    let all = |test: fn(&u8) -> bool| segment.bytes().all(|byte| test(&byte));
    let any = |test: fn(&u8) -> bool| segment.bytes().any(|byte| test(&byte));
    let len = segment.len();
    (len >= ID_DIGITS && all(u8::is_ascii_digit))
        || (len >= ID_HEX && all(u8::is_ascii_hexdigit))
        || reads_as_uuid(segment)
        || (len >= ID_TOKEN
            && all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
            && any(u8::is_ascii_digit)
            && any(u8::is_ascii_uppercase)
            && any(u8::is_ascii_lowercase))
}

fn reads_as_uuid(segment: &str) -> bool {
    let groups: Vec<usize> = segment.split('-').map(str::len).collect();
    groups == [8, 4, 4, 4, 12]
        && segment
            .bytes()
            .all(|byte| byte == b'-' || byte.is_ascii_hexdigit())
}

/// Digits from this many on read as a number an account or an item is known by.
const ID_DIGITS: usize = 6;
/// Hex digits from this many on read as a hash or a token.
const ID_HEX: usize = 16;
/// Mixed-case base64url from this many on reads as a token.
const ID_TOKEN: usize = 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_target_keeps_the_host_and_the_path_not_ids_or_the_query() {
        assert_eq!(
            log_target(
                "https://youtubei.googleapis.com/youtubei/v1/browse?key=abc&prettyPrint=false"
            ),
            "youtubei.googleapis.com/youtubei/v1/browse"
        );
        assert_eq!(
            log_target("https://api.example.com/v2/user/123456789/feed"),
            "api.example.com/v2/user/<id>/feed"
        );
        assert_eq!(
            log_target("https://a.example.com/p/0f8e3c2a9b7d4e6f1a2b3c4d/x"),
            "a.example.com/p/<id>/x"
        );
        assert_eq!(
            log_target("https://a.example.com/u/550e8400-e29b-41d4-a716-446655440000"),
            "a.example.com/u/<id>"
        );
        assert_eq!(
            log_target("https://a.example.com/t/aZ3kQ9xY7mN2pL5vR8wT#top"),
            "a.example.com/t/<id>"
        );
        assert_eq!(
            log_target("https://a.example.com/notifications_settings_v2/12345"),
            "a.example.com/notifications_settings_v2/12345"
        );
        assert_eq!(log_target("https://a.example.com"), "a.example.com/");
        assert_eq!(log_target("not a url"), "<url>");
    }
}
