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

/// A segment is a route word when every part between `.`, `_` and `-` is letters, a number of
/// fewer than six digits, or letters with at most two digits after them (`v2`, `html5`).
/// Anything else, an encoded or punctuated segment included, may carry a token.
fn reads_as_id(segment: &str) -> bool {
    !segment.split(['.', '_', '-']).all(reads_as_route_part)
}

fn reads_as_route_part(part: &str) -> bool {
    let letters = part.bytes().take_while(u8::is_ascii_alphabetic).count();
    let digits = part.len() - letters;
    let rest = part.get(letters..).unwrap_or_default();
    rest.bytes().all(|byte| byte.is_ascii_digit())
        && if letters == 0 {
            digits < ID_DIGITS
        } else {
            digits <= SUFFIX_DIGITS
        }
}

const ID_DIGITS: usize = 6;
const SUFFIX_DIGITS: usize = 2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_target_keeps_the_host_and_the_path_not_ids_or_the_query() {
        assert_eq!(
            log_target("https://api.example.com/youtubei/v1/browse?key=abc&prettyPrint=false"),
            "api.example.com/youtubei/v1/browse"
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
        assert_eq!(
            log_target("https://cdn.example.com/libs/jquery-3.6.0.min.js"),
            "cdn.example.com/libs/jquery-3.6.0.min.js"
        );
        assert_eq!(log_target("https://a.example.com"), "a.example.com/");
    }

    #[test]
    fn a_log_target_leaves_out_every_segment_that_is_not_a_route_word() {
        assert_eq!(
            log_target(
                "https://a.example.com/s/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl/x"
            ),
            "a.example.com/s/<id>/x"
        );
        assert_eq!(
            log_target(
                "https://chat.example.com/bot123456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage"
            ),
            "chat.example.com/<id>/sendMessage"
        );
        assert_eq!(
            log_target("https://a.example.com/users/someone@example.com/inbox"),
            "a.example.com/users/<id>/inbox"
        );
        assert_eq!(
            log_target("https://a.example.com/share/k3j9x8q2m4z7w1v5/view"),
            "a.example.com/share/<id>/view"
        );
        assert_eq!(
            log_target("https://a.example.com/q/caf%C3%A9/x"),
            "a.example.com/q/<id>/x"
        );
        assert_eq!(log_target("not a url"), "<url>");
    }
}
