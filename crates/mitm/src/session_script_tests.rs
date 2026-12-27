use super::*;

#[test]
fn one_chunked_frames_a_body_of_unknown_length_and_two_do_not() {
    let mut given = HeaderMap::new();
    let chunked = http::HeaderValue::from_static("chunked");
    given.append("transfer-encoding", chunked.clone());
    let seen = HeaderMap::new();
    assert!(!ambiguous_framing(&given, &seen, None));
    given.append("transfer-encoding", chunked);
    assert!(ambiguous_framing(&given, &seen, None));
}

#[test]
fn a_skipped_body_says_why_with_its_length_and_encoding() {
    let cap = 1_048_576;
    let mut headers = HeaderMap::new();
    assert_eq!(
        skip_reason(Unread::Declared(2_500_000), &headers, cap),
        "its declared length of 2500000 bytes passes the limit of 1048576"
    );
    assert_eq!(
        skip_reason(Unread::Grew, &headers, cap),
        "it passed the limit of 1048576 bytes as it was read"
    );
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert_eq!(
        skip_reason(Unread::Declared(2_500_000), &headers, cap),
        "its declared length of 2500000 bytes passes the limit of 1048576 (Content-Encoding: gzip)"
    );
    assert_eq!(
        skip_reason(Unread::Held(1_200_000), &headers, cap),
        "its body of 1200000 bytes passes the limit of 1048576 (Content-Encoding: gzip)"
    );
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("br"));
    assert_eq!(
        skip_reason(Unread::Encoding, &headers, cap),
        "its Content-Encoding br is not one it decodes"
    );
    headers.append(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert_eq!(
        skip_reason(Unread::Encoding, &headers, cap),
        "its Content-Encoding br, gzip is not one it decodes"
    );
    assert_eq!(
        skip_reason(Unread::Grpc, &HeaderMap::new(), cap),
        "it is gRPC, and the script takes text"
    );
    assert_eq!(
        skip_reason(Unread::NotText, &HeaderMap::new(), cap),
        "it is not UTF-8 text, which the script takes"
    );
}
