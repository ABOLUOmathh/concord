use super::*;

#[test]
fn a_saved_header_reads_back_as_it_was_written() {
    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(HomeDir::new(dir.path()));
    let (body, _) = write_body(
        &home,
        Content {
            profile: b"mode: rule\n".to_vec(),
            ..Content::default()
        },
    )
    .unwrap();
    let unsaved = SavedController {
        secret: None,
        ..SavedController::default()
    };
    let mut header = Header::new(
        &CoreOptions::default(),
        unsaved,
        BTreeMap::from([("G".to_owned(), "DIRECT".to_owned())]),
    );
    header.body = Some(body.clone());
    assert_eq!(save_header(&home, &header).unwrap(), Durable::Yes);
    assert_eq!(read_header(&home).unwrap(), header);
    assert_eq!(read_body(&home, &body).unwrap().profile, b"mode: rule\n");
}
