//! Exercises atomic validation, hierarchical records and lifecycle rules [#209].
use super::*;
/// Parse a report framed with the two-byte string terminator.
fn report(body: &str) -> Report {
    parse(body.as_bytes(), body.len() + 9).unwrap()
}
/// Replacement drops old fields, while clear removes only the addressed subtree.
#[test]
fn replaces_and_inherits_then_clears_subtree() {
    let mut records = Records::default();
    records.apply(report("state=working:app=build"));
    records.apply(report(
        "state=blocked:id=test/a:kind=question:msg=V2h5Pw:progress=10",
    ));
    assert_eq!(records.app(&records.records()[1]), Some("build"));
    records.apply(report("state=done:id=test/a"));
    let record = &records.records()[1];
    assert_eq!(record.msg, None);
    assert_eq!(record.kind, None);
    assert_eq!(record.progress, None);
    records.apply(report("state=idle:id=test/abc"));
    records.apply(report("state=clear:id=test/a"));
    assert_eq!(records.records().len(), 2);
    records.apply(report("state=clear:id=test"));
    assert_eq!(records.records().len(), 1);
    records.reset();
    assert_eq!(records.records(), []);
}
/// Malformed ids and invalid text cannot partially update records.
#[test]
fn validates_every_pair_before_mutation() {
    for body in [b"state=done:id=!".as_slice(), b"state=clear:id=\xff"] {
        assert!(
            parse(body, body.len() + 9).is_none(),
            "an explicit malformed id cannot fall back to root"
        );
    }
    for body in [
        "state=done:id=",
        "state=done:id=a//b",
        "state=done:id=/a",
        "state=done:msg=@@@@",
        "state=done:msg=AA==",
        "state=done:msg=Cg==",
        "state=done:msg=woc=",
        "state=done:title=/w==",
        "state=future",
        "msg=SGk=",
        "state=done:msg=A",
        "state=done:msg=AA==:msg=SGk=",
    ] {
        // An invalid character makes a malformed pair skippable; decoding errors
        // and control characters in syntactically valid text reject the report.
        if body.ends_with("@@@@") {
            assert!(parse(body.as_bytes(), body.len() + 9).is_some());
        } else {
            assert!(parse(body.as_bytes(), body.len() + 9).is_none(), "{body}");
        }
    }
    assert!(parse(b"state=done", MAX_SEQUENCE + 1).is_none());
    assert!(
        parse(
            format!("state=done:msg={}", "A".repeat(2733)).as_bytes(),
            3000
        )
        .is_none()
    );
    assert!(parse(format!("state=done:id={}", "a".repeat(33)).as_bytes(), 100).is_none());
    assert!(parse(b"state=done:id=a/b/c/d/e/f/g/h/i", 100).is_none());
    assert!(parse(b"state=done:abcdefghijklmnopq=x", 100).is_none());
}
/// Whitespace and malformed optional fields leave the report usable.
#[test]
fn duplicates_whitespace_unknown_and_optional_values() {
    assert!(matches!(
        parse(b"state=done:future=\xff", 30),
        Some(Report::Replace(_))
    ));
    let Report::Replace(r) = report(
        "garbage: state = working :new=ok:state=blocked:kind=unknown:progress=101:app=:msg=SGk",
    ) else {
        panic!()
    };
    assert_eq!(r.state, State::Blocked);
    assert_eq!(r.msg.as_deref(), Some("Hi"));
    assert_eq!((r.kind, r.progress, r.app), (None, None, None));
    assert_eq!(report("?"), Report::Query);
    assert!(parse(b"?:states=idle", 30).is_none());
}

/// An invalid duplicate must not hide the last valid value.
#[test]
fn malformed_duplicate_pairs_preserve_prior_valid_fields() {
    let cases = [
        (
            "state=working:state=future",
            State::Working,
            None,
            None,
            None,
        ),
        (
            "state=working:progress=40:progress=101",
            State::Working,
            None,
            Some(40),
            None,
        ),
        (
            "state=blocked:kind=question:kind=unknown",
            State::Blocked,
            Some(Kind::Question),
            None,
            None,
        ),
        (
            "state=working:app=build:app=foo/bar",
            State::Working,
            None,
            None,
            Some("build"),
        ),
    ];
    let mismatches: Vec<_> = cases
        .into_iter()
        .filter_map(|(body, state, kind, progress, app)| {
            match parse(body.as_bytes(), body.len() + 9) {
                Some(Report::Replace(record))
                    if record.state == state
                        && record.kind == kind
                        && record.progress == progress
                        && record.app.as_deref() == app =>
                {
                    None
                }
                actual => Some((body, actual)),
            }
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "malformed duplicates replaced valid fields: {mismatches:?}"
    );
}

/// Eviction drops the oldest update, and a prompt retires only active states.
#[test]
fn bounded_lru_and_prompt_lifetimes() {
    let mut records = Records::default();
    for n in 0..MAX_RECORDS {
        records.apply(report(&format!("state=done:id=r{n}")));
    }
    records.apply(report("state=error:id=r0"));
    records.apply(report("state=blocked:id=extra:kind=auth"));
    assert_eq!(records.records().len(), MAX_RECORDS);
    assert!(!records.records().iter().any(|r| r.id == "r1"));
    records.prompt_or_exit();
    assert_eq!(records.records().len(), MAX_RECORDS - 1);
    assert!(
        records
            .records()
            .iter()
            .any(|r| r.id == "r0" && r.state == State::Error)
    );
}

#[test]
/// A record reconstructed from a frame still obeys the terminal report limits.
fn decoded_metadata_obeys_report_invariants() {
    let Some(Report::Replace(mut record)) = parse(b"state=working:id=a", 26) else {
        panic!("valid report");
    };
    assert!(record.valid());
    record.msg = Some("x".repeat(2049));
    assert!(!record.valid());
    record.msg = Some("unsafe\u{0085}text".into());
    assert!(!record.valid());
    record.msg = None;
    record.kind = Some(Kind::Permission);
    assert!(!record.valid());
    record.state = State::Blocked;
    assert!(record.valid());
    record.progress = Some(101);
    assert!(!record.valid());
    record.progress = None;
    record.id = "a//b".into();
    assert!(!record.valid());
}

/// Dense records remain within the aggregate retained-memory budget.
#[test]
fn j1692_dense_reports_are_bounded() {
    let mut store = Records::default();
    let message = STANDARD.encode([b'x'; 2048]);
    for id in 0..MAX_RECORDS {
        let body = format!("state=done:id={id}:msg={message}");
        store.apply(parse(body.as_bytes(), body.len() + 8).unwrap());
    }
    let heap = store.records.capacity() * std::mem::size_of::<Record>()
        + store
            .records()
            .iter()
            .map(|record| record.id.capacity() + record.msg.as_ref().unwrap().capacity())
            .sum::<usize>();
    assert!(heap <= 64 * 1024, "retained {heap} bytes");
    assert_eq!(store.records().last().unwrap().id, "63");
}
