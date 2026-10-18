//! What a host's sink receives: an audit record names the point, the
//! outcome and the instant it was produced, and carries the reason and the
//! caller, and for a check the decision, action and resource, only when
//! janiform sets them.

use std::time::{Duration, SystemTime};

use janiform::{AuditOutcome, AuditPoint, AuditRecord};

#[test]
fn a_record_carries_the_instant_it_is_given() {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let rec = AuditRecord::new(AuditPoint::Logout, AuditOutcome::Rejected, at);
    assert_eq!(rec.point, AuditPoint::Logout);
    assert_eq!(rec.outcome, AuditOutcome::Rejected);
    assert_eq!(rec.at, at);
}

#[test]
fn a_new_record_has_no_reason_and_no_caller() {
    let rec = AuditRecord::new(AuditPoint::Login, AuditOutcome::Ok, SystemTime::UNIX_EPOCH);
    assert_eq!(rec.reason, None);
    assert_eq!(rec.subject, None);
    assert_eq!(rec.issuer, None);
}

#[test]
fn a_new_record_has_no_check_details() {
    let rec = AuditRecord::new(AuditPoint::Check, AuditOutcome::Ok, SystemTime::UNIX_EPOCH);
    assert_eq!(rec.decision, None);
    assert_eq!(rec.action, None);
    assert_eq!(rec.resource, None);
}
