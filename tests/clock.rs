use std::time::{Duration, SystemTime};

use janiform::{Clock, ManualClock};

#[test]
fn manual_clock_moves_only_when_told() {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let clock = ManualClock::new(t0);
    assert_eq!(clock.now(), t0);
    clock.advance(Duration::from_secs(5));
    assert_eq!(clock.now(), t0 + Duration::from_secs(5));
    clock.set(t0);
    assert_eq!(clock.now(), t0);
}
