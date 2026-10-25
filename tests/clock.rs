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

#[test]
fn a_wall_clock_step_back_never_moves_the_monotonic_reading_back() {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let clock = ManualClock::new(t0);
    assert_eq!(clock.monotonic(), Duration::ZERO);
    clock.advance(Duration::from_secs(300));
    assert_eq!(clock.monotonic(), Duration::from_secs(300));
    // The wall clock rolls back four minutes; the monotonic reading stays.
    clock.set(t0 + Duration::from_secs(60));
    assert_eq!(clock.now(), t0 + Duration::from_secs(60));
    assert_eq!(clock.monotonic(), Duration::from_secs(300));
    clock.advance(Duration::from_secs(1));
    assert_eq!(clock.monotonic(), Duration::from_secs(301));
}

#[test]
fn the_default_monotonic_reading_never_goes_back() {
    let clock = janiform::SystemClock;
    let a = clock.monotonic();
    let b = clock.monotonic();
    assert!(b >= a);
}
