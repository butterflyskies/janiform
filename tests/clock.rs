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

/// The default reading advances with real time. A reading that stayed at
/// zero would pass the test below, and the own key ring's copy would never
/// age past its deadline, so D28's fail-closed rule would never fire
/// (review 2740, P2-2: the mutant "default `monotonic()` returns
/// `Duration::ZERO`" survived the other clock tests).
#[test]
fn the_default_monotonic_reading_advances_with_real_time() {
    let c = janiform::SystemClock;
    let a = c.monotonic();
    std::thread::sleep(Duration::from_millis(30));
    let b = c.monotonic();
    assert!(
        b.saturating_sub(a) >= Duration::from_millis(30),
        "{a:?} {b:?}"
    );
}

#[test]
fn the_default_monotonic_reading_never_goes_back() {
    let clock = janiform::SystemClock;
    let a = clock.monotonic();
    let b = clock.monotonic();
    assert!(b >= a);
}
