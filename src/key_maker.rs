//! Making a new signing key without holding an async worker (ADR-0027
//! D125).
//!
//! An Ed25519 or ML-DSA key is 32 random bytes, read at once. An RSA key is
//! generated on tokio's blocking pool, and the callers of one handle share
//! the generation: one that finds it running waits for it, and all of them
//! get its key. Each then writes a ring of its own by compare-and-set, so one
//! write wins and the others read that ring. Only a compromise rotation
//! starts another beside it.
//!
//! A caller that is cancelled leaves its generation running, and the next
//! caller takes the key. So a client that gives up sooner than a key can be
//! made cannot stop one from being made, and repeated requests do not each
//! start a generation.
//!
//! **A key is never written twice.** The first caller to see a generation
//! end takes it out of the maker, before it writes the key. So a caller that
//! joined a generation did so before its key was in any ring, and it had
//! read its own ring before that: if the key has been written since, that
//! ring is stale and its compare-and-set conflicts.
//!
//! **A compromise rotation can tell the keys begun before it.** A caller
//! that waits for one of those still gets it, and may write it first. So the
//! maker keeps the ids of the last keys it made, of every algorithm, each
//! with the number of [`KeyMaker::forget`] calls before it was begun. A
//! write can stay under way while any number of keys are made, so it also
//! keeps the lowest such number among the ids it let go of. From then on a
//! key it does not know may be one of those, and it says so: a rotation may
//! drop another instance's new key for that, but keeps no earlier key for
//! want of its id.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use tokio::sync::watch;

use crate::issuer::SigningKeyError;
use crate::keys::{KeyState, PrivateKey, SigningAlgorithm, SigningKey};

/// How many of the last keys made the maker keeps the ids of. No answer
/// rests on its being enough: with fewer, a compromise rotation drops
/// another instance's new key more often.
pub(crate) const REMEMBERED: usize = 64;

/// What a generation leaves: nothing until it ends.
type Made = Option<Result<PrivateKey, String>>;

/// Generates an RSA key, on the thread it is called on.
type Generate = dyn Fn() -> Result<PrivateKey, String> + Send + Sync;

/// Makes the new signing keys of one handle.
pub(crate) struct KeyMaker {
    generate: Arc<Generate>,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    /// The generation a caller may join.
    making: Option<watch::Receiver<Made>>,
    /// How many times [`KeyMaker::forget`] was called.
    epoch: u64,
    /// Whether any key was begun.
    begun: bool,
    /// The epoch each of the last keys was begun in, and its id.
    made: VecDeque<(u64, String)>,
    /// The lowest epoch among the ids `made` no longer holds.
    evicted: Option<u64>,
}

impl State {
    fn begin(&mut self) -> u64 {
        self.begun = true;
        self.epoch
    }

    fn remember(&mut self, epoch: u64, key: &PrivateKey) {
        if self.made.len() == REMEMBERED {
            let oldest = self.made.pop_front().map(|(epoch, _)| epoch);
            self.evicted = self.evicted.into_iter().chain(oldest).min();
        }
        let key = SigningKey::from_private(key.clone(), SystemTime::UNIX_EPOCH, KeyState::Next);
        self.made.push_back((epoch, key.kid().to_string()));
    }
}

impl Default for KeyMaker {
    fn default() -> Self {
        Self::generating(|| {
            PrivateKey::generate(SigningAlgorithm::Rs256).map_err(|e| e.to_string())
        })
    }
}

impl KeyMaker {
    /// A maker whose RSA keys come from `generate`.
    pub(crate) fn generating(
        generate: impl Fn() -> Result<PrivateKey, String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            generate: Arc::new(generate),
            state: Arc::default(),
        }
    }

    /// A maker for tests, whose RSA keys are the fixed ones, in turn: a
    /// thread's makers share one count, so 60 keys made one after the other
    /// in a test all differ, and differ from fixed keys 0 to 5.
    #[cfg(test)]
    pub(crate) fn fixed() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        thread_local! {
            static MADE: Arc<AtomicUsize> = Arc::default();
        }
        let made = MADE.with(Arc::clone);
        Self::generating(move || {
            let i = 6 + made.fetch_add(1, Ordering::SeqCst) % 60;
            Ok(PrivateKey::fixed(SigningAlgorithm::Rs256, [i as u8; 32]))
        })
    }

    /// A new private key of `algorithm`.
    pub(crate) async fn make(
        &self,
        algorithm: SigningAlgorithm,
    ) -> Result<PrivateKey, SigningKeyError> {
        match algorithm {
            SigningAlgorithm::Rs256 => self.rs256().await.map_err(Into::into),
            SigningAlgorithm::Ed25519 | SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
                let epoch = self.state().begin();
                PrivateKey::generate(algorithm).inspect(|made| self.state().remember(epoch, made))
            }
        }
        .map_err(SigningKeyError::Random)
    }

    /// Forgets any generation begun so far, running or ended, so that no
    /// later call takes its key: after a compromise, a key that was in this
    /// process may have leaked with the rest. A call that already waits
    /// still gets it; [`KeyMaker::may_predate`] tells that key by the
    /// number this returns.
    pub(crate) fn forget(&self) -> u64 {
        let mut state = self.state();
        state.making = None;
        state.epoch += 1;
        state.epoch
    }

    /// Whether this maker may have begun the key `kid`, which is in a ring,
    /// before the [`KeyMaker::forget`] that returned `epoch`. A key whose id
    /// it does not hold is another instance's, unless it has let go of the
    /// id of any key begun before then: that key may be this one.
    pub(crate) fn may_predate(&self, epoch: u64, kid: &str) -> bool {
        let state = self.state();
        let begun = match state.made.iter().find(|(_, k)| k == kid) {
            Some((begun, _)) => Some(*begun),
            None => state.evicted,
        };
        begun.is_some_and(|begun| begun < epoch)
    }

    /// Whether this maker ever began a key.
    pub(crate) fn has_begun(&self) -> bool {
        self.state().begun
    }

    async fn rs256(&self) -> Result<PrivateKey, String> {
        let mut making = self.join();
        let made = match making.wait_for(Option::is_some).await {
            Ok(made) => made.clone().expect("the wait was for this"),
            Err(_) => Err("the RSA key generation stopped before it ended".into()),
        };
        let slot = &mut self.state().making;
        if slot.as_ref().is_some_and(|m| m.same_channel(&making)) {
            *slot = None;
        }
        made
    }

    /// The generation in the maker, or a new one.
    fn join(&self) -> watch::Receiver<Made> {
        let mut state = self.state();
        let epoch = state.begin();
        state
            .making
            .get_or_insert_with(|| {
                let (ended, making) = watch::channel(None);
                let (generate, state) = (self.generate.clone(), self.state.clone());
                tokio::task::spawn_blocking(move || {
                    let made = generate();
                    // Before any caller has the key, so before it is written.
                    if let Ok(made) = &made {
                        locked(&state).remember(epoch, made);
                    }
                    ended.send_replace(Some(made));
                });
                making
            })
            .clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        locked(&self.state)
    }
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    // Nothing that holds the lock leaves the state half changed if it panics.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    //! Mutants (ADR-0003), in `scripts/mutants-authorize.sh`: a generation
    //! on the caller's own thread (`rs256-on-worker`), one for each caller
    //! (`rs256-no-sharing`), its result given to later callers too
    //! (`rs256-key-kept`), a caller that clears another generation than the
    //! one it waited for (`rs256-clears-another`), and a key whose id is gone
    //! taken for another instance's (`rs256-compromise-evicted-id`).

    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use super::{KeyMaker, REMEMBERED};
    use crate::issuer::SigningKeyError;
    use crate::keys::{
        KeyState, PrivateKey, SigningAlgorithm, SigningAlgorithm::Rs256, SigningKey,
    };

    /// Holds each generation until a test lets it end.
    #[derive(Default)]
    struct Gate {
        /// The generations begun, and those let through.
        counts: Mutex<(usize, usize)>,
        changed: Condvar,
    }

    impl Gate {
        /// A maker whose generation `i` ends once `i + 1` are let through,
        /// with fixed key `i`.
        fn maker() -> (Arc<KeyMaker>, Arc<Gate>) {
            let gate = Arc::new(Gate::default());
            let held = gate.clone();
            let maker = KeyMaker::generating(move || {
                let mut counts = held.counts.lock().unwrap();
                let i = counts.0;
                counts.0 += 1;
                // The limit only ends a test that would otherwise hang.
                let limit = Duration::from_secs(20);
                let (_guard, wait) = held
                    .changed
                    .wait_timeout_while(counts, limit, |counts| counts.1 <= i)
                    .unwrap();
                if wait.timed_out() {
                    return Err("held too long".into());
                }
                Ok(key(i))
            });
            (Arc::new(maker), gate)
        }

        fn let_through(&self, n: usize) {
            self.counts.lock().unwrap().1 = n;
            self.changed.notify_all();
        }

        fn begun(&self) -> usize {
            self.counts.lock().unwrap().0
        }

        async fn until_begun(&self, n: usize) {
            while self.begun() < n {
                tokio::task::yield_now().await;
            }
        }
    }

    fn key(i: usize) -> PrivateKey {
        PrivateKey::fixed(Rs256, [i as u8; 32])
    }

    fn is(got: Result<PrivateKey, SigningKeyError>, i: usize) -> bool {
        got.is_ok_and(|got| got == key(i))
    }

    /// Asks for a key and is dropped as soon as it has to wait for one.
    async fn cancelled(maker: &KeyMaker) {
        tokio::select! {
            biased;
            _ = maker.make(Rs256) => panic!("the generation is held"),
            _ = std::future::ready(()) => {}
        }
    }

    /// On a runtime with one thread, the generation ends only if that
    /// thread is free to run the task that lets it. Callers that wait
    /// together share one generation, and the next caller has its own.
    #[tokio::test]
    async fn callers_share_one_generation_which_holds_no_worker() {
        let (maker, gate) = Gate::maker();
        let (a, b, _) = tokio::join!(maker.make(Rs256), maker.make(Rs256), async {
            gate.let_through(1)
        });
        assert!(is(a, 0) && is(b, 0));
        assert_eq!(gate.begun(), 1);
        gate.let_through(2);
        assert!(is(maker.make(Rs256).await, 1), "a key is given out once");
    }

    /// A caller dropped while it waits loses nothing: the next one takes the
    /// key its generation makes, whether that has ended by then or not.
    #[tokio::test]
    async fn a_cancelled_callers_generation_serves_the_next_one() {
        for ended_first in [false, true] {
            let (maker, gate) = Gate::maker();
            cancelled(&maker).await;
            gate.let_through(1);
            if ended_first {
                let mut making = maker.join();
                assert!(making.wait_for(Option::is_some).await.is_ok());
            }
            assert!(is(maker.make(Rs256).await, 0), "{ended_first}");
            assert_eq!(gate.begun(), 1, "{ended_first}");
        }
    }

    /// A generation begun before `forget` gives its key to no later caller.
    /// One that still waited for it gets it, and leaves the generation that
    /// took its place to the callers of that one.
    #[tokio::test]
    async fn no_caller_after_forget_takes_a_key_begun_before_it() {
        let (maker, gate) = Gate::maker();
        let ask = || {
            let maker = maker.clone();
            tokio::spawn(async move { maker.make(Rs256).await })
        };
        let before = ask();
        gate.until_begun(1).await;
        maker.forget();
        let after = ask();
        gate.until_begun(2).await;
        gate.let_through(1);
        assert!(is(before.await.unwrap(), 0));
        let joins = ask();
        tokio::task::yield_now().await;
        gate.let_through(2);
        assert!(is(after.await.unwrap(), 1));
        assert!(is(joins.await.unwrap(), 1));
        assert_eq!(gate.begun(), 2);
    }

    fn kid(key: &PrivateKey) -> String {
        let t = std::time::SystemTime::UNIX_EPOCH;
        let key = SigningKey::from_private(key.clone(), t, KeyState::Next);
        key.kid().to_string()
    }

    /// A key counts as begun before a `forget` by when it was begun, not by
    /// when it was made, whatever its algorithm.
    #[tokio::test]
    async fn a_key_is_told_by_the_forget_it_was_begun_before() {
        use SigningAlgorithm::{Ed25519, MlDsa65, MlDsa87};
        for algorithm in [Ed25519, MlDsa65, MlDsa87] {
            let maker = KeyMaker::default();
            assert!(!maker.has_begun());
            let old = kid(&maker.make(algorithm).await.unwrap());
            assert!(maker.has_begun());
            let first = maker.forget();
            let new = kid(&maker.make(algorithm).await.unwrap());
            assert!(maker.may_predate(first, &old));
            assert!(!maker.may_predate(first, &new));
            let second = maker.forget();
            assert!(maker.may_predate(second, &old) && maker.may_predate(second, &new));
            assert!(!maker.may_predate(first, &new), "{algorithm:?}");
        }

        let (maker, gate) = Gate::maker();
        let waits = maker.clone();
        let before = tokio::spawn(async move { waits.make(Rs256).await });
        gate.until_begun(1).await;
        assert!(maker.has_begun());
        let epoch = maker.forget();
        gate.let_through(2);
        assert!(is(before.await.unwrap(), 0));
        assert!(is(maker.make(Rs256).await, 1));
        assert!(maker.may_predate(epoch, &kid(&key(0))));
        assert!(!maker.may_predate(epoch, &kid(&key(1))));
    }

    /// A key the maker does not know may be from before a `forget` exactly
    /// when the maker has let go of the id of a key that was. The ids of
    /// later keys it lets go of say nothing of that `forget`, and hide none
    /// from before it.
    #[tokio::test]
    async fn an_unknown_key_may_be_an_earlier_one_once_an_earlier_id_is_gone() {
        async fn make(maker: &KeyMaker, n: usize) -> String {
            let mut last = String::new();
            for _ in 0..n {
                last = kid(&maker.make(SigningAlgorithm::Ed25519).await.unwrap());
            }
            last
        }
        let maker = KeyMaker::default();
        let first = maker.forget();
        let new = make(&maker, REMEMBERED + 1).await;
        assert!(!maker.may_predate(first, "unknown"), "only a later id gone");
        let second = maker.forget();
        assert!(maker.may_predate(second, "unknown"));
        assert!(!maker.may_predate(first, &new));

        let maker = KeyMaker::default();
        let old = make(&maker, 1).await;
        let first = maker.forget();
        make(&maker, REMEMBERED - 1).await;
        assert!(!maker.may_predate(first, "unknown"), "every id is held");
        let new = make(&maker, 1).await;
        assert!(maker.may_predate(first, &old));
        assert!(!maker.may_predate(first, &new), "its id is held");
        maker.forget();
        make(&maker, 2 * REMEMBERED).await;
        assert!(maker.may_predate(first, &old), "later ids gone too");
    }

    /// A generation that fails, or panics, fails its caller and not the
    /// next one.
    #[tokio::test]
    async fn a_failed_generation_is_an_error_and_is_not_kept() {
        let calls = Mutex::new(0);
        let maker = KeyMaker::generating(move || {
            let call = {
                let mut calls = calls.lock().unwrap();
                *calls += 1;
                *calls
            };
            match call {
                1 => Err("no randomness".into()),
                2 => panic!("a generator that panics, for this test"),
                _ => Ok(key(0)),
            }
        });
        for _ in 0..2 {
            let failed = maker.make(Rs256).await;
            assert!(matches!(failed, Err(SigningKeyError::Random(_))));
        }
        assert!(is(maker.make(Rs256).await, 0));
    }

    /// The maker a server starts with generates another RSA key each time.
    #[tokio::test]
    async fn the_default_maker_generates_a_new_rsa_key_each_time() {
        let maker = KeyMaker::default();
        let first = maker.make(Rs256).await.unwrap();
        assert!(matches!(first, PrivateKey::Rs256(_)));
        assert!(first != maker.make(Rs256).await.unwrap());
    }
}
