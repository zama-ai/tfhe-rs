//! Gathering of the PBS calls of a thread into batches.
//!
//! The integer layer applies its lookup tables one block at a time, each block in its own rayon
//! task, so each programmable bootstrap reads the whole bootstrapping key for one block. A batched
//! blind rotation reads the key once for several blocks, which pays when many threads compete for
//! memory bandwidth. With gathering on ([`set_pbs_gathering_config`]), the atomic patterns make
//! these batches themselves, under integer algorithms that still call them one block at a time:
//!
//! 1. a lookup table call that gathers puts its PBS in a list held by its thread, then runs the
//!    rayon tasks its thread has queued ([`rayon::yield_local`]). These are usually the other
//!    blocks of the same parallel step: they reach their own lookup table calls and gather in turn,
//!    each in a stack frame above the previous one;
//! 2. the call that finds no queued task, or the list full
//!    ([`PbsGatheringConfig::max_batch_size`]), evaluates every PBS of the list at once: the
//!    keyswitch and the modulus switch of each block, then one blind rotation of the whole batch
//!    ([`batch_blind_rotate_assign_mem_optimized`]), one batch per server key;
//! 3. each call returns its own block once the frames above it have returned.
//!
//! Each block goes through the same operations as in its own PBS, so the results are the same,
//! bit for bit, as without gathering.
//!
//! [`batch_blind_rotate_assign_mem_optimized`]: crate::core_crypto::algorithms::batch_blind_rotate_assign_mem_optimized
//!
//! # When a call gathers
//!
//! Gathering takes blocks away from idle threads, which could have evaluated them in parallel. A
//! call therefore only starts gathering when two conditions hold at its start:
//!
//! - **busy pool**: the share of the threads of the rayon pool that are evaluating a PBS at that
//!   moment, this one included, reaches [`PbsGatheringConfig::busy_threads_threshold`];
//! - **lasting load** (optional, [`LastingLoadGate`]): a moving average of the share of the pool's
//!   threads inside a lookup table call, taken over [`LastingLoadGate::window`], has reached
//!   [`LastingLoadGate::open_threshold`]. A lone integer operation fills the pool for short bursts
//!   only, and keeps its latency; many operations at once keep the pool loaded and gather. Once
//!   open, the gate stays open until the average falls under [`LastingLoadGate::close_threshold`]:
//!   gathering raises the share it is decided on, so a gate with a single threshold can open and
//!   close as the load sits around it. This latch keeps a loaded pool gathering.
//!
//! A call whose thread already holds gathered PBS gathers too, whatever the load: these PBS wait
//! for a batch anyway.
//!
//! # Concurrency
//!
//! - A gathered PBS is evaluated by the thread that gathered it, in a frame above the call that
//!   waits for it. No call ever waits for another thread to evaluate its PBS, and the only lock,
//!   that of the configuration, is released before a call gathers: a call cannot be starved of its
//!   batch, and nested pools or work stealing cannot make two threads wait for each other. Each
//!   thread of each pool has its own list.
//! - Like a thread waiting in [`rayon::join`], a gathering call runs other tasks of its thread
//!   before it returns, possibly tasks unrelated to its own operation. Holding a lock across a
//!   lookup table call that such tasks also take would deadlock, as it would across a
//!   `rayon::join`.
//! - The gathering calls of a thread, and the tasks between them, nest on its stack. Once a batch
//!   is evaluated, the calls below the top one have their results, but only return after the task
//!   of the top one, which may gather again above them. A call therefore starts no batch when 128
//!   such calls already wait below it, which bounds the nesting to 128 calls more than
//!   [`PbsGatheringConfig::max_batch_size`]: large batch sizes need threads with larger stacks.
//! - If the evaluation of a batch panics, its PBS are evaluated again one at a time: a call whose
//!   own PBS panics then panics with its payload, as without gathering, and the others return.
//!
//! # Scope and costs
//!
//! - Only the classic (not multi-bit) bootstrapping keys of the
//!   [`Standard`](super::StandardAtomicPatternServerKey) (both PBS orders) and
//!   [`KeySwitch32`](super::KS32AtomicPatternServerKey) atomic patterns gather, through
//!   [`ServerKey::apply_lookup_table`](crate::shortint::ServerKey::apply_lookup_table) and
//!   [`ServerKey::apply_many_lookup_table`](crate::shortint::ServerKey::apply_many_lookup_table).
//!   Calls from outside a rayon pool evaluate their PBS at once.
//! - A server key replicated on NUMA nodes gathers through the atomic pattern of the copy of the
//!   node its thread runs on: a thread gathers its PBS for that copy, and evaluates their batches
//!   with it.
//! - Throughput, not latency: an operation also waits for the tasks its thread ran above it, which
//!   may belong to other operations.
//! - The configuration and the load measures are global to the process. With several rayon pools at
//!   once, the shares of each pool also count the threads of the others.

use std::cell::{Cell, RefCell};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};
use std::{ptr, thread};

use crate::core_crypto::prelude::{GlweCiphertextOwned, LweCiphertextView};

/// The configuration of the gathering of PBS calls into batches, see the [module
/// documentation](self).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PbsGatheringConfig {
    max_batch_size: usize,
    busy_threads_threshold: f64,
    lasting_load_gate: Option<LastingLoadGate>,
}

impl PbsGatheringConfig {
    /// Gathering in batches of at most `max_batch_size` PBS, once 80 % of the pool's threads are
    /// evaluating a PBS, behind the default [`LastingLoadGate`].
    ///
    /// # Panics
    ///
    /// Panics if `max_batch_size` is smaller than 2.
    pub fn new(max_batch_size: usize) -> Self {
        assert!(
            max_batch_size >= 2,
            "A batch of PBS holds at least 2 PBS, got a max batch size of {max_batch_size}"
        );

        Self {
            max_batch_size,
            busy_threads_threshold: 0.8,
            lasting_load_gate: Some(LastingLoadGate::default()),
        }
    }

    /// Sets the share of the pool's threads, between 0 and 1, that must be evaluating a PBS for a
    /// call to start gathering. With 0, the calls gather whatever the momentary load.
    ///
    /// # Panics
    ///
    /// Panics if `threshold` is not between 0 and 1.
    pub fn with_busy_threads_threshold(self, threshold: f64) -> Self {
        assert_share("busy threads threshold", threshold);

        Self {
            busy_threads_threshold: threshold,
            ..self
        }
    }

    /// Sets the gate on the lasting load, or removes it with `None`.
    pub fn with_lasting_load_gate(self, lasting_load_gate: Option<LastingLoadGate>) -> Self {
        Self {
            lasting_load_gate,
            ..self
        }
    }

    /// The most PBS evaluated in one batch.
    pub fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// The share of the pool's threads that must be evaluating a PBS for a call to start
    /// gathering.
    pub fn busy_threads_threshold(&self) -> f64 {
        self.busy_threads_threshold
    }

    /// The gate on the lasting load, if any.
    pub fn lasting_load_gate(&self) -> Option<LastingLoadGate> {
        self.lasting_load_gate
    }
}

impl Default for PbsGatheringConfig {
    /// Batches of at most 8 PBS, with the default thresholds of [`Self::new`].
    fn default() -> Self {
        Self::new(8)
    }
}

/// A gate that lets the calls gather only while the pool has been loaded for a while, see the
/// [module documentation](self).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LastingLoadGate {
    window: Duration,
    open_threshold: f64,
    close_threshold: f64,
}

impl LastingLoadGate {
    /// A gate that opens once the share of the pool's threads inside a lookup table call,
    /// averaged over `window`, reaches `open_threshold`, and closes when it falls under it again.
    ///
    /// # Panics
    ///
    /// Panics if `window` is zero or longer than an hour, or if `open_threshold` is not between 0
    /// and 1.
    pub fn new(window: Duration, open_threshold: f64) -> Self {
        assert!(
            !window.is_zero() && window <= Duration::from_secs(3600),
            "The window of a lasting load gate lasts from 1 ns to an hour, got {window:?}"
        );
        assert_share("open threshold", open_threshold);

        Self {
            window,
            open_threshold,
            close_threshold: open_threshold,
        }
    }

    /// Sets the share under which an open gate closes again, between 0 and the open threshold.
    ///
    /// # Panics
    ///
    /// Panics if `close_threshold` is not between 0 and the open threshold.
    pub fn with_close_threshold(self, close_threshold: f64) -> Self {
        assert_share("close threshold", close_threshold);
        assert!(
            close_threshold <= self.open_threshold,
            "The close threshold ({close_threshold}) of a lasting load gate is at most its open \
            threshold ({})",
            self.open_threshold
        );

        Self {
            close_threshold,
            ..self
        }
    }

    /// The time over which the share of the threads inside a lookup table call is averaged.
    pub fn window(&self) -> Duration {
        self.window
    }

    /// The averaged share from which the gate opens.
    pub fn open_threshold(&self) -> f64 {
        self.open_threshold
    }

    /// The averaged share under which an open gate closes.
    pub fn close_threshold(&self) -> f64 {
        self.close_threshold
    }
}

impl Default for LastingLoadGate {
    /// Opens and closes at 70 % of the threads inside a call, averaged over half a second.
    fn default() -> Self {
        Self::new(Duration::from_millis(500), 0.7)
    }
}

fn assert_share(name: &str, share: f64) {
    assert!(
        (0.0..=1.0).contains(&share),
        "The {name} is a share between 0 and 1, got {share}"
    );
}

/// Turns the gathering of PBS calls into batches on with a configuration, or off with `None`, for
/// the whole process. It is off by default.
///
/// The calls already gathering when the configuration changes keep the configuration they
/// started with.
///
/// # Panics
///
/// On `wasm32-unknown-unknown`, which has no clock, panics if the configuration has a
/// [`LastingLoadGate`].
///
/// # Example
///
/// ```rust
/// use rayon::prelude::*;
/// use tfhe::shortint::atomic_pattern::pbs_gathering::{
///     set_pbs_gathering_config, PbsGatheringConfig,
/// };
/// use tfhe::shortint::gen_keys;
/// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS;
///
/// let (cks, sks) = gen_keys(PARAM_MESSAGE_2_CARRY_2_KS_PBS);
///
/// set_pbs_gathering_config(Some(PbsGatheringConfig::default()));
///
/// let lut = sks.generate_lookup_table(|x| (x + 1) % 4);
/// let cts: Vec<_> = (0..16).map(|i| cks.encrypt(i % 4)).collect();
/// // On a loaded pool, these calls are evaluated in batches
/// let results: Vec<_> = cts
///     .par_iter()
///     .map(|ct| sks.apply_lookup_table(ct, &lut))
///     .collect();
///
/// set_pbs_gathering_config(None);
///
/// for (i, result) in results.iter().enumerate() {
///     assert_eq!(cks.decrypt(result), (i as u64 + 1) % 4);
/// }
/// ```
pub fn set_pbs_gathering_config(config: Option<PbsGatheringConfig>) {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    assert!(
        config.is_none_or(|config| config.lasting_load_gate.is_none()),
        "A lasting load gate needs a clock, which this target does not have"
    );

    let mut settings = SETTINGS.write().unwrap_or_else(PoisonError::into_inner);
    *settings = config.map(Settings::new);

    // The averaged load starts again from an idle pool, so that a new gate opens after a load
    // that lasted over its own window
    if settings
        .as_ref()
        .is_some_and(|settings| settings.lasting.is_some())
    {
        LOAD.store(0, Ordering::Relaxed);
        LOAD_STAMP.store(clock_nanos(), Ordering::Relaxed);
        LATCHED.store(false, Ordering::Relaxed);
    }

    ENABLED.store(settings.is_some(), Ordering::Relaxed);
}

/// The configuration of the gathering of PBS calls into batches, `None` when it is off.
pub fn pbs_gathering_config() -> Option<PbsGatheringConfig> {
    SETTINGS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .map(|settings| settings.config)
}

/// The most calls that may wait on the stack of a thread with their PBS already evaluated for a
/// call above them to start a new batch. Without this bound, each batch leaves its calls under
/// those of the next one for as long as the thread has queued tasks, until the stack overflows. A
/// lower bound leaves more calls to evaluate their PBS alone.
const MAX_EVALUATED_CALLS_BELOW: usize = 128;

/// The fixed point unit of the shares of threads: a share of 1 is `SHARE_UNIT`. It is fine enough
/// for the averaged load to follow updates much closer to each other than its window.
const SHARE_UNIT: u64 = 1 << 40;

fn to_fixed_point(share: f64) -> u64 {
    (share * SHARE_UNIT as f64).round() as u64
}

/// A configuration in the form the calls use it.
#[derive(Clone, Copy)]
struct Settings {
    config: PbsGatheringConfig,
    busy_threads: u64,
    lasting: Option<LastingSettings>,
}

#[derive(Clone, Copy)]
struct LastingSettings {
    window_nanos: u64,
    open: u64,
    close: u64,
}

impl LastingSettings {
    /// Whether the gate is open under the averaged load `load`, given whether it was `open`.
    fn is_open(&self, load: u64, open: bool) -> bool {
        load >= self.open || (open && load >= self.close)
    }
}

impl Settings {
    fn new(config: PbsGatheringConfig) -> Self {
        Self {
            config,
            busy_threads: to_fixed_point(config.busy_threads_threshold),
            lasting: config.lasting_load_gate.map(|gate| LastingSettings {
                window_nanos: gate.window.as_nanos() as u64,
                open: to_fixed_point(gate.open_threshold),
                close: to_fixed_point(gate.close_threshold),
            }),
        }
    }

    /// Whether the share of the pool's `threads` evaluating a PBS reaches the busy threshold, with
    /// `evaluating` of them.
    fn pool_is_busy(&self, evaluating: usize, threads: usize) -> bool {
        evaluating as u64 * SHARE_UNIT >= self.busy_threads * threads as u64
    }

    /// Whether the lasting load gate is open, see [`LastingLoadGate`].
    fn load_has_lasted(&self) -> bool {
        let Some(lasting) = &self.lasting else {
            return true;
        };
        let open = lasting.is_open(
            LOAD.load(Ordering::Relaxed),
            LATCHED.load(Ordering::Relaxed),
        );
        LATCHED.store(open, Ordering::Relaxed);
        open
    }
}

/// Whether a configuration is set: read before [`SETTINGS`], so that the calls do not take its
/// lock while gathering is off.
static ENABLED: AtomicBool = AtomicBool::new(false);
static SETTINGS: RwLock<Option<Settings>> = RwLock::new(None);

/// The threads evaluating a PBS, alone or in a batch.
static EVALUATING: AtomicUsize = AtomicUsize::new(0);
/// The threads inside a lookup table call that may gather: evaluating, gathering, or running a
/// task from a gathering call.
static INSIDE_CALL: AtomicUsize = AtomicUsize::new(0);
/// The share of the pool's threads inside a call, as a moving average over the window of the
/// lasting load gate (fixed point, [`SHARE_UNIT`]), and the time of its last update.
static LOAD: AtomicU64 = AtomicU64::new(0);
static LOAD_STAMP: AtomicU64 = AtomicU64::new(0);
/// Whether the lasting load gate is open, between its two thresholds.
static LATCHED: AtomicBool = AtomicBool::new(false);

/// The nanoseconds since the first call of this function.
fn clock_nanos() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Updates the moving average of the share of the pool's threads inside a call ([`LOAD`]) with
/// the share at this moment, weighted by the time since the last update over the window. The
/// threads update it without a lock, so the average is approximate, which a gate does not mind.
fn observe_load(threads: usize, window_nanos: u64) {
    let now = clock_nanos();
    let last = LOAD_STAMP.swap(now, Ordering::Relaxed);
    let elapsed = now.saturating_sub(last);
    let threads = threads.max(1);
    let inside_call = INSIDE_CALL.load(Ordering::Relaxed).min(threads) as u64;
    let sample = inside_call * SHARE_UNIT / threads as u64;
    let mut load = LOAD.load(Ordering::Relaxed);
    loop {
        let updated = moving_average(load, sample, elapsed, window_nanos);
        match LOAD.compare_exchange_weak(load, updated, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(current) => load = current,
        }
    }
}

/// `load` moved towards `sample` by the share of the window that `elapsed_nanos` covers, rounded to
/// the nearest: rounding down at each of many close updates would hold the average under the load.
fn moving_average(load: u64, sample: u64, elapsed_nanos: u64, window_nanos: u64) -> u64 {
    let window = u128::from(window_nanos);
    let elapsed = u128::from(elapsed_nanos).min(window);
    let weighted_sum = u128::from(load) * (window - elapsed) + u128::from(sample) * elapsed;
    ((weighted_sum + window / 2) / window) as u64
}

/// The part of an atomic pattern whose calls can be gathered: everything up to the rotated
/// accumulator, the sample extractions being left to each call.
pub(crate) trait GatherableBlindRotation {
    /// Whether the PBS of this key can be gathered, i.e. whether its blind rotation has a batched
    /// version.
    fn can_gather(&self) -> bool;

    /// Blind rotates each accumulator, which holds a lookup table on entry, by the input
    /// ciphertext at the same index, including the steps that come before the blind rotation in
    /// the atomic pattern (keyswitch, modulus switch).
    fn batch_blind_rotate(
        &self,
        inputs: &[LweCiphertextView<'_, u64>],
        accumulators: &mut [&mut GlweCiphertextOwned<u64>],
    );
}

/// `table` blind rotated by `input` through `key`, from a batch of the PBS gathered by this
/// thread, or `None` if this call does not gather: gathering is off, the key cannot gather or
/// this thread is not in a rayon pool. The caller then evaluates its PBS itself.
pub(crate) fn gathered_blind_rotate<'a>(
    key: &'a dyn GatherableBlindRotation,
    input: LweCiphertextView<'a, u64>,
    table: &'a GlweCiphertextOwned<u64>,
) -> Option<GlweCiphertextOwned<u64>> {
    if !ENABLED.load(Ordering::Relaxed)
        || !key.can_gather()
        || rayon::current_thread_index().is_none()
    {
        return None;
    }

    let settings = (*SETTINGS.read().unwrap_or_else(PoisonError::into_inner))?;

    Some(gather_and_blind_rotate(&settings, key, input, table))
}

/// A PBS waiting in the list of its thread, on the stack of the call that waits for it.
struct Request<'a> {
    key: &'a dyn GatherableBlindRotation,
    input: LweCiphertextView<'a, u64>,
    table: &'a GlweCiphertextOwned<u64>,
    /// `None` until the PBS is evaluated, then its rotated accumulator, or the payload of the
    /// panic of its evaluation.
    outcome: RefCell<Option<thread::Result<GlweCiphertextOwned<u64>>>>,
}

impl Request<'_> {
    fn is_pending(&self) -> bool {
        self.outcome.borrow().is_none()
    }

    fn evaluate_alone(&self) -> thread::Result<GlweCiphertextOwned<u64>> {
        panic::catch_unwind(AssertUnwindSafe(|| {
            let mut accumulator = self.table.clone();
            self.key
                .batch_blind_rotate(&[self.input], &mut [&mut accumulator]);
            accumulator
        }))
    }
}

thread_local! {
    /// The PBS this thread has gathered and not evaluated yet, each a request of a call in a frame
    /// of this thread, below the current one.
    ///
    /// The lifetime of the requests is erased: a request is removed from the list before its call
    /// returns, by the evaluation that takes it or by the call itself ([`Listed`]).
    static GATHERED: RefCell<Vec<*const Request<'static>>> = const { RefCell::new(Vec::new()) };

    /// The gathering calls on the stack of this thread.
    static CALL_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// The gathering calls on the stack of this thread, see [`CALL_DEPTH`].
fn call_depth() -> usize {
    CALL_DEPTH.with(Cell::get)
}

fn gathered_count() -> usize {
    GATHERED.with(|gathered| gathered.borrow().len())
}

/// Counts the thread in [`INSIDE_CALL`] while it is inside its outermost gathering call.
struct InsideCall;

impl InsideCall {
    fn enter() -> Self {
        CALL_DEPTH.with(|depth| {
            if depth.get() == 0 {
                INSIDE_CALL.fetch_add(1, Ordering::Relaxed);
            }
            depth.set(depth.get() + 1);
        });
        Self
    }
}

impl Drop for InsideCall {
    fn drop(&mut self) {
        CALL_DEPTH.with(|depth| {
            depth.set(depth.get() - 1);
            if depth.get() == 0 {
                INSIDE_CALL.fetch_sub(1, Ordering::Relaxed);
            }
        });
    }
}

/// Counts the thread in [`EVALUATING`] during an evaluation.
struct Evaluating;

impl Evaluating {
    fn enter() -> Self {
        EVALUATING.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for Evaluating {
    fn drop(&mut self) {
        EVALUATING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A request in the list of its thread. If its call unwinds while the request is still listed,
/// the request is removed, so that the list never points to a request that is gone.
struct Listed<'r, 'a> {
    request: &'r Request<'a>,
}

impl<'r, 'a> Listed<'r, 'a> {
    /// Lists `request` and returns how many requests the list holds with it.
    fn push(request: &'r Request<'a>) -> (Self, usize) {
        let erased = ptr::from_ref(request).cast::<Request<'static>>();
        let count = GATHERED.with(|gathered| {
            let mut gathered = gathered.borrow_mut();
            gathered.push(erased);
            gathered.len()
        });

        (Self { request }, count)
    }
}

impl Drop for Listed<'_, '_> {
    fn drop(&mut self) {
        if self.request.is_pending() {
            let erased = ptr::from_ref(self.request).cast::<Request<'static>>();
            let _ = GATHERED.try_with(|gathered| {
                gathered
                    .borrow_mut()
                    .retain(|&listed| !ptr::eq(listed, erased));
            });
        }
    }
}

/// Gives the requests that an evaluation took and left without an outcome a failed one, should
/// the evaluation unwind, so that their calls panic instead of waiting for them.
struct FailUnfinished<'r, 'a>(&'r [&'r Request<'a>]);

impl Drop for FailUnfinished<'_, '_> {
    fn drop(&mut self) {
        for request in self.0 {
            if request.is_pending() {
                *request.outcome.borrow_mut() =
                    Some(Err(Box::new("The evaluation of gathered PBS unwound")));
            }
        }
    }
}

fn gather_and_blind_rotate<'a>(
    settings: &Settings,
    key: &'a dyn GatherableBlindRotation,
    input: LweCiphertextView<'a, u64>,
    table: &'a GlweCiphertextOwned<u64>,
) -> GlweCiphertextOwned<u64> {
    let _inside_call = InsideCall::enter();

    let request = Request {
        key,
        input,
        table,
        outcome: RefCell::new(None),
    };
    let (listed, count) = Listed::push(&request);

    let threads = rayon::current_num_threads();
    let joins_others = count > 1;
    // The calls below whose PBS is no longer in the list have been evaluated
    let evaluated_below = call_depth() - count;
    let evaluating = EVALUATING.load(Ordering::Relaxed) + 1;
    let starts_gathering = evaluated_below < MAX_EVALUATED_CALLS_BELOW
        && settings.pool_is_busy(evaluating, threads)
        && settings.load_has_lasted();

    while request.is_pending() {
        let gathers =
            (starts_gathering || joins_others) && gathered_count() < settings.config.max_batch_size;

        // Once yield_local returns, the calls of the tasks it ran have returned, so the list only
        // holds this request, if not evaluated yet, and those of the calls below
        if !(gathers && matches!(rayon::yield_local(), Some(rayon::Yield::Executed))) {
            evaluate_gathered(settings);
        }
    }

    drop(listed);
    match request.outcome.into_inner() {
        Some(Ok(rotated_accumulator)) => rotated_accumulator,
        Some(Err(payload)) => panic::resume_unwind(payload),
        None => unreachable!("The loop ends once the request has an outcome"),
    }
}

/// Evaluates every PBS this thread has gathered, one batch per key.
fn evaluate_gathered(settings: &Settings) {
    let gathered = GATHERED.with(|gathered| std::mem::take(&mut *gathered.borrow_mut()));
    if gathered.is_empty() {
        return;
    }

    // SAFETY: each request is on the stack of a call of this thread, in this frame or below, and
    // that call waits for the request to have an outcome before it returns. Taking the requests
    // from the list leaves them to this evaluation alone.
    let mut requests: Vec<&Request<'_>> = gathered
        .iter()
        .map(|&request| unsafe { &*request })
        .collect();

    requests.sort_by_key(|request| ptr::from_ref(request.key).cast::<()>());

    let failure_guard = FailUnfinished(&requests);

    for batch in requests.chunk_by(|lhs, rhs| ptr::addr_eq(lhs.key, rhs.key)) {
        evaluate_batch(settings, batch);
    }

    drop(failure_guard);
}

/// Evaluates `requests`, which share a key, in one batch.
fn evaluate_batch(settings: &Settings, requests: &[&Request<'_>]) {
    let threads = rayon::current_num_threads();
    let _evaluating = Evaluating::enter();

    if let Some(lasting) = &settings.lasting {
        observe_load(threads, lasting.window_nanos);
    }

    let batch_outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let inputs: Vec<LweCiphertextView<'_, u64>> =
            requests.iter().map(|request| request.input).collect();
        let mut accumulators: Vec<GlweCiphertextOwned<u64>> = requests
            .iter()
            .map(|request| request.table.clone())
            .collect();
        let mut accumulator_refs: Vec<&mut GlweCiphertextOwned<u64>> =
            accumulators.iter_mut().collect();

        requests[0]
            .key
            .batch_blind_rotate(&inputs, &mut accumulator_refs);

        accumulators
    }));

    match batch_outcome {
        Ok(accumulators) => {
            for (request, accumulator) in requests.iter().zip(accumulators) {
                *request.outcome.borrow_mut() = Some(Ok(accumulator));
            }
        }
        Err(payload) if requests.len() == 1 => {
            *requests[0].outcome.borrow_mut() = Some(Err(payload));
        }
        Err(_) => {
            // Each PBS alone, so that a panic reaches the calls whose own PBS panics, as
            // without gathering
            for request in requests {
                let outcome = request.evaluate_alone();
                *request.outcome.borrow_mut() = Some(outcome);
            }
        }
    }

    if let Some(lasting) = &settings.lasting {
        observe_load(threads, lasting.window_nanos);
    }

    #[cfg(test)]
    test_support::record_batch(requests[0].key, requests.len());
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::shortint::atomic_pattern::AtomicPatternServerKey;
    use std::sync::Mutex;

    /// A batch of PBS evaluated by [`evaluate_batch`].
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct EvaluatedBatch {
        /// The address of the key of the batch, that of its atomic pattern
        pub(crate) key: usize,
        /// The index in its rayon pool of the thread that evaluated the batch
        pub(crate) thread_index: Option<usize>,
        /// The number of PBS in the batch
        pub(crate) size: usize,
        /// The gathering calls on the stack of the thread that evaluated the batch
        pub(crate) call_depth: usize,
    }

    /// The batches evaluated since the last [`take_batches`].
    static BATCHES: Mutex<Vec<EvaluatedBatch>> = Mutex::new(Vec::new());

    pub(super) fn key_address(key: &dyn GatherableBlindRotation) -> usize {
        ptr::from_ref(key).cast::<()>().addr()
    }

    pub(super) fn record_batch(key: &dyn GatherableBlindRotation, size: usize) {
        let batch = EvaluatedBatch {
            key: key_address(key),
            thread_index: rayon::current_thread_index(),
            size,
            call_depth: call_depth(),
        };
        BATCHES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(batch);
    }

    /// The address of the atomic pattern of `key`, recorded as the key of the batches evaluated
    /// with it.
    pub(crate) fn atomic_pattern_address(key: &AtomicPatternServerKey) -> usize {
        match key {
            AtomicPatternServerKey::Standard(ap) => ptr::from_ref(ap).addr(),
            AtomicPatternServerKey::KeySwitch32(ap) => ptr::from_ref(ap).addr(),
            AtomicPatternServerKey::Dynamic(_) => {
                panic!("the gathering goes through the Standard or KeySwitch32 atomic pattern")
            }
        }
    }

    /// The batches evaluated since the last call.
    pub(crate) fn take_batches() -> Vec<EvaluatedBatch> {
        std::mem::take(&mut *BATCHES.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The batches evaluated with one of the keys at `addresses` since the last call, those of
    /// the other keys dropped. Tests run in parallel: while one of them turns the gathering on,
    /// the lookup tables of the others gather too, and their batches land in the same record.
    pub(crate) fn take_batches_of(addresses: &[usize]) -> Vec<EvaluatedBatch> {
        take_batches()
            .into_iter()
            .filter(|batch| addresses.contains(&batch.key))
            .collect()
    }

    /// A configuration that gathers whatever the load, so that the tests always make batches.
    pub(crate) fn always_gather(max_batch_size: usize) -> PbsGatheringConfig {
        PbsGatheringConfig::new(max_batch_size)
            .with_busy_threads_threshold(0.0)
            .with_lasting_load_gate(None)
    }

    /// Runs `func` with gathering configured by `config`, then restores the configuration found.
    /// The tests that change the configuration run one at a time.
    pub(crate) fn with_pbs_gathering_config<R>(
        config: Option<PbsGatheringConfig>,
        func: impl FnOnce() -> R,
    ) -> R {
        static CONFIG_LOCK: Mutex<()> = Mutex::new(());

        struct Restore(Option<PbsGatheringConfig>);

        impl Drop for Restore {
            fn drop(&mut self) {
                set_pbs_gathering_config(self.0);
            }
        }

        let _lock = CONFIG_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let _restore = Restore(pbs_gathering_config());
        set_pbs_gathering_config(config);
        take_batches();

        func()
    }

    /// Whether the lists of gathered PBS of the threads of `pool` are empty.
    pub(crate) fn pool_lists_are_empty(pool: &rayon::ThreadPool) -> bool {
        pool.broadcast(|_| gathered_count() == 0)
            .into_iter()
            .all(|empty| empty)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::core_crypto::prelude::{
        CiphertextModulus, GlweCiphertext, GlweSize, LweCiphertext, LweSize, PolynomialSize,
    };
    use crate::shortint::ciphertext::{Degree, NoiseLevel};
    use crate::shortint::keycache::KEY_CACHE;
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_PBS_KS_GAUSSIAN_2M128,
    };
    use crate::shortint::parameters::AtomicPatternParameters;
    use crate::shortint::server_key::{LookupTableOwned, ManyLookupTableOwned};
    use crate::shortint::{Ciphertext, ClientKey, ServerKey};
    use rayon::prelude::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    const BLOCK_COUNT: usize = 64;

    struct Keys {
        cks: ClientKey,
        sks: ServerKey,
        add_one: LookupTableOwned,
        double: LookupTableOwned,
        add_one_and_double: ManyLookupTableOwned,
    }

    impl Keys {
        fn new(param: impl Into<AtomicPatternParameters>) -> Self {
            let keys = KEY_CACHE.get_from_param(param);
            let (cks, sks) = (keys.client_key().clone(), keys.server_key().clone());
            let modulus = cks.parameters().message_modulus().0;
            let add_one = sks.generate_lookup_table(|x| (x + 1) % modulus);
            let double = sks.generate_lookup_table(|x| (2 * x) % modulus);
            let add_one_and_double = sks
                .generate_many_lookup_table(&[&|x: u64| (x + 1) % modulus, &|x: u64| {
                    (2 * x) % modulus
                }]);

            Self {
                cks,
                sks,
                add_one,
                double,
                add_one_and_double,
            }
        }

        fn message_modulus(&self) -> u64 {
            self.cks.parameters().message_modulus().0
        }

        fn encrypt_blocks(&self) -> Vec<Ciphertext> {
            (0..BLOCK_COUNT as u64)
                .map(|i| self.cks.encrypt(i % self.message_modulus()))
                .collect()
        }

        /// The work of block `index`, uneven on purpose so that the threads gather different
        /// numbers of PBS: several lookup tables in a row, one, a many-lookup table, or two
        /// lookup tables in a nested `rayon::join`.
        fn block_work(&self, index: usize, ct: &Ciphertext) -> Vec<Ciphertext> {
            let sks = &self.sks;
            match index % 4 {
                0 => {
                    let mut ct = sks.apply_lookup_table(ct, &self.add_one);
                    sks.apply_lookup_table_assign(&mut ct, &self.double);
                    sks.apply_lookup_table_assign(&mut ct, &self.add_one);
                    vec![ct]
                }
                1 => vec![sks.apply_lookup_table(ct, &self.double)],
                2 => sks.apply_many_lookup_table(ct, &self.add_one_and_double),
                _ => {
                    let (added, doubled) = rayon::join(
                        || sks.apply_lookup_table(ct, &self.add_one),
                        || sks.apply_lookup_table(ct, &self.double),
                    );
                    vec![added, doubled]
                }
            }
        }

        /// The clear values [`Self::block_work`] computes for block `index`.
        fn expected(&self, index: usize) -> Vec<u64> {
            let modulus = self.message_modulus();
            let msg = index as u64 % modulus;
            let add_one = |x: u64| (x + 1) % modulus;
            let double = |x: u64| (2 * x) % modulus;
            match index % 4 {
                0 => vec![add_one(double(add_one(msg)))],
                1 => vec![double(msg)],
                _ => vec![add_one(msg), double(msg)],
            }
        }

        fn run(&self, pool: &rayon::ThreadPool, cts: &[Ciphertext]) -> Vec<Vec<Ciphertext>> {
            pool.install(|| {
                cts.par_iter()
                    .enumerate()
                    .map(|(index, ct)| self.block_work(index, ct))
                    .collect()
            })
        }

        fn check(&self, results: &[Vec<Ciphertext>]) {
            for (index, outputs) in results.iter().enumerate() {
                let decrypted: Vec<u64> = outputs.iter().map(|ct| self.cks.decrypt(ct)).collect();
                assert_eq!(decrypted, self.expected(index), "block {index}");
            }
        }
    }

    fn pool(threads: usize) -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
    }

    #[test]
    fn test_gathered_pbs_match_unbatched_ci_run_filter() {
        let params: [AtomicPatternParameters; 4] = [
            TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128.into(),
            TEST_PARAM_MESSAGE_2_CARRY_2_PBS_KS_GAUSSIAN_2M128.into(),
        ];
        // More threads than cores, and few threads for many blocks
        let pools = [pool(32), pool(3)];

        for param in params {
            let keys = Keys::new(param);
            let cts = keys.encrypt_blocks();
            let expected = with_pbs_gathering_config(None, || keys.run(&pools[0], &cts));
            keys.check(&expected);
            let key = atomic_pattern_address(&keys.sks.atomic_pattern);

            for (pool, max_batch_size) in pools.iter().zip([8, 32]) {
                let (results, batches) =
                    with_pbs_gathering_config(Some(always_gather(max_batch_size)), || {
                        (keys.run(pool, &cts), take_batches_of(&[key]))
                    });
                let largest_batch = batches.iter().map(|batch| batch.size).max();

                assert!(results == expected, "{param:?}, {max_batch_size}");
                assert!(
                    largest_batch > Some(1),
                    "{param:?}: no batch of several PBS"
                );
                assert!(largest_batch <= Some(max_batch_size));
                // Each batch of the key is evaluated by a thread of the pool
                for batch in &batches {
                    assert!(batch
                        .thread_index
                        .is_some_and(|index| index < pool.current_num_threads()));
                }
                assert!(pool_lists_are_empty(pool));
            }
        }
    }

    #[test]
    fn test_gathered_pbs_nested_pools_ci_run_filter() {
        let keys = Keys::new(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let cts = keys.encrypt_blocks();
        let outer = pool(8);
        let inner = pool(3);

        // Every other block runs in the inner pool, called from a thread of the outer pool
        let run = || {
            outer.install(|| {
                cts.par_iter()
                    .enumerate()
                    .map(|(index, ct)| {
                        if index % 2 == 0 {
                            inner.install(|| keys.block_work(index, ct))
                        } else {
                            keys.block_work(index, ct)
                        }
                    })
                    .collect::<Vec<_>>()
            })
        };

        let expected = with_pbs_gathering_config(None, run);
        keys.check(&expected);

        let latched_gate =
            LastingLoadGate::new(Duration::from_millis(5), 0.3).with_close_threshold(0.1);
        for config in [
            always_gather(4),
            PbsGatheringConfig::new(16).with_lasting_load_gate(Some(latched_gate)),
        ] {
            let results = with_pbs_gathering_config(Some(config), run);

            assert!(results == expected, "{config:?}");
            assert!(pool_lists_are_empty(&outer));
            assert!(pool_lists_are_empty(&inner));
        }
    }

    #[test]
    fn test_gathered_pbs_panic_ci_run_filter() {
        let params: [AtomicPatternParameters; 3] = [
            TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128.into(),
        ];
        let pool = pool(4);

        for param in params {
            let keys = Keys::new(param);
            let key = atomic_pattern_address(&keys.sks.atomic_pattern);
            let cts = keys.encrypt_blocks();
            let apply_lut = |cts: &[Ciphertext]| {
                pool.install(|| {
                    cts.par_iter()
                        .map(|ct| {
                            catch_unwind(AssertUnwindSafe(|| {
                                keys.sks.apply_lookup_table(ct, &keys.add_one)
                            }))
                            .ok()
                        })
                        .collect::<Vec<_>>()
                })
            };
            let expected = with_pbs_gathering_config(None, || apply_lut(&cts));

            // Two blocks that the keyswitch rejects, among the others: a wrong size, and a
            // modulus that is not a power of two
            let template = &cts[0];
            let bad_block = |lwe_size, ciphertext_modulus| {
                Ciphertext::new(
                    LweCiphertext::new(0, lwe_size, ciphertext_modulus),
                    Degree::new(1),
                    NoiseLevel::NOMINAL,
                    template.message_modulus,
                    template.carry_modulus,
                    template.atomic_pattern,
                )
            };
            let bad_indices = [BLOCK_COUNT / 4, BLOCK_COUNT / 2];
            let mut with_bad_blocks = cts.clone();
            with_bad_blocks[bad_indices[0]] =
                bad_block(LweSize(17), template.ct.ciphertext_modulus());
            with_bad_blocks[bad_indices[1]] = bad_block(
                template.ct.lwe_size(),
                CiphertextModulus::try_new((1 << 64) - (1 << 32) + 1).unwrap(),
            );

            for config in [None, Some(always_gather(8))] {
                let (results, batches) = with_pbs_gathering_config(config, || {
                    (apply_lut(&with_bad_blocks), take_batches_of(&[key]))
                });
                // Only the calls of the bad blocks panic, as without gathering
                for (index, (result, expected)) in results.iter().zip(&expected).enumerate() {
                    if bad_indices.contains(&index) {
                        assert!(result.is_none(), "{param:?}, block {index}");
                    } else {
                        assert!(result == expected, "{param:?}, block {index}");
                    }
                }
                assert_eq!(
                    batches.iter().any(|batch| batch.size > 1),
                    config.is_some(),
                    "{param:?}"
                );
                assert!(pool_lists_are_empty(&pool));
            }
        }
    }

    /// A key whose blind rotation only adds an offset of its own and the body of the input to the
    /// table, so that a test can make thousands of calls.
    struct OffsetKey(u64);

    impl GatherableBlindRotation for OffsetKey {
        fn can_gather(&self) -> bool {
            true
        }

        fn batch_blind_rotate(
            &self,
            inputs: &[LweCiphertextView<'_, u64>],
            accumulators: &mut [&mut GlweCiphertextOwned<u64>],
        ) {
            thread::sleep(Duration::from_micros(50));
            for (input, accumulator) in inputs.iter().zip(accumulators) {
                for value in accumulator.as_mut() {
                    *value += self.0 + *input.get_body().data;
                }
            }
        }
    }

    impl OffsetKey {
        /// One call with `input`, checked.
        fn call(&self, input: u64) {
            let modulus = CiphertextModulus::new_native();
            let table = GlweCiphertext::new(1, GlweSize(2), PolynomialSize(4), modulus);
            let mut lwe = LweCiphertext::new(0, LweSize(2), modulus);
            *lwe.get_mut_body().data = input;

            // None: the gathering has just been turned off, by the test that does so
            if let Some(output) = gathered_blind_rotate(self, lwe.as_view(), &table) {
                assert!(output.as_ref().iter().all(|&v| v == 1 + self.0 + input));
            }
        }
    }

    /// `task_count` tasks of `pool`, each with four calls in a row, with `keys` in turn.
    fn run_offset_tasks(pool: &rayon::ThreadPool, keys: &[OffsetKey], task_count: usize) {
        pool.install(|| {
            (0..task_count)
                .into_par_iter()
                .with_max_len(1)
                .for_each(|task| {
                    for call in 0..4 {
                        keys[(task + call) % keys.len()].call((4 * task + call) as u64);
                    }
                })
        });
    }

    fn addresses(keys: &[OffsetKey]) -> Vec<usize> {
        keys.iter().map(|key| key_address(key)).collect()
    }

    /// Many tasks that still have calls to make after their first batch: the calls nest on the
    /// stack of a thread up to the bound, not up to the number of tasks.
    #[test]
    fn test_gathered_pbs_bounded_nesting_ci_run_filter() {
        let keys = [OffsetKey(1 << 32)];
        let pool = pool(4);

        for max_batch_size in [2, 8, 32] {
            let batches = with_pbs_gathering_config(Some(always_gather(max_batch_size)), || {
                run_offset_tasks(&pool, &keys, 8192);
                take_batches_of(&addresses(&keys))
            });
            let deepest = batches.iter().map(|batch| batch.call_depth).max().unwrap();

            // Above the first bound, or the test would not have reached it
            assert!(deepest > MAX_EVALUATED_CALLS_BELOW, "{deepest}");
            assert!(
                deepest <= MAX_EVALUATED_CALLS_BELOW + max_batch_size,
                "{deepest} calls, batches of at most {max_batch_size}"
            );
            assert_eq!(batches.iter().map(|b| b.size).sum::<usize>(), 4 * 8192);
            assert!(batches.iter().any(|batch| batch.size == max_batch_size));
            assert!(pool_lists_are_empty(&pool));
        }
    }

    /// Calls with several keys in the list of a thread: each PBS goes through its own key.
    #[test]
    fn test_gathered_pbs_several_keys_ci_run_filter() {
        let keys = [OffsetKey(1 << 32), OffsetKey(1 << 33), OffsetKey(1 << 34)];
        let pool = pool(4);

        let batches = with_pbs_gathering_config(Some(always_gather(16)), || {
            run_offset_tasks(&pool, &keys, 2048);
            take_batches_of(&addresses(&keys))
        });

        for address in addresses(&keys) {
            assert!(batches
                .iter()
                .any(|batch| batch.key == address && batch.size > 1));
        }
        assert!(pool_lists_are_empty(&pool));
    }

    /// The configuration changes, and goes off and on, while calls wait for their batch.
    #[test]
    fn test_gathered_pbs_configuration_changes_ci_run_filter() {
        let keys = [OffsetKey(1 << 32), OffsetKey(1 << 33)];
        let pool = pool(4);
        let configs = [
            None,
            Some(always_gather(2)),
            Some(always_gather(16)),
            Some(PbsGatheringConfig::default()),
        ];

        with_pbs_gathering_config(Some(always_gather(8)), || {
            let done = AtomicBool::new(false);
            thread::scope(|scope| {
                scope.spawn(|| {
                    for config in configs.iter().cycle() {
                        if done.load(Ordering::Relaxed) {
                            break;
                        }
                        set_pbs_gathering_config(*config);
                        thread::sleep(Duration::from_micros(300));
                    }
                });
                let run = catch_unwind(AssertUnwindSafe(|| run_offset_tasks(&pool, &keys, 8192)));
                done.store(true, Ordering::Relaxed);
                run.unwrap();
            });
            assert!(pool_lists_are_empty(&pool));
        });
    }

    /// The same calls make batches behind a gate that opens under their load, and none behind a
    /// gate that stays closed.
    #[test]
    fn test_gathered_pbs_behind_gates_ci_run_filter() {
        let keys = [OffsetKey(1 << 32)];
        let pool = pool(4);
        let opens = LastingLoadGate::new(Duration::from_millis(1), 0.2);
        let stays_closed = LastingLoadGate::new(Duration::from_secs(3600), 1.0);

        for (gate, gathers) in [(opens, true), (stays_closed, false)] {
            let config = PbsGatheringConfig::new(8)
                .with_busy_threads_threshold(0.5)
                .with_lasting_load_gate(Some(gate));
            let batches = with_pbs_gathering_config(Some(config), || {
                run_offset_tasks(&pool, &keys, 4096);
                take_batches_of(&addresses(&keys))
            });

            assert!(!batches.is_empty());
            assert_eq!(batches.iter().any(|batch| batch.size > 1), gathers);
        }
    }

    #[test]
    fn test_busy_threads_threshold_ci_run_filter() {
        let settings =
            Settings::new(PbsGatheringConfig::default().with_busy_threads_threshold(0.75));
        for (evaluating, threads, busy) in [(2, 4, false), (3, 4, true), (143, 192, false)] {
            assert_eq!(settings.pool_is_busy(evaluating, threads), busy);
        }
    }

    /// The averaged load follows a constant load as an exponential of the time over the window,
    /// however close its updates are.
    #[test]
    fn test_moving_average_of_close_updates_ci_run_filter() {
        for (window, step) in [
            (Duration::from_millis(500), Duration::from_micros(5)),
            (Duration::from_millis(500), Duration::from_micros(26)),
            (Duration::from_secs(60), Duration::from_micros(800)),
            (Duration::from_secs(3600), Duration::from_millis(20)),
        ] {
            let (window, step) = (window.as_nanos() as u64, step.as_nanos() as u64);
            let mut load = 0;
            for _ in 0..3 * window / step {
                load = moving_average(load, to_fixed_point(0.9), step, window);
            }
            let share = load as f64 / SHARE_UNIT as f64;
            let expected = 0.9 * (1.0 - (-3.0_f64).exp());
            assert!((share - expected).abs() < 1e-3, "{share}, not {expected}");

            // And back down
            for _ in 0..20 * window / step {
                load = moving_average(load, 0, step, window);
            }
            assert!((load as f64) < 1e-3 * SHARE_UNIT as f64);
        }

        // An update after more than a window only keeps the sample
        assert_eq!(moving_average(SHARE_UNIT, 7, 11, 10), 7);
    }

    #[test]
    fn test_lasting_load_gate_latch_ci_run_filter() {
        let check = |gate: LastingLoadGate, steps: &[(f64, bool)]| {
            let config = PbsGatheringConfig::default().with_lasting_load_gate(Some(gate));
            let lasting = Settings::new(config).lasting.unwrap();
            let mut open = false;
            for &(load, expected) in steps {
                open = lasting.is_open(to_fixed_point(load), open);
                assert_eq!(open, expected, "load {load}");
            }
        };

        // Starts closed, opens at the open threshold, stays open down to the close threshold
        let gate = LastingLoadGate::new(Duration::from_secs(1), 0.7);
        check(
            gate.with_close_threshold(0.5),
            &[
                (0.6, false),
                (0.7, true),
                (0.6, true),
                (0.5, true),
                (0.49, false),
                (0.6, false),
                (0.9, true),
            ],
        );

        // Without a close threshold, the gate follows the open threshold alone
        check(gate, &[(0.69, false), (0.7, true), (0.69, false)]);
    }

    #[test]
    fn test_pbs_gathering_config_rejects_invalid_values_ci_run_filter() {
        let invalid_configs: [&dyn Fn(); 5] = [
            &|| {
                let _ = PbsGatheringConfig::new(1);
            },
            &|| {
                let _ = PbsGatheringConfig::default().with_busy_threads_threshold(1.5);
            },
            &|| {
                let _ = LastingLoadGate::new(Duration::ZERO, 0.7);
            },
            &|| {
                let _ = LastingLoadGate::new(Duration::from_millis(500), -0.1);
            },
            &|| {
                let _ =
                    LastingLoadGate::new(Duration::from_millis(500), 0.5).with_close_threshold(0.6);
            },
        ];

        for invalid_config in invalid_configs {
            assert!(catch_unwind(AssertUnwindSafe(invalid_config)).is_err());
        }
    }
}
