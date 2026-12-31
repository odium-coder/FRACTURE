#![forbid(unsafe_code)]
//! FRACTURE Mini System: standalone in-memory specification and simulation.
//! No raw pointers, real guest, OS execution, hypervisor API, disk, network, or
//! launched sample. Synthetic evidence in this file is not runtime attestation.

const PAGE: u64 = 4096;
const GUEST_LIMIT: u64 = 8 * 1024 * 1024 * 1024;
const MOCK_RAM_QUOTA: u64 = 4 * 1024 * 1024 * 1024;
const MAX_REGIONS: usize = 32;
const MAX_SESSION_MS: u64 = 120_000;
const MAX_OBSERVATION_AGE_MS: u64 = 1000;
type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Denied {
    Region,
    Overlap,
    Quota,
    Policy,
    Identity,
    ReplayedOrStale,
    ClockOrBudget,
    WrongState,
    CleanupUnconfirmed,
    WorkerFault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GuestRange {
    start: u64,
    end: u64,
}

impl GuestRange {
    fn from_pages(start: u64, pages: u64) -> Result<Self, Denied> {
        if start % PAGE != 0 || pages == 0 {
            return Err(Denied::Region);
        }
        let length = pages.checked_mul(PAGE).ok_or(Denied::Region)?;
        let end = start.checked_add(length).ok_or(Denied::Region)?;
        let range = Self { start, end };
        range.valid().then_some(range).ok_or(Denied::Region)
    }
    fn valid(self) -> bool {
        self.start < self.end
            && self.start % PAGE == 0
            && self.end % PAGE == 0
            && self.end <= GUEST_LIMIT
    }
    fn length(self) -> u64 {
        self.end - self.start
    }
    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
    fn contains_transfer(self, address: u64, length: u64) -> bool {
        length != 0
            && address >= self.start
            && address
                .checked_add(length)
                .is_some_and(|end| end <= self.end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    session: u64,
    guest_image: Digest,
    fixture: Digest,
}

// "Unknown" (None) is distinct from confirmed absent (Some(false)). These
// simulated signals stand for an independent observer, not guest testimony.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Isolation {
    network_present: Option<bool>,
    host_share_present: Option<bool>,
    clipboard_present: Option<bool>,
    passthrough_present: Option<bool>,
    transfer_integration_present: Option<bool>,
    credentials_present: Option<bool>,
    enhanced_session_present: Option<bool>,
    guest_written_disk_mounted_on_host: Option<bool>,
    automatic_guest_artifact_opening_present: Option<bool>,
    base_immutable: Option<bool>,
    disposable_layer_owned: Option<bool>,
    layer_unused: Option<bool>,
}

impl Isolation {
    const DISCONNECTED: Self = Self {
        network_present: Some(false),
        host_share_present: Some(false),
        clipboard_present: Some(false),
        passthrough_present: Some(false),
        transfer_integration_present: Some(false),
        credentials_present: Some(false),
        enhanced_session_present: Some(false),
        guest_written_disk_mounted_on_host: Some(false),
        automatic_guest_artifact_opening_present: Some(false),
        base_immutable: Some(true),
        disposable_layer_owned: Some(true),
        layer_unused: Some(true),
    };

    fn require_policy(self, require_unused_layer: bool) -> Result<(), Denied> {
        let absent = [
            self.network_present,
            self.host_share_present,
            self.clipboard_present,
            self.passthrough_present,
            self.transfer_integration_present,
            self.credentials_present,
            self.enhanced_session_present,
            self.guest_written_disk_mounted_on_host,
            self.automatic_guest_artifact_opening_present,
        ]
        .into_iter()
        .all(|signal| signal == Some(false));
        if absent
            && self.base_immutable == Some(true)
            && self.disposable_layer_owned == Some(true)
            && (!require_unused_layer || self.layer_unused == Some(true))
        {
            Ok(())
        } else {
            Err(Denied::Policy)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FrameIdentity {
    identity: Identity,
    observed_ms: u64,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observation {
    stamp: FrameIdentity,
    isolation: Isolation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CleanupProof {
    // These are synthetic host-side confirmation signals, not actual cleanup.
    stamp: FrameIdentity,
    worker_exited: Option<bool>,
    partition_released: Option<bool>,
    layer_deleted: Option<bool>,
    no_mounted_artifact: Option<bool>,
}

impl CleanupProof {
    fn confirmed(self) -> bool {
        [
            self.worker_exited,
            self.partition_released,
            self.layer_deleted,
            self.no_mounted_artifact,
        ]
        .into_iter()
        .all(|signal| signal == Some(true))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ModelState {
    Preparing,
    ModelChecked,
    MockRunning,
    Stopped,
    Locked,
    Discarded,
}

#[derive(Debug)]
struct PartitionModel {
    identity: Identity,
    state: ModelState,
    regions: Vec<GuestRange>,
    mapped_bytes: u64,
    created_ms: u64,
    last_ms: u64,
    last_observed: Option<(u64, u64)>, // sequence, timestamp
    deadline_ms: Option<u64>,
    stopped_ms: Option<u64>,
}

impl PartitionModel {
    fn new(identity: Identity, monotonic_ms: u64) -> Self {
        Self {
            identity,
            state: ModelState::Preparing,
            regions: Vec::new(),
            mapped_bytes: 0,
            created_ms: monotonic_ms,
            last_ms: monotonic_ms,
            last_observed: None,
            deadline_ms: None,
            stopped_ms: None,
        }
    }

    fn lock<T>(&mut self, reason: Denied) -> Result<T, Denied> {
        self.state = ModelState::Locked;
        self.deadline_ms = None;
        // Model access is now denied. This does NOT prove a real worker stopped;
        // separately require CleanupProof before disposal or another session.
        self.stopped_ms = Some(self.last_ms);
        Err(reason)
    }

    fn advance_clock(&mut self, now: u64) -> Result<(), Denied> {
        if now < self.last_ms {
            return self.lock(Denied::ClockOrBudget);
        }
        self.last_ms = now;
        Ok(())
    }

    fn add_region(&mut self, proposed: GuestRange) -> Result<(), Denied> {
        if self.state != ModelState::Preparing {
            return Err(Denied::WrongState);
        }
        if !proposed.valid() {
            return self.lock(Denied::Region);
        }
        if self.regions.iter().any(|r| r.overlaps(proposed)) {
            return self.lock(Denied::Overlap);
        }
        if self.regions.len() >= MAX_REGIONS {
            return self.lock(Denied::Quota);
        }
        let Some(total) = self.mapped_bytes.checked_add(proposed.length()) else {
            return self.lock(Denied::Quota);
        };
        if total > MOCK_RAM_QUOTA {
            return self.lock(Denied::Quota);
        }
        self.regions.push(proposed);
        self.mapped_bytes = total;
        Ok(())
    }

    fn frame_is_fresh(&self, stamp: FrameIdentity, now: u64) -> bool {
        stamp.sequence != 0
            && stamp.observed_ms >= self.created_ms
            && now
                .checked_sub(stamp.observed_ms)
                .is_some_and(|age| age <= MAX_OBSERVATION_AGE_MS)
            && self
                .last_observed
                .is_none_or(|(seq, observed)| stamp.sequence > seq && stamp.observed_ms >= observed)
    }

    fn accept_observation(
        &mut self,
        frame: Observation,
        now: u64,
        launching: bool,
    ) -> Result<(), Denied> {
        self.advance_clock(now)?;
        if frame.stamp.identity != self.identity {
            return self.lock(Denied::Identity);
        }
        if !self.frame_is_fresh(frame.stamp, now) {
            return self.lock(Denied::ReplayedOrStale);
        }
        // Consume the frame even if isolation fails, so a later synthetic
        // cleanup confirmation must be newly observed; it cannot reuse a frame.
        self.last_observed = Some((frame.stamp.sequence, frame.stamp.observed_ms));
        if let Err(reason) = frame.isolation.require_policy(launching) {
            return self.lock(reason);
        }
        Ok(())
    }

    fn check(&mut self, frame: Observation, now: u64) -> Result<(), Denied> {
        if self.state != ModelState::Preparing {
            return Err(Denied::WrongState);
        }
        if self.regions.is_empty() {
            return self.lock(Denied::Region);
        }
        self.accept_observation(frame, now, true)?;
        self.state = ModelState::ModelChecked;
        Ok(())
    }

    fn mock_start(&mut self, frame: Observation, now: u64, budget_ms: u64) -> Result<(), Denied> {
        if self.state != ModelState::ModelChecked {
            return Err(Denied::WrongState);
        }
        // Re-check a distinct observation immediately before mock start.
        self.accept_observation(frame, now, true)?;
        if budget_ms == 0 || budget_ms > MAX_SESSION_MS {
            return self.lock(Denied::ClockOrBudget);
        }
        let Some(deadline) = now.checked_add(budget_ms) else {
            return self.lock(Denied::ClockOrBudget);
        };
        self.deadline_ms = Some(deadline);
        self.state = ModelState::MockRunning;
        Ok(())
    }

    fn stop_model(&mut self) {
        self.state = ModelState::Stopped;
        self.deadline_ms = None;
        self.stopped_ms = Some(self.last_ms);
    }

    fn check_deadline(&mut self, now: u64) -> Result<bool, Denied> {
        self.advance_clock(now)?;
        if self.deadline_ms.is_none_or(|d| now >= d) {
            self.stop_model();
            Ok(false)
        } else {
            Ok(true)
        }
    }

    fn prior_observation_still_fresh(&self, now: u64) -> bool {
        self.last_observed.is_some_and(|(_, stamp)| {
            now.checked_sub(stamp)
                .is_some_and(|age| age <= MAX_OBSERVATION_AGE_MS)
        })
    }

    fn observe_running(&mut self, frame: Observation, now: u64) -> Result<(), Denied> {
        if self.state != ModelState::MockRunning {
            return Err(Denied::WrongState);
        }
        if !self.check_deadline(now)? {
            return Ok(());
        }
        // A late heartbeat must not conceal a period without current evidence.
        // The model cannot simply rehabilitate the old running session.
        if !self.prior_observation_still_fresh(now) {
            return self.lock(Denied::ReplayedOrStale);
        }
        // A used per-session writable layer needn't remain pristine, but must
        // remain isolated; the immutable base and configuration are still bound.
        self.accept_observation(frame, now, false)
    }

    fn modeled_transfer_allowed(&mut self, now: u64, address: u64, length: u64) -> bool {
        if self.state != ModelState::MockRunning || self.check_deadline(now) != Ok(true) {
            return false;
        }
        // A forgotten watchdog tick cannot extend the time budget or the
        // permitted age of the last independent isolation observation.
        if !self.prior_observation_still_fresh(now) {
            let _: Result<(), Denied> = self.lock(Denied::ReplayedOrStale);
            return false;
        }
        self.regions
            .iter()
            .any(|r| r.contains_transfer(address, length))
    }

    fn cancel(&mut self, now: u64) -> Result<(), Denied> {
        match self.state {
            ModelState::Preparing | ModelState::ModelChecked | ModelState::MockRunning => {
                self.advance_clock(now)?;
                self.stop_model();
                Ok(())
            }
            ModelState::Stopped | ModelState::Locked => Ok(()),
            ModelState::Discarded => Err(Denied::WrongState),
        }
    }

    fn worker_fault(&mut self, now: u64) -> Result<(), Denied> {
        if self.state == ModelState::Discarded {
            return Err(Denied::WrongState);
        }
        self.advance_clock(now)?;
        self.lock(Denied::WorkerFault)
    }

    fn discard(&mut self, proof: CleanupProof, now: u64) -> Result<(), Denied> {
        if !matches!(self.state, ModelState::Stopped | ModelState::Locked) {
            return Err(Denied::WrongState);
        }
        self.advance_clock(now)?;
        if proof.stamp.identity != self.identity {
            return self.lock(Denied::Identity);
        }
        if !self.frame_is_fresh(proof.stamp, now)
            || self
                .stopped_ms
                .is_none_or(|stop| proof.stamp.observed_ms < stop)
        {
            return self.lock(Denied::ReplayedOrStale);
        }
        self.last_observed = Some((proof.stamp.sequence, proof.stamp.observed_ms));
        if !proof.confirmed() {
            return self.lock(Denied::CleanupUnconfirmed);
        }
        self.regions.clear();
        self.mapped_bytes = 0;
        self.deadline_ms = None;
        self.state = ModelState::Discarded;
        Ok(())
    }
}

/// A simulation supervisor refuses a new model session until prior cleanup is
/// explicitly confirmed. IDs are never reused during this model's lifetime.
#[derive(Default)]
struct Supervisor {
    generation: u64,
    active: Option<PartitionModel>,
}

impl Supervisor {
    fn begin(
        &mut self,
        image: Digest,
        fixture: Digest,
        now: u64,
    ) -> Result<&mut PartitionModel, Denied> {
        if self
            .active
            .as_ref()
            .is_some_and(|s| s.state != ModelState::Discarded)
        {
            return Err(Denied::CleanupUnconfirmed);
        }
        if self.active.as_ref().is_some_and(|s| now < s.last_ms) {
            return Err(Denied::ClockOrBudget);
        }
        let Some(next) = self.generation.checked_add(1) else {
            return Err(Denied::ClockOrBudget);
        };
        self.generation = next;
        self.active = Some(PartitionModel::new(
            Identity {
                session: next,
                guest_image: image,
                fixture,
            },
            now,
        ));
        self.active.as_mut().ok_or(Denied::WrongState)
    }
}

fn stamp(identity: Identity, sequence: u64, observed_ms: u64) -> FrameIdentity {
    FrameIdentity {
        identity,
        sequence,
        observed_ms,
    }
}
fn good(identity: Identity, sequence: u64, observed_ms: u64) -> Observation {
    Observation {
        stamp: stamp(identity, sequence, observed_ms),
        isolation: Isolation::DISCONNECTED,
    }
}
fn confirmed_cleanup(identity: Identity, sequence: u64, observed_ms: u64) -> CleanupProof {
    CleanupProof {
        stamp: stamp(identity, sequence, observed_ms),
        worker_exited: Some(true),
        partition_released: Some(true),
        layer_deleted: Some(true),
        no_mounted_artifact: Some(true),
    }
}

#[cfg(not(test))]
fn main() -> Result<(), Denied> {
    println!("FRACTURE MINI SYSTEM — SIMULATION ONLY / ТОЛЬКО СИМУЛЯЦИЯ");
    println!(
        "Real guest: absent. Real file execution: disabled. / Реальная гостевая система отсутствует."
    );
    println!("All evidence below is synthetic; nothing is provisioned, booted, or run.");
    let mut supervisor = Supervisor::default();
    let session = supervisor.begin([1; 32], [2; 32], 0)?;
    let id = session.identity;
    session.add_region(GuestRange::from_pages(PAGE, 1)?)?;
    let mut refused = good(id, 1, 1);
    refused.isolation.network_present = None;
    let rejection = session.check(refused, 1);
    println!(
        "Unknown network signal -> {rejection:?}, {:?}",
        session.state
    );
    if rejection != Err(Denied::Policy) {
        return Err(Denied::WrongState);
    }
    let proof = confirmed_cleanup(id, 2, 2);
    session.discard(proof, 2)?;

    // The next session represents a separate, entirely fictional clean image
    // and fixture. No arbitrary code or path input exists in this demo.
    let session = supervisor.begin([3; 32], [4; 32], 3)?;
    let id = session.identity;
    session.add_region(GuestRange::from_pages(PAGE, 1)?)?;
    session.check(good(id, 1, 4), 4)?;
    session.mock_start(good(id, 2, 5), 5, 10)?;
    println!("Fictional guest session -> {:?}", session.state);
    session.observe_running(good(id, 3, 6), 6)?;
    println!(
        "Simulated one-page transfer allowed at t=6: {}",
        session.modeled_transfer_allowed(6, PAGE, PAGE)
    );
    let outside = session.modeled_transfer_allowed(7, PAGE, PAGE + 1);
    println!("Simulated transfer outside registered range: {outside}");
    let expired = session.modeled_transfer_allowed(15, PAGE, 1);
    println!(
        "Simulated deadline reached: transfer={expired}, {:?}",
        session.state
    );
    let mut incomplete = confirmed_cleanup(id, 4, 16);
    incomplete.layer_deleted = None;
    let failure = session.discard(incomplete, 16);
    println!(
        "Unconfirmed synthetic cleanup -> {failure:?}, {:?}",
        session.state
    );
    if failure != Err(Denied::CleanupUnconfirmed) {
        return Err(Denied::WrongState);
    }
    session.discard(confirmed_cleanup(id, 5, 17), 17)?;
    println!(
        "Synthetic cleanup explicitly confirmed -> {:?}. No real VM existed.",
        session.state
    );
    // Exercise cancellation and mock worker failure in the same demonstration.
    let session = supervisor.begin([5; 32], [6; 32], 18)?;
    let id = session.identity;
    session.cancel(19)?;
    session.discard(confirmed_cleanup(id, 1, 20), 20)?;
    let session = supervisor.begin([7; 32], [8; 32], 21)?;
    let id = session.identity;
    let fault = session.worker_fault(22);
    println!("Synthetic worker fault -> {fault:?}, {:?}", session.state);
    session.discard(confirmed_cleanup(id, 1, 23), 23)?;
    println!("Simulation complete. Real analysis remains disabled.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staged(clock: u64) -> PartitionModel {
        let mut stage = PartitionModel::new(
            Identity {
                session: 1,
                guest_image: [7; 32],
                fixture: [8; 32],
            },
            clock,
        );
        stage
            .add_region(GuestRange::from_pages(PAGE, 1).unwrap())
            .unwrap();
        stage
    }
    fn started(clock: u64, budget: u64) -> PartitionModel {
        let mut plan = staged(clock);
        let id = plan.identity;
        plan.check(good(id, 1, clock), clock).unwrap();
        plan.mock_start(good(id, 2, clock), clock, budget).unwrap();
        plan
    }

    #[test]
    fn ranges_reject_wrap_empty_misaligned_and_outside() {
        for (start, pages) in [
            (0, 0),
            (1, 1),
            (GUEST_LIMIT, 1),
            (0, u64::MAX),
            (u64::MAX - PAGE + 1, 1),
        ] {
            assert_eq!(GuestRange::from_pages(start, pages), Err(Denied::Region));
        }
        assert!(GuestRange::from_pages(GUEST_LIMIT - PAGE, 1).is_ok());
    }

    #[test]
    fn revalidate_ranges_at_use_and_lock_on_overlap_or_quota() {
        let mut plan = staged(0);
        assert_eq!(
            plan.add_region(GuestRange {
                start: 2 * PAGE,
                end: PAGE
            }),
            Err(Denied::Region)
        );
        let mut plan = staged(0);
        let adjacent = GuestRange::from_pages(2 * PAGE, 1).unwrap();
        assert_eq!(plan.add_region(adjacent), Ok(()));
        assert_eq!(
            plan.add_region(GuestRange::from_pages(0, 2).unwrap()),
            Err(Denied::Overlap)
        );
        assert_eq!(plan.state, ModelState::Locked);
        let mut plan = staged(0);
        let large = GuestRange::from_pages(2 * PAGE, MOCK_RAM_QUOTA / PAGE).unwrap();
        assert_eq!(plan.add_region(large), Err(Denied::Quota));
        let mut plan = staged(0);
        for n in 2..=MAX_REGIONS as u64 {
            plan.add_region(GuestRange::from_pages(n * PAGE, 1).unwrap())
                .unwrap();
        }
        assert_eq!(
            plan.add_region(GuestRange::from_pages((MAX_REGIONS as u64 + 1) * PAGE, 1).unwrap()),
            Err(Denied::Quota)
        );
    }

    #[test]
    fn regions_frozen_after_check_and_cannot_start_without_distinct_evidence() {
        let mut plan = staged(0);
        let id = plan.identity;
        let frame = good(id, 1, 0);
        assert_eq!(plan.check(frame, 0), Ok(()));
        assert_eq!(
            plan.add_region(GuestRange::from_pages(2 * PAGE, 1).unwrap()),
            Err(Denied::WrongState)
        );
        assert_eq!(plan.mock_start(frame, 0, 5), Err(Denied::ReplayedOrStale));
        assert_eq!(plan.state, ModelState::Locked);
    }

    #[test]
    fn all_communication_channels_unknown_or_present_deny() {
        let d = Isolation::DISCONNECTED;
        for bad in [None, Some(true)] {
            for isolated in [
                Isolation {
                    network_present: bad,
                    ..d
                },
                Isolation {
                    host_share_present: bad,
                    ..d
                },
                Isolation {
                    clipboard_present: bad,
                    ..d
                },
                Isolation {
                    passthrough_present: bad,
                    ..d
                },
                Isolation {
                    transfer_integration_present: bad,
                    ..d
                },
                Isolation {
                    credentials_present: bad,
                    ..d
                },
                Isolation {
                    enhanced_session_present: bad,
                    ..d
                },
                Isolation {
                    guest_written_disk_mounted_on_host: bad,
                    ..d
                },
                Isolation {
                    automatic_guest_artifact_opening_present: bad,
                    ..d
                },
            ] {
                let mut plan = staged(0);
                let frame = Observation {
                    stamp: stamp(plan.identity, 1, 0),
                    isolation: isolated,
                };
                assert_eq!(plan.check(frame, 0), Err(Denied::Policy));
                assert_eq!(plan.state, ModelState::Locked);
            }
        }
        for bad in [None, Some(false)] {
            for isolated in [
                Isolation {
                    base_immutable: bad,
                    ..d
                },
                Isolation {
                    disposable_layer_owned: bad,
                    ..d
                },
                Isolation {
                    layer_unused: bad,
                    ..d
                },
            ] {
                assert_eq!(isolated.require_policy(true), Err(Denied::Policy));
            }
        }
    }

    #[test]
    fn mismatched_session_image_and_fixture_each_lock() {
        for bad_field in 0..3 {
            let mut plan = staged(0);
            let id = plan.identity;
            assert_eq!(plan.check(good(id, 1, 1), 1), Ok(()));
            let changed = match bad_field {
                0 => Identity { session: 99, ..id },
                1 => Identity {
                    guest_image: [9; 32],
                    ..id
                },
                _ => Identity {
                    fixture: [10; 32],
                    ..id
                },
            };
            assert_eq!(
                plan.mock_start(good(changed, 2, 2), 2, 10),
                Err(Denied::Identity)
            );
            assert!(!plan.modeled_transfer_allowed(2, PAGE, 1));
        }
    }

    #[test]
    fn stale_future_pre_session_and_rewound_observation_fail() {
        for (created, observed, now) in
            [(10, 9, 10), (0, 0, MAX_OBSERVATION_AGE_MS + 1), (0, 10, 9)]
        {
            let mut plan = staged(created);
            assert_eq!(
                plan.check(good(plan.identity, 1, observed), now),
                Err(Denied::ReplayedOrStale)
            );
        }
        let mut plan = staged(0);
        let id = plan.identity;
        assert_eq!(plan.check(good(id, 2, 5), 5), Ok(()));
        assert_eq!(
            plan.mock_start(good(id, 1, 6), 6, 10),
            Err(Denied::ReplayedOrStale)
        );
        let mut plan = staged(0);
        let id = plan.identity;
        assert_eq!(plan.check(good(id, 1, 5), 5), Ok(()));
        assert_eq!(
            plan.mock_start(good(id, 2, 4), 6, 10),
            Err(Denied::ReplayedOrStale)
        );
    }

    #[test]
    fn start_recheck_and_bad_budget_fail_closed() {
        let mut plan = staged(0);
        let id = plan.identity;
        plan.check(good(id, 1, 1), 1).unwrap();
        let mut changed = good(id, 2, 2);
        changed.isolation.layer_unused = Some(false);
        assert_eq!(plan.mock_start(changed, 2, 5), Err(Denied::Policy));
        for (clock, now, duration) in [
            (5, 4, 10),
            (0, 0, 0),
            (0, 0, MAX_SESSION_MS + 1),
            (u64::MAX, u64::MAX, 1),
        ] {
            let mut plan = staged(clock);
            let id = plan.identity;
            plan.check(good(id, 1, clock), clock).unwrap();
            assert_eq!(
                plan.mock_start(good(id, 2, now), now, duration),
                Err(Denied::ClockOrBudget)
            );
            assert_eq!(plan.state, ModelState::Locked);
        }
    }

    #[test]
    fn transfer_denies_gaps_cross_range_empty_overflow_and_no_tick_deadline() {
        let mut plan = staged(0);
        let id = plan.identity;
        plan.add_region(GuestRange::from_pages(2 * PAGE, 1).unwrap())
            .unwrap();
        assert!(!plan.modeled_transfer_allowed(0, PAGE, 1));
        plan.check(good(id, 1, 0), 0).unwrap();
        plan.mock_start(good(id, 2, 0), 0, 10).unwrap();
        for (address, length) in [
            (0, 1),
            (PAGE, 0),
            (PAGE, PAGE + 1),
            (2 * PAGE - 1, 2),
            (u64::MAX, 1),
        ] {
            assert!(!plan.modeled_transfer_allowed(0, address, length));
        }
        assert!(plan.modeled_transfer_allowed(9, PAGE, PAGE));
        assert!(!plan.modeled_transfer_allowed(10, PAGE, 1));
        assert_eq!(plan.state, ModelState::Stopped);
        assert_eq!(
            plan.mock_start(good(id, 3, 11), 11, 10),
            Err(Denied::WrongState)
        );
    }

    #[test]
    fn missing_watchdog_observation_blocks_transfer_before_session_deadline() {
        let mut plan = started(0, MAX_SESSION_MS);
        assert!(plan.modeled_transfer_allowed(MAX_OBSERVATION_AGE_MS, PAGE, 1));
        assert!(!plan.modeled_transfer_allowed(MAX_OBSERVATION_AGE_MS + 1, PAGE, 1));
        assert_eq!(plan.state, ModelState::Locked);
    }

    #[test]
    fn late_heartbeat_cannot_rehabilitate_a_stale_running_model() {
        let mut plan = started(0, MAX_SESSION_MS);
        let now = MAX_OBSERVATION_AGE_MS + 1;
        assert_eq!(
            plan.observe_running(good(plan.identity, 3, now), now),
            Err(Denied::ReplayedOrStale),
        );
        assert_eq!(plan.state, ModelState::Locked);
        assert!(!plan.modeled_transfer_allowed(now, PAGE, 1));
    }

    #[test]
    fn unused_layer_after_start_may_change_but_loss_of_isolation_locks() {
        let mut plan = started(0, 20);
        let id = plan.identity;
        let mut running = good(id, 3, 1);
        running.isolation.layer_unused = Some(false);
        assert_eq!(plan.observe_running(running, 1), Ok(()));
        let mut changed = good(id, 4, 2);
        changed.isolation.clipboard_present = Some(true);
        assert_eq!(plan.observe_running(changed, 2), Err(Denied::Policy));
        assert!(!plan.modeled_transfer_allowed(2, PAGE, 1));
    }

    #[test]
    fn clock_rollback_transfer_and_fault_lock() {
        let mut plan = started(0, 10);
        assert!(plan.modeled_transfer_allowed(5, PAGE, 1));
        assert!(!plan.modeled_transfer_allowed(4, PAGE, 1));
        assert_eq!(plan.state, ModelState::Locked);
        let mut plan = started(0, 10);
        assert_eq!(plan.worker_fault(2), Err(Denied::WorkerFault));
        assert_eq!(plan.state, ModelState::Locked);
    }

    #[test]
    fn cancellation_at_each_phase_blocks_start_or_transfer() {
        let mut plan = staged(0);
        plan.cancel(1).unwrap();
        assert_eq!(plan.state, ModelState::Stopped);
        assert_eq!(
            plan.check(good(plan.identity, 1, 1), 1),
            Err(Denied::WrongState)
        );
        let mut plan = staged(0);
        let id = plan.identity;
        plan.check(good(id, 1, 1), 1).unwrap();
        plan.cancel(2).unwrap();
        assert_eq!(
            plan.mock_start(good(id, 2, 2), 2, 5),
            Err(Denied::WrongState)
        );
        let mut plan = started(0, 10);
        plan.cancel(1).unwrap();
        assert!(!plan.modeled_transfer_allowed(2, PAGE, 1));
    }

    #[test]
    fn cleanup_requires_fresh_post_stop_evidence_with_all_signals() {
        let mut plan = started(0, 20);
        let id = plan.identity;
        assert_eq!(
            plan.discard(confirmed_cleanup(id, 3, 1), 1),
            Err(Denied::WrongState)
        );
        plan.cancel(5).unwrap();
        assert_eq!(
            plan.discard(confirmed_cleanup(id, 3, 4), 5),
            Err(Denied::ReplayedOrStale)
        );
        let mut bad = confirmed_cleanup(id, 4, 6);
        bad.worker_exited = None;
        assert_eq!(plan.discard(bad, 6), Err(Denied::CleanupUnconfirmed));
        let replay = confirmed_cleanup(id, 4, 7);
        assert_eq!(plan.discard(replay, 7), Err(Denied::ReplayedOrStale));
        assert_eq!(plan.discard(confirmed_cleanup(id, 5, 8), 8), Ok(()));
        assert_eq!(plan.state, ModelState::Discarded);
        assert!(plan.regions.is_empty());
        assert_eq!(plan.mapped_bytes, 0);
        assert!(!plan.modeled_transfer_allowed(9, PAGE, 1));
    }

    #[test]
    fn cleanup_not_reused_across_sessions_and_failed_disposal_blocks_next() {
        let mut s = Supervisor::default();
        let first = s.begin([1; 32], [2; 32], 0).unwrap();
        let old_id = first.identity;
        first.cancel(1).unwrap();
        let proof = confirmed_cleanup(old_id, 1, 2);
        let mut failed = proof;
        failed.partition_released = Some(false);
        assert_eq!(first.discard(failed, 2), Err(Denied::CleanupUnconfirmed));
        assert_eq!(
            s.begin([1; 32], [2; 32], 3).unwrap_err(),
            Denied::CleanupUnconfirmed
        );
        s.active
            .as_mut()
            .unwrap()
            .discard(confirmed_cleanup(old_id, 2, 4), 4)
            .unwrap();
        assert_eq!(
            s.begin([1; 32], [2; 32], 3).unwrap_err(),
            Denied::ClockOrBudget
        );
        let second = s.begin([1; 32], [2; 32], 5).unwrap();
        assert_ne!(second.identity, old_id);
        second.cancel(6).unwrap();
        assert_eq!(second.discard(proof, 6), Err(Denied::Identity));
        let mut overflow = Supervisor {
            generation: u64::MAX,
            active: None,
        };
        assert_eq!(
            overflow.begin([1; 32], [2; 32], 0).unwrap_err(),
            Denied::ClockOrBudget
        );
    }

    #[test]
    fn every_cleanup_signal_must_be_confirmed_independently() {
        for bad in [None, Some(false)] {
            let mut plan = started(0, 10);
            let id = plan.identity;
            plan.cancel(1).unwrap();
            let clean = confirmed_cleanup(id, 3, 2);
            for proof in [
                CleanupProof {
                    worker_exited: bad,
                    ..clean
                },
                CleanupProof {
                    partition_released: bad,
                    ..clean
                },
                CleanupProof {
                    layer_deleted: bad,
                    ..clean
                },
                CleanupProof {
                    no_mounted_artifact: bad,
                    ..clean
                },
            ] {
                assert!(!proof.confirmed());
            }
            let proof = CleanupProof {
                no_mounted_artifact: bad,
                ..clean
            };
            assert_eq!(plan.discard(proof, 2), Err(Denied::CleanupUnconfirmed));
            assert_eq!(plan.state, ModelState::Locked);
        }
    }
}
