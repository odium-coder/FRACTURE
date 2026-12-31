#![deny(unsafe_code)]
//! Fixed inert test-blob ingress, actual in-memory integrity checking and
//! observed transfer-state telemetry. This is NOT a security boundary or VM.
//! Real transfer is disabled. No file/path/executable, process, endpoint,
//! network, device, or guest-supplied arbitrary message is loaded or executed.
use sha2::{Digest, Sha256};
use std::fmt::Write;

pub const PAGE_BYTES: usize = 4096;
pub const CODE_GPA: u64 = 0x1000;
pub const DATA_GPA: u64 = 0x2000;
pub const INGRESS_CODE: [u8; 47] = [
    0x31, 0xc0, 0x03, 0x06, 0x00, 0x00, 0x03, 0x06, 0x02, 0x00, 0x03, 0x06, 0x04, 0x00, 0x03, 0x06,
    0x06, 0x00, 0x03, 0x06, 0x08, 0x00, 0x03, 0x06, 0x0a, 0x00, 0x03, 0x06, 0x0c, 0x00, 0x03, 0x06,
    0x0e, 0x00, 0x3d, 0x26, 0xed, 0x75, 0x04, 0xba, 0x02, 0xd0, 0xf4, 0xba, 0xfe, 0xd0, 0xf4,
];
pub const FIXED_WORD_SUM: u16 = 0xed26;
pub const HEADER_BYTES: usize = 48;
pub const MAX_CHUNK_BYTES: usize = 8;
pub const MAX_CHUNKS: u16 = 16;
pub const MAX_SESSION_MS: u64 = 1000;
pub const MAX_LOGS: usize = 32;
pub const MAX_LEASES: usize = 128;
const MAGIC: [u8; 4] = *b"FIN1";
const VERSION: u16 = 1;
pub const FIXED_PLAIN: [u8; 16] = *b"LAB-FIXTURE-0001";
const FIXED_MARKER: [u8; 16] = *b"LAB-FIXTURE-0042";
const PLAIN_SHA: [u8; 32] = [
    0x11, 0x2c, 0x15, 0x1f, 0xbb, 0x94, 0xae, 0xf7, 0x70, 0x03, 0x5d, 0xc8, 0x70, 0x99, 0xbc, 0x5a,
    0x66, 0x8c, 0x05, 0xc3, 0xb3, 0xea, 0xe9, 0x6a, 0xf1, 0x7c, 0xd5, 0xc4, 0xc6, 0x38, 0xa2, 0x7a,
];
const MARKER_SHA: [u8; 32] = [
    0x75, 0xfb, 0xa5, 0x03, 0xd7, 0xaa, 0xa7, 0xb4, 0x65, 0x9e, 0x90, 0x6f, 0xc3, 0x3b, 0xb6, 0x15,
    0x47, 0x23, 0xe4, 0xa0, 0x3b, 0x0f, 0xb8, 0xd8, 0xcf, 0x68, 0x82, 0x8b, 0x4b, 0x2e, 0x04, 0x3f,
];

// The experimental WHP adapter is intentionally excluded from this integration.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub session: [u8; 16],
    pub generation: u64,
    pub worker_token: u64,
}
impl Binding {
    fn valid(self) -> bool {
        self.session != [0; 16] && self.generation > 0 && self.worker_token > 0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fixture {
    Plain,
    TrainingMarker,
}
impl Fixture {
    pub fn label(self) -> &'static str {
        match self {
            Self::Plain => "lab-fixture-0001.txt",
            Self::TrainingMarker => "lab-fixture-0042.txt",
        }
    }
    fn bytes(self) -> &'static [u8; 16] {
        match self {
            Self::Plain => &FIXED_PLAIN,
            Self::TrainingMarker => &FIXED_MARKER,
        }
    }
    pub fn expected_sha256(self) -> [u8; 32] {
        match self {
            Self::Plain => PLAIN_SHA,
            Self::TrainingMarker => MARKER_SHA,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    RealGuestUnverified,
    InvalidBinding,
    LeaseOccupied,
    ReusedBinding,
    LeaseHistoryFull,
    ClockOverflow,
    ClockRollback,
    Expired,
    InvalidState,
    WrongSize,
    WrongMagic,
    WrongVersion,
    UnknownFlags,
    ReservedNonZero,
    WrongBinding,
    WrongSequence,
    WrongOffset,
    ChunkSize,
    ChunkLimit,
    Overflow,
    LastFlagMismatch,
    DigestMismatch,
    LogBudget,
    WrongReceipt,
    StoppedBeforeInspection,
}
/// The real adapter cannot be constructed: no verified guest runtime exists.
/// Even the source callback is not called. This allows an integrator to test
/// "deny before opening/staging input" without touching real files.
pub fn request_real_transfer<F, T>(_source: F) -> Result<T, Failure>
where
    F: FnOnce() -> T,
{
    Err(Failure::RealGuestUnverified)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Detection {
    NoTrainingMarker,
    TrainingMarker,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Opened,
    ChunkAccepted {
        sequence: u16,
        bytes: u8,
        total: u16,
    },
    IntegrityVerified,
    TrainingMarkerObserved,
    NoTrainingMarkerObserved,
    Rejected(Failure),
    Stopped,
    BufferCleared,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogRecord {
    pub sequence: u16,
    pub tick_ms: u64,
    pub event: Event,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Receiving,
    Sealed,
    Inspected,
    Failed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Language {
    Russian,
    English,
}
#[derive(Default)]
pub struct TestLab {
    active: Option<Binding>,
    history: Vec<Binding>,
    quarantine: bool,
}
impl TestLab {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn blocked(&self) -> bool {
        self.active.is_some() || self.quarantine || self.history.len() >= MAX_LEASES
    }
    pub fn open_fixture(
        &mut self,
        binding: Binding,
        fixture: Fixture,
        now: u64,
    ) -> Result<TestSession, Failure> {
        if self.active.is_some() || self.quarantine {
            return Err(Failure::LeaseOccupied);
        }
        if self.history.len() >= MAX_LEASES {
            return Err(Failure::LeaseHistoryFull);
        }
        if !binding.valid() {
            return Err(Failure::InvalidBinding);
        }
        if self
            .history
            .last()
            .is_some_and(|last| binding.generation <= last.generation)
            || self.history.iter().any(|old| {
                old.session == binding.session || old.worker_token == binding.worker_token
            })
        {
            return Err(Failure::ReusedBinding);
        }
        let deadline = now
            .checked_add(MAX_SESSION_MS)
            .ok_or(Failure::ClockOverflow)?;
        let mut session = TestSession {
            binding,
            fixture,
            now,
            deadline,
            next_sequence: 1,
            received: 0,
            storage: [0; PAGE_BYTES],
            state: State::Receiving,
            failure: None,
            verified: false,
            detection: None,
            logs: Vec::with_capacity(MAX_LOGS),
        };
        session.log(Event::Opened)?;
        self.active = Some(binding);
        Ok(session)
    }
    pub fn accept_disposal(&mut self, receipt: DisposalReceipt) -> Result<Report, Failure> {
        if self.active != Some(receipt.binding) || !receipt.report.model_buffer_cleared {
            self.quarantine = true;
            return Err(Failure::WrongReceipt);
        }
        self.history.push(receipt.binding);
        self.active = None;
        Ok(receipt.report)
    }
}

/// Private frame encoder: only fixed source bytes, bounded fields.
fn frame(binding: Binding, sequence: u16, offset: u16, payload: &[u8], last: bool) -> Vec<u8> {
    assert!(payload.len() <= MAX_CHUNK_BYTES);
    let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&u16::from(last).to_le_bytes());
    out.extend_from_slice(&binding.session);
    out.extend_from_slice(&binding.generation.to_le_bytes());
    out.extend_from_slice(&binding.worker_token.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(payload);
    out
}
#[derive(Debug)]
struct Frame<'a> {
    sequence: u16,
    offset: usize,
    last: bool,
    bytes: &'a [u8],
}
fn decode(bytes: &[u8], binding: Binding) -> Result<Frame<'_>, Failure> {
    if bytes.len() < HEADER_BYTES || bytes.len() > HEADER_BYTES + MAX_CHUNK_BYTES {
        return Err(Failure::WrongSize);
    }
    let (head, payload) = bytes.split_at(HEADER_BYTES);
    let h: &[u8; HEADER_BYTES] = head.try_into().map_err(|_| Failure::WrongSize)?;
    if h[0..4] != MAGIC {
        return Err(Failure::WrongMagic);
    }
    if u16::from_le_bytes([h[4], h[5]]) != VERSION {
        return Err(Failure::WrongVersion);
    }
    let flags = u16::from_le_bytes([h[6], h[7]]);
    if flags > 1 {
        return Err(Failure::UnknownFlags);
    }
    if h[46..48] != [0; 2] {
        return Err(Failure::ReservedNonZero);
    }
    if h[8..24] != binding.session
        || u64::from_le_bytes(h[24..32].try_into().map_err(|_| Failure::WrongSize)?)
            != binding.generation
        || u64::from_le_bytes(h[32..40].try_into().map_err(|_| Failure::WrongSize)?)
            != binding.worker_token
    {
        return Err(Failure::WrongBinding);
    }
    let sequence = u16::from_le_bytes([h[40], h[41]]);
    let offset = usize::from(u16::from_le_bytes([h[42], h[43]]));
    let size = usize::from(u16::from_le_bytes([h[44], h[45]]));
    if !(1..=MAX_CHUNK_BYTES).contains(&size) || payload.len() != size {
        return Err(Failure::ChunkSize);
    }
    Ok(Frame {
        sequence,
        offset,
        last: flags == 1,
        bytes: payload,
    })
}

/// This type owns one bounded memory surrogate, NOT a VM. No API exposes
/// its raw contents back to the host, and no arbitrary filename/path is used.
pub struct TestSession {
    binding: Binding,
    fixture: Fixture,
    now: u64,
    deadline: u64,
    next_sequence: u16,
    received: usize,
    storage: [u8; PAGE_BYTES],
    state: State,
    failure: Option<Failure>,
    verified: bool,
    detection: Option<Detection>,
    logs: Vec<LogRecord>,
}
impl TestSession {
    fn log(&mut self, event: Event) -> Result<(), Failure> {
        if self.logs.len() >= MAX_LOGS {
            return Err(Failure::LogBudget);
        }
        self.logs.push(LogRecord {
            sequence: self.logs.len() as u16 + 1,
            tick_ms: self.now,
            event,
        });
        Ok(())
    }
    fn wipe(&mut self) {
        self.storage.fill(0);
    }
    fn fail(&mut self, error: Failure) -> Failure {
        if self.failure.is_none() {
            self.failure = Some(error);
            self.state = State::Failed;
            self.wipe();
            let _ = self.log(Event::Rejected(error));
        }
        self.failure.unwrap_or(error)
    }
    fn tick(&mut self, now: u64) -> Result<(), Failure> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if now < self.now {
            return Err(self.fail(Failure::ClockRollback));
        }
        self.now = now;
        if now >= self.deadline {
            return Err(self.fail(Failure::Expired));
        }
        Ok(())
    }
    pub fn live_logs(&self) -> &[LogRecord] {
        &self.logs
    }
    pub fn received_bytes(&self) -> usize {
        self.received
    }
    pub fn integrity_verified(&self) -> bool {
        self.verified && self.failure.is_none()
    }
    /// Models only transmission of the next known fixture chunk. No arbitrary
    /// source is read. A chunk is a transient copy in ordinary Rust memory.
    pub fn send_next_fixture_chunk(&mut self, chunk_size: usize, now: u64) -> Result<(), Failure> {
        if self.state != State::Receiving {
            return Err(self.fail(Failure::InvalidState));
        }
        if !(1..=MAX_CHUNK_BYTES).contains(&chunk_size) {
            return Err(self.fail(Failure::ChunkSize));
        }
        let src = self.fixture.bytes();
        let end = (self.received + chunk_size).min(src.len());
        let data = frame(
            self.binding,
            self.next_sequence,
            self.received as u16,
            &src[self.received..end],
            end == src.len(),
        );
        self.receive_frame(&data, now)
    }
    /// Public synthetic wire validator accepts a bounded frame, never loads or
    /// executes its bytes. The pinned 16-byte digest is required before any
    /// inspection. Malformed/duplicate data closes this synthetic session.
    pub fn receive_frame(&mut self, bytes: &[u8], now: u64) -> Result<(), Failure> {
        self.tick(now)?;
        if self.state != State::Receiving {
            return Err(self.fail(Failure::InvalidState));
        }
        let d = match decode(bytes, self.binding) {
            Ok(d) => d,
            Err(e) => return Err(self.fail(e)),
        };
        if d.sequence != self.next_sequence {
            return Err(self.fail(Failure::WrongSequence));
        }
        if d.sequence > MAX_CHUNKS {
            return Err(self.fail(Failure::ChunkLimit));
        }
        if d.offset != self.received {
            return Err(self.fail(Failure::WrongOffset));
        }
        let end = self
            .received
            .checked_add(d.bytes.len())
            .ok_or_else(|| self.fail(Failure::Overflow))?;
        if end > self.fixture.bytes().len() || end > self.storage.len() {
            return Err(self.fail(Failure::Overflow));
        }
        let terminal = end == self.fixture.bytes().len();
        if d.last != terminal {
            return Err(self.fail(Failure::LastFlagMismatch));
        }
        self.storage[self.received..end].copy_from_slice(d.bytes);
        self.received = end;
        self.next_sequence += 1;
        self.log(Event::ChunkAccepted {
            sequence: d.sequence,
            bytes: d.bytes.len() as u8,
            total: end as u16,
        })
        .map_err(|e| self.fail(e))?;
        if terminal {
            let digest: [u8; 32] = Sha256::digest(&self.storage[..end]).into();
            if digest != self.fixture.expected_sha256() {
                return Err(self.fail(Failure::DigestMismatch));
            }
            self.verified = true;
            self.state = State::Sealed;
            self.log(Event::IntegrityVerified)
                .map_err(|e| self.fail(e))?;
        }
        Ok(())
    }
    /// Actual inert data inspection, not a simulated malware verdict. Only
    /// exact pinned fixture bytes can arrive here. The marker is an original
    /// harmless training identifier, not EICAR or a malicious signature.
    pub fn inspect_fixture(&mut self, now: u64) -> Result<Detection, Failure> {
        self.tick(now)?;
        if self.state != State::Sealed || !self.verified {
            return Err(self.fail(Failure::InvalidState));
        }
        let marker = &self.storage[12..16] == b"0042";
        let result = if marker {
            Detection::TrainingMarker
        } else {
            Detection::NoTrainingMarker
        };
        self.detection = Some(result);
        self.state = State::Inspected;
        self.log(if marker {
            Event::TrainingMarkerObserved
        } else {
            Event::NoTrainingMarkerObserved
        })
        .map_err(|e| self.fail(e))?;
        Ok(result)
    }
    /// This confirms a logical clearing of this model buffer only. It is NOT
    /// physical memory erasure, disk deletion or verification of VM cleanup.
    /// A dropped session without receipt keeps its lease blocked.
    pub fn close(mut self, now: u64) -> DisposalReceipt {
        if now < self.now {
            self.fail(Failure::ClockRollback);
        } else {
            self.now = now;
            if now >= self.deadline && self.state != State::Failed {
                self.fail(Failure::Expired);
            }
        }
        if self.state != State::Inspected && self.failure.is_none() {
            self.fail(Failure::StoppedBeforeInspection);
        }
        if let Err(e) = self.log(Event::Stopped) {
            self.fail(e);
        }
        self.wipe();
        let cleared = self.storage.iter().all(|&v| v == 0);
        if cleared {
            if let Err(e) = self.log(Event::BufferCleared) {
                self.fail(e);
            }
        }
        let report = Report {
            fixture: self.fixture,
            received: self.received,
            integrity_verified: self.verified && self.failure.is_none(),
            detection: if self.failure.is_none() {
                self.detection
            } else {
                None
            },
            failure: self.failure,
            model_buffer_cleared: cleared,
            logs: std::mem::take(&mut self.logs),
        };
        DisposalReceipt {
            binding: self.binding,
            report,
        }
    }
}
impl Drop for TestSession {
    fn drop(&mut self) {
        self.wipe();
    }
}
pub struct DisposalReceipt {
    binding: Binding,
    report: Report,
}
#[derive(Debug)]
pub struct Report {
    fixture: Fixture,
    received: usize,
    integrity_verified: bool,
    detection: Option<Detection>,
    failure: Option<Failure>,
    model_buffer_cleared: bool,
    logs: Vec<LogRecord>,
}
impl LogRecord {
    pub fn render(&self, language: Language) -> String {
        let p = |ru, en| match language {
            Language::Russian => ru,
            Language::English => en,
        };
        let description = match self.event {
            Event::Opened => p("Учебный сеанс открыт", "Training session opened").to_string(),
            Event::ChunkAccepted {
                sequence,
                bytes,
                total,
            } => format!(
                "{} {sequence}: {bytes} / {total}",
                p(
                    "Принят блок (байт / всего)",
                    "Chunk accepted (bytes / total)"
                )
            ),
            Event::IntegrityVerified => {
                p("Контрольная сумма совпала", "Integrity verified").to_string()
            }
            Event::TrainingMarkerObserved => {
                p("Найден учебный маркер", "Training marker observed").to_string()
            }
            Event::NoTrainingMarkerObserved => {
                p("Учебный маркер отсутствует", "No training marker observed").to_string()
            }
            Event::Rejected(error) => {
                format!("{} {error:?}", p("Отказ протокола:", "Protocol rejected:"))
            }
            Event::Stopped => p("Учебный сеанс остановлен", "Training session stopped").to_string(),
            Event::BufferCleared => p(
                "Буфер модели логически очищен",
                "Model buffer logically cleared",
            )
            .to_string(),
        };
        format!("#{} {}ms {}", self.sequence, self.tick_ms, description)
    }
}
impl Report {
    pub fn fixture(&self) -> Fixture {
        self.fixture
    }
    pub fn detection(&self) -> Option<Detection> {
        self.detection
    }
    pub fn failure(&self) -> Option<Failure> {
        self.failure
    }
    pub fn model_buffer_cleared(&self) -> bool {
        self.model_buffer_cleared
    }
    pub fn logs(&self) -> &[LogRecord] {
        &self.logs
    }
    pub fn render(&self, language: Language) -> String {
        let p = |ru, en| match language {
            Language::Russian => ru,
            Language::English => en,
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            p(
                "FRACTURE — УЧЕБНЫЙ ПРОТОКОЛ ПЕРЕДАЧИ, НЕ ВИРТУАЛЬНАЯ МАШИНА",
                "FRACTURE — TRAINING TRANSFER PROTOCOL, NOT A VIRTUAL MACHINE"
            )
        );
        let _ = writeln!(
            out,
            "{} {} | {} {}",
            p("Тестовый файл:", "Fixture:"),
            self.fixture.label(),
            p("Принято байтов:", "Bytes accepted:"),
            self.received
        );
        let _ = writeln!(
            out,
            "{} {}",
            p("SHA-256 проверен:", "SHA-256 verified:"),
            if self.integrity_verified {
                p("да", "yes")
            } else {
                p("нет", "no")
            }
        );
        if self.integrity_verified {
            let digest = self
                .fixture
                .expected_sha256()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let _ = writeln!(out, "SHA-256: {digest}");
        }
        let _ = writeln!(
            out,
            "{}",
            match self.detection {
                Some(Detection::TrainingMarker) => p(
                    "Обнаружен учебный маркер 0042. Это НЕ вирус/малварь: проверен специально созданный инертный файл.",
                    "Training marker 0042 observed. NOT malware: this is a self-authored inert fixture."
                ),
                Some(Detection::NoTrainingMarker) => p(
                    "Учебный маркер не найден. Это не подтверждает безопасность произвольных файлов.",
                    "No training marker. This does not prove arbitrary file safety."
                ),
                None => p(
                    "Проверка не завершена; результата нет.",
                    "Inspection incomplete; no finding."
                ),
            }
        );
        if let Some(error) = self.failure {
            let _ = writeln!(
                out,
                "{} {error:?}",
                p("Отказ протокола:", "Protocol rejected:")
            );
        }
        let _ = writeln!(
            out,
            "{} {}",
            p(
                "Буфер модели логически очищен:",
                "Model buffer logically cleared:"
            ),
            if self.model_buffer_cleared {
                p("да", "yes")
            } else {
                p("нет", "no")
            }
        );
        for log in &self.logs {
            let _ = writeln!(out, "{}", log.render(language));
        }
        let _ = writeln!(
            out,
            "{}",
            p(
                "Реальная VM, ОС, удаление виртуального диска и запуск внешних файлов не проверены.",
                "Actual VM, OS, virtual disk disposal and external file execution were not tested."
            )
        );
        out
    }
}
pub fn run_fixed_demo(fixture: Fixture) -> Report {
    let binding = Binding {
        session: [0x42; 16],
        generation: 1,
        worker_token: 7,
    };
    let mut lab = TestLab::new();
    let mut session = lab
        .open_fixture(binding, fixture, 1000)
        .expect("fixed model binding");
    for i in 0..4 {
        session
            .send_next_fixture_chunk(4, 1010 + i * 10)
            .expect("fixed fixture transfer");
    }
    session
        .inspect_fixture(1060)
        .expect("fixed inert inspection");
    lab.accept_disposal(session.close(1070))
        .expect("fixed model disposal")
}

#[cfg(test)]
mod tests {
    use super::*;
    const B: Binding = Binding {
        session: [1; 16],
        generation: 1,
        worker_token: 1,
    };
    const B2: Binding = Binding {
        session: [2; 16],
        generation: 2,
        worker_token: 2,
    };
    fn session(fixture: Fixture) -> (TestLab, TestSession) {
        let mut lab = TestLab::new();
        let s = lab.open_fixture(B, fixture, 1000).unwrap();
        (lab, s)
    }
    fn send_all(s: &mut TestSession, chunk: usize) {
        let mut t = 1010;
        while s.received_bytes() < 16 {
            s.send_next_fixture_chunk(chunk, t).unwrap();
            t += 10;
        }
    }
    #[test]
    fn real_gate_never_invokes_source() {
        let called = std::cell::Cell::new(false);
        assert_eq!(
            request_real_transfer(|| {
                called.set(true);
                42
            }),
            Err(Failure::RealGuestUnverified)
        );
        assert!(!called.get());
    }
    #[test]
    fn exact_fixture_digest_and_native_plan() {
        for fixture in [Fixture::Plain, Fixture::TrainingMarker] {
            assert_eq!(
                <[u8; 32]>::from(Sha256::digest(fixture.bytes())),
                fixture.expected_sha256()
            );
        }
        assert_eq!(CODE_GPA + PAGE_BYTES as u64, DATA_GPA);
        assert_eq!(INGRESS_CODE.len(), 47);
        assert_eq!(INGRESS_CODE[0x2a], 0xf4);
        assert_eq!(INGRESS_CODE[0x2e], 0xf4);
        let sum = FIXED_PLAIN.chunks_exact(2).fold(0u16, |a, w| {
            a.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
        });
        assert_eq!(sum, FIXED_WORD_SUM);
        for (i, offset) in (0..16).step_by(2).enumerate() {
            let start = 2 + i * 4;
            assert_eq!(
                &INGRESS_CODE[start..start + 4],
                &[0x03, 0x06, offset as u8, 0]
            );
        }
    }
    #[test]
    fn both_fixtures_all_chunk_sizes_actual_live_logs_and_disposal() {
        for fixture in [Fixture::Plain, Fixture::TrainingMarker] {
            for chunk in 1..=MAX_CHUNK_BYTES {
                let (mut lab, mut s) = session(fixture);
                assert_eq!(s.live_logs()[0].event, Event::Opened);
                send_all(&mut s, chunk);
                assert!(s.integrity_verified());
                assert!(
                    s.live_logs()
                        .iter()
                        .any(|log| log.event == Event::IntegrityVerified)
                );
                let expected = if fixture == Fixture::Plain {
                    Detection::NoTrainingMarker
                } else {
                    Detection::TrainingMarker
                };
                assert_eq!(s.inspect_fixture(1300).unwrap(), expected);
                let q = lab.accept_disposal(s.close(1400)).unwrap();
                assert!(!lab.blocked());
                assert_eq!(q.detection(), Some(expected));
                assert!(q.model_buffer_cleared());
                assert!(
                    q.logs()
                        .last()
                        .is_some_and(|log| log.event == Event::BufferCleared)
                );
                assert!(
                    q.logs()
                        .windows(2)
                        .all(|pair| pair[1].sequence == pair[0].sequence + 1
                            && pair[1].tick_ms >= pair[0].tick_ms)
                );
                assert!(q.logs().len() <= MAX_LOGS);
                let text = q.render(Language::English);
                assert!(text.contains(fixture.label()));
                assert!(text.contains("NOT A VIRTUAL MACHINE"));
            }
        }
    }
    #[test]
    fn every_single_bit_mutation_of_payload_rejected_before_inspection() {
        for fixture in [Fixture::Plain, Fixture::TrainingMarker] {
            for bit in 0..128 {
                let (mut lab, mut s) = session(fixture);
                let mut data = *fixture.bytes();
                data[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(
                    s.receive_frame(&frame(B, 1, 0, &data[..8], false), 1010),
                    Ok(())
                );
                assert_eq!(
                    s.receive_frame(&frame(B, 2, 8, &data[8..], true), 1020),
                    Err(Failure::DigestMismatch)
                );
                assert!(s.storage.iter().all(|&x| x == 0));
                assert_eq!(s.inspect_fixture(1021), Err(Failure::DigestMismatch));
                let report = lab.accept_disposal(s.close(1030)).unwrap();
                assert_eq!(report.detection(), None);
                assert!(report.model_buffer_cleared());
            }
        }
    }
    #[test]
    fn invalid_header_fields_reject_atomically_and_wipe() {
        let valid = frame(B, 1, 0, &FIXED_PLAIN[..4], false);
        for (pos, expected) in [
            (0, Failure::WrongMagic),
            (4, Failure::WrongVersion),
            (6, Failure::LastFlagMismatch),
            (7, Failure::UnknownFlags),
            (8, Failure::WrongBinding),
            (24, Failure::WrongBinding),
            (32, Failure::WrongBinding),
            (40, Failure::WrongSequence),
            (42, Failure::WrongOffset),
            (44, Failure::ChunkSize),
            (46, Failure::ReservedNonZero),
        ] {
            let (_, mut s) = session(Fixture::Plain);
            let mut bad = valid.clone();
            bad[pos] ^= 1;
            assert_eq!(s.receive_frame(&bad, 1010), Err(expected), "byte {pos}");
            assert_eq!(s.received_bytes(), 0);
            assert!(s.storage.iter().all(|&x| x == 0));
            assert_eq!(s.receive_frame(&valid, 1020), Err(expected));
        }
    }
    #[test]
    fn wrong_lengths_last_flag_overflow_and_duplicate_fail_closed() {
        for size in [0, 1, 47, 57, 100, 4096] {
            let (_, mut s) = session(Fixture::Plain);
            assert_eq!(
                s.receive_frame(&vec![0; size], 1010),
                Err(Failure::WrongSize)
            );
        }
        let (_, mut s) = session(Fixture::Plain);
        assert_eq!(
            s.receive_frame(&frame(B, 1, 0, b"", false), 1010),
            Err(Failure::ChunkSize)
        );
        let (_, mut s) = session(Fixture::Plain);
        let good = frame(B, 1, 0, &FIXED_PLAIN[..8], false);
        s.receive_frame(&good, 1010).unwrap();
        assert_eq!(s.receive_frame(&good, 1020), Err(Failure::WrongSequence));
        assert!(s.storage.iter().all(|&x| x == 0));
        let (_, mut s) = session(Fixture::Plain);
        s.receive_frame(&good, 1010).unwrap();
        assert_eq!(
            s.receive_frame(&frame(B, 2, 8, &FIXED_PLAIN[8..], false), 1020),
            Err(Failure::LastFlagMismatch)
        );
        let (_, mut s) = session(Fixture::Plain);
        s.send_next_fixture_chunk(7, 1010).unwrap();
        s.send_next_fixture_chunk(7, 1020).unwrap();
        assert_eq!(
            s.receive_frame(&frame(B, 3, 14, b"XYZ", true), 1030),
            Err(Failure::Overflow)
        );
    }
    #[test]
    fn no_inspection_before_seal_no_replay_after_seal() {
        let (_, mut s) = session(Fixture::Plain);
        assert_eq!(s.inspect_fixture(1010), Err(Failure::InvalidState));
        let (_, mut s) = session(Fixture::Plain);
        send_all(&mut s, 8);
        assert_eq!(
            s.receive_frame(&frame(B, 3, 16, b"A", true), 1200),
            Err(Failure::InvalidState)
        );
        assert!(s.storage.iter().all(|&x| x == 0));
    }
    #[test]
    fn rollback_expiry_and_incomplete_close_fail_closed() {
        let (_, mut s) = session(Fixture::Plain);
        assert_eq!(
            s.send_next_fixture_chunk(4, 999),
            Err(Failure::ClockRollback)
        );
        let (_, mut s) = session(Fixture::Plain);
        assert_eq!(s.send_next_fixture_chunk(4, 2000), Err(Failure::Expired));
        let (mut lab, mut s) = session(Fixture::Plain);
        s.send_next_fixture_chunk(4, 1010).unwrap();
        let q = lab.accept_disposal(s.close(1020)).unwrap();
        assert_eq!(q.failure(), Some(Failure::StoppedBeforeInspection));
        assert_eq!(q.detection(), None);
        assert!(q.model_buffer_cleared());
        let (mut lab, mut s) = session(Fixture::TrainingMarker);
        send_all(&mut s, 8);
        s.inspect_fixture(1020).unwrap();
        let q = lab.accept_disposal(s.close(2000)).unwrap();
        assert_eq!(q.failure(), Some(Failure::Expired));
        assert_eq!(q.detection(), None);
    }
    #[test]
    fn dropped_session_or_wrong_receipt_never_releases_lease() {
        let (mut lab, s) = session(Fixture::Plain);
        drop(s);
        assert!(lab.blocked());
        assert!(matches!(
            lab.open_fixture(B2, Fixture::Plain, 2000),
            Err(Failure::LeaseOccupied)
        ));
        let (mut lab, _s) = session(Fixture::Plain);
        let mut other = TestLab::new();
        let x = other.open_fixture(B2, Fixture::Plain, 1000).unwrap();
        assert!(matches!(
            lab.accept_disposal(x.close(1010)),
            Err(Failure::WrongReceipt)
        ));
        assert!(lab.blocked());
    }
    #[test]
    fn prior_id_and_history_exhaustion_blocked() {
        let (mut lab, s) = session(Fixture::Plain);
        lab.accept_disposal(s.close(1010)).unwrap();
        assert!(matches!(
            lab.open_fixture(B, Fixture::Plain, 2000),
            Err(Failure::ReusedBinding)
        ));
        for i in 2..=MAX_LEASES {
            let b = Binding {
                session: [i as u8; 16],
                generation: i as u64,
                worker_token: i as u64,
            };
            let s = lab.open_fixture(b, Fixture::Plain, 2000).unwrap();
            lab.accept_disposal(s.close(2010)).unwrap();
        }
        assert!(lab.blocked());
        let b = Binding {
            session: [200; 16],
            generation: 200,
            worker_token: 200,
        };
        assert!(matches!(
            lab.open_fixture(b, Fixture::Plain, 3000),
            Err(Failure::LeaseHistoryFull)
        ));
    }
}
