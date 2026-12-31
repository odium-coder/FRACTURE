# FRACTURE Mini System • 0.5 — source-only simulation

**This is a research model, not a bootable OS or an isolated VM.** Nothing in this directory is part of an application executable or installer payload. It never loads a driver, queries real guest or host memory, runs instructions, launches a sample, or accesses a disk/network to simulate guest activity. Synthetic evidence is not attestation.

## Run only the tests

From the source directory, with Rust installed:

    rustc --edition 2024 --test research/vmm_model.rs -o vmm-model-tests
    ./vmm-model-tests

On Windows choose a .exe output and invoke it through PowerShell. The executable runs synthetic unit tests only; this also works on a machine without virtualization. The model is not compiled by the application's Cargo package.

## Optional demonstration (simulation only)

    rustc --edition 2024 research/vmm_model.rs -o mini-system-simulation
    ./mini-system-simulation

This hard-coded terminal demo prints the explicit simulation label and shows one model with missing isolation evidence refused, a fictional early guest session progressing through checked/start/range rejection/deadline, disposal blocked on incomplete cleanup, cleanup finally confirmed using synthetic values, cancellation and worker-fault handling. It does not accept a real filename, executable or guest image. Its output is not a recording of guest execution.

## Model design

The model has no OS dependencies, pointer operations or external services. Its logical state is:

    Preparing -> ModelChecked -> MockRunning -> Stopped -> Discarded
                                         \-> Locked  -> Discarded

Preparation and checking may also fail into Locked. Even Stopped/Locked only means model transfers are denied; it does **not** certify a real workload stopped. Disposal requires explicit new synthetic confirmation. The supervisor refuses a second session until the old one is discarded.

- Session identity separately binds a session generation, a guest base-image identity and a benign fixture identity. In tests these are simple numeric/byte fixtures, not identities of real files. The supervisor never reuses its generated IDs in one process; a real implementation needs persistent crash-safe session ownership.
- Device policy denies both present and unknown exchange channels. The base must be immutable, the private writable layer must be owned and disposable, and it must be unused before both validation and simulated start.
- Guest addresses are numerical half-open ranges, checked for alignment, overflow, overlaps, total illustrative RAM quota and count. Transfers must be confined to one registered range. There is no mapping to a host address or actual guest memory.
- Each observation has an identity, monotonic time and increasing sequence. Replayed, stale, foreign, pre-session and future evidence is refused. The mock must recheck immediately before start and stop or lock on timer expiry, observation loss, replay, clock rollback, cancellation or worker fault. A late heartbeat cannot restore an already stale running session.
- Model transfers check their time budget and evidence age even without a timer callback. Disposal separately requires fresh post-stop confirmation of worker exit, released partition, deleted disposable layer and no mounted artifact. A cleanup failure prevents the next session.
- The 4-GiB / 120-second / 1-second constants are illustrative model quotas, **not** recommended Windows VM resource sizing, proof of isolation, or guarantees of real scheduling.

These checks are useful because they exercise logical failure paths while keeping the application unable to execute anything. The next real controller needs independent, trusted runtime observations instead of booleans supplied by its caller.

## Proposed FRACTURE Mini System architecture (not implemented)

The product can own a small guest-facing interface and guest session controls. A fully custom miniature OS is suitable for restricted test fixtures, but cannot directly reproduce ordinary Windows application behavior. Behavior analysis of Windows software requires a legitimate clean, pinned Windows guest (or a separately validated compatible runtime), which this project does not bundle.

- **Host UI and worker.** Keep the host interface low privilege. A separately reviewed VM worker would own the documented [WHP partition](https://learn.microsoft.com/en-us/virtualization/api/) lifecycle and virtual devices. No real hypervisor or VMM is in this research model. The application preflight remains read-only and cannot unlock a run.
- **Guest environment.** A clean image with minimal trusted boot/guest components, no user credentials, no general-purpose host or network exchange. Future controls are a simple guest desktop/view for inspection, optional limited event collection, and an independently managed stop operation. Avoid an arbitrary shell/execution endpoint.
- **Controlled report design.** Initially keep observations in the guest. A later, reviewed output channel may convey bounded data records such as session ID, timestamp, event type, count and truncation status. Treat them as untrusted data; never pass guest-provided command strings or mount guest-written filesystems on the host. Guest reports can be misleading, so coverage and missing events must remain explicit.
- **Independent safety review.** A real session requires verified isolation before launch, fresh boundary observations while active, resource limits, verified cleanup and crash recovery. Work only with harmless fixtures on a dedicated test system. See the [Lab validation plan](../docs/LAB.md).

## Separate driver research (not implemented)

Start with guest user-mode observation of harmless fixtures to measure actual coverage; if needed, use a dedicated guest-only least-privilege WDK/KMDF project. Host kernel privileges are not required for this preview and a guest-only observer driver would not create an isolation boundary.

A future [documented process callback](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex) could record bounded event metadata into a bounded queue, count dropped events, and deregister with pending operations completed before unload. A tightly ACL-restricted guest reader could request bounded event copies only. No arbitrary memory access, process execution, security overrides, or raw-device access. Guest telemetry can be tampered with, so it is never evidence that an analyzed file is harmless.

A real implementation needs the [official Windows Driver Kit](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk), [current driver signing requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-requirements--windows-vista-and-later-), and an isolated test system with benign tests for overload, failures and teardown. [Driver Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier) belongs on the dedicated testing system, not the user's computer. No driver code or binary is shipped, and none should be loaded or protections weakened for this research.

Rust helps with memory safety of safe code, but it cannot itself establish a correct security policy, bug-free firmware, trustworthy observations, safe FFI behavior or a proven hardware isolation boundary.
