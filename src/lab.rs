//! Read-only host evidence. This module has no execution authority; there is no
//! successful "ready to launch" variant, even for a fully populated observation.
use crate::locale::Lang;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceOperation {
    ConnectManager,
    OpenVmms,
    QueryStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceTransition {
    Starting,
    Stopping,
    Continuing,
    Pausing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HyperVService {
    NotInstalled,
    MarkedForRemoval,
    Stopped,
    Running,
    Paused,
    Transitioning(ServiceTransition),
    AccessDenied(ServiceOperation),
    QueryFailed(ServiceOperation, u32),
    UnexpectedState(u32),
}

/// WinError.h / winsvc.h values. Interpretation is separate from the Windows
/// adapter so synthetic native results can be tested on other operating systems.
pub fn classify_service_error(operation: ServiceOperation, code: u32) -> HyperVService {
    match (operation, code) {
        (_, 5) => HyperVService::AccessDenied(operation),
        (ServiceOperation::OpenVmms, 1060) => HyperVService::NotInstalled,
        (ServiceOperation::OpenVmms, 1072) => HyperVService::MarkedForRemoval,
        _ => HyperVService::QueryFailed(operation, code),
    }
}

pub fn classify_service_state(state: u32) -> HyperVService {
    // SERVICE_STATUS.dwCurrentState, including pending and paused states.
    match state {
        1 => HyperVService::Stopped,
        2 => HyperVService::Transitioning(ServiceTransition::Starting),
        3 => HyperVService::Transitioning(ServiceTransition::Stopping),
        4 => HyperVService::Running,
        5 => HyperVService::Transitioning(ServiceTransition::Continuing),
        6 => HyperVService::Transitioning(ServiceTransition::Pausing),
        7 => HyperVService::Paused,
        other => HyperVService::UnexpectedState(other),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Whp {
    SystemDirectoryQueryFailed(u32),
    InvalidSystemDirectory,
    LibraryUnavailable(u32),
    LibraryLoadFailed(u32),
    ExportUnavailable(u32),
    ExportLookupFailed(u32),
    HypervisorNotReported,
    HypervisorReported,
    CapabilityUnsupported,
    CapabilityQueryFailed(i32),
    InvalidResponse { written: u32, capacity: u32 },
}

pub fn classify_whp_library_error(code: u32) -> Whp {
    // ERROR_MOD_NOT_FOUND can refer to a dependent DLL, not the target itself.
    match code {
        2 | 3 | 126 => Whp::LibraryUnavailable(code),
        _ => Whp::LibraryLoadFailed(code),
    }
}

pub fn classify_whp_export_error(code: u32) -> Whp {
    match code {
        127 => Whp::ExportUnavailable(code), // ERROR_PROC_NOT_FOUND
        _ => Whp::ExportLookupFailed(code),
    }
}

/// WinHvPlatform.h defines the HypervisorPresent result as a four-byte Win32
/// BOOL. Only S_OK is the documented success for this capability. Preserve raw
/// errors and reject short/oversized metadata rather than trusting output.
pub fn classify_whp_result(hr: i32, written: u32, capacity: u32, value: i32) -> Whp {
    const WHV_E_UNKNOWN_CAPABILITY: i32 = 0x80370300u32 as i32;
    const BOOL_SIZE: u32 = 4;
    if hr == WHV_E_UNKNOWN_CAPABILITY {
        Whp::CapabilityUnsupported
    } else if hr != 0 {
        Whp::CapabilityQueryFailed(hr)
    } else if written < BOOL_SIZE || written > capacity {
        Whp::InvalidResponse { written, capacity }
    } else if value == 0 {
        Whp::HypervisorNotReported
    } else {
        // Win32 BOOL is true for any nonzero value, not just 1.
        Whp::HypervisorReported
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeArchitecture {
    X64,
    Arm64,
    X86,
    UnknownMachine(u16),
    QueryFailed(u32),
}

pub fn classify_native_machine(machine: u16) -> NativeArchitecture {
    // IMAGE_FILE_MACHINE_* (WinNT.h).
    match machine {
        0x8664 => NativeArchitecture::X64,
        0xaa64 => NativeArchitecture::Arm64,
        0x014c => NativeArchitecture::X86,
        other => NativeArchitecture::UnknownMachine(other),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostEvidence {
    /// What Windows reports; false is not proof that the CPU lacks this feature.
    pub slat_reported: bool,
    pub firmware_virtualization_reported: bool,
    pub hyper_v_service: HyperVService,
    pub whp: Whp,
    pub native_architecture: NativeArchitecture,
    /// Time to collect the sequential observation (not a timeout or proof).
    pub elapsed_ms: u64,
}

pub fn execution_status(l: Lang) -> &'static str {
    l.t("Запуск файлов отключён", "File execution disabled")
}

fn operation_label(l: Lang, operation: ServiceOperation) -> &'static str {
    match operation {
        ServiceOperation::ConnectManager => l.t("доступ к SCM", "SCM connection"),
        ServiceOperation::OpenVmms => l.t("открытие VMMS", "opening VMMS"),
        ServiceOperation::QueryStatus => l.t("чтение статуса VMMS", "reading VMMS status"),
    }
}

fn service_label(l: Lang, service: HyperVService) -> String {
    match service {
        HyperVService::NotInstalled => l.t("не установлена", "not installed").into(),
        HyperVService::MarkedForRemoval => {
            l.t("помечена для удаления", "marked for removal").into()
        }
        HyperVService::Stopped => l.t("остановлена", "stopped").into(),
        HyperVService::Running => l.t("работает", "running").into(),
        HyperVService::Paused => l.t("приостановлена", "paused").into(),
        HyperVService::Transitioning(transition) => match transition {
            ServiceTransition::Starting => l.t("запускается", "starting"),
            ServiceTransition::Stopping => l.t("останавливается", "stopping"),
            ServiceTransition::Continuing => l.t("возобновляется", "resuming"),
            ServiceTransition::Pausing => l.t("приостанавливается", "pausing"),
        }
        .into(),
        HyperVService::AccessDenied(operation) => format!(
            "{} ({}, Win32 5)",
            l.t("нет доступа к проверке", "status access denied"),
            operation_label(l, operation)
        ),
        HyperVService::QueryFailed(operation, code) => format!(
            "{} ({}, Win32 {code})",
            l.t("не удалось проверить", "could not check"),
            operation_label(l, operation)
        ),
        HyperVService::UnexpectedState(state) => format!(
            "{} {state}",
            l.t("неизвестный код состояния", "unrecognized status code")
        ),
    }
}

fn whp_label(l: Lang, whp: Whp) -> String {
    let win32 = |what, code| format!("{what} (Win32 {code})");
    match whp {
        Whp::SystemDirectoryQueryFailed(code) => win32(
            l.t(
                "не удалось получить системную директорию",
                "system directory query failed",
            ),
            code,
        ),
        Whp::InvalidSystemDirectory => l
            .t(
                "не удалось подтвердить путь системной директории",
                "system directory path could not be confirmed",
            )
            .into(),
        Whp::LibraryUnavailable(code) => win32(
            l.t(
                "WHP или его компоненты недоступны",
                "WHP or its dependencies unavailable",
            ),
            code,
        ),
        Whp::LibraryLoadFailed(code) => win32(
            l.t(
                "не удалось загрузить системный интерфейс",
                "could not load system API",
            ),
            code,
        ),
        Whp::ExportUnavailable(code) => win32(
            l.t("WHvGetCapability не найден", "WHvGetCapability unavailable"),
            code,
        ),
        Whp::ExportLookupFailed(code) => win32(
            l.t(
                "не удалось проверить WHvGetCapability",
                "WHvGetCapability lookup failed",
            ),
            code,
        ),
        Whp::HypervisorNotReported => l
            .t(
                "Windows не сообщает о запущенном гипервизоре",
                "Windows reports no running hypervisor",
            )
            .into(),
        Whp::HypervisorReported => l
            .t(
                "Windows сообщает о запущенном гипервизоре",
                "Windows reports a running hypervisor",
            )
            .into(),
        Whp::CapabilityUnsupported => l
            .t(
                "этот запрос возможностей не поддерживается",
                "this capability query is not supported",
            )
            .into(),
        Whp::CapabilityQueryFailed(hr) => format!(
            "{} (HRESULT 0x{:08X})",
            l.t("запрос к интерфейсу не удался", "API query failed"),
            hr as u32
        ),
        Whp::InvalidResponse { written, capacity } => format!(
            "{} ({written}/{capacity} {})",
            l.t(
                "некорректный размер ответа интерфейса",
                "invalid capability response size"
            ),
            l.t("байт", "bytes")
        ),
    }
}

fn architecture_label(l: Lang, arch: NativeArchitecture) -> String {
    match arch {
        NativeArchitecture::X64 => "x64".into(),
        NativeArchitecture::Arm64 => "ARM64".into(),
        NativeArchitecture::X86 => "x86".into(),
        NativeArchitecture::UnknownMachine(machine) => format!(
            "{} (0x{machine:04X})",
            l.t("неизвестная архитектура", "unrecognized architecture")
        ),
        NativeArchitecture::QueryFailed(code) => format!(
            "{} (Win32 {code})",
            l.t("не удалось определить", "could not determine")
        ),
    }
}

pub fn describe(l: Lang, evidence: Option<HostEvidence>) -> String {
    let mut text = format!(
        "{}\n{}\n{}\n\n", execution_status(l),
        l.t(
            "FRACTURE Lab проверяет возможности компьютера, а не безопасность запуска. Отдельная проверенная виртуальная машина отсутствует.",
            "FRACTURE Lab checks host capabilities, not whether execution is safe. A separately verified virtual machine is missing.",
        ),
        l.t(
            "FRACTURE Mini System: отдельная гостевая система ещё не реализована. В исследовательских исходниках есть только симуляция.",
            "FRACTURE Mini System: a separate guest system has not been implemented. The research source contains a simulation only.",
        ),
    );
    if let Some(e) = evidence {
        use std::fmt::Write;
        let flag = |present| {
            if present {
                l.t("Windows сообщает о наличии", "reported by Windows")
            } else {
                l.t("нет подтверждения от Windows", "not confirmed by Windows")
            }
        };
        let _ = writeln!(
            text,
            "{}\n{}: {}\nWindows Hypervisor Platform: {}\n{}: {}\n{}: {}\n{}: {}\n{}: {} {}\n",
            l.t("ПОСЛЕДНЯЯ ПРОВЕРКА КОМПЬЮТЕРА", "LAST HOST CHECK"),
            l.t("Архитектура компьютера", "Native host architecture"),
            architecture_label(l, e.native_architecture),
            whp_label(l, e.whp),
            l.t("Служба управления Hyper-V", "Hyper-V management service"),
            service_label(l, e.hyper_v_service),
            l.t(
                "Аппаратная виртуализация",
                "Firmware-enabled virtualization"
            ),
            flag(e.firmware_virtualization_reported),
            l.t(
                "Аппаратная трансляция памяти (SLAT)",
                "Second-level address translation (SLAT)"
            ),
            flag(e.slat_reported),
            l.t("Длительность сбора сведений", "Collection time"),
            e.elapsed_ms,
            l.t("мс", "ms")
        );
        if e.native_architecture != NativeArchitecture::X64 {
            text.push_str(l.t(
                "Эта x64-сборка не подтверждает поддержку гостевого окружения на другой или неизвестной архитектуре.\n\n",
                "This x64 build does not establish guest support on another or unrecognized architecture.\n\n"));
        }
        text.push_str(l.t(
            "WHP и служба управления Hyper-V — разные компоненты. Их результаты могут различаться. Если Windows сообщает о гипервизоре, а служба недоступна, это само по себе не ошибка. Состояния могут измениться после проверки.",
            "WHP and the Hyper-V management service are separate components. Their results may differ. A reported hypervisor with an unavailable management service is not inherently an error. States may change after this check.",
        ));
    } else {
        text.push_str(l.t(
            "Нажми «Проверить компьютер». Для этой проверки не нужно выбирать файл.",
            "Click Check host. No file selection is needed for this check.",
        ));
    }
    text.push_str("\n\n");
    text.push_str(l.t("ГРАНИЦЫ ПРОВЕРКИ", "CHECK LIMITS"));
    text.push('\n');
    text.push_str(l.t(
        "Наличие гипервизора не доказывает изоляцию. Гостевая система, её сеть и каналы обмена здесь не проверяются. FRACTURE не создаёт виртуальную машину, не меняет настройки Windows и не открывает выбранный файл при проверке компьютера. На вкладке «Анализ» можно исследовать файл без запуска.",
        "Hypervisor presence does not prove isolation. This check does not verify a guest, guest networking, or data-sharing channels. FRACTURE does not create a VM, modify Windows settings, or open the selected file during a host check. Use Analysis to inspect a file without executing it.",
    ));
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    const SERVICE_CASES: [HyperVService; 14] = [
        HyperVService::Stopped,
        HyperVService::Running,
        HyperVService::Paused,
        HyperVService::Transitioning(ServiceTransition::Starting),
        HyperVService::Transitioning(ServiceTransition::Stopping),
        HyperVService::Transitioning(ServiceTransition::Continuing),
        HyperVService::Transitioning(ServiceTransition::Pausing),
        HyperVService::NotInstalled,
        HyperVService::MarkedForRemoval,
        HyperVService::AccessDenied(ServiceOperation::ConnectManager),
        HyperVService::AccessDenied(ServiceOperation::OpenVmms),
        HyperVService::AccessDenied(ServiceOperation::QueryStatus),
        HyperVService::QueryFailed(ServiceOperation::ConnectManager, 1722),
        HyperVService::UnexpectedState(u32::MAX),
    ];
    const WHP_CASES: [Whp; 11] = [
        Whp::SystemDirectoryQueryFailed(6),
        Whp::InvalidSystemDirectory,
        Whp::LibraryUnavailable(126),
        Whp::LibraryLoadFailed(193),
        Whp::ExportUnavailable(127),
        Whp::ExportLookupFailed(5),
        Whp::HypervisorNotReported,
        Whp::HypervisorReported,
        Whp::CapabilityUnsupported,
        Whp::CapabilityQueryFailed(0x80070005u32 as i32),
        Whp::InvalidResponse {
            written: 3,
            capacity: 8,
        },
    ];

    #[test]
    fn whp_result_rejects_failed_and_invalid_native_output() {
        for hr in [1, -1, 0x80070005u32 as i32] {
            assert_eq!(
                classify_whp_result(hr, 4, 8, 1),
                Whp::CapabilityQueryFailed(hr)
            );
        }
        assert_eq!(
            classify_whp_result(0x80370300u32 as i32, 0, 8, 1),
            Whp::CapabilityUnsupported
        );
        for (written, capacity) in [(0, 8), (3, 8), (9, 8), (4, 3)] {
            assert_eq!(
                classify_whp_result(0, written, capacity, 1),
                Whp::InvalidResponse { written, capacity }
            );
        }
        assert_eq!(classify_whp_result(0, 4, 8, 0), Whp::HypervisorNotReported);
        for value in [1, -1, i32::MAX] {
            assert_eq!(classify_whp_result(0, 4, 8, value), Whp::HypervisorReported);
        }
    }

    #[test]
    fn service_errors_depend_on_failed_operation() {
        for operation in [
            ServiceOperation::ConnectManager,
            ServiceOperation::OpenVmms,
            ServiceOperation::QueryStatus,
        ] {
            assert_eq!(
                classify_service_error(operation, 5),
                HyperVService::AccessDenied(operation)
            );
            assert_eq!(
                classify_service_error(operation, 0),
                HyperVService::QueryFailed(operation, 0)
            );
            if operation != ServiceOperation::OpenVmms {
                for code in [1060, 1072] {
                    assert_eq!(
                        classify_service_error(operation, code),
                        HyperVService::QueryFailed(operation, code)
                    );
                }
            }
        }
        assert_eq!(
            classify_service_error(ServiceOperation::OpenVmms, 1060),
            HyperVService::NotInstalled
        );
        assert_eq!(
            classify_service_error(ServiceOperation::OpenVmms, 1072),
            HyperVService::MarkedForRemoval
        );
    }

    #[test]
    fn all_service_state_codes_are_distinguished() {
        for (state, expected) in [
            (1, HyperVService::Stopped),
            (2, HyperVService::Transitioning(ServiceTransition::Starting)),
            (3, HyperVService::Transitioning(ServiceTransition::Stopping)),
            (4, HyperVService::Running),
            (
                5,
                HyperVService::Transitioning(ServiceTransition::Continuing),
            ),
            (6, HyperVService::Transitioning(ServiceTransition::Pausing)),
            (7, HyperVService::Paused),
            (0, HyperVService::UnexpectedState(0)),
            (u32::MAX, HyperVService::UnexpectedState(u32::MAX)),
        ] {
            assert_eq!(classify_service_state(state), expected);
        }
    }

    #[test]
    fn whp_dependency_export_failures_not_coerced_to_stopped_hypervisor() {
        for code in [2, 3, 126] {
            assert_eq!(
                classify_whp_library_error(code),
                Whp::LibraryUnavailable(code)
            );
        }
        assert_eq!(classify_whp_library_error(193), Whp::LibraryLoadFailed(193));
        assert_eq!(classify_whp_export_error(127), Whp::ExportUnavailable(127));
        assert_eq!(classify_whp_export_error(5), Whp::ExportLookupFailed(5));
    }

    #[test]
    fn architecture_codes_not_coerced_to_x64() {
        assert_eq!(classify_native_machine(0x8664), NativeArchitecture::X64);
        assert_eq!(classify_native_machine(0xaa64), NativeArchitecture::Arm64);
        assert_eq!(classify_native_machine(0x014c), NativeArchitecture::X86);
        assert_eq!(
            classify_native_machine(0),
            NativeArchitecture::UnknownMachine(0)
        );
        assert_eq!(
            classify_native_machine(0xffff),
            NativeArchitecture::UnknownMachine(0xffff)
        );
    }

    #[test]
    fn no_host_probe_result_can_imply_execution_is_enabled() {
        for service in SERVICE_CASES {
            for whp in WHP_CASES {
                for native_architecture in [
                    NativeArchitecture::X64,
                    NativeArchitecture::Arm64,
                    NativeArchitecture::X86,
                    NativeArchitecture::UnknownMachine(0),
                    NativeArchitecture::QueryFailed(5),
                ] {
                    for slat in [false, true] {
                        for firmware in [false, true] {
                            let e = HostEvidence {
                                slat_reported: slat,
                                firmware_virtualization_reported: firmware,
                                hyper_v_service: service,
                                whp,
                                native_architecture,
                                elapsed_ms: 0,
                            };
                            for l in [Lang::Ru, Lang::En] {
                                let text = describe(l, Some(e));
                                assert_eq!(text.lines().next(), Some(execution_status(l)));
                                assert!(text.contains(
                                    l.t("не доказывает изоляцию", "does not prove isolation")
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn labels_distinguish_host_signals_and_preserve_raw_codes() {
        let evidence = HostEvidence {
            slat_reported: false,
            firmware_virtualization_reported: false,
            hyper_v_service: HyperVService::AccessDenied(ServiceOperation::QueryStatus),
            whp: Whp::CapabilityQueryFailed(0x80070005u32 as i32),
            native_architecture: NativeArchitecture::Arm64,
            elapsed_ms: 20,
        };
        let text = describe(Lang::En, Some(evidence));
        assert!(text.contains("status access denied (reading VMMS status, Win32 5)"));
        assert!(text.contains("HRESULT 0x80070005"));
        assert!(text.contains("Firmware-enabled virtualization: not confirmed by Windows"));
        assert!(text.contains("ARM64"));
        assert!(text.contains("x64 build does not establish guest support"));
        assert!(text.contains("Collection time: 20 ms"));
        assert!(describe(Lang::Ru, None).contains("не нужно выбирать файл"));
        assert!(describe(Lang::En, None).contains("No file selection is needed"));
    }
}
