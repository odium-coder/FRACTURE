//! Windows-only diagnostics. Never touches a selected file or alters the host.
use odium_fileguard::lab::{
    HostEvidence, HyperVService, NativeArchitecture, ServiceOperation, Whp,
    classify_native_machine, classify_service_error, classify_service_state,
    classify_whp_export_error, classify_whp_library_error, classify_whp_result,
};
use std::{
    ffi::{OsString, c_void},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Component, PathBuf, Prefix},
    ptr::{null, null_mut},
    time::Instant,
};
use windows_sys::{
    Win32::{
        Foundation::{
            BOOL, ERROR_ACCESS_DENIED, ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND,
            ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, FreeLibrary,
            GetLastError, HMODULE, WHV_E_UNKNOWN_CAPABILITY,
        },
        System::{
            Hypervisor::{WHV_CAPABILITY, WHV_CAPABILITY_CODE, WHvCapabilityCodeHypervisorPresent},
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
                SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTINUE_PENDING,
                SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
                SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOP_PENDING,
                SERVICE_STOPPED,
            },
            SystemInformation::{
                GetSystemDirectoryW, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
                IMAGE_FILE_MACHINE_I386,
            },
            Threading::{
                GetCurrentProcess, IsProcessorFeaturePresent, IsWow64Process2,
                PF_SECOND_LEVEL_ADDRESS_TRANSLATION, PF_VIRT_FIRMWARE_ENABLED,
            },
        },
    },
    core::HRESULT,
};

// Ensure the portable decoders use the same meanings as the bound Windows SDK.
const _: () = {
    assert!(ERROR_ACCESS_DENIED == 5);
    assert!(ERROR_SERVICE_DOES_NOT_EXIST == 1060);
    assert!(ERROR_SERVICE_MARKED_FOR_DELETE == 1072);
    assert!(ERROR_MOD_NOT_FOUND == 126);
    assert!(ERROR_PROC_NOT_FOUND == 127);
    assert!(SERVICE_STOPPED == 1);
    assert!(SERVICE_START_PENDING == 2);
    assert!(SERVICE_STOP_PENDING == 3);
    assert!(SERVICE_RUNNING == 4);
    assert!(SERVICE_CONTINUE_PENDING == 5);
    assert!(SERVICE_PAUSE_PENDING == 6);
    assert!(SERVICE_PAUSED == 7);
    assert!(WHV_E_UNKNOWN_CAPABILITY == 0x80370300u32 as i32);
    assert!(std::mem::size_of::<BOOL>() == 4);
    assert!(std::mem::size_of::<WHV_CAPABILITY>() >= std::mem::size_of::<BOOL>());
    assert!(IMAGE_FILE_MACHINE_AMD64 == 0x8664);
    assert!(IMAGE_FILE_MACHINE_ARM64 == 0xaa64);
    assert!(IMAGE_FILE_MACHINE_I386 == 0x014c);
};

struct ServiceHandle(SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: only constructed after successfully obtaining a local SCM handle.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn hyper_v_service() -> HyperVService {
    // SAFETY: nullptr machine/DB names select the local SCM and default DB.
    // No rights to modify, start, or stop a service.
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        let code = unsafe { GetLastError() };
        return classify_service_error(ServiceOperation::ConnectManager, code);
    }
    let manager = ServiceHandle(manager);
    let name = [b'v' as u16, b'm' as u16, b'm' as u16, b's' as u16, 0];
    // SAFETY: the service name is constant and NUL terminated.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let code = unsafe { GetLastError() };
        return classify_service_error(ServiceOperation::OpenVmms, code);
    }
    let service = ServiceHandle(service);
    // SAFETY: this Win32 structure contains only integer values.
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0;
    // SAFETY: the fixed writable structure is correctly sized and aligned.
    // The process ID supplied by the OS is not read or retained.
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        let code = unsafe { GetLastError() };
        return classify_service_error(ServiceOperation::QueryStatus, code);
    }
    classify_service_state(status.dwCurrentState)
}

// The capability result is a SDK union, not just a BOOL. Retain the full
// SDK layout and at least 16-byte alignment even if generated bindings
// express a smaller native union alignment. Pass only the union's capacity.
#[repr(C, align(16))]
struct CapabilityBuffer(WHV_CAPABILITY);

struct Module(HMODULE);

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: this owns the successful loader reference; no function pointer
        // derived from it is used after this drop.
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

fn system_whp_path() -> Result<Vec<u16>, Whp> {
    // SAFETY: fixed initialized output buffer; no untrusted filename resolution.
    let mut directory = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) };
    if length == 0 {
        let code = unsafe { GetLastError() };
        return Err(Whp::SystemDirectoryQueryFailed(code));
    }
    let length = length as usize;
    if length >= directory.len() || directory[..length].contains(&0) || directory[length] != 0 {
        return Err(Whp::InvalidSystemDirectory);
    }
    let path = PathBuf::from(OsString::from_wide(&directory[..length]));
    let mut components = path.components();
    // Refuse remote and device path forms even in an unexpected API result.
    if !matches!(components.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || !matches!(components.next(), Some(Component::RootDir))
        || !components.all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(Whp::InvalidSystemDirectory);
    }
    Ok(path
        .join("WinHvPlatform.dll")
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect())
}

fn whp_capability() -> Whp {
    let path = match system_whp_path() {
        Ok(path) => path,
        Err(error) => return error,
    };
    // SAFETY: load only the absolute Windows-system path and search only the
    // system directory for its dependencies. No sample path or custom DLL.
    let module = unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        let code = unsafe { GetLastError() };
        return classify_whp_library_error(code);
    }
    let module = Module(module);
    // SAFETY: valid loader reference; fixed, NUL-terminated, documented export.
    let Some(address) = (unsafe { GetProcAddress(module.0, c"WHvGetCapability".as_ptr().cast()) })
    else {
        let code = unsafe { GetLastError() };
        return classify_whp_export_error(code);
    };
    // ABI from Windows SDK WinHvPlatform.h; keep the module alive for the call.
    type GetCapability =
        unsafe extern "system" fn(WHV_CAPABILITY_CODE, *mut c_void, u32, *mut u32) -> HRESULT;
    let get: GetCapability = unsafe { std::mem::transmute(address) };
    // SAFETY: Win32 union of integer/bitfield structures is zero-initialized,
    // properly aligned and large enough for the documented BOOL capability.
    let mut capability = CapabilityBuffer(unsafe { std::mem::zeroed() });
    let capacity = std::mem::size_of::<WHV_CAPABILITY>() as u32;
    let mut written = 0;
    // SAFETY: valid output and length pointers for the documented query. This
    // does not create a partition, memory mapping, vCPU or guest process.
    let hr = unsafe {
        get(
            WHvCapabilityCodeHypervisorPresent,
            (&mut capability.0 as *mut WHV_CAPABILITY).cast(),
            capacity,
            &mut written,
        )
    };
    // All bytes initialized, but only use the returned BOOL if metadata is
    // valid; otherwise pass a dummy value to the decoder which rejects it.
    let value = if hr == 0 && written >= std::mem::size_of::<BOOL>() as u32 && written <= capacity {
        unsafe { capability.0.HypervisorPresent }
    } else {
        0
    };
    classify_whp_result(hr, written, capacity, value)
}

fn native_architecture() -> NativeArchitecture {
    let mut process = 0;
    let mut native = 0;
    // SAFETY: pseudo-handle for the current process and writable 16-bit
    // machine-code outputs. Supported on the application's target (Windows 11).
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } == 0 {
        NativeArchitecture::QueryFailed(unsafe { GetLastError() })
    } else {
        classify_native_machine(native)
    }
}

pub fn check_host() -> HostEvidence {
    let start = Instant::now();
    let slat_reported =
        unsafe { IsProcessorFeaturePresent(PF_SECOND_LEVEL_ADDRESS_TRANSLATION) != 0 };
    let firmware_virtualization_reported =
        unsafe { IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) != 0 };
    let native_architecture = native_architecture();
    let hyper_v_service = hyper_v_service();
    let whp = whp_capability();
    HostEvidence {
        slat_reported,
        firmware_virtualization_reported,
        native_architecture,
        hyper_v_service,
        whp,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}
