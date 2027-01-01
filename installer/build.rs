mod payload_validation;
fn main() {
    println!("cargo:rerun-if-env-changed=FRACTURE_APP_PATH");
    println!("cargo:rerun-if-env-changed=FRACTURE_APP_SHA256");
    println!("cargo:rerun-if-changed=assets/setup.rc");
    println!("cargo:rerun-if-changed=payload_validation.rs");
    println!("cargo:rerun-if-changed=assets/setup.manifest");
    println!("cargo:rerun-if-changed=assets/fracture.ico");
    println!("cargo:rerun-if-changed=assets/fracture-mark-black.ico");
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("windows") {
        return;
    }
    let app = std::path::PathBuf::from(
        std::env::var_os("FRACTURE_APP_PATH").expect("Pass FRACTURE_APP_PATH"),
    )
    .canonicalize()
    .expect("Compiled app required");
    let sha =
        std::env::var("FRACTURE_APP_SHA256").expect("Pass recorded SHA-256 of the compiled app");
    assert!(
        sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid payload hash"
    );
    use sha2::{Digest, Sha256};
    let payload = std::fs::read(&app).expect("Read compiled application");
    assert!(
        payload_validation::expected_application(&payload),
        "Expected bounded Windows x64 application with exact PE version 0.6.5.1"
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(&payload)),
        sha.to_ascii_lowercase(),
        "Application payload differs from recorded SHA-256"
    );
    println!("cargo:rerun-if-changed={}", app.display());
    // Embed the exact bytes just checked, not an independently reopened original.
    let verified = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("verified-application.exe");
    std::fs::write(&verified, &payload).expect("Stage verified application payload");
    println!("cargo:rustc-env=FRACTURE_APP_PATH={}", verified.display());
    println!(
        "cargo:rustc-env=FRACTURE_APP_SHA256={}",
        sha.to_ascii_lowercase()
    );
    let out =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("setup-resource.o");
    assert!(
        target.ends_with("windows-gnu"),
        "Use the Windows GNU target for the resource build"
    );
    let rc = std::env::var_os("RC").unwrap_or_else(|| "x86_64-w64-mingw32-windres".into());
    let status = std::process::Command::new(rc)
        .args(["-i", "assets/setup.rc", "-O", "coff", "-o"])
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success());
    println!("cargo:rustc-link-arg-bin=fracture-setup={}", out.display());
}
