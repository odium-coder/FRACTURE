fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.ends_with("windows-gnu") {
        return;
    }
    println!("cargo:rerun-if-changed=assets/fracture.ico");
    println!("cargo:rerun-if-changed=assets/fracture-mark-black.ico");
    println!("cargo:rerun-if-changed=assets/fracture.rc");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    let out =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("fracture-resource.o");
    let windres = std::env::var_os("RC").unwrap_or_else(|| "x86_64-w64-mingw32-windres".into());
    let status = std::process::Command::new(windres)
        .args(["-i", "assets/fracture.rc", "-O", "coff", "-o"])
        .arg(&out)
        .status()
        .expect("Install MinGW windres or set RC for the Windows GNU target");
    assert!(
        status.success(),
        "Failed to compile the FRACTURE Windows icon resource"
    );
    println!("cargo:rustc-link-arg-bin=odium-fileguard={}", out.display());
}
