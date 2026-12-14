fn main() {
    // pnet_datalink links Packet.lib on Windows. Never ship the SDK or driver.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-env-changed=NPCAP_SDK_DIR");
        if let Some(sdk) = std::env::var_os("NPCAP_SDK_DIR") {
            let lib = std::path::PathBuf::from(sdk).join("Lib");
            let dir = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
                Ok("x86_64") => lib.join("x64"),
                Ok("aarch64") => lib.join("ARM64"),
                _ => lib,
            };
            assert!(
                dir.join("Packet.lib").is_file(),
                "Missing Packet.lib in {}",
                dir.display()
            );
            println!("cargo:rustc-link-search=native={}", dir.display());
        }
    }
    tauri_build::build()
}
