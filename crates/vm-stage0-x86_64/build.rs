use std::env;

fn main() {
    println!("cargo:rerun-if-changed=linker.ld");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if arch == "x86_64" {
        let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
        println!("cargo:rustc-link-search={manifest_dir}");

        let encoded_flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
        if !encoded_flags.contains("--no-pie") && !encoded_flags.contains("-no-pie") {
            println!("cargo:rustc-link-arg=--no-pie");
        }
        if !encoded_flags.contains("-Tlinker.ld") {
            println!("cargo:rustc-link-arg=-Tlinker.ld");
        }
    }
}
