use std::process::Command;

// The bench header reports the compiler version the way bench.js reports process.version
fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let out = Command::new(rustc).arg("--version").output().map(|o| o.stdout).unwrap_or_default();
    let v = String::from_utf8_lossy(&out).split_whitespace().nth(1).unwrap_or("unknown").to_string();
    println!("cargo:rustc-env=RUSTC_VERSION={v}");
}
