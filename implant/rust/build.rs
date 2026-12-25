//! Build script: link the Windows system libraries the beacon's FFI
//! surface draws on but the mingw-w64 defaults leave out —
//! `CryptUnprotectData` (crypt32), `GetSystemPowerStatus` (powrprof),
//! `MiniDumpWriteDump` (dbghelp), the credential-manager calls
//! (credu32) and the ntdll process suspend/resume stubs.  Without
//! these the windows-gnu build compiles but fails at link time.
//!
//! The target is read from `CARGO_CFG_TARGET_OS` because the build
//! script itself runs on the host: on the macOS CI host this must be
//! a no-op for the macOS build.

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        for lib in [
            "advapi32", "crypt32", "powrprof", "dbghelp", "credu32",
            "ntdll",
        ] {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
}
