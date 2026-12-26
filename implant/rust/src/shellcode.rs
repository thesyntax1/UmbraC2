//! Raw shellcode: a position independent piece of machine code.
//!
//! A shellcode module is not an object file and not an image: it is a few
//! dozen bytes of code that expects to run where it is put. The loader gives
//! it exactly what it needs and nothing else:
//!
//! * the arguments of the module, encoded the way the protocol encodes
//!   everything else, in a buffer the module may read,
//! * an output buffer the module may write to,
//! * a small structure that says where those buffers are.
//!
//! The structure is handed over in the first argument register, and the
//! module is *position independent*: it must not assume where it landed, and
//! it must not assume where the buffers are. That is the whole contract, and
//! it is why the loader can put the code anywhere it likes.
//!
//! The loader needs an executable page. On Windows it asks the kernel
//! for one with VirtualAlloc; on Unix (Linux, macOS) it mmaps an
//! anonymous page read-write, copies the code in, and flips it to
//! read-execute with mprotect before calling -- W^X is kept, the page is
//! never writable and executable at once. A platform that refuses
//! either (a hardened kernel can refuse PROT_EXEC on an anonymous
//! mapping) gets an honest error, never a pretend run.

/// The largest output a shellcode module may produce.
pub const MAX_OUTPUT: usize = 256 * 1024;

/// The context a shellcode module receives.
///
/// The module gets a pointer to this structure in its first argument
/// register. Every field is a pointer or a length, so the structure itself
/// is position independent: the module reads it relative to the address it
/// was given and needs to know nothing else about the process.
#[repr(C)]
pub struct Context {
    /// The arguments of the module.
    pub args: *const u8,
    /// The length of the arguments.
    pub args_len: usize,
    /// The buffer the module writes its answer to.
    pub out: *mut u8,
    /// The length of the output buffer.
    pub out_len: usize,
    /// The number of bytes the module wrote.
    pub written: usize,
}

/// The result of running a shellcode module.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// The exit code of the module.
    pub code: i64,
    /// What the module wrote.
    pub out: Vec<u8>,
}

/// The signature of a shellcode entry point.
#[cfg(any(windows, unix))]
type Entry = unsafe extern "C" fn(*mut Context) -> i64;

/// Run a shellcode module.
///
/// The module is copied into a page of executable memory, called with the
/// context, and the page is released as soon as it returns: the code of a
/// module does not stay in the implant.
pub fn run(code: &[u8], args: &[u8]) -> Result<Outcome, String> {
    if code.is_empty() {
        return Err("shellcode: the module is empty".to_string());
    }
    run_module(code, args)
}

/// Run a shellcode module on windows.
#[cfg(windows)]
fn run_module(code: &[u8], args: &[u8]) -> Result<Outcome, String> {
    use crate::post::windows;
    use std::ffi::c_void;
    let page = unsafe {
        windows::VirtualAlloc(
            std::ptr::null_mut(),
            code.len(),
            windows::MEM_COMMIT | windows::MEM_RESERVE,
            windows::PAGE_EXECUTE_READWRITE,
        )
    };
    if page.is_null() {
        return Err("shellcode: the memory could not be allocated".to_string());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len());
    }
    let mut out = vec![0u8; MAX_OUTPUT];
    let mut context = Context {
        args: args.as_ptr(),
        args_len: args.len(),
        out: out.as_mut_ptr(),
        out_len: out.len(),
        written: 0,
    };
    let entry: Entry = unsafe { std::mem::transmute(page as *mut u8) };
    let returned = unsafe { entry(&mut context) };
    unsafe {
        windows::VirtualFree(page as *mut c_void, 0, windows::MEM_RELEASE);
    }
    let written = context.written.min(out.len());
    Ok(Outcome {
        code: returned,
        out: out[..written].to_vec(),
    })
}

/// Run a shellcode module on Unix (Linux, macOS).
///
/// The page is anonymous and starts writable so the code can be copied
/// in; then mprotect takes the write right away and gives execute in
/// its place, so the code runs from a read-execute page exactly as W^X
/// asks. If the kernel refuses the flip -- SELinux-style policies do --
/// the module is refused loudly instead of being run from a writable
/// page or not at all in secret.
#[cfg(unix)]
fn run_module(code: &[u8], args: &[u8]) -> Result<Outcome, String> {
    use std::ffi::{c_int, c_void};
    extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: i64,
        ) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
        fn munmap(addr: *mut c_void, len: usize) -> c_int;
        fn getpagesize() -> c_int;
    }
    const PROT_READ: c_int = 0x1;
    const PROT_WRITE: c_int = 0x2;
    const PROT_EXEC: c_int = 0x4;
    const MAP_PRIVATE: c_int = 0x02;
    #[cfg(target_os = "linux")]
    const MAP_ANON: c_int = 0x20;
    #[cfg(not(target_os = "linux"))]
    const MAP_ANON: c_int = 0x1000;
    let page = unsafe { getpagesize() };
    let page = if page > 0 { page as usize } else { 4096 };
    let len = code.len().div_ceil(page) * page;
    let base = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    // MAP_FAILED is (void*)-1.
    if base.is_null() || base as isize == -1 {
        return Err("shellcode: the executable page could not be allocated".to_string());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), base as *mut u8, code.len());
    }
    let flipped = unsafe { mprotect(base, len, PROT_READ | PROT_EXEC) };
    if flipped != 0 {
        unsafe {
            munmap(base, len);
        }
        return Err(
            "shellcode: the page could not be made executable (the kernel refused PROT_EXEC)"
                .to_string(),
        );
    }
    let mut out = vec![0u8; MAX_OUTPUT];
    let mut context = Context {
        args: args.as_ptr(),
        args_len: args.len(),
        out: out.as_mut_ptr(),
        out_len: out.len(),
        written: 0,
    };
    let entry: Entry = unsafe { std::mem::transmute(base as *mut u8) };
    let returned = unsafe { entry(&mut context) };
    unsafe {
        munmap(base, len);
    }
    let written = context.written.min(out.len());
    Ok(Outcome {
        code: returned,
        out: out[..written].to_vec(),
    })
}

/// Run a shellcode module.
///
/// A platform with neither VirtualAlloc nor mmap has no way to ask for
/// an executable page, and the loader says so instead of pretending.
#[cfg(not(any(windows, unix)))]
fn run_module(_code: &[u8], _args: &[u8]) -> Result<Outcome, String> {
    Err("shellcode: this platform can offer no executable page".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_module_is_refused() {
        let err = run(&[], &[]).unwrap_err();
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn the_context_is_position_independent() {
        // The structure holds nothing but pointers and lengths, so a module
        // that only knows its own address can still read it.
        let context = Context {
            args: std::ptr::null(),
            args_len: 0,
            out: std::ptr::null_mut(),
            out_len: 0,
            written: 0,
        };
        let size = std::mem::size_of::<Context>();
        assert_eq!(size, 5 * std::mem::size_of::<usize>());
    }

    /// A module that really runs: on x86_64 Unix it writes 'A' into the
    /// output buffer (offset 16), reports one byte written (offset 32)
    /// and returns 7.  This is the loader proving, not claiming, that
    /// the page it made executable actually executes on this platform.
    #[cfg(all(unix, target_arch = "x86_64"))]
    #[test]
    fn a_module_runs_on_unix() {
        // mov rax, [rdi+16] (the output buffer) ; mov byte ptr [rax], 0x41 ;
        // mov qword ptr [rdi+32], 1 (bytes written) ; xor eax, eax ;
        // add eax, 7 ; ret
        let code: &[u8] = &[
            0x48, 0x8B, 0x47, 0x10, // mov rax, [rdi+0x10]
            0xC6, 0x00, 0x41, // mov byte ptr [rax], 'A'
            0x48, 0xC7, 0x47, 0x20, 0x01, 0x00, 0x00, 0x00, // mov qword ptr [rdi+0x20], 1
            0x31, 0xC0, // xor eax, eax
            0x83, 0xC0, 0x07, // add eax, 7
            0xC3, // ret
        ];
        let outcome = run(code, b"").expect("the module must run");
        assert_eq!(outcome.code, 7);
        assert_eq!(outcome.out, vec![b'A']);
    }
}
