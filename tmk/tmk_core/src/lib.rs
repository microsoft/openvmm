// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TMK test framework.

#![no_std]
// UNSAFETY: Boot and interrupt assembly, MMIO, and reading test descriptors
// from a linker-defined section.
#![expect(unsafe_code)]

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
pub mod x86_64;

cfg_select! {
    target_arch = "x86_64" => {
        use x86_64 as arch;
    }
    target_arch = "aarch64" => {
        use aarch64 as arch;
    }
}

use core::marker::PhantomData;
use core::ptr::null_mut;
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::Ordering::Relaxed;
use tmk_protocol::TestFlags64;

/// A TMK test context, passed to each test function.
pub struct TestContext<'scope> {
    /// The BSP VP's scope.
    pub scope: &'scope mut Scope<'scope, 'static>,
}

/// A virtual processor scope, used to interact with the virtual processor
/// in a (relatively) memory safe way.
pub struct Scope<'scope, 'env: 'scope> {
    arch: arch::ArchScopeState,
    _scope: PhantomData<&'scope mut &'scope ()>,
    _env: PhantomData<&'env mut &'env ()>,
}

impl Scope<'_, '_> {
    /// Runs `f` with a subscope, whose effects will be discarded when `f`
    /// returns.
    pub fn subscope<'newenv, R, F>(&mut self, f: F) -> R
    where
        for<'newscope> F: FnOnce(&mut Scope<'newscope, 'newenv>) -> R,
    {
        let mut subscope = Scope {
            arch: Self::arch_init(),
            _scope: PhantomData,
            _env: PhantomData,
        };
        let subscope = &mut subscope;
        let r = f(&mut *subscope);
        subscope.arch_reset();
        r
    }
}

static COMMAND_ADDRESS: AtomicPtr<*const tmk_protocol::Command> = AtomicPtr::new(null_mut());

/// Sends `command` to the TMK VMM.
///
/// The VMM reads the command, and any strings that it refers to, from guest
/// memory before the write completes, so `command` need only live for this
/// call.
fn command(command: &tmk_protocol::Command) {
    let p = COMMAND_ADDRESS.load(Relaxed);
    if p.is_null() {
        // `entry` has not received the command address. Panicking would
        // recurse into this function, so fault instead.
        minimal_rt::arch::fault();
    }
    // SAFETY: `entry` set `p` to the command address from the VMM's start
    // input, which the VMM traps writes to and does not back with memory that
    // Rust uses.
    unsafe { p.write_volatile(command) };
}

fn log_str(msg: &str) {
    command(&tmk_protocol::Command::Log(tmk_protocol::StrDescriptor {
        gpa: msg.as_ptr() as u64,
        len: msg.len() as u64,
    }));
}

/// Logs a message to the TMK log.
pub fn log_fmt(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let mut s = arrayvec::ArrayString::<1024>::new();
    let _ = s.write_fmt(args);
    log_str(&s);
}

/// Logs a message to the TMK log.
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        $crate::log_fmt(format_args!($($arg)*))
    }
}

#[cfg_attr(not(minimal_rt), expect(dead_code))]
fn entry(input: &tmk_protocol::StartInput) -> ! {
    COMMAND_ADDRESS.store(input.command as *mut _, Relaxed);

    // SAFETY: The linker places only the `TestDescriptor` statics that
    // `define_tmk_test` defines in the `tmk_tests` section, back to back and
    // aligned, between these two symbols. They are immutable statics, so they
    // live forever and nothing writes them.
    let tests = unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(&__start_tmk_tests).cast::<TestDescriptor>(),
            (core::ptr::from_ref(&__stop_tmk_tests).addr()
                - core::ptr::from_ref(&__start_tmk_tests).addr())
                / size_of::<TestDescriptor>(),
        )
    };

    // Find the test to run.
    if input.test_index >= tests.len() as u64 {
        panic!("invalid test index {}", input.test_index);
    }
    let test = &tests[input.test_index as usize];

    let test_name = core::str::from_utf8(test.name).expect("test name in UTF-8");
    log!(
        "running test {test_name}, entrypoint {:#x?}, with input {input:#x?}",
        test.entrypoint
    );

    (test.entrypoint)(TestContext {
        scope: &mut Scope {
            arch: Scope::arch_init(),
            _scope: PhantomData,
            _env: PhantomData,
        },
    });

    log!("test {test_name} completed");

    command(&tmk_protocol::Command::Complete { success: true });
    panic!("still running?");
}

// The bounds of the `tmk_tests` section, defined by the linker. They are
// zero-sized, so reading them is always valid, even if the section is empty.
unsafe extern "C" {
    safe static __start_tmk_tests: [u8; 0];
    safe static __stop_tmk_tests: [u8; 0];
}

/// Used internally by [`tmk_test`] to define a task in a way that can be parsed
/// from the ELF binary by the TMK loader.
#[doc(hidden)]
#[macro_export]
macro_rules! define_tmk_test {
    ($name:expr, $func:ident, $flags:expr) => {
        const _: () = {
            // Strip the crate name from the module path.
            const NAME: &[u8] = const {
                let name = core::concat!(core::module_path!(), "::", $name).as_bytes();
                let mut i = 0usize;
                while name[i] != b':' {
                    i += 1;
                }
                name.split_at(i + 2).1
            };

            // UNSAFETY: the ELF test section is only needed in the bare-metal payload.
            #[cfg_attr(minimal_rt, expect(unsafe_code))]
            #[cfg_attr(minimal_rt, unsafe(link_section = "tmk_tests"))]
            #[used]
            static TEST: $crate::TestDescriptor = $crate::TestDescriptor {
                name: NAME,
                entrypoint: $func,
                flags: $flags,
            };
        };
    };
}

/// A TMK test descriptor.
///
/// Has the same layout as [`tmk_protocol::TestDescriptor64`].
#[repr(C)]
pub struct TestDescriptor {
    /// The test name as a UTF-8 string.
    pub name: &'static [u8],
    /// The test entry point.
    pub entrypoint: for<'scope> fn(TestContext<'scope>),
    /// Test flags
    pub flags: TestFlags64,
}

#[cfg_attr(minimal_rt, panic_handler)]
#[cfg_attr(not(minimal_rt), expect(dead_code))]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    use core::fmt::Write;
    let mut msg = arrayvec::ArrayString::<1024>::new();
    let _ = write!(&mut msg, "{}", info.message());
    let (filename, line) = info.location().map_or(("", 0), |l| (l.file(), l.line()));
    command(&tmk_protocol::Command::Panic {
        message: tmk_protocol::StrDescriptor {
            gpa: msg.as_ptr() as u64,
            len: msg.len() as u64,
        },
        filename: tmk_protocol::StrDescriptor {
            gpa: filename.as_ptr() as u64,
            len: filename.len() as u64,
        },
        line,
    });
    minimal_rt::arch::fault();
}
