//! Keep waits, formatting and buffering outside the generation publication gate.
use anyhow::{ensure, Result};
use std::{
    io,
    time::{Duration, Instant},
};

pub fn emit(s: &str) -> Result<()> {
    let _stdout = io::stdout().lock();
    let mut sink = Sink::open()?;
    let start = Instant::now();
    let mut rest = s.as_bytes();
    while !rest.is_empty() {
        ensure!(
            start.elapsed() < Duration::from_millis(2500),
            "output_timeout"
        );
        let result = {
            let _gate = crate::access::output()?;
            sink.write(&rest[..rest.len().min(4096)])
        };
        match result {
            Ok(0) => std::thread::sleep(Duration::from_millis(2)),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
#[cfg(unix)]
struct Sink(i32);
#[cfg(unix)]
impl Sink {
    fn open() -> io::Result<Self> {
        // SAFETY: descriptor 1 is borrowed for the lifetime of the stdout lock.
        unsafe {
            let flags = libc::fcntl(1, libc::F_GETFL);
            if flags < 0 || libc::fcntl(1, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(flags))
        }
    }
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: the slice remains alive for the synchronous call.
        let n = unsafe { libc::write(1, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}
#[cfg(unix)]
impl Drop for Sink {
    fn drop(&mut self) {
        unsafe {
            libc::fcntl(1, libc::F_SETFL, self.0);
        }
    }
}
#[cfg(windows)]
use windows::Sink;
#[cfg(windows)]
mod windows {
    use std::{ffi::c_void, io, os::windows::io::AsRawHandle, ptr::null_mut};
    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileType(h: Handle) -> u32;
        fn SetNamedPipeHandleState(
            h: Handle,
            mode: *const u32,
            max: *mut u32,
            timeout: *mut u32,
        ) -> i32;
        fn WriteFile(
            h: Handle,
            data: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: Handle,
        ) -> i32;
    }
    pub(super) struct Sink(Handle, bool);
    impl Sink {
        pub(super) fn open() -> io::Result<Self> {
            let h = io::stdout().as_raw_handle();
            // SAFETY: stdout is locked by the caller and its handle is borrowed.
            unsafe {
                let pipe = GetFileType(h) == 3;
                if pipe && SetNamedPipeHandleState(h, &1, null_mut(), null_mut()) == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(h, pipe))
            }
        }
        pub(super) fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut n = 0;
            // SAFETY: synchronous bounded write, no pointers retained.
            if unsafe {
                WriteFile(
                    self.0,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut n,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }
    impl Drop for Sink {
        fn drop(&mut self) {
            if self.1 {
                unsafe {
                    SetNamedPipeHandleState(self.0, &0, null_mut(), null_mut());
                }
            }
        }
    }
}
