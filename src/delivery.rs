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
        #[cfg(windows)]
        let result = sink.write(&rest[..rest.len().min(4096)], start)?;
        #[cfg(not(windows))]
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
    use super::*;
    use std::{ffi::c_void, os::windows::io::AsRawHandle, ptr::null_mut, sync::mpsc, thread};

    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn CancelSynchronousIo(thread: Handle) -> i32;
        fn WriteFile(
            h: Handle,
            data: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: Handle,
        ) -> i32;
    }

    pub(super) struct Sink;
    impl Sink {
        pub(super) fn open() -> io::Result<Self> {
            Ok(Self)
        }

        pub(super) fn write(&mut self, bytes: &[u8], start: Instant) -> Result<io::Result<usize>> {
            // Only the caller has the task-local authorization context. Transfer
            // its generation guard to a single writer, never queue another block.
            let (permit, ready) = mpsc::channel::<Option<std::fs::File>>();
            let (done, completion) = mpsc::channel();
            let data = bytes.to_vec();
            let writer = thread::Builder::new().spawn(move || {
                let h = io::stdout().as_raw_handle();
                let mut n = 0;
                let Ok(gate) = ready.recv() else { return };
                drop(gate);
                // SAFETY: stdout stays locked in emit, data and n live until
                // synchronous completion. Never change the inherited pipe mode.
                let ok =
                    unsafe { WriteFile(h, data.as_ptr(), data.len() as u32, &mut n, null_mut()) };
                let result = if ok == 0 {
                    Err(io::Error::last_os_error())
                } else if n == 0 {
                    Err(io::ErrorKind::WriteZero.into())
                } else {
                    Ok(n as usize)
                };
                let _ = done.send(result);
            })?;
            let result = (|| {
                let gate = crate::access::output()?;
                ensure!(
                    start.elapsed() < Duration::from_millis(2500),
                    "output_timeout"
                );
                permit
                    .send(gate)
                    .map_err(|_| anyhow::anyhow!("writer stopped"))?;
                loop {
                    let status = completion.recv_timeout(Duration::from_millis(5));
                    drop(crate::access::output()?);
                    ensure!(
                        start.elapsed() < Duration::from_millis(2500),
                        "output_timeout"
                    );
                    match status {
                        Ok(n) => return Ok(n),
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => anyhow::bail!("writer stopped"),
                    }
                }
            })();
            drop(permit);
            // Cancellation can race entry into WriteFile (ERROR_NOT_FOUND).
            // Retry through completion and always reap before releasing stdout.
            while result.is_err() && !writer.is_finished() {
                // SAFETY: the JoinHandle owns this thread handle until join.
                unsafe { CancelSynchronousIo(writer.as_raw_handle()) };
                thread::sleep(Duration::from_millis(1));
            }
            writer
                .join()
                .map_err(|_| anyhow::anyhow!("writer panicked"))?;
            result
        }
    }
}
