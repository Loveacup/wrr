use super::*;
use std::process::Stdio;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
};

// Only operator-attested, self-contained offline programs are accepted. Never resolve PATH.
struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[cfg(unix)]
struct Tree(i32);
#[cfg(unix)]
impl Tree {
    fn prepare(cmd: &mut Command) {
        cmd.process_group(0);
    }
    fn attach(child: &Child) -> Result<Self> {
        let pid = i32::try_from(child.id().ok_or_else(|| anyhow!("process_id"))?)?;
        ensure!(pid > 1, "process_id");
        Ok(Self(pid))
    }
}
#[cfg(unix)]
impl Drop for Tree {
    fn drop(&mut self) {
        // SAFETY: only the new process group created above, including descendants holding pipes.
        unsafe {
            libc::kill(-self.0, libc::SIGKILL);
        }
    }
}
#[cfg(windows)]
use windows_tree::Tree;
#[cfg(windows)]
mod windows_tree {
    use super::*;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::System::{JobObjects::*, Threading::CREATE_SUSPENDED};
    #[link(name = "ntdll")]
    extern "system" {
        fn NtResumeProcess(handle: RawHandle) -> i32;
    }
    pub(super) struct Tree {
        _job: OwnedHandle,
    }
    impl Tree {
        pub(super) fn prepare(cmd: &mut Command) {
            cmd.creation_flags(CREATE_SUSPENDED);
        }
        pub(super) fn attach(child: &Child) -> Result<Self> {
            let process = child
                .raw_handle()
                .ok_or_else(|| anyhow!("process_handle"))?;
            // SAFETY: keep the process suspended until it belongs to the kill-on-close job.
            // The job handle is owned once and is closed on timeout, failure and cancellation.
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                ensure!(!handle.is_null(), "job_create");
                let job = OwnedHandle::from_raw_handle(handle);
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                ensure!(
                    SetInformationJobObject(
                        job.as_raw_handle(),
                        JobObjectExtendedLimitInformation,
                        (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                        std::mem::size_of_val(&limits) as u32
                    ) != 0
                        && AssignProcessToJobObject(handle, process) != 0
                        && NtResumeProcess(process) >= 0,
                    "job_attach"
                );
                Ok(Self { _job: job })
            }
        }
    }
}
fn args(site: &str, command: &str, q: &str, n: usize) -> Result<Vec<String>> {
    input(q, n)?;
    ensure!(
        !q.trim_start().starts_with('-') && name(site) && command == "search",
        "unsafe_argument"
    );
    Ok(vec![
        site.into(),
        command.into(),
        q.into(),
        "--limit".into(),
        n.to_string(),
        "--format".into(),
        "json".into(),
        "--site-session".into(),
        "ephemeral".into(),
    ])
}
async fn drain(mut pipe: impl AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let count = pipe.read(&mut buf).await?;
        if count == 0 {
            break;
        }
        let start = bytes.len().saturating_sub(1024);
        bytes.extend_from_slice(&buf[..count]);
        wall(&bytes[start..], 200)?;
        ensure!(bytes.len() <= MAX_BYTES, "stream_limit");
    }
    wall(&bytes, 200)?;
    Ok(bytes)
}
async fn streams(out: impl AsyncRead + Unpin, err: impl AsyncRead + Unpin) -> Result<Value> {
    let (bytes, _) = tokio::try_join!(drain(out), drain(err))?;
    Ok(serde_json::from_slice(&bytes)?)
}
pub(super) async fn execute(
    c: &Connector,
    program: &Path,
    digest: &str,
    site: &str,
    command: &str,
    q: &str,
    n: usize,
) -> Result<Value> {
    let argv = args(site, command, q, n)?;
    ensure!(
        program.is_file()
            && fs::metadata(program)?.len() <= 64 * 1024 * 1024
            && sha256_hex(&fs::read(program)?) == digest,
        "program_mismatch"
    );
    let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&path)?;
    let dir = Workspace(path);
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.args(["-p", "(version 1)(allow default)(deny network*)"])
            .arg(program);
        cmd
    };
    #[cfg(not(target_os = "macos"))]
    let mut cmd = Command::new(program);
    cmd.kill_on_drop(true)
        .args(argv)
        .current_dir(&dir.0)
        .env_clear()
        .env("HOME", &dir.0)
        .env("USERPROFILE", &dir.0)
        .env("TMPDIR", &dir.0)
        .env("TEMP", &dir.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Tree::prepare(&mut cmd);
    let attempt = c.send()?;
    let mut child = cmd.spawn()?;
    let _tree = Tree::attach(&child)?;
    let out = child.stdout.take().ok_or_else(|| anyhow!("stdout"))?;
    let err = child.stderr.take().ok_or_else(|| anyhow!("stderr"))?;
    let data = streams(out, err).await?;
    let status = child.wait().await?;
    attempt.settle()?;
    ensure!(status.success(), "process_failed");
    Ok(data)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn argv_and_both_streams() {
        for q in ["--help", "  -x", "-", "--site-session=persistent"] {
            assert!(args("site", "search", q, 4).is_err());
        }
        let argv = args("site", "search", "a ; echo b", 4).unwrap();
        assert_eq!(argv[2], "a ; echo b");
        assert_eq!(&argv[7..], ["--site-session", "ephemeral"]);
        for (out, err) in [
            ("{}", "验证码"),
            ("captcha", ""),
            ("invalid", "verify you are human"),
        ] {
            assert!(streams(out.as_bytes(), err.as_bytes())
                .await
                .unwrap_err()
                .is::<web_extract::CaptchaRequiredError>());
        }
        assert_eq!(streams(&b"{}"[..], &b""[..]).await.unwrap(), json!({}));
    }
}
