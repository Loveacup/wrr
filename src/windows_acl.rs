//! Replace any inherited or explicit DACL with one ACE for the process user.
use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};
type Ptr = *mut c_void;
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Ptr, access: u32, token: *mut Ptr) -> i32;
    fn GetTokenInformation(token: Ptr, class: u32, data: Ptr, size: u32, written: *mut u32) -> i32;
    fn InitializeAcl(acl: Ptr, size: u32, revision: u32) -> i32;
    fn AddAccessAllowedAceEx(acl: Ptr, revision: u32, flags: u32, mask: u32, sid: Ptr) -> i32;
    fn SetNamedSecurityInfoW(
        path: *const u16,
        kind: u32,
        flags: u32,
        owner: Ptr,
        group: Ptr,
        dacl: Ptr,
        sacl: Ptr,
    ) -> u32;
}
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Ptr;
    fn CloseHandle(handle: Ptr) -> i32;
}
struct Token(Ptr);
impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub fn owner_only(path: &Path) -> io::Result<()> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut token = null_mut();
    let mut size = 0;
    // TOKEN_USER starts with a SID pointer. Both buffers are pointer-aligned and
    // remain live until the synchronous security descriptor update returns.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), 8, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        GetTokenInformation(token.0, 1, null_mut(), 0, &mut size);
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut user = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        if GetTokenInformation(token.0, 1, user.as_mut_ptr().cast(), size, &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid = user[0] as Ptr;
        let mut buf = [0u32; 128];
        let acl = buf.as_mut_ptr().cast();
        if InitializeAcl(acl, 512, 2) == 0 || AddAccessAllowedAceEx(acl, 2, 3, 0x001f01ff, sid) == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SE_FILE_OBJECT, PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
        let code = SetNamedSecurityInfoW(
            name.as_ptr(),
            1,
            0x80000004,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    }
    Ok(())
}
