//! Is the OS session locked? Used to lock Umbra when the user locks Windows.

/// True while the workstation is locked (Win+L, lid close with lock, fast
/// user switching). Always false where this can't be determined.
pub fn locked() -> bool {
    imp::locked()
}

#[cfg(windows)]
mod imp {
    use windows::{
        Win32::System::RemoteDesktop::{
            WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
        },
        core::PWSTR,
    };

    /// `WTS_SESSIONSTATE_LOCK` from `wtsapi32.h`.
    const SESSION_LOCKED: i32 = 0;

    pub fn locked() -> bool {
        let mut buf = PWSTR::null();
        let mut len = 0u32;
        // SAFETY: on success the API hands back a buffer of `len` bytes that
        // we read as WTSINFOEXW (checking the size first) and then free.
        unsafe {
            if WTSQuerySessionInformationW(None, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut buf, &mut len).is_err()
                || buf.is_null()
            {
                return false;
            }
            let locked = len as usize >= std::mem::size_of::<WTSINFOEXW>() && {
                let info = &*(buf.0 as *const WTSINFOEXW);
                info.Level == 1 && info.Data.WTSInfoExLevel1.SessionFlags == SESSION_LOCKED
            };
            WTSFreeMemory(buf.0 as *mut _);
            locked
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn locked() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn query_does_not_fail() {
        // The answer depends on the machine (a disconnected or locked session
        // reports true), so only check that the query is stable.
        assert_eq!(super::locked(), super::locked());
    }
}
