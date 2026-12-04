//! Clipboard handling for secrets (the recovery phrase).
//!
//! A secret is placed on the clipboard marked so that Windows keeps it out of
//! clipboard history (Win+V) and cloud clipboard sync, and it is cleared
//! again later unless something else was copied in the meantime.

use crate::Result;

/// Put `text` on the clipboard as a secret. Returns a token for
/// [`clear_if_unchanged`].
pub fn copy_secret(text: &str) -> Result<u32> {
    imp::copy_secret(text)
}

/// Empty the clipboard if it still holds what [`copy_secret`] put there.
/// Returns whether it was cleared.
pub fn clear_if_unchanged(token: u32) -> bool {
    imp::clear_if_unchanged(token)
}

#[cfg(windows)]
mod imp {
    use windows::{
        Win32::{
            Foundation::{GlobalFree, HANDLE, HGLOBAL},
            System::{
                DataExchange::{
                    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW,
                    SetClipboardData,
                },
                Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
            },
        },
        core::w,
    };

    use crate::{AuthError, Result};

    const CF_UNICODETEXT: u32 = 13;

    struct Clipboard;

    impl Clipboard {
        fn open() -> Result<Self> {
            // Another program may hold the clipboard for a moment: retry briefly.
            for _ in 0..10 {
                // SAFETY: plain Win32 call; closed again in Drop.
                if unsafe { OpenClipboard(None) }.is_ok() {
                    return Ok(Self);
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(AuthError::Failed("the clipboard is in use by another program".into()))
        }
    }

    impl Drop for Clipboard {
        fn drop(&mut self) {
            // SAFETY: we opened it.
            let _ = unsafe { CloseClipboard() };
        }
    }

    /// Hand `bytes` to the clipboard under `format`. The system owns the
    /// memory after a successful call.
    unsafe fn set(format: u32, bytes: &[u8]) -> Result<()> {
        unsafe {
            let h: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)).map_err(|e| AuthError::Failed(e.to_string()))?;
            let p = GlobalLock(h) as *mut u8;
            if p.is_null() {
                return Err(AuthError::Failed("could not lock clipboard memory".into()));
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            let _ = GlobalUnlock(h);
            if let Err(e) = SetClipboardData(format, Some(HANDLE(h.0))) {
                // Still ours: wipe and free it rather than leak a copy.
                let p = GlobalLock(h) as *mut u8;
                if !p.is_null() {
                    std::ptr::write_bytes(p, 0, bytes.len());
                    let _ = GlobalUnlock(h);
                }
                let _ = GlobalFree(Some(h));
                return Err(AuthError::Failed(e.to_string()));
            }
            Ok(())
        }
    }

    pub fn copy_secret(text: &str) -> Result<u32> {
        let mut wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let mut bytes: Vec<u8> = Vec::with_capacity(wide.len() * 2);
        bytes.extend(wide.iter().flat_map(|u| u.to_le_bytes()));
        zeroize::Zeroize::zeroize(&mut wide);
        let _cb = Clipboard::open()?;
        // SAFETY: the clipboard is open for this thread until `_cb` drops.
        let res = unsafe {
            EmptyClipboard().map_err(|e| AuthError::Failed(e.to_string())).and_then(|_| {
                // Keep it out of clipboard history and cloud sync.
                let zero = 0u32.to_le_bytes();
                set(RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")), &zero)?;
                set(RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory")), &zero)?;
                set(RegisterClipboardFormatW(w!("CanUploadToCloudClipboard")), &zero)?;
                set(CF_UNICODETEXT, &bytes)
            })
        };
        zeroize::Zeroize::zeroize(&mut bytes);
        res?;
        drop(_cb);
        // SAFETY: no preconditions.
        Ok(unsafe { GetClipboardSequenceNumber() })
    }

    pub fn clear_if_unchanged(token: u32) -> bool {
        // SAFETY: no preconditions.
        if unsafe { GetClipboardSequenceNumber() } != token {
            return false;
        }
        let Ok(_cb) = Clipboard::open() else { return false };
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() }.is_ok()
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::{AuthError, Result};

    pub fn copy_secret(_text: &str) -> Result<u32> {
        Err(AuthError::Unavailable("protected clipboard is only implemented on Windows".into()))
    }

    pub fn clear_if_unchanged(_token: u32) -> bool {
        false
    }
}
