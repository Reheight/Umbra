//! A global allocator that wipes memory as it is freed.
//!
//! Keys wipe themselves (`Zeroize`), but most decrypted data does not:
//! message text, MLS group state and community state live in ordinary
//! `Vec`s, `String`s and maps. When those are freed (for example when the
//! profile locks and the engine is dropped), their bytes would stay in the
//! heap until something overwrote them. With [`WipeOnFree`] as the
//! program's global allocator, every block is zeroed before it goes back to
//! the system allocator, so a lock leaves no plaintext behind in freed memory.
//!
//! The app and the web engine install it:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOC: umbra_crypto::wipe::WipeOnFree = umbra_crypto::wipe::WipeOnFree::SYSTEM;
//! ```
//!
//! What it cannot do: wipe memory the operating system has already written
//! to the page file or a hibernation file, or memory Rust does not allocate:
//! the WebView's JavaScript heap, and on the desktop SQLite's own page cache
//! (which only ever holds sealed values). It costs one zeroing pass per free.

use std::alloc::{GlobalAlloc, Layout, System};

use zeroize::Zeroize;

/// Wraps an allocator and zeroes each block before freeing it.
pub struct WipeOnFree<A = System>(pub A);

impl WipeOnFree<System> {
    pub const SYSTEM: Self = WipeOnFree(System);
}

/// Zero `len` bytes at `p` in a way the compiler may not drop as a dead store
/// (the memory is about to be freed, so a plain memset could be optimised out).
///
/// # Safety
/// `p` must be valid for writes of `len` bytes.
unsafe fn wipe(p: *mut u8, len: usize) {
    if len > 0 {
        // SAFETY: the caller guarantees `p..p+len` is writable.
        unsafe { std::slice::from_raw_parts_mut(p, len) }.zeroize();
    }
}

// SAFETY: every method forwards to the inner allocator with the same layout
// contract; `realloc` is built from `alloc`, a copy and `dealloc`, which is
// what `GlobalAlloc`'s default `realloc` does too.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            wipe(ptr, layout.size());
            self.0.dealloc(ptr, layout);
        }
    }

    /// Always moves: growing or shrinking in place would leave the old
    /// bytes (or the cut-off tail) where the inner allocator can hand them
    /// out unwiped.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe {
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            let new = self.0.alloc(new_layout);
            if !new.is_null() {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An allocator that records what a block held when it was freed.
    struct Spy {
        freed: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    unsafe impl GlobalAlloc for Spy {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let seen = unsafe { std::slice::from_raw_parts(ptr, layout.size()) }.to_vec();
            self.freed.lock().unwrap().push(seen);
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[test]
    fn freed_and_moved_blocks_are_zeroed() {
        let a = WipeOnFree(Spy { freed: Default::default() });
        unsafe {
            let layout = Layout::from_size_align(64, 8).unwrap();
            let p = a.alloc(layout);
            std::ptr::write_bytes(p, 0xAB, 64);
            // Growing moves the data and wipes the old block.
            let q = a.realloc(p, layout, 256);
            assert_eq!(std::slice::from_raw_parts(q, 64), &[0xAB; 64][..], "data survives the move");
            // Shrinking too.
            let big = Layout::from_size_align(256, 8).unwrap();
            let r = a.realloc(q, big, 16);
            assert_eq!(std::slice::from_raw_parts(r, 16), &[0xAB; 16][..]);
            a.dealloc(r, Layout::from_size_align(16, 8).unwrap());
        }
        let freed = a.0.freed.lock().unwrap();
        assert_eq!(freed.len(), 3);
        assert!(freed.iter().all(|b| b.iter().all(|x| *x == 0)), "every freed block was zeroed first");
    }
}
