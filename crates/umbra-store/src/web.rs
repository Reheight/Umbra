//! Where the web edition keeps its databases.
//!
//! The browser gives a page no file system. SQLite runs as WebAssembly, and
//! its files live in one of two places, picked once by [`install`]:
//!
//! 1. **OPFS** (the origin-private file system) through the SAH-pool VFS.
//!    Durable and fast, but it needs `createSyncAccessHandle`, which only a
//!    dedicated Web Worker has. The web edition runs the engine in one.
//! 2. **IndexedDB** (relaxed durability). Used where OPFS is missing,
//!    such as some private-browsing modes. Writes reach IndexedDB a moment
//!    after SQLite commits them.
//!
//! Either way the bytes SQLite stores are what the desktop store writes to
//! disk: every value is sealed under the data key before SQLite sees it.
//! A path such as `profile/umbra.db` becomes a file name in that VFS.

use std::{cell::RefCell, path::Path};

use sqlite_wasm_vfs::{relaxed_idb, sahpool};

/// Which browser storage the databases are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Opfs,
    IndexedDb,
}

enum Util {
    Opfs(sahpool::OpfsSAHPoolUtil),
    Idb(relaxed_idb::RelaxedIdbUtil),
}

thread_local! {
    static UTIL: RefCell<Option<(Backend, std::rc::Rc<Util>)>> = const { RefCell::new(None) };
}

fn util() -> Option<std::rc::Rc<Util>> {
    UTIL.with(|u| u.borrow().as_ref().map(|(_, u)| u.clone()))
}

/// Register the storage VFS as SQLite's default. Call it once, before any
/// store is opened. OPFS when the browser allows it, otherwise IndexedDB.
pub async fn install() -> Result<Backend, String> {
    if let Some((b, _)) = UTIL.with(|u| u.borrow().as_ref().map(|(b, u)| (*b, u.clone()))) {
        return Ok(b);
    }
    let (backend, util) = match sahpool::install(&sahpool::OpfsSAHPoolCfg::default(), true).await {
        Ok(u) => (Backend::Opfs, Util::Opfs(u)),
        Err(opfs) => {
            tracing::warn!(error = %opfs, "OPFS storage is not available; using IndexedDB");
            let u = relaxed_idb::install(&relaxed_idb::RelaxedIdbCfg::default(), true)
                .await
                .map_err(|e| format!("this browser offers no storage the app can use (OPFS: {opfs}; IndexedDB: {e})"))?;
            (Backend::IndexedDb, Util::Idb(u))
        }
    };
    UTIL.with(|u| *u.borrow_mut() = Some((backend, std::rc::Rc::new(util))));
    Ok(backend)
}

/// The storage [`install`] chose, if it has run.
pub fn backend() -> Option<Backend> {
    UTIL.with(|u| u.borrow().as_ref().map(|(b, _)| *b))
}

fn name(path: &Path) -> String {
    // The VFS takes names, not paths: keep one separator style.
    path.to_string_lossy().replace('\\', "/")
}

pub(crate) fn exists(path: &Path) -> bool {
    match util().as_deref() {
        Some(Util::Opfs(u)) => u.exists(&name(path)).unwrap_or(false),
        Some(Util::Idb(u)) => u.exists(&name(path)),
        None => false,
    }
}

pub(crate) fn delete(path: &Path) {
    let n = name(path);
    match util().as_deref() {
        Some(Util::Opfs(u)) => {
            for f in [n.clone(), format!("{n}-journal"), format!("{n}-wal")] {
                let _ = u.delete_db(&f);
            }
        }
        Some(Util::Idb(u)) => {
            for f in [n.clone(), format!("{n}-journal"), format!("{n}-wal")] {
                let _ = u.delete_db(&f);
            }
        }
        None => {}
    }
}
