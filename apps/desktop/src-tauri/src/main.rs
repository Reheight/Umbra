// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Every block of memory is zeroed as it is freed, so decrypted messages and
/// group state do not linger in the heap after the profile locks.
#[global_allocator]
static ALLOC: umbra_crypto::wipe::WipeOnFree = umbra_crypto::wipe::WipeOnFree::SYSTEM;

fn main() {
    umbra_desktop_lib::run();
}
