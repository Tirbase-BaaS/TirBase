// SPDX-License-Identifier: AGPL-3.0-only

#![no_std]
#![no_main]

use tirbase_verifier::replay::{ReplayState, commit, is_replay, load};
use tirbase_verifier::verify_ed25519;

// Minimal example: verify a signed command and track replay state.
// UNVERIFIED: not run on real hardware or an emulator in this repository.

use core::alloc::{GlobalAlloc, Layout};

struct BumpAllocator;
static mut HEAP: [u8; 4096] = [0; 4096];
static mut HEAP_POS: usize = 0;

unsafe impl GlobalAlloc for BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            let pos = HEAP_POS;
            let align = layout.align();
            let start = (pos + align - 1) & !(align - 1);
            let end = start + layout.size();
            if end > HEAP.len() {
                return core::ptr::null_mut();
            }
            HEAP_POS = end;
            HEAP.as_mut_ptr().add(start)
        }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[no_mangle]
pub extern "C" fn main() -> ! {
    let pk = [0u8; 32];
    let msg = b"hello";
    let sig = [0u8; 64];
    let _ = verify_ed25519(&pk, msg, &sig);

    let mut flash = [0u8; tirbase_verifier::replay::FLASH_SIZE];
    let st = ReplayState {
        issuer_id: [1u8; 16],
        highest_seen: 1,
        write_count: 0,
    };
    commit(&mut flash, &st);
    let _ = load(&flash);
    let _ = is_replay(&flash, 1);
    loop {}
}
