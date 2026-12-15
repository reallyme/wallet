// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe initialized private allocations immediately before their allocator releases them.
#![allow(
    unsafe_code,
    reason = "A test-only allocator must inspect allocations before deallocation."
)]

use buffa::{DecodeOptions, Message};
use reallyme_wallet_proto::{generated::proto::reallyme::wallet::v1 as pb, SecretBytes};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use zeroize::Zeroizing;

struct ObservedAllocator;
static WATCHED: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static INITIALIZED: AtomicUsize = AtomicUsize::new(0);
static OBSERVED: AtomicBool = AtomicBool::new(false);
static DIRTY: AtomicBool = AtomicBool::new(false);

// SAFETY: Allocation and release retain System's layout/ownership contract.
// Inspection is restricted to a registered allocation's initialized byte range.
unsafe impl GlobalAlloc for ObservedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies the valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies the valid allocation layout.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if WATCHED
            .compare_exchange(
                pointer,
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            let initialized = INITIALIZED.load(Ordering::Acquire);
            let dirty = if initialized <= layout.size() {
                // SAFETY: The private fixture registered this still-live allocation
                // and initialized every observed byte. Release has not happened yet.
                unsafe { core::slice::from_raw_parts(pointer, initialized) }
                    .iter()
                    .any(|byte| *byte != 0)
            } else {
                true
            };
            DIRTY.store(dirty, Ordering::Release);
            OBSERVED.store(true, Ordering::Release);
        }
        // SAFETY: This is the original allocation's matching release.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: ObservedAllocator = ObservedAllocator;

fn watch(pointer: *const u8, initialized: usize) {
    assert!(WATCHED.load(Ordering::Acquire).is_null());
    assert!(!pointer.is_null());
    assert!(initialized != 0);
    OBSERVED.store(false, Ordering::Release);
    DIRTY.store(false, Ordering::Release);
    INITIALIZED.store(initialized, Ordering::Release);
    WATCHED.store(pointer.cast_mut(), Ordering::Release);
}

fn require_wiped_release() {
    assert!(OBSERVED.load(Ordering::Acquire));
    assert!(!DIRTY.load(Ordering::Acquire));
    assert!(WATCHED.load(Ordering::Acquire).is_null());
}

fn private_bytes_with_initialized_spare_capacity() -> SecretBytes {
    let mut bytes = Zeroizing::new(Vec::with_capacity(128));
    let capacity = bytes.capacity();
    // Initialize the complete allocation so the observer never reads uninitialized spare bytes.
    bytes.resize(capacity, b'n');
    bytes.truncate(8);
    core::mem::take(&mut *bytes).into()
}

#[test]
fn guarded_owners_wipe_observed_allocations_on_release() -> Result<(), buffa::DecodeError> {
    let mut record =
        pb::EncryptedRecord::default().with_nonce(private_bytes_with_initialized_spare_capacity());
    watch(record.nonce.as_slice().as_ptr(), record.nonce.capacity());
    record = record.with_nonce(Vec::from([1, 2, 3]));
    require_wiped_release();
    assert_eq!(record.nonce.as_slice(), [1, 2, 3]);

    let mut record =
        pb::EncryptedRecord::default().with_nonce(private_bytes_with_initialized_spare_capacity());
    watch(record.nonce.as_slice().as_ptr(), record.nonce.capacity());
    Message::clear(&mut record);
    assert!(record.nonce.is_empty());
    drop(record);
    require_wiped_release();

    let bytes = private_bytes_with_initialized_spare_capacity();
    watch(bytes.as_slice().as_ptr(), bytes.capacity());
    let binding = pb::hardware_key_binding_record::Binding::WscdOpaqueHandle(bytes);
    drop(binding);
    require_wiped_release();

    let wire = b"\x12\x08nnnnnnnn";
    for boundary in 0..=wire.len() {
        use buffa::bytes::Buf;
        let (left, right) = wire
            .split_at_checked(boundary)
            .ok_or(buffa::DecodeError::UnexpectedEof)?;
        let mut fragments = left.chain(right);
        let record = DecodeOptions::new()
            .with_max_message_size(32)
            .with_recursion_limit(4)
            .reject_unknown_fields()
            .decode::<pb::EncryptedRecord>(&mut fragments)?;
        let clone = record.clone();
        watch(record.nonce.as_slice().as_ptr(), record.nonce.len());
        drop(record);
        require_wiped_release();
        assert_eq!(clone.nonce.as_slice(), b"nnnnnnnn");
        watch(clone.nonce.as_slice().as_ptr(), clone.nonce.len());
        drop(clone);
        require_wiped_release();
    }
    Ok(())
}
