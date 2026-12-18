// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::AlignedHeapMemory;
use crate::GuestMemory;
use crate::GuestMemoryAccess;
use parking_lot::Mutex;
use std::ptr::NonNull;
use test_with_tracing::test;

#[derive(Default)]
struct Observer(Mutex<Vec<Range<u64>>>);

impl WriteObserver for Observer {
    fn write_bitmap(&self, range: Range<u64>) -> Result<WriteBitmap, WriteNotifierError> {
        WriteBitmap::new(range)
    }

    fn notify_write(&self, range: Range<u64>) {
        self.0.lock().push(range);
    }
}

struct Observed {
    backing: AlignedHeapMemory,
    notifier: WriteNotifier,
}

// SAFETY: the allocation and notification bitmap cover the complete backing.
unsafe impl GuestMemoryAccess for Observed {
    fn mapping(&self) -> Option<NonNull<u8>> {
        self.backing.mapping()
    }

    fn max_address(&self) -> u64 {
        self.backing.max_address()
    }

    fn cache_backing(&self) -> Option<crate::cached::CacheBacking> {
        self.backing.cache_backing()
    }

    fn write_notifier(&self) -> Option<WriteNotifier> {
        Some(self.notifier.clone())
    }
}

fn memory(size: usize) -> (GuestMemory, WriteNotifier, Arc<Observer>) {
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(0..size as u64, observer.clone()).unwrap();
    let memory = GuestMemory::new(
        "one-shot",
        Observed {
            backing: AlignedHeapMemory::new(size),
            notifier: notifier.clone(),
        },
    );
    (memory, notifier, observer)
}

#[test]
fn ordinary_and_existing_cached_views_consume_page_bits_once() {
    let (memory, notifier, observer) = memory(8192);
    let mut cached = memory.cache_range(0, 8192);
    memory.write_at(0, &[1]).unwrap();
    assert!(observer.0.lock().is_empty());
    notifier.arm(0..1).unwrap();
    notifier.arm(64..65).unwrap();
    assert_eq!(memory.read_plain::<u8>(0).unwrap(), 1);
    assert!(observer.0.lock().is_empty());
    memory.write_at(8, &[2]).unwrap();
    memory.write_at(64, &[3]).unwrap();
    assert_eq!(*observer.0.lock(), [0..4096]);
    memory.arm_write_notifications(1..2).unwrap();
    crate::cached::with_access(|scope| {
        let access = cached.access(scope);
        access.write_plain(8, &42u64).unwrap();
        access.write_at(64, &[4]).unwrap();
    });
    assert_eq!(*observer.0.lock(), [0..4096, 0..4096]);
    assert_eq!(memory.read_plain::<u64>(8).unwrap(), 42);
}

#[test]
fn a_cross_page_write_consumes_only_its_pages_and_rearming_is_independent() {
    let (memory, notifier, observer) = memory(3 * 4096);
    notifier.arm(0..3 * 4096).unwrap();
    memory.write_at(4095, &[1, 2]).unwrap();
    memory.write_at(8192, &[3]).unwrap();
    memory.write_at(0, &[4]).unwrap();
    notifier.arm(4096..8192).unwrap();
    memory.write_at(4096, &[5]).unwrap();
    assert_eq!(*observer.0.lock(), [0..8192, 8192..12288, 4096..8192]);
}

#[test]
fn bulk_writes_cross_bitmap_words_without_consuming_neighbors() {
    let (memory, notifier, observer) = memory(66 * 4096);
    notifier.arm(62 * 4096..66 * 4096).unwrap();
    memory.fill_at(63 * 4096, 0x5a, 2 * 4096).unwrap();
    memory.write_at(62 * 4096, &[1]).unwrap();
    memory.write_at(65 * 4096, &[2]).unwrap();
    assert_eq!(
        *observer.0.lock(),
        [
            63 * 4096..65 * 4096,
            62 * 4096..63 * 4096,
            65 * 4096..66 * 4096,
        ]
    );
}

#[test]
fn nested_subranges_and_clones_keep_canonical_page_coordinates() {
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(9000..13096, observer.clone()).unwrap();
    let memory = GuestMemory::new(
        "offset",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            notifier,
        },
    );
    let subrange = memory.subrange(1, 100, false).unwrap();
    let nested = subrange.subrange(7, 50, false).unwrap();
    nested.arm_write_notifications(3..4).unwrap();
    nested.clone().write_at(4, &[1]).unwrap();
    nested.write_at(3, &[2]).unwrap();
    assert_eq!(*observer.0.lock(), [9000..12288]);
    assert_eq!(memory.read_plain::<[u8; 2]>(11).unwrap(), [2, 1]);
}

#[test]
fn multi_region_views_share_bits_but_keep_their_address_translations() {
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(0..16384, observer.clone()).unwrap();
    let memory = GuestMemory::new_multi_region(
        "multi-observed",
        8192,
        vec![
            Some(Observed {
                backing: AlignedHeapMemory::new(4096),
                notifier: notifier.clone(),
            }),
            Some(Observed {
                backing: AlignedHeapMemory::new(4096),
                notifier: notifier.with_offset(8192).unwrap(),
            }),
        ],
    )
    .unwrap();
    memory.arm_write_notifications(8192..8193).unwrap();
    memory.write_at(0, &[1]).unwrap();
    memory
        .subrange(8192, 4096, false)
        .unwrap()
        .write_at(1, &[2])
        .unwrap();
    assert_eq!(*observer.0.lock(), [8192..12288]);
    assert_eq!(memory.read_plain::<u8>(8193).unwrap(), 2);
}

#[test]
fn arming_while_a_guest_memory_write_is_in_progress_is_not_lost() {
    use std::sync::atomic::AtomicU8;
    use std::sync::mpsc;
    use std::time::Duration;

    struct Paused {
        notifier: WriteNotifier,
        bytes: Arc<[AtomicU8; 2]>,
        started: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
    }
    // SAFETY: this test backing exposes no pointers and owns both atomic bytes.
    unsafe impl GuestMemoryAccess for Paused {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }
        fn max_address(&self) -> u64 {
            4096
        }
        fn write_notifier(&self) -> Option<WriteNotifier> {
            Some(self.notifier.clone())
        }
        unsafe fn write_fallback(
            &self,
            _: u64,
            src: *const u8,
            len: usize,
        ) -> Result<(), crate::GuestMemoryBackingError> {
            assert_eq!(len, 2);
            // SAFETY: GuestMemory supplies the test's two readable source bytes.
            self.bytes[0].store(unsafe { *src }, Ordering::Relaxed);
            self.started.send(()).unwrap();
            self.resume
                .lock()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            // SAFETY: the source remains borrowed throughout this fallback.
            self.bytes[1].store(unsafe { *src.add(1) }, Ordering::Relaxed);
            Ok(())
        }
    }
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(0..4096, observer.clone()).unwrap();
    let bytes = Arc::new([AtomicU8::new(0), AtomicU8::new(0)]);
    let (started, writing) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let memory = GuestMemory::new(
        "paused",
        Paused {
            notifier: notifier.clone(),
            bytes: bytes.clone(),
            started,
            resume: Mutex::new(resume),
        },
    );
    std::thread::scope(|threads| {
        let writer = threads.spawn(|| memory.write_at(0, &[7, 8]).unwrap());
        writing.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(bytes[0].load(Ordering::Relaxed), 7);
        assert_eq!(bytes[1].load(Ordering::Relaxed), 0);
        notifier.arm(0..2).unwrap();
        release.send(()).unwrap();
        writer.join().unwrap();
    });
    assert_eq!(bytes[1].load(Ordering::Relaxed), 8);
    assert_eq!(*observer.0.lock(), [0..4096]);
}

#[test]
fn whole_backings_can_end_at_the_maximum_representable_address() {
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(u64::MAX - 4096..u64::MAX, observer.clone()).unwrap();
    let memory = GuestMemory::new(
        "limit",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            notifier,
        },
    );
    memory.arm_write_notifications(4095..4096).unwrap();
    let mut cached = memory.cache_range(4084, 12);
    crate::cached::with_access(|scope| {
        cached.access(scope).write_plain(10, &[3u8, 4]).unwrap();
    });
    assert_eq!(memory.read_plain::<[u8; 2]>(4094).unwrap(), [3, 4]);
    assert_eq!(*observer.0.lock(), [u64::MAX - 4095..u64::MAX]);
}

#[test]
#[should_panic(expected = "write notifier must cover the entire backing")]
fn an_undersized_bitmap_is_rejected_at_backing_construction() {
    GuestMemory::new(
        "short",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            notifier: WriteNotifier::new(0..4095, Arc::new(Observer::default())).unwrap(),
        },
    );
}

#[test]
fn invalid_ranges_do_not_arm_or_notify() {
    let (_, notifier, observer) = memory(4096);
    assert!(notifier.arm(4096..4097).is_err());
    assert!(notifier.notify_write(4095, 2).is_err());
    assert!(notifier.with_offset(4097).is_err());
    notifier.notify_write(u64::MAX, 0).unwrap();
    notifier.notify_write(0, 1).unwrap();
    assert!(observer.0.lock().is_empty());
}

#[test]
fn replacement_backings_can_share_the_owners_fixed_bitmap() {
    struct Shared {
        bitmap: WriteBitmap,
        writes: Mutex<Vec<Range<u64>>>,
    }
    impl WriteObserver for Shared {
        fn write_bitmap(&self, _: Range<u64>) -> Result<WriteBitmap, WriteNotifierError> {
            Ok(self.bitmap.clone())
        }
        fn notify_write(&self, range: Range<u64>) {
            self.writes.lock().push(range);
        }
    }
    let observer = Arc::new(Shared {
        bitmap: WriteBitmap::new(0..8192).unwrap(),
        writes: Mutex::default(),
    });
    let first = WriteNotifier::new(0..4096, observer.clone()).unwrap();
    let replacement = WriteNotifier::new(0..4096, observer.clone()).unwrap();
    first.arm(0..1).unwrap();
    replacement.notify_write(0, 1).unwrap();
    first.notify_write(0, 1).unwrap();
    replacement.arm(0..1).unwrap();
    first.notify_write(0, 1).unwrap();
    assert_eq!(*observer.writes.lock(), [0..4096, 0..4096]);
}

#[test]
fn supplied_bitmaps_must_cover_the_requested_backing_and_origin() {
    struct Fixed(WriteBitmap);
    impl WriteObserver for Fixed {
        fn write_bitmap(&self, _: Range<u64>) -> Result<WriteBitmap, WriteNotifierError> {
            Ok(self.0.clone())
        }
        fn notify_write(&self, _: Range<u64>) {}
    }
    for range in [0..4095, 4096..8192] {
        let observer = Arc::new(Fixed(WriteBitmap::new(range).unwrap()));
        assert!(matches!(
            WriteNotifier::new(0..4096, observer),
            Err(WriteNotifierError::OutOfRange)
        ));
    }
}

#[test]
fn partial_mapped_faults_notify_before_returning_and_consume_the_bit() {
    struct Faulting {
        mapping: sparse_mmap::SparseMapping,
        notifier: WriteNotifier,
    }
    // SAFETY: the reservation stays alive and trycopy reports uncommitted pages.
    unsafe impl GuestMemoryAccess for Faulting {
        fn mapping(&self) -> Option<NonNull<u8>> {
            NonNull::new(self.mapping.as_ptr().cast())
        }
        fn max_address(&self) -> u64 {
            self.mapping.len() as u64
        }
        fn write_notifier(&self) -> Option<WriteNotifier> {
            Some(self.notifier.clone())
        }
    }
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(0..8192, observer.clone()).unwrap();
    let mapping = sparse_mmap::SparseMapping::new(8192).unwrap();
    mapping.alloc(0, 4096).unwrap();
    let memory = GuestMemory::new(
        "fault",
        Faulting {
            mapping,
            notifier: notifier.clone(),
        },
    );
    notifier.arm(0..8192).unwrap();
    assert!(memory.write_at(4096 - 64, &[7; 128]).is_err());
    assert_eq!(*observer.0.lock(), [0..8192]);
    assert_eq!(memory.read_plain::<[u8; 64]>(4096 - 64).unwrap(), [7; 64]);
    assert!(memory.write_at(4096, &[8]).is_err());
    assert_eq!(observer.0.lock().len(), 1);
}

#[test]
fn writes_unwinding_after_partial_mutation_still_consume_and_notify() {
    struct Unwind {
        notifier: WriteNotifier,
        byte: std::sync::atomic::AtomicU8,
    }
    // SAFETY: no raw mapping is exposed; the fallback owns its stored byte.
    unsafe impl GuestMemoryAccess for Unwind {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }
        fn max_address(&self) -> u64 {
            4096
        }
        fn write_notifier(&self) -> Option<WriteNotifier> {
            Some(self.notifier.clone())
        }
        unsafe fn write_fallback(
            &self,
            _: u64,
            src: *const u8,
            _: usize,
        ) -> Result<(), crate::GuestMemoryBackingError> {
            // SAFETY: GuestMemory supplies a readable nonempty source.
            self.byte.store(unsafe { *src }, Ordering::Relaxed);
            panic!("partial write");
        }
    }
    let observer = Arc::new(Observer::default());
    let notifier = WriteNotifier::new(0..4096, observer.clone()).unwrap();
    let backing = Arc::new(Unwind {
        notifier: notifier.clone(),
        byte: 0.into(),
    });
    let memory = GuestMemory::new("unwind", backing.clone());
    notifier.arm(0..1).unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| memory.write_at(0, &[7, 8])))
            .is_err()
    );
    assert_eq!(backing.byte.load(Ordering::Relaxed), 7);
    assert_eq!(*observer.0.lock(), [0..4096]);
}
