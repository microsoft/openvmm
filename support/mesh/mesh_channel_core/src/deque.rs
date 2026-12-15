// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implementation of a type-erased vector-based queue.

use core::fmt;
use std::alloc::Layout;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::ptr::drop_in_place;

/// A type-erased vector-based queue.
///
/// This is used instead of `VecDeque<T>` to avoid monomorphization overhead.
///
/// # Safety
/// The use of this type is precarious, because the various operations are not
/// type-checked with the element type. Use with care.
///
/// Additionally, this type is `Send` and `Sync` even though the underlying
/// element types may not be. It is the caller's responsibility to ensure that
/// this is wrapped in something with the appropriate `PhantomData` to prevent
/// it from being `Send` or `Sync` when it shouldn't be.
//
// Invariants (all quantities are in bytes):
// * For non-zero-sized elements, `cap`, `head`, and `len` are multiples of the
//   element size, `head < cap` (or both are 0), and `len <= cap`. If `cap > 0`,
//   `buf` is a live allocation from the global allocator with layout
//   `(cap, align)`; otherwise it is dangling but aligned.
// * For zero-sized elements, `buf` is dangling but aligned, `cap` is
//   `isize::MAX`, `head` is 0, and `len` counts elements in units of
//   `element_len`.
// * The `len / element_len` elements starting at `head` (wrapping at `cap`)
//   are initialized, owned values of the vtable's element type.
pub struct ErasedVecDeque {
    buf: NonNull<u8>,
    cap: usize,
    head: usize,
    len: usize,
    vtable: &'static ElementVtable,
}

impl fmt::Debug for ErasedVecDeque {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErasedVecDeque")
            .field("cap", &self.cap)
            .field("head", &self.head)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

// SAFETY: `ErasedVecDeque` is `Send` and `Sync` even though the underlying
// element types may not be. It is the caller's responsibility to ensure that
// they don't send or share this across threads when it shouldn't be.
unsafe impl Send for ErasedVecDeque {}
// SAFETY: see above.
unsafe impl Sync for ErasedVecDeque {}

/// The vtable for a type-erased element type.
pub struct ElementVtable {
    layout: Layout,
    element_len: usize, // different from layout.size() for ZSTs
    drop: Option<unsafe fn(*mut ())>,
}

impl ElementVtable {
    /// Creates a new vtable for the given element type.
    pub const fn new<T>() -> Self {
        /// # Safety
        /// The caller must ensure that `p` is a valid, aligned pointer to an
        /// initialized `T`, the type that this vtable was created with, that it
        /// owns and will not use again.
        unsafe fn drop_fn<T>(p: *mut ()) {
            // SAFETY: `p` is a valid owned pointer to a `T`.
            unsafe {
                drop_in_place(p.cast::<T>());
            }
        }

        Self {
            layout: Layout::new::<T>(),
            element_len: if size_of::<T>() == 0 {
                align_of::<T>()
            } else {
                assert!(size_of::<T>() >= align_of::<T>());
                size_of::<T>()
            },
            drop: if std::mem::needs_drop::<T>() {
                Some(drop_fn::<T>)
            } else {
                None
            },
        }
    }
}

/// A reference to a type-erased element in the queue.
///
/// This is used instead of a raw pointer to ensure the queue storage is not
/// reused while the element is still in use.
pub struct InPlaceElement<'a>(NonNull<()>, PhantomData<&'a mut ErasedVecDeque>);

impl InPlaceElement<'_> {
    pub fn as_ptr(&self) -> *mut () {
        self.0.as_ptr()
    }
}

/// An element reserved in the queue by [`ErasedVecDeque::reserve_one`].
pub struct ReservedElement<'a>(&'a mut ErasedVecDeque, usize);

impl ReservedElement<'_> {
    /// Returns a pointer to the reserved element.
    pub fn as_ptr(&self) -> *mut () {
        let Self(ref deque, offset) = *self;
        // SAFETY: `offset` is a valid offset into `buf`.
        let ptr = unsafe { deque.buf.add(offset).cast() };
        ptr.as_ptr()
    }

    /// Commits the reserved element.
    ///
    /// # Safety
    /// The caller must ensure that the element has been written to the buffer.
    pub unsafe fn commit(self) {
        let Self(deque, _) = self;
        deque.len += deque.vtable.element_len;
        debug_assert!(deque.len <= deque.cap);
    }
}

impl ErasedVecDeque {
    /// Creates a new empty `ErasedVecDeque` with the given element vtable.
    pub fn new(vtable: &'static ElementVtable) -> Self {
        Self {
            buf: vtable.layout.dangling_ptr(),
            cap: if vtable.layout.size() == 0 {
                isize::MAX as usize
            } else {
                0
            },
            head: 0,
            len: 0,
            vtable,
        }
    }

    /// Takes the queue's contents and allocation, leaving an empty queue.
    pub fn take(&mut self) -> Self {
        std::mem::replace(self, Self::new(self.vtable))
    }

    /// Returns whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn offset(&self, i: usize) -> usize {
        if self.vtable.layout.size() == 0 {
            return 0;
        }
        let offset = self.head.wrapping_add(i);
        let offset = if offset >= self.cap {
            offset - self.cap
        } else {
            offset
        };
        debug_assert!(offset + self.vtable.layout.size() <= self.cap);
        offset
    }

    /// # Safety
    /// The caller must ensure that `i < cap` (in bytes) and is a multiple of
    /// the element size.
    unsafe fn buf_at(&mut self, i: usize) -> InPlaceElement<'_> {
        let offset = self.offset(i);
        // SAFETY: since `head` and `i` are less than `cap`, `offset` wraps to
        // an element-aligned position less than `cap`, so the element lies
        // within `buf`'s allocation (or `offset` is 0 for zero-sized
        // elements).
        let ptr = unsafe { self.buf.add(offset).cast() };
        InPlaceElement(ptr, PhantomData)
    }

    /// Reserves space for one element and returns a reference to it.
    ///
    /// The caller must write the element to the returned pointer and then call
    /// [`ReservedElement::commit`] to commit the element.
    pub fn reserve_one(&mut self) -> ReservedElement<'_> {
        if self.len >= self.cap {
            self.grow();
        }
        let offset = self.offset(self.len);
        ReservedElement(self, offset)
    }

    /// Pushes a new element to the back of the queue.
    ///
    /// # Safety
    /// The caller must ensure that `value` is a valid, aligned pointer to an
    /// initialized value of the element type that this queue was created with,
    /// not within this queue's buffer. Ownership of the value is transferred to
    /// the queue (the caller must not use or drop it afterwards).
    ///
    /// Additionally, once at least one element has been pushed to this
    /// queue, the caller must ensure that the queue is not sent across
    /// threads unless the element type is `Send`.
    pub unsafe fn push_back(&mut self, value: *const ()) {
        let len = self.vtable.layout.size();
        let dst = self.reserve_one();
        // SAFETY: the caller ensures that `value` is valid for reads of an
        // element and is outside the queue's buffer, and `dst` is valid for
        // writes of an element.
        unsafe {
            std::ptr::copy_nonoverlapping(value.cast(), dst.as_ptr().cast::<u8>(), len);
        }
        // SAFETY: the value has been written.
        unsafe { dst.commit() };
    }

    /// Pops the front element from the queue and returns a pointer to it.
    ///
    /// The caller is responsible for taking ownership of the element to ensure
    /// that it is properly dropped.
    pub fn pop_front_in_place(&mut self) -> Option<InPlaceElement<'_>> {
        if self.len == 0 {
            return None;
        };
        let head = self.head;
        self.head = self.offset(self.vtable.layout.size());
        self.len -= self.vtable.element_len;
        // SAFETY: `head` is a valid index into `buf`.
        let ptr = unsafe { self.buf.add(head).cast() };
        Some(InPlaceElement(ptr, PhantomData))
    }

    /// Clears the queue of elements.
    ///
    /// If an element's destructor panics, the remaining elements are leaked.
    pub fn clear(&mut self) {
        // Forget the elements before dropping them so that a panicking
        // destructor cannot cause them to be dropped again.
        let len = std::mem::take(&mut self.len);
        if let Some(drop_fn) = self.vtable.drop {
            let mut i = 0;
            while i < len {
                // SAFETY: `i` is the byte offset of one of the queue's `len`
                // elements relative to `head` (so it is less than `cap` and a
                // multiple of the element size, or 0 for zero-sized elements),
                // and that element is an initialized, owned value that is no
                // longer part of the queue, so it will not be used again.
                unsafe {
                    drop_fn(self.buf_at(i).as_ptr());
                }
                // `element_len` (rather than the size) also advances through
                // zero-sized elements.
                i += self.vtable.element_len;
            }
        }
        self.head = 0;
    }

    /// Clears the queue and frees the underlying buffer.
    pub fn clear_and_shrink(&mut self) {
        self.clear();
        if self.cap > 0 && self.vtable.layout.size() != 0 {
            // SAFETY: `buf` contains a valid unaliased allocation with the
            // given size and alignment.
            unsafe {
                std::alloc::dealloc(
                    self.buf.as_ptr(),
                    Layout::from_size_align_unchecked(self.cap, self.vtable.layout.align()),
                );
            }
            self.buf = self.vtable.layout.dangling_ptr();
            self.cap = 0;
        }
    }

    fn grow(&mut self) {
        assert!(self.vtable.layout.size() != 0, "zst overflow");
        let align = self.vtable.layout.align();
        let new_cap = if self.cap == 0 {
            let element_size = self.vtable.layout.size();
            // Start with 4 elements, but only if the element size is not too
            // big (these constants are arbitrary).
            if element_size >= 256 {
                element_size
            } else {
                element_size * 4
            }
        } else {
            // Double the capacity (geometric growth) to ensure amortized O(1)
            // push_back.
            self.cap.strict_mul(2)
        };
        let new_layout = Layout::from_size_align(new_cap, align).expect("capacity overflow");
        let buf = if self.cap == 0 {
            // SAFETY: `new_layout` has a non-zero size since the element size
            // is non-zero.
            unsafe { std::alloc::alloc(new_layout) }
        } else {
            // SAFETY: `buf` is a live allocation with layout `(cap, align)`,
            // which was valid when it was allocated. `new_layout` (checked
            // above) shows that `new_cap` is non-zero and does not overflow
            // `isize` when rounded up to `align`.
            unsafe {
                std::alloc::realloc(
                    self.buf.as_ptr(),
                    Layout::from_size_align_unchecked(self.cap, align),
                    new_cap,
                )
            }
        };
        let Some(buf) = NonNull::new(buf) else {
            std::alloc::handle_alloc_error(new_layout);
        };
        // Move the trailing elements to the end of the new buffer.
        if self.len > 0 && self.head + self.len > self.cap {
            let n = self.cap - self.head;
            let new_head = new_cap - n;
            // SAFETY: `buf` is valid for reads and writes at the given offsets.
            unsafe {
                std::ptr::copy(buf.as_ptr().add(self.head), buf.as_ptr().add(new_head), n);
            }
            self.head = new_head;
        }
        self.buf = buf;
        self.cap = new_cap;
    }
}

impl Drop for ErasedVecDeque {
    fn drop(&mut self) {
        self.clear_and_shrink();
    }
}

#[cfg(test)]
mod tests {
    use super::ElementVtable;
    use super::ErasedVecDeque;
    use std::cell::Cell;
    use std::fmt::Debug;
    use std::mem::MaybeUninit;
    use std::panic::AssertUnwindSafe;
    use std::panic::catch_unwind;
    use std::ptr::from_ref;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    #[test]
    fn test_allocation_layout_and_growth() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(align(64))]
        struct Aligned(u8);

        fn check<T: Copy + Debug + Eq>(values: [T; 6], initial_capacity: usize) {
            let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<T>() });
            for value in &values[..initial_capacity] {
                // SAFETY: copying a valid value of the vtable's Copy type.
                unsafe { deque.push_back(from_ref(value).cast()) };
            }
            assert_eq!(deque.cap, initial_capacity * size_of::<T>());
            assert!(deque.buf.as_ptr().addr().is_multiple_of(align_of::<T>()));
            // SAFETY: the queue contains initialized values of type T.
            let first = unsafe {
                deque
                    .pop_front_in_place()
                    .unwrap()
                    .as_ptr()
                    .cast::<T>()
                    .read()
            };
            assert_eq!(first, values[0]);

            for value in &values[initial_capacity..initial_capacity + 2] {
                // SAFETY: copying a valid value of the vtable's Copy type.
                unsafe { deque.push_back(from_ref(value).cast()) };
            }
            assert_eq!(deque.cap, initial_capacity * 2 * size_of::<T>());
            assert!(deque.buf.as_ptr().addr().is_multiple_of(align_of::<T>()));
            for expected in &values[1..initial_capacity + 2] {
                // SAFETY: the queue contains initialized values of type T.
                let value = unsafe {
                    deque
                        .pop_front_in_place()
                        .unwrap()
                        .as_ptr()
                        .cast::<T>()
                        .read()
                };
                assert_eq!(&value, expected);
            }
            assert!(deque.is_empty());
            deque.clear_and_shrink();
            assert_eq!(deque.cap, 0);
        }

        let values = [0u8, 1, 2, 3, 4, 5];
        check(values.map(|value| [value; 255]), 4);
        check(values.map(|value| [value; 256]), 1);
        check(values.map(|value| [value; 257]), 1);
        check(values.map(Aligned), 4);
    }

    #[test]
    fn test_erased_vecdeque() {
        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<String>() });
        assert!(deque.is_empty());
        for _ in 0..1000 {
            for _ in 0..7 {
                // SAFETY: providing a valid owned pointer to the element type.
                unsafe {
                    deque.push_back(MaybeUninit::new(String::from("foo")).as_ptr().cast());
                }
            }
            for _ in 0..3 {
                // SAFETY: casting to the correct type and reading the value.
                let result = unsafe {
                    deque
                        .pop_front_in_place()
                        .unwrap()
                        .as_ptr()
                        .cast::<String>()
                        .read()
                };
                assert_eq!(&result, "foo");
            }
        }
        drop(deque);
    }

    #[test]
    fn test_zst() {
        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<()>() });
        assert!(deque.is_empty());
        for _ in 0..1000 {
            for _ in 0..7 {
                // SAFETY: providing a valid owned pointer to the element type.
                unsafe {
                    deque.push_back(MaybeUninit::new(()).as_ptr().cast());
                }
            }
            for _ in 0..3 {
                // SAFETY: the values are of type `()`.
                unsafe { deque.pop_front_in_place().unwrap().as_ptr().read() };
            }
        }
        drop(deque);
    }

    // Test: Leave owned elements in a queue whose contents have wrapped
    //       around and then grown, then drop the queue.
    // Expected: Elements pop in FIFO order across the wraparound and growth,
    //       and every element still queued is dropped exactly once.
    #[test]
    fn test_drop_unreceived_after_wrap_and_growth() {
        let values: Vec<_> = (0..8u32).map(Arc::new).collect();
        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<Arc<u32>>() });
        let push = |deque: &mut ErasedVecDeque, value: &Arc<u32>| {
            // SAFETY: moving a valid `Arc<u32>` into the queue.
            unsafe { deque.push_back(MaybeUninit::new(value.clone()).as_ptr().cast()) };
        };
        let pop = |deque: &mut ErasedVecDeque| {
            // SAFETY: the queue contains owned `Arc<u32>` values.
            unsafe {
                deque
                    .pop_front_in_place()
                    .unwrap()
                    .as_ptr()
                    .cast::<Arc<u32>>()
                    .read()
            }
        };
        for value in &values[..4] {
            push(&mut deque, value);
        }
        let cap = deque.cap;
        assert_eq!(*pop(&mut deque), 0);
        assert_eq!(*pop(&mut deque), 1);
        // Wrap around, then grow while wrapped.
        for value in &values[4..7] {
            push(&mut deque, value);
        }
        assert!(deque.cap > cap);
        assert_eq!(*pop(&mut deque), 2);
        push(&mut deque, &values[7]);
        assert_eq!(*pop(&mut deque), 3);
        assert_eq!(*pop(&mut deque), 4);
        assert!(values[..5].iter().all(|v| Arc::strong_count(v) == 1));
        assert!(values[5..].iter().all(|v| Arc::strong_count(v) == 2));
        drop(deque);
        assert!(values.iter().all(|v| Arc::strong_count(v) == 1));
    }

    // Test: Drop a queue holding zero-sized elements that have destructors.
    // Expected: Each remaining element is dropped exactly once.
    #[test]
    fn test_drop_zst_with_destructor() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct ZstDrop;
        impl Drop for ZstDrop {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<ZstDrop>() });
        for _ in 0..5 {
            // SAFETY: moving a valid `ZstDrop` into the queue.
            unsafe { deque.push_back(MaybeUninit::new(ZstDrop).as_ptr().cast()) };
        }
        // SAFETY: the queue contains owned `ZstDrop` values.
        drop(unsafe {
            deque
                .pop_front_in_place()
                .unwrap()
                .as_ptr()
                .cast::<ZstDrop>()
                .read()
        });
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        deque.clear();
        assert!(deque.is_empty());
        assert_eq!(DROPS.load(Ordering::SeqCst), 5);
        // SAFETY: moving a valid `ZstDrop` into the queue.
        unsafe { deque.push_back(MaybeUninit::new(ZstDrop).as_ptr().cast()) };
        drop(deque);
        assert_eq!(DROPS.load(Ordering::SeqCst), 6);
    }

    #[test]
    fn test_reuse_after_clear_panics() {
        struct PanicOnce<'a> {
            id: usize,
            drops: &'a [Cell<usize>; 4],
        }

        impl Drop for PanicOnce<'_> {
            fn drop(&mut self) {
                let count = self.drops[self.id].get() + 1;
                self.drops[self.id].set(count);
                assert!(self.id != 0 || count != 1, "destructor panic");
            }
        }

        let drops = [const { Cell::new(0) }; 4];
        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<PanicOnce<'_>>() });
        for id in 0..3 {
            let value = MaybeUninit::new(PanicOnce { id, drops: &drops });
            // SAFETY: moving a valid `PanicOnce` into the queue.
            unsafe { deque.push_back(value.as_ptr().cast()) };
        }

        assert!(catch_unwind(AssertUnwindSafe(|| deque.clear())).is_err());
        assert!(deque.is_empty());
        assert_eq!(drops.each_ref().map(Cell::get), [1, 0, 0, 0]);

        let value = MaybeUninit::new(PanicOnce {
            id: 3,
            drops: &drops,
        });
        // SAFETY: moving a valid `PanicOnce` into the queue.
        unsafe { deque.push_back(value.as_ptr().cast()) };
        drop(deque);
        assert_eq!(drops.each_ref().map(Cell::get), [1, 0, 0, 1]);
    }

    // Test: Reuse a queue after freeing its buffer while its head was not at
    //       the start of the buffer.
    // Expected: The queue reallocates and stores and returns new elements
    //       correctly.
    #[test]
    fn test_reuse_after_clear_and_shrink() {
        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<u64>() });
        for i in 0..12u64 {
            // SAFETY: copying a valid `u64` into the queue.
            unsafe { deque.push_back(from_ref(&i).cast()) };
        }
        for _ in 0..10 {
            deque.pop_front_in_place().unwrap();
        }
        deque.clear_and_shrink();
        assert!(deque.is_empty());
        assert_eq!(deque.cap, 0);
        for i in 100..103u64 {
            // SAFETY: copying a valid `u64` into the queue.
            unsafe { deque.push_back(from_ref(&i).cast()) };
        }
        for i in 100..103u64 {
            // SAFETY: the queue contains `u64` values.
            let value = unsafe {
                deque
                    .pop_front_in_place()
                    .unwrap()
                    .as_ptr()
                    .cast::<u64>()
                    .read()
            };
            assert_eq!(value, i);
        }
        assert!(deque.is_empty());
    }

    #[test]
    fn test_aligned_zst() {
        #[repr(align(4096))]
        struct AlignedZst;

        assert_eq!(size_of::<AlignedZst>(), 0);
        let mut deque = ErasedVecDeque::new(const { &ElementVtable::new::<AlignedZst>() });
        for _ in 0..3 {
            let reserved = deque.reserve_one();
            let ptr = reserved.as_ptr().cast::<AlignedZst>();
            assert!(ptr.is_aligned());
            // SAFETY: the reserved pointer is aligned and valid for this zero-sized type.
            unsafe {
                ptr.write(AlignedZst);
                reserved.commit();
            }
        }

        let mut taken = deque.take();
        assert!(deque.is_empty());
        assert!(
            deque
                .reserve_one()
                .as_ptr()
                .cast::<AlignedZst>()
                .is_aligned()
        );
        for _ in 0..3 {
            let element = taken.pop_front_in_place().unwrap();
            let ptr = element.as_ptr().cast::<AlignedZst>();
            assert!(ptr.is_aligned());
            // SAFETY: the element is an initialized, aligned AlignedZst.
            let _ = unsafe { ptr.read() };
        }
        assert!(taken.is_empty());
    }
}
