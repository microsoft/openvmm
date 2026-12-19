// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! This crate provides a `Box`-like type that is allocated larger than
//! necessary.
//!
//! This allows it to be reused for objects of different sizes without
//! reallocating.

// UNSAFETY: Manual memory management and pointer manipulation.
#![expect(unsafe_code)]

use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ops::Deref;
use std::ops::DerefMut;
use std::pin::Pin;
use std::ptr::NonNull;

/// A `Box` for `T` with an allocation whose size and alignment is the same as
/// `S`.
//
// Invariant: `ptr` is the uniquely owned allocation of a `Box<MaybeUninit<S>>`
// (from the global allocator), and it holds a valid, owned `T` (which fits in
// `S` per `AssertFits`) at offset 0.
pub struct OversizedBox<T: ?Sized, S> {
    ptr: NonNull<T>,
    phantom: PhantomData<*mut S>,
}

struct AssertFits<T, S>(PhantomData<(T, S)>);

impl<T, S> AssertFits<T, S> {
    const ASSERT: bool = {
        if size_of::<T>() > size_of::<S>() {
            panic!("T does not fit in S");
        }
        if align_of::<T>() > align_of::<S>() {
            panic!("T has greater alignment than S does");
        }
        true
    };
}

// SAFETY: `OversizedBox` uniquely owns its `T` like `Box<T>`; `S` only
// describes the allocation's layout and no `S` value is ever stored, so `Send`
// depends only on `T`.
unsafe impl<T: ?Sized + Send, S> Send for OversizedBox<T, S> {}
// SAFETY: `&OversizedBox` only provides `&T`, so `Sync` depends only on `T`.
unsafe impl<T: ?Sized + Sync, S> Sync for OversizedBox<T, S> {}
impl<T: ?Sized, S> Unpin for OversizedBox<T, S> {}

impl<T, S> OversizedBox<T, S> {
    /// Allocates a new box and inserts `t`.
    ///
    /// ```rust
    /// # use oversized_box::OversizedBox;
    /// OversizedBox::<_, u64>::new(0u32);
    /// ```
    ///
    /// Fails to compile if `T`'s size or alignment is larger than `S`'s.
    ///
    /// ```compile_fail
    /// # use oversized_box::OversizedBox;
    /// OversizedBox::<_, u32>::new(0u64);
    /// ```
    pub fn new(t: T) -> Self {
        let _ = AssertFits::<T, S>::ASSERT;
        let ptr = Box::into_raw(Box::<S>::new_uninit()).cast::<T>();
        // SAFETY: `ptr` is a valid write target for `t`.
        unsafe { ptr.write(t) };
        Self {
            ptr: NonNull::new(ptr).unwrap(),
            phantom: PhantomData,
        }
    }

    /// Allocates a new box, inserts `t`, and pins the box.
    pub fn pin(t: T) -> Pin<Self> {
        Self::into_pin(Self::new(t))
    }
}

impl<T: ?Sized, S> OversizedBox<T, S> {
    /// Drops the current contents of the box, then replaces them with `t`.
    ///
    /// Returns the new box, which may have a different type from the current
    /// one.
    ///
    /// Panics if `T2`'s size or alignment is larger than `S`'s.
    pub fn refill<T2>(this: Self, t: T2) -> OversizedBox<T2, S> {
        let _ = AssertFits::<T2, S>::ASSERT;
        let (ptr, phantom) = Self::into_raw(this);
        // Transfer ownership of the allocation to an empty box before dropping
        // the old contents so that, if the destructor panics, the allocation
        // is freed without dropping the contents again.
        let empty = OversizedBox::<(), S> {
            ptr: ptr.cast(),
            phantom,
        };
        // SAFETY: `ptr` holds a valid `T` that is no longer owned by any box,
        // so this drops it exactly once.
        unsafe { std::ptr::drop_in_place(ptr.as_ptr()) };

        let (ptr, phantom) = OversizedBox::into_raw(empty);
        let ptr = ptr.cast::<T2>();
        // SAFETY: `ptr` is the uniquely owned allocation for `S`, which
        // `AssertFits` guarantees is large enough and sufficiently aligned for
        // a `T2`, and its previous contents have been dropped.
        unsafe { ptr.as_ptr().write(t) };
        OversizedBox { ptr, phantom }
    }

    /// Empties the box, dropping the contents but preserving the allocation.
    pub fn empty(this: Self) -> OversizedBox<(), S> {
        Self::refill(this, ())
    }

    /// Empties a pinned box, dropping the contents but preserving the
    /// allocation.
    pub fn empty_pinned(this: Pin<Self>) -> OversizedBox<(), S> {
        // SAFETY: `empty` will just drop the current contents and not
        // otherwise access it. The pinned object has no more references, so it
        // does not violate any pin invariants to drop it and reuse the memory.
        Self::empty(unsafe { Pin::into_inner_unchecked(this) })
    }

    /// Pins the box.
    pub fn into_pin(this: Self) -> Pin<Self> {
        // SAFETY: the underlying object is allocated on the heap and will not
        // move until dropped.
        unsafe { Pin::new_unchecked(this) }
    }

    /// Consumes `this` and returns the allocation plus the phantom data
    /// specifying the allocation type.
    ///
    /// The phantom data is returned to make `coerce!` work.
    pub fn into_raw(this: Self) -> (NonNull<T>, PhantomData<*mut S>) {
        let Self { ptr, phantom } = this;
        std::mem::forget(this);
        (ptr, phantom)
    }

    /// Re-creates the box from the allocation plus phantom data specifying the
    /// underlying allocation type.
    ///
    /// The phantom data is consumed to make `coerce!` work.
    ///
    /// # Safety
    ///
    /// `t` must have been returned from `into_raw` on an `OversizedBox<U, S>`
    /// (with the same `S`), possibly after an unsizing coercion from `U` to
    /// `T`, and ownership is transferred: each pointer returned by `into_raw`
    /// may be passed to `from_raw` at most once.
    pub unsafe fn from_raw(t: NonNull<T>, s: PhantomData<*mut S>) -> Self {
        Self { ptr: t, phantom: s }
    }
}

/// Coerces an oversized box.
///
/// This is necessary because [`std::ops::CoerceUnsized`] is not stable.
///
/// # Example
///
/// ```rust
/// # use oversized_box::OversizedBox;
/// let x = OversizedBox::<_, u64>::new(5u32);
/// let y: OversizedBox<dyn Send, u64> = oversized_box::coerce!(x);
/// ```
///
/// You cannot use this to change the storage type. This will fail to build.
///
/// ```compile_fail
/// # use oversized_box::OversizedBox;
/// let x = OversizedBox::<_, u64>::new(5u32);
/// let y: OversizedBox<dyn Send, u32> = oversized_box::coerce!(x);
/// ```
#[macro_export]
macro_rules! coerce {
    ($e:expr) => {
        {
            let e: $crate::OversizedBox<_, _> = $e;
            let (t, s) = $crate::OversizedBox::into_raw(e);
            // SAFETY: `t` and `s` were just returned by `into_raw`, and are
            // passed to `from_raw` exactly once. This will coerce `t` and `s`
            // using normal coercion rules. Because `s` is a PhantomData<*mut
            // S>, it is invariant and will not coerce, so the storage type
            // cannot change. But `t` is a NonNull<T>, so it will coerce to
            // NonNull<T2> if T unsize-coerces to T2, which is what we want.
            unsafe { $crate::OversizedBox::from_raw(t, s) }
        }
    };
}

impl<T: ?Sized, S> Drop for OversizedBox<T, S> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is owned and contains a T. But it's backed back a
        // Box<MaybeUninit<S>>.
        unsafe {
            std::ptr::drop_in_place(self.ptr.as_ptr());
            drop(Box::from_raw(self.ptr.as_ptr().cast::<MaybeUninit<S>>()));
        }
    }
}

impl<T: ?Sized, S> Deref for OversizedBox<T, S> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: ptr is valid for read.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T: ?Sized, S> DerefMut for OversizedBox<T, S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: ptr is valid for write.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T: ?Sized, S> AsRef<T> for OversizedBox<T, S> {
    fn as_ref(&self) -> &T {
        self
    }
}

impl<T: ?Sized, S> AsMut<T> for OversizedBox<T, S> {
    fn as_mut(&mut self) -> &mut T {
        self
    }
}

impl<T: ?Sized, S> From<OversizedBox<T, S>> for Pin<OversizedBox<T, S>> {
    fn from(this: OversizedBox<T, S>) -> Self {
        OversizedBox::into_pin(this)
    }
}

#[cfg(test)]
mod tests {
    use crate::OversizedBox;
    use std::cell::Cell;
    use std::fmt::Display;

    #[test]
    fn basic_test() {
        let x = OversizedBox::<_, [usize; 3]>::new(5u32);
        println!("{}", x.as_ref());
        let x = OversizedBox::refill(x, "now it's a string");
        println!("{}", x.as_ref());
        let x = OversizedBox::empty(x);
        let x = OversizedBox::refill(x, "string again");
        println!("{}", x.as_ref());
        let x: OversizedBox<dyn Display, _> = coerce!(x);
        println!("dyn {}", x.as_ref());
    }

    struct CountDrop<'a> {
        drops: &'a Cell<usize>,
        panic_on_first_drop: bool,
    }

    impl Drop for CountDrop<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
            if self.panic_on_first_drop && self.drops.get() == 1 {
                panic!("first drop");
            }
        }
    }

    // Test: Move values through new, refill, coerce, pinning, and drop.
    // Expected: Each value is dropped exactly once, when it is replaced or the
    //       box is dropped, and the allocation is reused across refills.
    #[test]
    fn contents_are_dropped_exactly_once() {
        let drops = Cell::new(0);
        let new = |drops| CountDrop {
            drops,
            panic_on_first_drop: false,
        };
        let x = OversizedBox::<_, [u64; 4]>::new(new(&drops));
        let ptr = OversizedBox::into_raw(x);
        // SAFETY: `ptr` was just returned from `into_raw`.
        let x = unsafe { OversizedBox::from_raw(ptr.0, ptr.1) };
        let addr = std::ptr::from_ref(x.as_ref()).cast::<u8>();
        let x = OversizedBox::refill(x, [new(&drops), new(&drops)]);
        assert_eq!(drops.get(), 1);
        assert_eq!(std::ptr::from_ref(x.as_ref()).cast::<u8>(), addr);
        let x: OversizedBox<[CountDrop<'_>], _> = coerce!(x);
        assert_eq!(x.len(), 2);
        let x = OversizedBox::into_pin(x);
        let x = OversizedBox::empty_pinned(x);
        assert_eq!(drops.get(), 3);
        let x = OversizedBox::refill(x, new(&drops));
        drop(x);
        assert_eq!(drops.get(), 4);
    }

    // Test: Refill a box whose current contents panic when dropped.
    // Expected: The panic propagates, the old contents are dropped exactly
    //       once, and the replacement value is dropped rather than leaked.
    #[test]
    fn refill_with_panicking_destructor_drops_once() {
        let drops = Cell::new(0);
        let replacement_drops = Cell::new(0);
        let x = OversizedBox::<_, [u64; 2]>::new(CountDrop {
            drops: &drops,
            panic_on_first_drop: true,
        });
        let replacement = CountDrop {
            drops: &replacement_drops,
            panic_on_first_drop: false,
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            OversizedBox::refill(x, replacement)
        }));
        assert!(result.is_err());
        assert_eq!(drops.get(), 1);
        assert_eq!(replacement_drops.get(), 1);
    }
}
