// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provides a mutex that can be closed for long-term access.
//!
//! This is useful if you have an object that is in one of two states: a
//! concurrent state, where it can be accessed by multiple users, and a
//! non-concurrent state, where it can only be accessed by one user.
//!
//! In the non-concurrent state, you can close the mutex guarding the object so
//! that it can be accessed freely without additional locking, allowing it to be
//! used in `async` functions (for example). When the object is to reenter the
//! concurrent state, you can open the mutex, allowing normal mutex operations.
//!
//! Something similar to this can be achieved with an ordinary mutex by holding
//! the lock for the lifetime of the non-concurrent state, but this means that
//! any other attempt to lock the mutex will hang for an indefinite period of
//! time, possibly deadlocking. `try_lock` cannot be used to overcome this,
//! because it would also fail while in the concurrent state with multiple
//! concurrent accessors competing for the lock.

// UNSAFETY: unsafe needed to implement interior mutability to locked values.
#![expect(unsafe_code)]

use event_listener::Event;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use std::cell::UnsafeCell;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::ops::DerefMut;
use std::sync::Arc;

/// A mutex that can be _closed_.
///
/// A closed mutex can be accessed freely by the owner, but while closed it
/// cannot be locked by anyone else.
//
// `value` may only be accessed by the holder of an `OpenGuard` (which holds the
// `mutex` lock), by the single `ClosedGuard` (while `closed` is set, so no
// `OpenGuard` can be created), or with exclusive access to the
// `CloseableMutex`. Once `taken` is set, `value` has been moved out and must
// not be accessed or dropped again; `taken` is only set while permanently
// closed.
pub struct CloseableMutex<T: ?Sized> {
    mutex: Mutex<MutexState>,
    /// Notified when the mutex reopens.
    opened: Event,
    value: UnsafeCell<ManuallyDrop<T>>,
}

struct MutexState {
    closed: bool,
    permanent: bool,
    taken: bool,
}

impl<T: ?Sized> Drop for CloseableMutex<T> {
    fn drop(&mut self) {
        if !self.mutex.get_mut().taken {
            // SAFETY: the last reference is gone and the value has not been taken.
            unsafe { ManuallyDrop::drop(self.value.get_mut()) };
        }
    }
}

// SAFETY: `mutex` ensures that there is only a single concurrent access to
// `value`, providing `Sync` as long as `T` is `Send`.
unsafe impl<T: ?Sized + Send> Sync for CloseableMutex<T> {}

impl<T> CloseableMutex<T> {
    /// Returns a new instance wrapping the given value.
    pub fn new(value: T) -> Self {
        Self {
            mutex: Mutex::new(MutexState {
                closed: false,
                permanent: false,
                taken: false,
            }),
            opened: Event::new(),
            value: UnsafeCell::new(ManuallyDrop::new(value)),
        }
    }
}

impl<T: ?Sized> CloseableMutex<T> {
    /// Closes the mutex, returning a guard that can be used to access the
    /// underlying value.
    ///
    /// When the guard is dropped, the mutex is re-opened.
    ///
    /// While the mutex is closed, calls to `lock_if_open` will return `None`,
    /// and calls to `lock` will panic.
    pub fn close(self: Arc<Self>) -> ClosedGuard<T> {
        {
            let mut closed = self.mutex.lock();
            assert!(!closed.closed, "object is already closed");
            closed.closed = true;
        }
        ClosedGuard {
            mutex: ManuallyDrop::new(self),
            reopen: true,
            _phantom: PhantomData,
        }
    }

    /// Closes the mutex permanently, returning exclusive access to its value.
    ///
    /// Other references cannot lock the mutex, even after this guard is dropped.
    /// The returned guard cannot reopen the mutex.
    pub fn close_permanently(self: Arc<Self>) -> PermanentClosedGuard<T> {
        {
            // Set both under one lock, so `lock_when_open` never sees the
            // mutex closed without knowing it is closed for good.
            let mut state = self.mutex.lock();
            assert!(!state.closed, "object is already closed");
            state.closed = true;
            state.permanent = true;
        }
        PermanentClosedGuard(ClosedGuard {
            mutex: ManuallyDrop::new(self),
            reopen: false,
            _phantom: PhantomData,
        })
    }

    /// If the lock is open, waits for it to become available and returns a
    /// guard that can be used to access the underlying value.
    ///
    /// If the lock is closed, returns `None`.
    pub fn lock_if_open(&self) -> Option<OpenGuard<'_, T>> {
        let closed = self.mutex.lock();
        if closed.closed {
            return None;
        }
        MutexGuard::leak(closed);
        Some(OpenGuard(self, PhantomData))
    }

    /// Waits for the mutex to be open and the lock to become available, and
    /// returns a guard that can be used to access the underlying value.
    ///
    /// Returns `None` if the mutex is, or becomes, closed permanently.
    pub async fn lock_when_open(&self) -> Option<OpenGuard<'_, T>> {
        loop {
            let opened = self.opened.listen();
            {
                let state = self.mutex.lock();
                if !state.closed {
                    MutexGuard::leak(state);
                    return Some(OpenGuard(self, PhantomData));
                }
                if state.permanent {
                    return None;
                }
            }
            opened.await;
        }
    }

    /// Waits for the lock to become available and returns a guard that can be
    /// used to access the underlying value.
    ///
    /// # Panics
    /// Panics if the lock is closed. To avoid this, use `lock_if_open`.
    #[track_caller]
    pub fn lock(&self) -> OpenGuard<'_, T> {
        self.lock_if_open().expect("lock should not be closed")
    }
}

/// A guard that can be used to access the underlying value of a
/// [`CloseableMutex`].
//
// The `PhantomData` makes the guard `Sync` only if `T` is `Sync` (in addition
// to `Send`, required by `&CloseableMutex<T>: Sync`), since `&OpenGuard`
// provides `&T`.
#[must_use]
pub struct OpenGuard<'a, T: ?Sized>(&'a CloseableMutex<T>, PhantomData<&'a mut T>);

impl<T: ?Sized> Drop for OpenGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: the mutex is known to be locked.
        unsafe {
            self.0.mutex.force_unlock();
        }
    }
}

impl<T: ?Sized> Deref for OpenGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the mutex is known to be locked.
        unsafe { &*self.0.value.get() }
    }
}

impl<T: ?Sized> DerefMut for OpenGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the mutex is known to be locked.
        unsafe { &mut *self.0.value.get() }
    }
}

/// A guard that can be used to access the underlying value of a
/// [`CloseableMutex`] while it is closed.
///
/// This wraps an [`Arc`] so that you can keep the mutex closed
/// for an unbounded period without having to deal with a lifetime.
// TODO: if this Arc-based functionality is not used or is otherwise
// inconvenient, then replace or augment this with a standard
// lifetime-based lock.
//
// The `PhantomData` makes the guard `Sync` only if `T` is `Sync` (in addition
// to `Send`, required by `Arc<CloseableMutex<T>>: Sync`), since `&ClosedGuard`
// provides `&T`.
#[must_use]
pub struct ClosedGuard<T: ?Sized> {
    mutex: ManuallyDrop<Arc<CloseableMutex<T>>>,
    reopen: bool,
    _phantom: PhantomData<Box<T>>,
}

impl<T: ?Sized> Drop for ClosedGuard<T> {
    fn drop(&mut self) {
        // SAFETY: this has not been called yet
        unsafe { self.release_ownership() };
    }
}

/// Exclusive access to a permanently closed mutex.
///
/// Unlike [`ClosedGuard`], this guard cannot reopen the mutex.
#[must_use]
pub struct PermanentClosedGuard<T: ?Sized>(ClosedGuard<T>);

impl<T> PermanentClosedGuard<T> {
    /// Takes the value while leaving all remaining references permanently closed.
    ///
    pub fn take(self) -> T {
        {
            let mut state = self.0.mutex.mutex.lock();
            assert!(!state.taken);
            state.taken = true;
        }
        // SAFETY: this guard has exclusive access, cannot reopen the mutex, and
        // records extraction before moving the value to prevent a double drop.
        unsafe { ManuallyDrop::take(&mut *self.0.mutex.value.get()) }
    }
}

impl<T: ?Sized> Deref for PermanentClosedGuard<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: ?Sized> DerefMut for PermanentClosedGuard<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: ?Sized> ClosedGuard<T> {
    /// Opens the mutex, returning the inner instance.
    ///
    pub fn open(mut self) -> Arc<CloseableMutex<T>> {
        // SAFETY: this has not yet been called and will not be called again due
        // to the `forget`.
        let v = unsafe { self.release_ownership() };
        std::mem::forget(self);
        v
    }

    /// Releases the closed state (if `reopen`) and returns the guard's `Arc`.
    ///
    /// # Safety
    ///
    /// This must be called at most once per guard, and the guard must not be
    /// dereferenced afterwards (its `mutex` field has been moved out).
    unsafe fn release_ownership(&mut self) -> Arc<CloseableMutex<T>> {
        {
            let mut closed = self.mutex.mutex.lock();
            assert!(closed.closed);
            if self.reopen {
                closed.closed = false;
            }
        }
        self.mutex.opened.notify(usize::MAX);
        // SAFETY: the caller guarantees this is the only call, so `mutex`
        // has not been taken yet and will not be used again.
        unsafe { ManuallyDrop::take(&mut self.mutex) }
    }
}

impl<T: ?Sized> Deref for ClosedGuard<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the mutex is known to be closed.
        unsafe { &*self.mutex.value.get() }
    }
}

impl<T: ?Sized> DerefMut for ClosedGuard<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the mutex is known to be closed.
        unsafe { &mut *self.mutex.value.get() }
    }
}

#[cfg(test)]
mod tests {
    use crate::CloseableMutex;
    use crate::ClosedGuard;
    use crate::OpenGuard;
    use crate::PermanentClosedGuard;
    use futures::FutureExt;
    use futures::executor::block_on;
    use std::cell::Cell;
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;

    /// A waker that counts how often it is woken.
    struct CountWakes(std::sync::atomic::AtomicUsize);

    impl Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    // Guards provide `&T`, so they must only be `Sync` if `T` is `Sync`, but
    // they can still be sent (or the mutex shared) when `T` is just `Send`.
    static_assertions::assert_impl_all!(CloseableMutex<Cell<u8>>: Send, Sync);
    static_assertions::assert_impl_all!(OpenGuard<'static, Cell<u8>>: Send);
    static_assertions::assert_not_impl_any!(OpenGuard<'static, Cell<u8>>: Sync);
    static_assertions::assert_impl_all!(ClosedGuard<Cell<u8>>: Send);
    static_assertions::assert_not_impl_any!(ClosedGuard<Cell<u8>>: Sync);
    static_assertions::assert_impl_all!(PermanentClosedGuard<Cell<u8>>: Send);
    static_assertions::assert_not_impl_any!(PermanentClosedGuard<Cell<u8>>: Sync);
    static_assertions::assert_impl_all!(OpenGuard<'static, u8>: Send, Sync);
    static_assertions::assert_impl_all!(ClosedGuard<u8>: Send, Sync);
    static_assertions::assert_not_impl_any!(CloseableMutex<std::rc::Rc<u8>>: Send, Sync);

    #[test]
    fn test_mutex() {
        let x = Arc::new(CloseableMutex::new(0));
        *x.lock() = 5;
        *x.lock() = 6;
        assert_eq!(*x.lock(), 6);

        // Close the mutex, make sure locks are disallowed.
        {
            let mut c = x.clone().close();
            *c = 7;
            assert!(x.lock_if_open().is_none());
        }

        // Locks are allowed again.
        assert_eq!(*x.lock_if_open().unwrap(), 7);
        assert_eq!(*x.lock(), 7);
    }

    #[test]
    fn lock_when_open_waits_for_reopen() {
        let x = Arc::new(CloseableMutex::new(0));
        assert_eq!(*x.lock_when_open().now_or_never().unwrap().unwrap(), 0);

        let closed = x.clone().close();
        let wakes = Arc::new(CountWakes(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut wait = pin!(x.lock_when_open());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        assert_eq!(wakes.0.load(std::sync::atomic::Ordering::SeqCst), 0);

        drop(closed);
        assert_eq!(
            wakes.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "reopening did not wake the waiter"
        );
        let Poll::Ready(Some(mut guard)) = wait.as_mut().poll(&mut cx) else {
            panic!("the mutex reopened, but the waiter did not get the lock");
        };
        *guard = 1;
        drop(guard);
        assert_eq!(*x.lock(), 1);
    }

    #[test]
    fn lock_when_open_gives_up_on_a_permanent_close() {
        let x = Arc::new(CloseableMutex::new(0));
        let permanent = x.clone().close_permanently();
        assert!(block_on(x.lock_when_open()).is_none());
        drop(permanent);
        assert!(block_on(x.lock_when_open()).is_none());
    }

    /// A waiter racing `close_permanently` on another thread never sees the
    /// mutex closed but not yet closed for good, which would leave it waiting
    /// for a reopen that never comes.
    #[test]
    fn lock_when_open_never_sees_a_half_done_permanent_close() {
        let (send, recv) = std::sync::mpsc::channel::<Arc<CloseableMutex<u32>>>();
        let (closed_send, closed_recv) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            for x in recv {
                let _permanent = x.close_permanently();
                closed_send.send(()).unwrap();
            }
        });
        for _ in 0..20_000 {
            let x = Arc::new(CloseableMutex::new(0));
            send.send(x.clone()).unwrap();
            loop {
                match x.lock_when_open().now_or_never() {
                    Some(Some(_)) => {}
                    Some(None) => break,
                    None => panic!("lock_when_open waited on a permanent close"),
                }
            }
            closed_recv.recv().unwrap();
        }
        drop(send);
        closer.join().unwrap();
    }

    #[test]
    #[should_panic]
    fn test_closed_mutex_panics() {
        let x = Arc::new(CloseableMutex::new(0));
        let _c = x.clone().close();
        let _ = x.lock();
    }

    #[test]
    fn permanently_closed_mutex_stays_closed() {
        let x = Arc::new(CloseableMutex::new(0));
        let mut closed = x.clone().close_permanently();
        *closed = 1;
        assert!(x.lock_if_open().is_none());
        drop(closed);
        assert!(x.lock_if_open().is_none());
    }

    #[test]
    fn take_transfers_value_despite_retained_references() {
        #[derive(Debug)]
        struct CountDrop(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for CountDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let value = Arc::new(CloseableMutex::new(CountDrop(count.clone())));
        let erased: Arc<CloseableMutex<dyn std::fmt::Debug + Send>> = value.clone();
        let extracted = value.clone().close_permanently().take();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(value.lock_if_open().is_none());
        assert!(erased.lock_if_open().is_none());
        drop(extracted);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(value.lock_if_open().is_none());
        drop(value);
        drop(erased);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn panicking_destructor_is_not_called_twice() {
        struct PanicDrop(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for PanicDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                panic!("destructor failed");
            }
        }
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let value = Arc::new(CloseableMutex::new(PanicDrop(count.clone())));
        let closed = value.clone().close_permanently();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(closed.take()))).is_err()
        );
        assert!(value.lock_if_open().is_none());
        drop(value);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
