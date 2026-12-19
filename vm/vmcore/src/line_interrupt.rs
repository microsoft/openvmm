// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Infrastructure to support line interrupts.

#![forbid(unsafe_code)]

use inspect::Inspect;
use parking_lot::Mutex;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::Debug;
use std::fmt::Display;
use std::ops::RangeInclusive;
use std::sync::Arc;
use thiserror::Error;

/// An error occurred while creating a new line interrupt.
#[derive(Debug, Error)]
pub enum NewLineError {
    /// The line interrupt has been shared too many times.
    #[error("irq {0} has been shared too many times")]
    TooMany(u32),
}

/// Unless you're implementing an interrupt controller (e.g: the PIC, IOAPIC),
/// you shouldn't be using this trait!
///
/// **NOTE: Individual devices should not use this trait directly!**
///
/// Devices are expected to use [`LineInterrupt`], which decouples the details
/// of IRQ numbers and assignment from concrete device implementations.
///
/// The alternative, where devices get handed an interface that allows them to
/// assert arbitrary IRQ lines, can lead to multiple devices inadvertently
/// trampling on one another's IRQ lines if you're not careful.
pub trait LineSetTarget: Send + Sync {
    /// Set an interrupt line state.
    fn set_irq(&self, vector: u32, high: bool);
}

#[derive(Debug)]
struct Line {
    debug_label: Cow<'static, str>,
    is_high: bool,
}

impl Line {
    fn new(debug_label: Cow<'static, str>) -> Self {
        Self {
            debug_label,
            is_high: false,
        }
    }
}

struct Target {
    debug_label: Arc<str>,
    inner: Arc<dyn LineSetTarget>,
    vector: u32,
}

impl Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("debug_label", &self.debug_label)
            .field("vector", &self.vector)
            .finish_non_exhaustive()
    }
}

type LineKey = u8;

#[derive(Debug)]
struct LineInterruptInner {
    targets: Vec<Target>,
    lines: BTreeMap<LineKey, Line>,
    fresh_line_key: LineKey,
    vector: u32,
}

impl Display for LineInterruptInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "targets[")?;
        for (i, target) in self.targets.iter().enumerate() {
            if i != 0 {
                write!(f, ",")?;
            }
            write!(f, "{}({})", target.debug_label, target.vector)?;
        }
        write!(f, "],lines[")?;
        for (i, (_, line)) in self.lines.iter().enumerate() {
            if i != 0 {
                write!(f, ",")?;
            }
            write!(f, "{}({})", line.debug_label, line.is_high)?;
        }
        write!(f, "]")?;
        Ok(())
    }
}

impl Inspect for LineInterruptInner {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond()
            .child("targets", |req| {
                let mut resp = req.respond();
                for target in self.targets.iter() {
                    resp.field(target.debug_label.as_ref(), target.vector);
                }
            })
            .child("lines", |req| {
                let mut resp = req.respond();
                for line in self.lines.values() {
                    resp.field(&line.debug_label, line.is_high);
                }
            });
    }
}

/// Maximum number of [`LineInterrupt`] handles that can share a single IRQ.
const MAX_SHARED: usize = 16; // arbitrary choice

impl LineInterruptInner {
    fn new(debug_label: Cow<'static, str>, vector: u32, targets: Vec<Target>) -> Self {
        Self {
            targets,
            lines: [(0, Line::new(debug_label))].into_iter().collect(),
            fresh_line_key: 1,
            vector,
        }
    }

    fn add_line(&mut self, debug_label: Cow<'static, str>) -> Option<LineKey> {
        if self.lines.len() >= MAX_SHARED {
            return None;
        }

        let line_key = self.fresh_line_key;
        // this loop would only go off in the unlikely case that a single
        // LineInterrupt is being constantly shared + dropped in a loop, and
        // is bounded to MAX_SHARED iterations.
        self.fresh_line_key = self.fresh_line_key.wrapping_add(1);
        while self.lines.contains_key(&self.fresh_line_key) {
            self.fresh_line_key = self.fresh_line_key.wrapping_add(1);
        }

        let existing = self.lines.insert(line_key, Line::new(debug_label));
        assert!(existing.is_none());

        Some(line_key)
    }
}

/// A line interrupt, representing a (virtually) physical wire between a device
/// and an interrupt controller.
//
// DEVNOTE: while it's tempting to provide an `impl Clone` for this type which
// returns a new LineInterrupt that gets OR'd with the existing LineInterrupt,
// doing so would violate the principle of least surprise, as the `Clone` trait
// in Rust isn't supposed to change the semantics of the underlying type. This
// could become a problem if, say, the LineInterrupt was stored in a `Vec` which
// was absentmindedly cloned.
pub struct LineInterrupt {
    inner: Arc<Mutex<LineInterruptInner>>,
    line_key: LineKey,
}

impl Debug for LineInterrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineInterrupt")
            .field("line_key", &self.line_key)
            .field("inner", &*self.inner.lock())
            .finish()
    }
}

impl Display for LineInterrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.inner.lock(), f)
    }
}

impl Inspect for LineInterrupt {
    fn inspect(&self, req: inspect::Request<'_>) {
        let inner = self.inner.lock();
        let line = inner
            .lines
            .get(&self.line_key)
            .expect("line_key is always valid");

        req.respond()
            .field("debug_label", line.debug_label.as_ref())
            .field("is_high", line.is_high)
            .child("targets", |req| {
                let mut resp = req.respond();
                for target in inner.targets.iter() {
                    resp.field(target.debug_label.as_ref(), target.vector);
                }
            });
    }
}

impl LineInterrupt {
    /// Creates a line that is not attached to any line set or target.
    ///
    /// This is useful for testing purposes.
    pub fn detached() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LineInterruptInner {
                targets: Vec::new(),
                lines: [(0, Line::new("detached".into()))].into_iter().collect(),
                fresh_line_key: 1,
                vector: 0,
            })),
            line_key: 0,
        }
    }

    /// Creates a new line interrupt associated with provided target.
    ///
    /// This is a shorthand helper method for:
    ///
    /// ```rust
    /// # use vmcore::line_interrupt::*;
    /// # let f = || -> Result<LineInterrupt, NewLineError> {
    /// # let (label, target, vector) = ("", todo!(), 0);
    /// let set = LineSet::new();
    /// set.add_target(0..=0, vector, "target", target);
    /// set.new_line(0, label)
    /// # };
    /// ```
    pub fn new_with_target(
        debug_label: impl Into<Cow<'static, str>>,
        target: Arc<dyn LineSetTarget>,
        vector: u32,
    ) -> LineInterrupt {
        let set = LineSet::new();
        let debug_label = debug_label.into();
        set.add_target(0..=0, vector, debug_label.as_ref(), target);
        set.new_line(0, debug_label).unwrap()
    }

    /// Creates a new line interrupt sharing the same vector.
    pub fn new_shared(
        &self,
        debug_label: impl Into<Cow<'static, str>>,
    ) -> Result<Self, NewLineError> {
        let mut inner = self.inner.lock();
        let line_key = inner
            .add_line(debug_label.into())
            .ok_or(NewLineError::TooMany(inner.vector))?;

        Ok(Self {
            inner: self.inner.clone(),
            line_key,
        })
    }

    /// Sets the line level high or low.
    pub fn set_level(&self, high: bool) {
        let mut inner = self.inner.lock();
        inner
            .lines
            .get_mut(&self.line_key)
            .expect("line_key is always valid")
            .is_high = high;

        let is_high = inner.lines.iter().any(|(_, line)| line.is_high);

        if is_high && inner.targets.is_empty() {
            tracelimit::warn_ratelimited!(%inner, "LineInterrupt not hooked up to any targets!");
        }

        for target in inner.targets.iter() {
            target.inner.set_irq(target.vector, is_high);
        }
    }
}

impl Drop for LineInterrupt {
    fn drop(&mut self) {
        // make sure to deassert the line if this was the last shared line that
        // was being asserted.
        self.set_level(false);

        let mut inner = self.inner.lock();
        inner
            .lines
            .remove(&self.line_key)
            .expect("line_key is always valid");
    }
}

/// A set of line interrupts and their target mappings.
#[derive(Inspect)]
pub struct LineSet {
    #[inspect(flatten)]
    state: Mutex<LineSetState>,
}

#[derive(Inspect, Default)]
struct LineSetState {
    #[inspect(with = "inspect_mappings")]
    targets: Vec<TargetMapping>,
    #[inspect(iter_by_key)]
    lines: BTreeMap<u32, Arc<Mutex<LineInterruptInner>>>,
}

#[derive(Clone)]
struct TargetMapping {
    source_range: RangeInclusive<u32>,
    target_start: u32,
    debug_label: Arc<str>,
    target: Arc<dyn LineSetTarget>,
}

fn inspect_mappings(mappings: &[TargetMapping]) -> impl '_ + Inspect {
    inspect::iter_by_key(mappings.iter().map(|mapping| {
        (
            format!(
                "{}:{}-{}",
                mapping.debug_label,
                mapping.target_start,
                mapping.target_start + (mapping.source_range.end() - mapping.source_range.start())
            ),
            format!(
                "{}-{}",
                mapping.source_range.start(),
                mapping.source_range.end(),
            ),
        )
    }))
}

impl LineSet {
    /// Creates a new line set.
    pub fn new() -> Self {
        Self {
            state: Default::default(),
        }
    }

    /// Adds a target mapping to the set.
    ///
    /// The mapping is over a portion of the line set as specified by
    /// `source_range`, and it is mapped into the target's vector space starting
    /// at `target_start`.
    pub fn add_target(
        &self,
        source_range: RangeInclusive<u32>,
        target_start: u32,
        debug_label: impl Into<Arc<str>>,
        target: Arc<dyn LineSetTarget>,
    ) {
        let debug_label = debug_label.into();
        let mut state = self.state.lock();
        // Add this target to any existing lines that overlap with
        // `source_range`.
        for (&vector, line) in &mut state.lines {
            if source_range.contains(&vector) {
                let target_vector = vector - source_range.start() + target_start;
                let is_high = {
                    let mut line = line.lock();
                    line.targets.push(Target {
                        debug_label: debug_label.clone(),
                        inner: target.clone(),
                        vector: target_vector,
                    });
                    line.lines.iter().any(|(_, line)| line.is_high)
                };
                if is_high {
                    target.set_irq(target_vector, true);
                }
            }
        }
        state.targets.push(TargetMapping {
            source_range,
            target_start,
            target,
            debug_label,
        });
    }

    /// Adds a new line interrupt to the set.
    pub fn new_line(
        &self,
        vector: u32,
        debug_label: impl Into<Cow<'static, str>>,
    ) -> Result<LineInterrupt, NewLineError> {
        self.new_line_(vector, debug_label.into())
    }

    fn new_line_(
        &self,
        vector: u32,
        debug_label: Cow<'static, str>,
    ) -> Result<LineInterrupt, NewLineError> {
        let mut state = self.state.lock();
        let state = &mut *state;
        let line = match state.lines.entry(vector) {
            Entry::Occupied(entry) => {
                let inner = entry.get();
                let line_key = inner
                    .lock()
                    .add_line(debug_label)
                    .ok_or(NewLineError::TooMany(vector))?;

                LineInterrupt {
                    inner: inner.clone(),
                    line_key,
                }
            }
            Entry::Vacant(entry) => {
                let inner = Arc::new(Mutex::new(LineInterruptInner::new(
                    debug_label,
                    vector,
                    state
                        .targets
                        .iter()
                        .filter(|&mapping| mapping.source_range.contains(&vector))
                        .map(|mapping| Target {
                            debug_label: mapping.debug_label.clone(),
                            inner: mapping.target.clone(),
                            vector: vector - mapping.source_range.start() + mapping.target_start,
                        })
                        .collect(),
                )));
                entry.insert(inner.clone());
                LineInterrupt { inner, line_key: 0 }
            }
        };
        Ok(line)
    }
}

#[expect(missing_docs)] // self explanatory struct/functions
pub mod test_helpers {
    use crate::line_interrupt::LineSetTarget;
    use parking_lot::Mutex;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Waker;

    pub struct TestLineInterruptTarget {
        state: Mutex<BTreeMap<u32, LineState>>,
    }

    #[derive(Default)]
    struct LineState {
        is_high: bool,
        waker: Option<Waker>,
    }

    impl TestLineInterruptTarget {
        pub fn new_arc() -> Arc<TestLineInterruptTarget> {
            Arc::new(TestLineInterruptTarget {
                state: Default::default(),
            })
        }

        pub fn is_high(&self, vector: u32) -> bool {
            self.state.lock().get(&vector).is_some_and(|s| s.is_high)
        }

        pub fn poll_high(&self, cx: &mut Context<'_>, vector: u32) -> Poll<()> {
            let mut state = self.state.lock();
            let state = state.entry(vector).or_default();
            if state.is_high {
                Poll::Ready(())
            } else {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    impl LineSetTarget for TestLineInterruptTarget {
        fn set_irq(&self, vector: u32, high: bool) {
            let mut state = self.state.lock();
            let state = &mut state.entry(vector).or_default();
            state.is_high = high;
            if high {
                if let Some(waker) = state.waker.take() {
                    waker.wake();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::line_interrupt::test_helpers::TestLineInterruptTarget;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;
    use test_with_tracing::test;

    const MULTI_SOURCE_IRQ: u32 = 2;
    const INTCON1_START: u32 = 1;
    const INTCON1_END: u32 = 5;
    const INTCON1_TARGET_BASE: u32 = 7;
    const INTCON2_TARGET_VECTOR: u32 = 3;
    const SHARE_DROP_ITERATIONS: usize = (LineKey::MAX as usize + 1) * 4;
    const LEFT_START_IRQ: u32 = 10;
    const SHARED_BOUNDARY_IRQ: u32 = 12;
    const RIGHT_END_IRQ: u32 = 14;
    const LEFT_TARGET_BASE: u32 = 40;
    const RIGHT_TARGET_BASE: u32 = 80;
    const SHARED_SOURCE_IRQ: u32 = 37;
    const SHARED_TARGET_VECTOR: u32 = 77;
    const WAITER_VECTOR: u32 = 42;
    const HOT_UNPLUG_VECTOR: u32 = 42;
    const WRAP_GENERATIONS: usize = (LineKey::MAX as usize + 1) * 2;

    // Test: Assert and deassert two independently routed interrupt lines.
    // Expected: Each transition changes only its own target vector.
    #[test]
    fn basic() {
        let intcon = TestLineInterruptTarget::new_arc();

        let line0 = LineInterrupt::new_with_target("line0", intcon.clone(), 0);
        let line1 = LineInterrupt::new_with_target("line1", intcon.clone(), 1);

        line0.set_level(true);
        assert!(intcon.is_high(0));
        assert!(!intcon.is_high(1));
        line0.set_level(false);
        assert!(!intcon.is_high(0));
        assert!(!intcon.is_high(1));

        line1.set_level(true);
        assert!(!intcon.is_high(0));
        assert!(intcon.is_high(1));
        line1.set_level(false);
        assert!(!intcon.is_high(0));
        assert!(!intcon.is_high(1));
    }

    // Test: Attach a second target while a mapped source line is asserted.
    // Expected: Both targets inherit the level at their offsets and deassert
    //       together without changing neighboring vectors.
    #[test]
    fn multi_target() {
        let intcon1 = TestLineInterruptTarget::new_arc();
        let intcon2 = TestLineInterruptTarget::new_arc();
        let line_set = LineSet::new();
        let line = line_set.new_line(MULTI_SOURCE_IRQ, "line").unwrap();

        line_set.add_target(
            INTCON1_START..=INTCON1_END,
            INTCON1_TARGET_BASE,
            "intcon1",
            intcon1.clone(),
        );
        line.set_level(true);
        line_set.add_target(
            MULTI_SOURCE_IRQ..=MULTI_SOURCE_IRQ,
            INTCON2_TARGET_VECTOR,
            "intcon2",
            intcon2.clone(),
        );

        let mapped1 = MULTI_SOURCE_IRQ - INTCON1_START + INTCON1_TARGET_BASE;
        assert!(intcon1.is_high(mapped1));
        assert!(intcon2.is_high(INTCON2_TARGET_VECTOR));
        assert!(!intcon1.is_high(mapped1 - 1));
        assert!(!intcon1.is_high(mapped1 + 1));
        assert!(!intcon2.is_high(INTCON2_TARGET_VECTOR - 1));
        assert!(!intcon2.is_high(INTCON2_TARGET_VECTOR + 1));
        line.set_level(false);
        assert!(!intcon1.is_high(mapped1));
        assert!(!intcon2.is_high(INTCON2_TARGET_VECTOR));
    }

    // Test: Assert and independently deassert two sharers of one source IRQ.
    // Expected: The target stays high until the last assertion is removed.
    #[test]
    fn shared_line() {
        let intcon = TestLineInterruptTarget::new_arc();

        let line_set = LineSet::new();
        line_set.add_target(0..=0, 0, "intcon", intcon.clone());

        let line00 = line_set.new_line(0, "line00").unwrap();
        let line01 = line_set.new_line(0, "line01").unwrap();

        line00.set_level(true);
        assert!(intcon.is_high(0));
        line01.set_level(true);
        assert!(intcon.is_high(0));
        line00.set_level(false);
        assert!(intcon.is_high(0)); // still high, since line01 is still asserting
        line01.set_level(false);
        assert!(!intcon.is_high(0)); // finally low
    }

    // Test: Drop an asserted sharer after the surviving sharer deasserts.
    // Expected: Dropping the last assertion lowers the target.
    #[test]
    fn drop_impl() {
        let intcon = TestLineInterruptTarget::new_arc();

        let line_set = LineSet::new();
        line_set.add_target(0..=0, 0, "intcon", intcon.clone());

        let line00 = line_set.new_line(0, "line00").unwrap();
        let line01 = line_set.new_line(0, "line01").unwrap();

        line00.set_level(true);
        assert!(intcon.is_high(0));
        line01.set_level(true);
        assert!(intcon.is_high(0));
        line00.set_level(false);
        assert!(intcon.is_high(0)); // still high, since line01 is still asserting
        drop(line01);
        assert!(!intcon.is_high(0)); // low, because line01 disappeared
    }

    // Test: Repeatedly allocate, assert and drop a sharer beside a live root.
    // Expected: Reused slots remain independent across wrapping generations,
    //       and dropping each asserted sharer lowers the target.
    #[test]
    fn share_drop_loop() {
        let intcon = TestLineInterruptTarget::new_arc();

        let line_set = LineSet::new();
        line_set.add_target(0..=0, 0, "intcon", intcon.clone());

        let _line00 = line_set.new_line(0, "line00").unwrap();

        for _ in 0..SHARE_DROP_ITERATIONS {
            let line01 = line_set.new_line(0, "line01").unwrap();
            line01.set_level(true);
            assert!(intcon.is_high(0));
            drop(line01);
            assert!(!intcon.is_high(0));
        }
    }

    fn attach_overlapping_targets(
        set: &LineSet,
    ) -> (Arc<TestLineInterruptTarget>, Arc<TestLineInterruptTarget>) {
        let left = TestLineInterruptTarget::new_arc();
        let right = TestLineInterruptTarget::new_arc();
        set.add_target(
            LEFT_START_IRQ..=SHARED_BOUNDARY_IRQ,
            LEFT_TARGET_BASE,
            "left",
            left.clone(),
        );
        set.add_target(
            SHARED_BOUNDARY_IRQ..=RIGHT_END_IRQ,
            RIGHT_TARGET_BASE,
            "right",
            right.clone(),
        );
        (left, right)
    }

    // Test: Attach overlapping targets after lines at both inclusive endpoints and just outside them already exist.
    // Expected: Only matching target vectors inherit asserted levels, including the shared endpoint.
    #[test]
    fn late_target_attachment_respects_inclusive_range_boundaries_and_offsets() {
        let set = LineSet::new();
        let below = set.new_line(LEFT_START_IRQ - 1, "below").unwrap();
        let first = set.new_line(LEFT_START_IRQ, "first").unwrap();
        let last = set.new_line(SHARED_BOUNDARY_IRQ, "last").unwrap();
        let above = set.new_line(SHARED_BOUNDARY_IRQ + 1, "above").unwrap();
        below.set_level(true);
        first.set_level(true);
        let (left, right) = attach_overlapping_targets(&set);
        let left_last = LEFT_TARGET_BASE + (SHARED_BOUNDARY_IRQ - LEFT_START_IRQ);
        assert!(left.is_high(LEFT_TARGET_BASE));
        assert!(!left.is_high(LEFT_TARGET_BASE - 1));
        assert!(!left.is_high(left_last));
        assert!(!right.is_high(RIGHT_TARGET_BASE));
        last.set_level(true);
        above.set_level(true);
        assert!(left.is_high(left_last));
        assert!(right.is_high(RIGHT_TARGET_BASE));
        assert!(right.is_high(RIGHT_TARGET_BASE + 1));
        assert!(!left.is_high(left_last + 1));
    }

    // Test: Deassert and drop sources after attaching targets with overlapping ranges.
    // Expected: Each target loses only the corresponding vector while its neighboring assertion remains.
    #[test]
    fn overlapping_target_deassertion_preserves_independent_offsets() {
        let set = LineSet::new();
        let first = set.new_line(LEFT_START_IRQ, "first").unwrap();
        let last = set.new_line(SHARED_BOUNDARY_IRQ, "last").unwrap();
        let above = set.new_line(SHARED_BOUNDARY_IRQ + 1, "above").unwrap();
        let (left, right) = attach_overlapping_targets(&set);
        let left_last = LEFT_TARGET_BASE + (SHARED_BOUNDARY_IRQ - LEFT_START_IRQ);
        first.set_level(true);
        last.set_level(true);
        above.set_level(true);
        first.set_level(false);
        assert!(!left.is_high(LEFT_TARGET_BASE));
        assert!(left.is_high(left_last));
        drop(last);
        assert!(!left.is_high(left_last));
        assert!(!right.is_high(RIGHT_TARGET_BASE));
        assert!(right.is_high(RIGHT_TARGET_BASE + 1));
    }

    // Test: Fill an IRQ's MAX_SHARED handle capacity through the direct sharing API.
    // Expected: Both allocation APIs report the source IRQ when the limit is reached.
    #[test]
    fn shared_handle_limit_reports_source_irq() {
        let set = LineSet::new();
        let root = set.new_line(SHARED_SOURCE_IRQ, "root").unwrap();
        let _shared: Vec<_> = (0..MAX_SHARED - 1)
            .map(|index| root.new_shared(format!("shared-{index}")).unwrap())
            .collect();
        assert!(matches!(
            root.new_shared("overflow"),
            Err(NewLineError::TooMany(SHARED_SOURCE_IRQ))
        ));
        assert!(matches!(
            set.new_line(SHARED_SOURCE_IRQ, "overflow"),
            Err(NewLineError::TooMany(SHARED_SOURCE_IRQ))
        ));
    }

    // Test: Free one handle from a full shared IRQ and allocate its replacement.
    // Expected: The freed slot is reusable and each remaining assertion contributes independently.
    #[test]
    fn freed_shared_handle_slots_retain_or_combined_levels() {
        let set = LineSet::new();
        let target = TestLineInterruptTarget::new_arc();
        set.add_target(
            SHARED_SOURCE_IRQ..=SHARED_SOURCE_IRQ,
            SHARED_TARGET_VECTOR,
            "target",
            target.clone(),
        );
        let root = set.new_line(SHARED_SOURCE_IRQ, "root").unwrap();
        let mut shared: Vec<_> = (0..MAX_SHARED - 1)
            .map(|index| root.new_shared(format!("shared-{index}")).unwrap())
            .collect();
        root.set_level(true);
        shared[0].set_level(true);
        drop(shared.pop());
        let reused = root.new_shared("reused").unwrap();
        assert!(target.is_high(SHARED_TARGET_VECTOR));
        drop(root);
        assert!(target.is_high(SHARED_TARGET_VECTOR));
        shared[0].set_level(false);
        assert!(!target.is_high(SHARED_TARGET_VECTOR));
        reused.set_level(true);
        assert!(target.is_high(SHARED_TARGET_VECTOR));
        drop(reused);
        assert!(!target.is_high(SHARED_TARGET_VECTOR));
    }

    #[derive(Default)]
    struct CountWake(AtomicUsize);

    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll_high_with_waker(
        target: &TestLineInterruptTarget,
        vector: u32,
        waker: &Waker,
    ) -> Poll<()> {
        target.poll_high(&mut Context::from_waker(waker), vector)
    }

    // Test: Register two successive waiters on a low line and then assert it.
    // Expected: Only the latest waiter wakes, polling a high line is ready immediately, and repeated assertions do not re-wake a consumed waiter.
    #[test]
    fn line_waiter_replacement_and_high_polling_have_exact_wake_semantics() {
        let target = TestLineInterruptTarget::new_arc();
        let line = LineInterrupt::new_with_target("line", target.clone(), WAITER_VECTOR);
        let first = Arc::new(CountWake::default());
        let second = Arc::new(CountWake::default());
        let first_waker = Waker::from(first.clone());
        let second_waker = Waker::from(second.clone());
        assert_eq!(
            poll_high_with_waker(&target, WAITER_VECTOR, &first_waker),
            Poll::Pending
        );
        assert_eq!(
            poll_high_with_waker(&target, WAITER_VECTOR, &second_waker),
            Poll::Pending
        );
        line.set_level(true);
        assert_eq!(first.0.load(Ordering::SeqCst), 0);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            poll_high_with_waker(&target, WAITER_VECTOR, &first_waker),
            Poll::Ready(())
        );
        line.set_level(true);
        assert_eq!(first.0.load(Ordering::SeqCst), 0);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
    }

    fn replace_asserted_sharer(
        root: &LineInterrupt,
        shared: &mut Vec<LineInterrupt>,
        target: &TestLineInterruptTarget,
        vector: u32,
        generation: usize,
    ) {
        let departing = shared.remove(generation % shared.len());
        departing.set_level(true);
        root.set_level(true);
        drop(departing);
        assert!(target.is_high(vector));
        let replacement = root
            .new_shared(format!("replacement-{generation}"))
            .unwrap();
        root.set_level(false);
        assert!(!target.is_high(vector));
        replacement.set_level(true);
        assert!(target.is_high(vector));
        root.set_level(true);
        replacement.set_level(false);
        assert!(target.is_high(vector));
        root.set_level(false);
        assert!(!target.is_high(vector));
        shared.push(replacement);
    }

    // Test: Repeatedly replace an asserted sharer on a fully shared IRQ while a peer keeps it high.
    // Expected: Removal never loses the peer's assertion; replacements start low and retain independent ownership.
    #[test]
    fn asserted_shared_irq_hot_unplug_preserves_peer_across_repeated_replacement() {
        let target = TestLineInterruptTarget::new_arc();
        let root = LineInterrupt::new_with_target("root", target.clone(), HOT_UNPLUG_VECTOR);
        let mut shared: Vec<_> = (0..MAX_SHARED - 1)
            .map(|index| root.new_shared(format!("device-{index}")).unwrap())
            .collect();
        for generation in 0..WRAP_GENERATIONS {
            replace_asserted_sharer(&root, &mut shared, &target, HOT_UNPLUG_VECTOR, generation);
        }
        for source in &shared {
            source.set_level(true);
        }
        for source in shared {
            assert!(target.is_high(HOT_UNPLUG_VECTOR));
            drop(source);
        }
        assert!(!target.is_high(HOT_UNPLUG_VECTOR));
    }
}
