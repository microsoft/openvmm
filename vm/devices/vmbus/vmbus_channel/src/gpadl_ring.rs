// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GPADL-backed ring buffers.

use crate::ChannelClosed;
use crate::RawAsyncChannel;
use crate::SignalVmbusChannel;
use crate::bus::OpenData;
use crate::bus::OpenRequest;
use crate::channel::DeviceResources;
use crate::gpadl::GpadlMapView;
use crate::gpadl::GpadlView;
use crate::gpadl::UnknownGpadlId;
use guestmem::GuestMemory;
use guestmem::GuestMemoryError;
use guestmem::UserLockedPages;
use pal_async::driver::Driver;
use ring::IncomingRing;
use ring::OutgoingRing;
use vmbus_ring as ring;
use vmcore::interrupt::Interrupt;
use vmcore::notify::PolledNotify;

/// A GPADL view that has exactly one page-aligned range.
#[derive(Clone, Debug)]
pub struct AlignedGpadlView {
    gpadl: GpadlView,
    offset: u32,
    len: u32,
}

impl AlignedGpadlView {
    /// Validates that `gpadl` is aligned and wraps it.
    pub fn new(gpadl: GpadlView) -> Result<Self, GpadlView> {
        if gpadl.range_count() != 1 {
            return Err(gpadl);
        }
        let range = gpadl.first().unwrap();
        if !range.len().is_multiple_of(ring::PAGE_SIZE) || range.offset() != 0 {
            return Err(gpadl);
        }
        let count = range.gpns().len() as u32;
        Ok(AlignedGpadlView {
            gpadl,
            offset: 0,
            len: count,
        })
    }

    /// Splits the range into two aligned ranges at the page number `offset`.
    pub fn split(
        self,
        offset: u32,
    ) -> Result<(AlignedGpadlView, AlignedGpadlView), AlignedGpadlView> {
        if offset == 0 || self.len <= offset {
            return Err(self);
        }
        let left = AlignedGpadlView {
            gpadl: self.gpadl.clone(),
            offset: 0,
            len: offset,
        };
        let right = AlignedGpadlView {
            gpadl: self.gpadl,
            offset,
            len: self.len - offset,
        };
        Ok((left, right))
    }

    /// Returns the GPN array for this range.
    pub fn gpns(&self) -> &[u64] {
        &self.gpadl.first().unwrap().gpns()
            [self.offset as usize..self.offset as usize + self.len as usize]
    }
}

/// An implementation of [`vmbus_ring::RingMem`] backed by an aligned GPADL
/// view.
#[derive(Debug)]
pub struct GpadlRingMem {
    pages: UserLockedPages,
    _gpadl: AlignedGpadlView,
}

impl GpadlRingMem {
    /// Creates a new ring memory backed by `gpadl` and `mem`.
    pub fn new(gpadl: AlignedGpadlView, mem: &GuestMemory) -> Result<Self, GuestMemoryError> {
        Ok(Self {
            pages: mem.lock_user_gpns(guestmem::AccessType::Write, gpadl.gpns())?,
            _gpadl: gpadl,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpadl::GpadlId;
    use crate::gpadl::GpadlMap;
    use ring::PAGE_SIZE;
    use ring::RingMem;
    use ring::gparange::MultiPagedRangeBuf;
    use test_with_tracing::test;

    #[test]
    fn gpadl_wraps_across_discontiguous_pages() {
        let gm = GuestMemory::allocate(4 * PAGE_SIZE);
        gm.fill_at(2 * PAGE_SIZE as u64, 0xa5, PAGE_SIZE).unwrap();
        let map = GpadlMap::new();
        let id = GpadlId(1);
        let buf = vec![3 * PAGE_SIZE as u64, 0, 1, 3];
        map.add(id, MultiPagedRangeBuf::from_range_buffer(1, buf).unwrap());
        let gpadl = AlignedGpadlView::new(map.view().map(id).unwrap()).unwrap();
        let mem = GpadlRingMem::new(gpadl, &gm).unwrap();
        let reader = IncomingRing::new(&mem).unwrap();
        let writer = OutgoingRing::new(&mem).unwrap();
        assert!(reader.supports_pending_send_size());
        assert_eq!(gm.read_plain::<u32>(8).unwrap(), 1);
        assert_eq!(gm.read_plain::<u32>(64).unwrap(), 1);
        writer.set_pending_send_size(17).unwrap();
        assert_eq!(gm.read_plain::<u32>(12).unwrap(), 24);
        let mut expected = vec![0; 2 * PAGE_SIZE];
        for addr in [PAGE_SIZE - 3, 2 * PAGE_SIZE - 5, 2 * PAGE_SIZE + 11] {
            let payload: [u8; 32] = std::array::from_fn(|i| (addr + i) as u8);
            mem.write_at(addr, &payload);
            for (i, &value) in payload.iter().enumerate() {
                expected[(addr + i) % (2 * PAGE_SIZE)] = value;
            }
            let mut actual = vec![0; 2 * PAGE_SIZE];
            gm.read_at(PAGE_SIZE as u64, &mut actual[..PAGE_SIZE])
                .unwrap();
            gm.read_at(3 * PAGE_SIZE as u64, &mut actual[PAGE_SIZE..])
                .unwrap();
            assert_eq!(actual, expected);
            let mut read = [0; 32];
            mem.read_at(addr, &mut read);
            assert_eq!(read, payload);
        }
        assert_eq!(
            gm.read_plain::<[u8; PAGE_SIZE]>(2 * PAGE_SIZE as u64)
                .unwrap(),
            [0xa5; PAGE_SIZE]
        );
    }
}

impl ring::RingMem for GpadlRingMem {
    #[inline]
    fn len(&self) -> usize {
        (self.pages.pages().len() - 1) * ring::PAGE_SIZE
    }

    #[inline]
    fn read_data(&self, addr: usize, data: &mut [u8]) {
        self.pages.read_at(ring::PAGE_SIZE + addr, data)
    }

    #[inline]
    fn write_data(&self, addr: usize, data: &[u8]) {
        self.pages.write_at(ring::PAGE_SIZE + addr, data)
    }

    #[inline]
    fn read_control(&self, offset: usize) -> u32 {
        self.pages.load_u32(offset)
    }

    #[inline]
    fn write_control(&self, offset: usize, value: u32) {
        self.pages.store_u32(offset, value)
    }
}

/// A ring buffer error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// invalid ring buffer gpadl
    #[error("invalid ring buffer gpadl")]
    InvalidRingGpadl,
    /// gpadl ID is invalid
    #[error(transparent)]
    UnknownGpadlId(#[from] UnknownGpadlId),
    /// memory error accessing the ring
    #[error(transparent)]
    Memory(#[from] GuestMemoryError),
    /// ring buffer error
    #[error(transparent)]
    Ring(#[from] ring::Error),
    /// driver error
    #[error("io driver error")]
    Driver(#[source] std::io::Error),
}

/// Creates a set of incoming and outgoing rings for a channel.
pub fn make_rings(
    mem: &GuestMemory,
    gpadl_map: &GpadlMapView,
    open_data: &OpenData,
) -> Result<(IncomingRing<GpadlRingMem>, OutgoingRing<GpadlRingMem>), Error> {
    let gpadl = AlignedGpadlView::new(gpadl_map.map(open_data.ring_gpadl_id)?)
        .map_err(|_| Error::InvalidRingGpadl)?;
    let (in_gpadl, out_gpadl) = gpadl
        .split(open_data.ring_offset)
        .map_err(|_| Error::InvalidRingGpadl)?;
    Ok((
        IncomingRing::new(GpadlRingMem::new(in_gpadl, mem)?)?,
        OutgoingRing::new(GpadlRingMem::new(out_gpadl, mem)?)?,
    ))
}

/// Creates a raw channel from input parameters passed to [`crate::channel::VmbusDevice::open`].
pub fn gpadl_channel(
    driver: &(impl Driver + ?Sized),
    resources: &DeviceResources,
    open_request: &OpenRequest,
    channel_idx: u16,
) -> Result<RawAsyncChannel<GpadlRingMem>, Error> {
    let (in_ring, out_ring) = make_rings(
        resources.offer_resources.ring_memory(open_request),
        &resources.gpadl_map,
        &open_request.open_data,
    )?;

    let event = Box::new(GpadlChannelSignal {
        event: resources.channels[channel_idx as usize]
            .event
            .clone()
            .pollable(driver)
            .map_err(Error::Driver)?,

        interrupt: open_request.interrupt.clone(),
    });

    Ok(RawAsyncChannel {
        in_ring,
        out_ring,
        signal: event,
    })
}

struct GpadlChannelSignal {
    event: PolledNotify,
    interrupt: Interrupt,
}

impl SignalVmbusChannel for GpadlChannelSignal {
    fn signal_remote(&self) {
        self.interrupt.deliver();
    }

    fn poll_for_signal(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), ChannelClosed>> {
        // Use the event directly for incoming signals, without ever returning
        // [`ChannelClosed`]. It is expected that the caller will handle the
        // channel closed case explicitly, in
        // [`crate::channel::VmbusDevice::close`], rather than relying on getting a
        // failure when reading or writing a packet in a ring buffer.
        self.event.poll_wait(cx).map(Ok)
    }
}
