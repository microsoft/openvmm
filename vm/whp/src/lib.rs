// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![cfg(windows)]
// UNSAFETY: Calling WHP APIs.
#![expect(unsafe_code)]

pub mod abi;
mod api;
mod arm64;
mod partition_prop;
mod x64;

#[cfg(target_arch = "aarch64")]
pub use arm64::*;
#[cfg(target_arch = "x86_64")]
pub use x64::*;

use guid::Guid;
use headervec::HeaderVec;
use std::ffi::c_void;
use std::fmt;
use std::fmt::Debug;
use std::marker::PhantomData;
use std::num::NonZeroI32;
use std::num::NonZeroU16;
use std::os::windows::prelude::*;
use std::ptr::null;
use std::ptr::null_mut;
use widestring::U16CString;
use windows_sys::Win32::Foundation::ERROR_BAD_PATHNAME;
use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::System::Power::DEVICE_POWER_STATE;
use zerocopy::FromBytes;
use zerocopy::FromZeros;

/// Functions to get the WHP platform's capabilities.
pub mod capabilities {
    use super::*;
    fn get<T: FromBytes>(code: abi::WHV_CAPABILITY_CODE) -> Result<T> {
        let mut val = T::new_zeroed();
        let argn = size_of_val(&val) as u32;
        let argp = std::ptr::from_mut(&mut val).cast::<u8>();
        let mut outn = 0;
        // SAFETY: `argp` points to `argn` writable bytes owned by `val` for
        // the duration of the call, and `T: FromBytes`, so any bytes written
        // by WHP leave `val` valid.
        check_hresult(unsafe { api::WHvGetCapability(code, argp, argn, Some(&mut outn)) })?;
        if outn < argn {
            panic!("output result too small");
        }
        Ok(val)
    }

    /// Are the WHP APIs available?
    pub fn hypervisor_present() -> Result<bool> {
        Ok(get::<u32>(abi::WHvCapabilityCodeHypervisorPresent)? != 0)
    }
    /// The WHP features that are available.
    pub fn features() -> Result<abi::WHV_CAPABILITY_FEATURES> {
        get(abi::WHvCapabilityCodeFeatures)
    }
    /// The extended VM exits that are available.
    pub fn extended_vm_exits() -> Result<abi::WHV_EXTENDED_VM_EXITS> {
        get(abi::WHvCapabilityCodeExtendedVmExits)
    }
    /// Exceptions that can be exited on.
    #[cfg(target_arch = "x86_64")]
    pub fn exception_exit_bitmap() -> Result<u64> {
        get(abi::WHvCapabilityCodeExceptionExitBitmap)
    }
    /// MSRs that can be exited on.
    #[cfg(target_arch = "x86_64")]
    pub fn x64_msr_exit_bitmap() -> Result<abi::WHV_X64_MSR_EXIT_BITMAP> {
        get(abi::WHvCapabilityCodeX64MsrExitBitmap)
    }
    /// Supported GPA range prefetch flags.
    pub fn gpa_range_populate_flags() -> Result<abi::WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS> {
        get(abi::WHvCapabilityCodeGpaRangePopulateFlags)
    }
    /// The host's processor vendor.
    pub fn processor_vendor() -> Result<abi::WHV_PROCESSOR_VENDOR> {
        get(abi::WHvCapabilityCodeProcessorVendor)
    }
    /// The cache line flush size.
    pub fn processor_cl_flush_size() -> Result<u8> {
        get(abi::WHvCapabilityCodeProcessorClFlushSize)
    }
    /// The xsave features that are available.
    #[cfg(target_arch = "x86_64")]
    pub fn processor_xsave_features() -> Result<abi::WHV_PROCESSOR_XSAVE_FEATURES> {
        get(abi::WHvCapabilityCodeProcessorXsaveFeatures)
    }
    /// The processor TSC clock frequency.
    pub fn processor_clock_frequency() -> Result<u64> {
        get(abi::WHvCapabilityCodeProcessorClockFrequency)
    }
    /// The APIC interrupt clock frequency.
    #[cfg(target_arch = "x86_64")]
    pub fn interrupt_clock_frequency() -> Result<u64> {
        get(abi::WHvCapabilityCodeInterruptClockFrequency)
    }
    /// The available processor features.
    pub fn processor_features() -> Result<ProcessorFeatures> {
        match get::<abi::WHV_PROCESSOR_FEATURES_BANKS>(abi::WHvCapabilityCodeProcessorFeaturesBanks)
        {
            Ok(banks) => Ok(ProcessorFeatures {
                bank0: abi::WHV_PROCESSOR_FEATURES(banks.Banks[0]),
                bank1: abi::WHV_PROCESSOR_FEATURES1(banks.Banks[1]),
            }),
            Err(WHvError::WHV_E_UNKNOWN_CAPABILITY) => {
                // Fall back to the old feature query.
                Ok(ProcessorFeatures {
                    bank0: get(abi::WHvCapabilityCodeProcessorFeatures)?,
                    bank1: abi::WHV_PROCESSOR_FEATURES1(0),
                })
            }
            Err(err) => Err(err),
        }
    }
    /// Processor frequency capping capabilities.
    pub fn processor_frequency_cap() -> Result<abi::WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP> {
        get(abi::WHvCapabilityCodeProcessorFrequencyCap)
    }
    /// The available synthetic processor features.
    pub fn synthetic_processor_features() -> Result<SyntheticProcessorFeatures> {
        let b0 = match get::<abi::WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS>(
            abi::WHvCapabilityCodeSyntheticProcessorFeaturesBanks,
        ) {
            Ok(banks) => {
                assert_eq!(banks.BanksCount, 1);
                banks.Banks[0]
            }
            Err(WHvError::WHV_E_UNKNOWN_CAPABILITY) => 0,
            Err(err) => return Err(err),
        };
        Ok(SyntheticProcessorFeatures {
            bank0: abi::WHV_SYNTHETIC_PROCESSOR_FEATURES(b0),
        })
    }
    #[cfg(target_arch = "x86_64")]
    pub fn perfmon_features() -> Result<abi::WHV_PROCESSOR_PERFMON_FEATURES> {
        get(abi::WHvCapabilityCodePerfmonFeatures)
    }
    pub fn scheduler_features() -> Result<abi::WHV_SCHEDULER_FEATURES> {
        get(abi::WHvCapabilityCodeSchedulerFeatures)
    }
    pub fn reset_partition() -> bool {
        api::is_supported::WHvResetPartition()
    }
}

#[non_exhaustive]
#[derive(Debug, Copy, Clone, Eq, PartialEq, FromBytes)]
pub struct ProcessorFeatures {
    pub bank0: abi::WHV_PROCESSOR_FEATURES,
    pub bank1: abi::WHV_PROCESSOR_FEATURES1,
}

#[non_exhaustive]
#[derive(Debug, Copy, Clone, Eq, PartialEq, FromBytes)]
pub struct SyntheticProcessorFeatures {
    pub bank0: abi::WHV_SYNTHETIC_PROCESSOR_FEATURES,
}

#[derive(Clone, Eq, PartialEq)]
pub struct WHvError(NonZeroI32);

impl WHvError {
    pub const WHV_E_UNKNOWN_CAPABILITY: Self =
        Self(NonZeroI32::new(api::WHV_E_UNKNOWN_CAPABILITY).unwrap());

    pub const WHV_E_UNKNOWN_PROPERTY: Self =
        Self(NonZeroI32::new(api::WHV_E_UNKNOWN_PROPERTY).unwrap());

    pub const WHV_E_INSUFFICIENT_BUFFER: Self =
        Self(NonZeroI32::new(api::WHV_E_INSUFFICIENT_BUFFER).unwrap());

    const ERROR_BAD_PATHNAME: Self = Self(NonZeroI32::new(ERROR_BAD_PATHNAME as i32).unwrap());

    pub fn code(&self) -> i32 {
        self.0.get()
    }

    /// Returns the underlying hypervisor error code, if there is one.
    pub fn hv_result(&self) -> Option<NonZeroU16> {
        if self.0.get() & 0x3fff0000 == 0x00350000 {
            // This is a hypervisor facility code.
            Some(NonZeroU16::new(self.0.get() as u16).unwrap())
        } else {
            None
        }
    }
}

impl fmt::Display for WHvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&std::io::Error::from_raw_os_error(self.0.get()), f)
    }
}

impl Debug for WHvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for WHvError {}

impl From<WHvError> for std::io::Error {
    fn from(err: WHvError) -> Self {
        std::io::Error::from_raw_os_error(err.0.get())
    }
}

pub struct PartitionConfig {
    partition: Partition,
}

#[derive(Debug, Copy, Clone)]
pub enum PartitionProperty<'a> {
    ExtendedVmExits(abi::WHV_EXTENDED_VM_EXITS),
    #[cfg(target_arch = "x86_64")]
    ExceptionExitBitmap(u64),
    SeparateSecurityDomain(bool),
    NestedVirtualization(bool),
    #[cfg(target_arch = "x86_64")]
    X64MsrExitBitmap(abi::WHV_X64_MSR_EXIT_BITMAP),
    PrimaryNumaNode(u16),
    CpuReserve(u32),
    CpuCap(u32),
    CpuWeight(u32),
    CpuGroupId(u64),
    ProcessorFrequencyCap(u32),
    AllowDeviceAssignment(bool),
    DisableSmt(bool),
    ProcessorFeatures(ProcessorFeatures),
    ProcessorClFlushSize(u8),
    #[cfg(target_arch = "x86_64")]
    CpuidExitList(&'a [u32]),
    #[cfg(target_arch = "x86_64")]
    CpuidResultList(&'a [abi::WHV_X64_CPUID_RESULT]),
    #[cfg(target_arch = "x86_64")]
    LocalApicEmulationMode(abi::WHV_X64_LOCAL_APIC_EMULATION_MODE),
    #[cfg(target_arch = "x86_64")]
    ProcessorXsaveFeatures(abi::WHV_PROCESSOR_XSAVE_FEATURES),
    ProcessorClockFrequency(u64),
    #[cfg(target_arch = "x86_64")]
    InterruptClockFrequency(u64),
    #[cfg(target_arch = "x86_64")]
    ApicRemoteReadSupport(bool),
    ReferenceTime(u64),
    SyntheticProcessorFeatures(SyntheticProcessorFeatures),
    #[cfg(target_arch = "x86_64")]
    CpuidResultList2(&'a [abi::WHV_X64_CPUID_RESULT2]),
    #[cfg(target_arch = "x86_64")]
    PerfmonFeatures(abi::WHV_PROCESSOR_PERFMON_FEATURES),
    #[cfg(target_arch = "x86_64")]
    MsrActionList(&'a [abi::WHV_MSR_ACTION_ENTRY]),
    #[cfg(target_arch = "x86_64")]
    UnimplementedMsrAction(abi::WHV_MSR_ACTION),
    ProcessorCount(u32),
    PhysicalAddressWidth(u32),
    #[cfg(target_arch = "aarch64")]
    GicParameters(abi::WHV_ARM64_IC_PARAMETERS),
    // Needed to reference 'a on aarch64.
    #[doc(hidden)]
    #[cfg(target_arch = "aarch64")]
    _Dummy(std::convert::Infallible, PhantomData<&'a ()>),
}

impl PartitionConfig {
    pub fn new() -> Result<PartitionConfig> {
        let mut handle = abi::WHV_PARTITION_HANDLE(0);
        // SAFETY: `handle` is a valid out pointer for the duration of the call.
        unsafe {
            check_hresult(api::WHvCreatePartition(&mut handle))?;
        }
        Ok(PartitionConfig {
            partition: Partition { handle },
        })
    }

    pub fn set_property(
        &mut self,
        property: PartitionProperty<'_>,
    ) -> Result<&mut PartitionConfig> {
        self.partition.set_property(property)?;
        Ok(self)
    }

    pub fn create(self) -> Result<Partition> {
        // SAFETY: `self.partition` owns a valid partition handle.
        unsafe {
            check_hresult(api::WHvSetupPartition(self.partition.handle))?;
        }
        Ok(self.partition)
    }
}

#[derive(Debug)]
pub struct Partition {
    handle: abi::WHV_PARTITION_HANDLE,
}

impl Drop for Partition {
    fn drop(&mut self) {
        // SAFETY: `self` owns the partition handle, and it is not used again
        // after this point.
        unsafe {
            check_hresult(api::WHvDeletePartition(self.handle)).unwrap();
        }
    }
}

type Result<T> = std::result::Result<T, WHvError>;

fn check_hresult(hr: i32) -> Result<()> {
    if hr >= 0 {
        Ok(())
    } else {
        Err(WHvError(NonZeroI32::new(hr).unwrap()))
    }
}

pub struct VpBuilder<'a> {
    partition: &'a Partition,
    index: u32,
    numa_node: Option<u16>,
}

impl VpBuilder<'_> {
    pub fn create(self) -> Result<()> {
        if let Some(node) = self.numa_node {
            let prop = abi::WHV_VIRTUAL_PROCESSOR_PROPERTY {
                PropertyCode: abi::WHvVirtualProcessorPropertyCodeNumaNode,
                Reserved: 0,
                u: abi::WHV_VIRTUAL_PROCESSOR_PROPERTY_u { NumaNode: node },
            };
            // SAFETY: the partition handle is valid for the lifetime of
            // `self.partition`, and `prop` points to one initialized property
            // that outlives the call.
            unsafe {
                check_hresult(api::WHvCreateVirtualProcessor2(
                    self.partition.handle,
                    self.index,
                    &prop,
                    1,
                ))
            }
        } else {
            // SAFETY: the partition handle is valid for the lifetime of
            // `self.partition`.
            unsafe {
                check_hresult(api::WHvCreateVirtualProcessor(
                    self.partition.handle,
                    self.index,
                    0,
                ))
            }
        }
    }
}

impl Partition {
    pub fn reset(&self) -> Result<()> {
        // SAFETY: Calling API as intended with a valid partition handle.
        unsafe { check_hresult(api::WHvResetPartition(self.handle)) }
    }

    pub fn set_property(&self, property: PartitionProperty<'_>) -> Result<()> {
        struct Input<'a>(
            abi::WHV_PARTITION_PROPERTY_CODE,
            *const u8,
            u32,
            PhantomData<&'a ()>,
        );
        fn set<T: partition_prop::AssociatedType>(code: T, val: &T::Type) -> Input<'_> {
            Input(
                code.code(),
                (&raw const *val).cast(),
                size_of_val(val).try_into().unwrap(),
                PhantomData,
            )
        }

        let banks;
        let synth_banks;
        let abi_bool;
        let data = match &property {
            PartitionProperty::ExtendedVmExits(val) => set(partition_prop::ExtendedVmExits, val),
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::ExceptionExitBitmap(val) => {
                set(partition_prop::ExceptionExitBitmap, val)
            }
            PartitionProperty::SeparateSecurityDomain(val) => {
                abi_bool = (*val).into();
                set(partition_prop::SeparateSecurityDomain, &abi_bool)
            }
            PartitionProperty::NestedVirtualization(val) => {
                abi_bool = (*val).into();
                set(partition_prop::NestedVirtualization, &abi_bool)
            }
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::X64MsrExitBitmap(val) => set(partition_prop::X64MsrExitBitmap, val),
            PartitionProperty::PrimaryNumaNode(val) => set(partition_prop::PrimaryNumaNode, val),
            PartitionProperty::CpuReserve(val) => set(partition_prop::CpuReserve, val),
            PartitionProperty::CpuCap(val) => set(partition_prop::CpuCap, val),
            PartitionProperty::CpuWeight(val) => set(partition_prop::CpuWeight, val),
            PartitionProperty::CpuGroupId(val) => set(partition_prop::CpuGroupId, val),
            PartitionProperty::ProcessorFrequencyCap(val) => {
                set(partition_prop::ProcessorFrequencyCap, val)
            }
            PartitionProperty::AllowDeviceAssignment(val) => {
                abi_bool = (*val).into();
                set(partition_prop::AllowDeviceAssignment, &abi_bool)
            }
            PartitionProperty::DisableSmt(val) => {
                abi_bool = (*val).into();
                set(partition_prop::DisableSmt, &abi_bool)
            }
            PartitionProperty::ProcessorFeatures(val) => {
                let ProcessorFeatures {
                    bank0: b0,
                    bank1: b1,
                } = val;

                if b1.0 == 0 {
                    // Use the old interface if possible.
                    set(partition_prop::ProcessorFeatures, b0)
                } else {
                    banks = abi::WHV_PROCESSOR_FEATURES_BANKS {
                        BanksCount: 2,
                        Reserved0: 0,
                        Banks: [b0.0, b1.0],
                    };
                    set(partition_prop::ProcessorFeaturesBanks, &banks)
                }
            }
            PartitionProperty::ProcessorClFlushSize(val) => {
                set(partition_prop::ProcessorClFlushSize, val)
            }
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::CpuidExitList(val) => set(partition_prop::CpuidExitList, val),
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::CpuidResultList(val) => set(partition_prop::CpuidResultList, val),
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::LocalApicEmulationMode(val) => {
                set(partition_prop::LocalApicEmulationMode, val)
            }
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::ProcessorXsaveFeatures(val) => {
                set(partition_prop::ProcessorXsaveFeatures, val)
            }
            PartitionProperty::ProcessorClockFrequency(val) => {
                set(partition_prop::ProcessorClockFrequency, val)
            }
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::InterruptClockFrequency(val) => {
                set(partition_prop::InterruptClockFrequency, val)
            }
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::ApicRemoteReadSupport(val) => {
                abi_bool = (*val).into();
                set(partition_prop::ApicRemoteReadSupport, &abi_bool)
            }
            PartitionProperty::ReferenceTime(val) => set(partition_prop::ReferenceTime, val),
            PartitionProperty::SyntheticProcessorFeatures(val) => {
                let SyntheticProcessorFeatures { bank0: b0 } = val;
                synth_banks = abi::WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS {
                    BanksCount: 1,
                    Reserved0: 0,
                    Banks: [b0.0],
                };
                set(
                    partition_prop::SyntheticProcessorFeaturesBanks,
                    &synth_banks,
                )
            }
            PartitionProperty::ProcessorCount(val) => set(partition_prop::ProcessorCount, val),
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::CpuidResultList2(val) => set(partition_prop::CpuidResultList2, val),
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::PerfmonFeatures(val) => {
                set(partition_prop::ProcessorPerfmonFeatures, val)
            }
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::MsrActionList(val) => set(partition_prop::MsrActionList, val),
            #[cfg(target_arch = "x86_64")]
            PartitionProperty::UnimplementedMsrAction(val) => {
                set(partition_prop::UnimplementedMsrAction, val)
            }
            PartitionProperty::PhysicalAddressWidth(val) => {
                set(partition_prop::PhysicalAddressWidth, val)
            }
            #[cfg(target_arch = "aarch64")]
            PartitionProperty::GicParameters(val) => set(partition_prop::Arm64IcParameters, val),
            #[cfg(target_arch = "aarch64")]
            PartitionProperty::_Dummy(_, _) => unreachable!(),
        };
        // SAFETY: `self` owns a valid partition handle. `data.1` points to
        // `data.2` initialized bytes of the property value, which is borrowed
        // from `property` or from a local above (as tracked by the lifetime
        // in `Input`), so it outlives the call.
        unsafe {
            check_hresult(api::WHvSetPartitionProperty(
                self.handle,
                data.0,
                data.1,
                data.2,
            ))
        }
    }

    fn get_property<T: partition_prop::AssociatedType>(&self, code: T) -> Result<T::Type>
    where
        T::Type: Sized + FromBytes,
    {
        let mut val = T::Type::new_zeroed();
        let argn = size_of_val(&val) as u32;
        let argp = std::ptr::from_mut(&mut val).cast::<u8>();
        let mut outn = 0;
        // SAFETY: `self` owns a valid partition handle. `argp` points to
        // `argn` writable bytes owned by `val` for the duration of the call,
        // and `T::Type: FromBytes`, so any bytes written leave `val` valid.
        check_hresult(unsafe {
            api::WHvGetPartitionProperty(self.handle, code.code(), argp, argn, &mut outn)
        })?;
        if outn < argn {
            panic!("output result too small");
        }
        Ok(val)
    }

    /// Reads the partition's SLAT (nested page table) mapping counters,
    /// reporting how many guest pages the hypervisor has mapped at 4 KB, 2 MB,
    /// and 1 GB granularity.
    ///
    /// Returns [`WHvError`] with `WHV_E_UNKNOWN_PROPERTY` if the host platform
    /// does not support the memory counter set; callers should treat this as
    /// "counters unavailable" rather than a fatal error.
    pub fn memory_counters(&self) -> Result<abi::WHV_PARTITION_MEMORY_COUNTERS> {
        let mut counters = abi::WHV_PARTITION_MEMORY_COUNTERS::default();
        // SAFETY: passing a correctly sized buffer for the counter set per the
        // WHvGetPartitionCounters contract.
        unsafe {
            let len = size_of_val(&counters) as u32;
            let mut outn = 0;
            check_hresult(api::WHvGetPartitionCounters(
                self.handle,
                abi::WHvPartitionCounterSetMemory,
                std::ptr::from_mut(&mut counters).cast::<u8>(),
                len,
                &mut outn,
            ))?;
            // Unlike `get_property`, it is fine for `outn` to be smaller than
            // `len`: `counters` is zero-initialized, so if an older host fills
            // in fewer counters than our struct defines, the trailing (unknown)
            // counters simply read back as zero rather than garbage.
        }
        Ok(counters)
    }

    pub fn vp(&self, index: u32) -> Processor<'_> {
        Processor {
            partition: self,
            index,
        }
    }

    /// Maps `size` bytes of host memory at `data` into the partition's
    /// guest physical address space at `addr`.
    ///
    /// # Safety
    ///
    /// `data..data + size` must be a range of virtual memory in `process` (or
    /// in the current process if `process` is `None`) that remains allocated
    /// and is not unmapped or remapped for as long as any part of it is
    /// mapped into the partition, i.e. until it is unmapped with
    /// [`Self::unmap_range`], replaced by another mapping, or the partition is
    /// dropped. The guest may read the memory (and, if `flags` allows, write
    /// it) concurrently at any time while it is mapped.
    pub unsafe fn map_range(
        &self,
        process: Option<BorrowedHandle<'_>>,
        data: *mut u8,
        size: usize,
        addr: u64,
        flags: abi::WHV_MAP_GPA_RANGE_FLAGS,
    ) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, `process` (if any) is a
        // borrowed open process handle, and the caller guarantees that the
        // memory range remains valid while mapped.
        unsafe {
            if let Some(process) = process {
                check_hresult(api::WHvMapGpaRange2(
                    self.handle,
                    process.as_raw_handle(),
                    data.cast(),
                    addr,
                    size as u64,
                    flags,
                ))
            } else {
                check_hresult(api::WHvMapGpaRange(
                    self.handle,
                    data.cast(),
                    addr,
                    size as u64,
                    flags,
                ))
            }
        }
    }

    pub fn unmap_range(&self, addr: u64, size: u64) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle. Unmapping only
        // removes guest access to host memory.
        unsafe { check_hresult(api::WHvUnmapGpaRange(self.handle, addr, size)) }
    }

    pub fn populate_ranges(
        &self,
        ranges: &[abi::WHV_MEMORY_RANGE_ENTRY],
        access_type: abi::WHV_MEMORY_ACCESS_TYPE,
        flags: abi::WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS,
    ) -> Result<()> {
        let populate = abi::WHV_ADVISE_GPA_RANGE_POPULATE {
            Flags: flags,
            AccessType: access_type,
        };
        // SAFETY: `self` owns a valid partition handle, `ranges` points to
        // `ranges.len()` initialized entries, and `populate` is an initialized
        // buffer of the given size; all outlive the call.
        unsafe {
            check_hresult(api::WHvAdviseGpaRange(
                self.handle,
                ranges.as_ptr(),
                ranges.len().try_into().unwrap(),
                abi::WHvAdviseGpaRangeCodePopulate,
                std::ptr::from_ref(&populate).cast(),
                size_of_val(&populate) as u32,
            ))?;
        }
        Ok(())
    }

    pub fn pin_ranges(&self, ranges: &[abi::WHV_MEMORY_RANGE_ENTRY]) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, and `ranges` points to
        // `ranges.len()` initialized entries that outlive the call. The pin
        // advice takes no extra buffer.
        unsafe {
            check_hresult(api::WHvAdviseGpaRange(
                self.handle,
                ranges.as_ptr(),
                ranges.len().try_into().unwrap(),
                abi::WHvAdviseGpaRangeCodePin,
                null(),
                0,
            ))
        }
    }

    pub fn unpin_ranges(&self, ranges: &[abi::WHV_MEMORY_RANGE_ENTRY]) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, and `ranges` points to
        // `ranges.len()` initialized entries that outlive the call. The unpin
        // advice takes no extra buffer.
        unsafe {
            check_hresult(api::WHvAdviseGpaRange(
                self.handle,
                ranges.as_ptr(),
                ranges.len().try_into().unwrap(),
                abi::WHvAdviseGpaRangeCodeUnpin,
                null(),
                0,
            ))
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn interrupt(
        &self,
        typ: abi::WHV_INTERRUPT_TYPE,
        mode: abi::WHV_INTERRUPT_DESTINATION_MODE,
        trigger: abi::WHV_INTERRUPT_TRIGGER_MODE,
        destination: u32,
        vector: u32,
    ) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, and `control` is an
        // initialized structure of the given size that outlives the call.
        unsafe {
            let control = abi::WHV_INTERRUPT_CONTROL {
                Type: typ.0.try_into().unwrap(),
                Modes: abi::WHV_INTERRUPT_CONTROL_MODES::new(mode, trigger),
                Reserved: Default::default(),
                Destination: destination,
                Vector: vector,
            };
            check_hresult(api::WHvRequestInterrupt(
                self.handle,
                &control,
                size_of_val(&control) as u32,
            ))
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub fn interrupt(&self, irq_id: u32, assert: bool) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, and `control` is an
        // initialized structure of the given size that outlives the call.
        unsafe {
            let control = abi::WHV_INTERRUPT_CONTROL {
                TargetPartition: 0,
                InterruptControl: if assert {
                    abi::INTERRUPT_CONTROL_ASSERTED
                } else {
                    0
                },
                DestinationAddress: 0,
                RequestedVector: irq_id,
                TargetVtl: 0,
                ReservedZ0: 0,
                ReservedZ1: 0,
            };
            check_hresult(api::WHvRequestInterrupt(
                self.handle,
                &control,
                size_of_val(&control) as u32,
            ))
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn get_interrupt_target_vp_set(
        &self,
        mode: abi::WHV_INTERRUPT_DESTINATION_MODE,
        destination: u64,
    ) -> Result<Vec<u32>> {
        let mut vps = vec![0; 4];
        let mut n = 0;
        // SAFETY: `self` owns a valid partition handle, `vps` is a writable
        // buffer of `vps.len()` elements, and `n` is a valid out pointer, all
        // for the duration of the call.
        let mut hr = unsafe {
            api::WHvGetInterruptTargetVpSet(
                self.handle,
                destination,
                mode,
                vps.as_mut_ptr(),
                vps.len() as u32,
                &mut n,
            )
        };
        if hr == api::WHV_E_INSUFFICIENT_BUFFER {
            vps.resize(n as usize, 0);
            // SAFETY: as above, with the resized buffer.
            hr = unsafe {
                api::WHvGetInterruptTargetVpSet(
                    self.handle,
                    destination,
                    mode,
                    vps.as_mut_ptr(),
                    vps.len() as u32,
                    &mut n,
                )
            };
        }
        check_hresult(hr)?;
        // WHP never reports more entries than fit in the buffer on success.
        assert!(n as usize <= vps.len());
        vps.truncate(n as usize);
        Ok(vps)
    }

    pub fn tsc_frequency(&self) -> Result<u64> {
        self.get_property(partition_prop::ProcessorClockFrequency)
    }

    #[cfg(target_arch = "x86_64")]
    pub fn apic_frequency(&self) -> Result<u64> {
        self.get_property(partition_prop::InterruptClockFrequency)
    }

    pub fn reference_time(&self) -> Result<u64> {
        self.get_property(partition_prop::ReferenceTime)
    }

    pub fn physical_address_width(&self) -> Result<u32> {
        self.get_property(partition_prop::PhysicalAddressWidth)
    }

    pub fn register_doorbell(&self, m: &DoorbellMatch, event: BorrowedHandle<'_>) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, the match data is an
        // initialized temporary that outlives the call, and `event` is an
        // open handle for the duration of the call (WHP takes its own
        // reference to the event object).
        check_hresult(unsafe {
            api::WHvRegisterPartitionDoorbellEvent(self.handle, &m.data(), event.as_raw_handle())
        })
    }

    pub fn unregister_doorbell(&self, m: &DoorbellMatch) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, and the match data is
        // an initialized temporary that outlives the call.
        unsafe {
            check_hresult(api::WHvUnregisterPartitionDoorbellEvent(
                self.handle,
                &m.data(),
            ))
        }
    }

    pub fn create_vp(&self, index: u32) -> VpBuilder<'_> {
        VpBuilder {
            partition: self,
            index,
            numa_node: None,
        }
    }

    pub fn delete_vp(&self, index: u32) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle.
        unsafe { check_hresult(api::WHvDeleteVirtualProcessor(self.handle, index)) }
    }

    pub fn create_notification_port(
        &self,
        parameters: NotificationPortParameters,
        event: BorrowedHandle<'_>,
    ) -> Result<NotificationPortHandle> {
        let mut handle = abi::WHV_NOTIFICATION_PORT_HANDLE(0);
        // SAFETY: `self` owns a valid partition handle, `whp_params` is
        // initialized with the union member matching its type, `event` is an
        // open handle for the duration of the call, and `handle` is a valid
        // out pointer.
        unsafe {
            let whp_params = match parameters {
                NotificationPortParameters::Event { connection_id } => {
                    abi::WHV_NOTIFICATION_PORT_PARAMETERS {
                        NotificationPortType: abi::WHvNotificationPortTypeEvent,
                        Reserved: 0,
                        u: abi::WHV_NOTIFICATION_PORT_PARAMETERS_u {
                            Event: abi::WHV_NOTIFICATION_PORT_PARAMETERS_u_Event {
                                ConnectionId: connection_id,
                            },
                        },
                    }
                }
                NotificationPortParameters::Doorbell { match_data } => {
                    abi::WHV_NOTIFICATION_PORT_PARAMETERS {
                        NotificationPortType: abi::WHvNotificationPortTypeDoorbell,
                        Reserved: 0,
                        u: abi::WHV_NOTIFICATION_PORT_PARAMETERS_u {
                            Doorbell: match_data.data(),
                        },
                    }
                }
            };
            check_hresult(api::WHvCreateNotificationPort(
                self.handle,
                &whp_params,
                event.as_raw_handle(),
                &mut handle,
            ))?;
        }
        Ok(NotificationPortHandle(handle))
    }

    pub fn set_notification_port(
        &self,
        handle: &NotificationPortHandle,
        code: abi::WHV_NOTIFICATION_PORT_PROPERTY_CODE,
        val: u64,
    ) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle; WHP validates the
        // port handle.
        unsafe {
            check_hresult(api::WHvSetNotificationPortProperty(
                self.handle,
                handle.0,
                code,
                val,
            ))
        }
    }

    pub fn delete_notification_port(&self, handle: NotificationPortHandle) {
        // SAFETY: `self` owns a valid partition handle, and `handle` is
        // consumed so the port is not used again.
        unsafe {
            check_hresult(api::WHvDeleteNotificationPort(self.handle, handle.0))
                .expect("invalid notification port handle");
        }
    }

    pub fn create_trigger(
        &self,
        parameters: TriggerParameters,
    ) -> Result<(TriggerHandle, OwnedHandle)> {
        // SAFETY: `self` owns a valid partition handle, the parameters are an
        // initialized temporary that outlives the call, and both handles are
        // valid out pointers. On success, WHvCreateTrigger returns a newly
        // created event handle that is owned by the caller.
        unsafe {
            let mut trigger_handle = abi::WHV_TRIGGER_HANDLE::new_zeroed();
            let mut event_handle = null_mut();
            check_hresult(api::WHvCreateTrigger(
                self.handle,
                &parameters.into(),
                &mut trigger_handle,
                &mut event_handle,
            ))?;
            Ok((
                TriggerHandle(trigger_handle),
                OwnedHandle::from_raw_handle(event_handle),
            ))
        }
    }

    pub fn update_trigger(
        &self,
        handle: &TriggerHandle,
        parameters: TriggerParameters,
    ) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, and the parameters
        // are an initialized temporary that outlives the call. WHP validates
        // the trigger handle.
        unsafe {
            check_hresult(api::WHvUpdateTriggerParameters(
                self.handle,
                &parameters.into(),
                handle.0,
            ))
        }
    }

    pub fn delete_trigger(&self, handle: TriggerHandle) {
        // SAFETY: `self` owns a valid partition handle, and `handle` is
        // consumed so the trigger is not used again.
        unsafe {
            check_hresult(api::WHvDeleteTrigger(self.handle, handle.0))
                .expect("invalid trigger handle");
        }
    }

    pub fn start_migration(&self) -> Result<MigrationHandle> {
        // SAFETY: `self` owns a valid partition handle, and `handle` is a
        // valid out pointer. On success, WHvStartPartitionMigration returns a
        // new migration handle that is owned by the caller.
        unsafe {
            let mut handle = null_mut();
            check_hresult(api::WHvStartPartitionMigration(self.handle, &mut handle))?;
            Ok(MigrationHandle(OwnedHandle::from_raw_handle(handle)))
        }
    }

    // N.B. This function must be called with no other concurrent references.
    pub fn complete_migration(&mut self) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle.
        unsafe { check_hresult(api::WHvCompletePartitionMigration(self.handle)) }
    }

    pub fn cancel_migration(&self) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle.
        unsafe { check_hresult(api::WHvCancelPartitionMigration(self.handle)) }
    }

    pub fn create_device(
        &self,
        id: u64,
        resource: VpciResource,
        flags: abi::WHV_CREATE_VPCI_DEVICE_FLAGS,
        event: Option<BorrowedHandle<'_>>,
    ) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle, `resource` owns an
        // open VPCI resource handle, and `event` (if any) is an open handle;
        // all remain open for the duration of the call.
        unsafe {
            check_hresult(api::WHvCreateVpciDevice(
                self.handle,
                id,
                resource.0.as_raw_handle(),
                flags,
                event.map_or(null_mut(), |e| e.as_raw_handle()),
            ))
        }
    }

    pub fn delete_device(&self, id: u64) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle.
        unsafe { check_hresult(api::WHvDeleteVpciDevice(self.handle, id)) }
    }

    pub fn device(&self, id: u64) -> Device<'_> {
        Device {
            partition: self,
            id,
        }
    }

    pub fn suspend_time(&self) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle.
        unsafe { check_hresult(api::WHvSuspendPartitionTime(self.handle)) }
    }

    pub fn resume_time(&self) -> Result<()> {
        // SAFETY: `self` owns a valid partition handle.
        unsafe { check_hresult(api::WHvResumePartitionTime(self.handle)) }
    }
}

pub enum VpciResourceDescriptor<'a> {
    None,
    Sriov(&'a str, i64, u16),
    Opaque(&'a [u8]),
}

#[derive(Debug)]
pub struct VpciResource(OwnedHandle);

impl VpciResource {
    pub fn new(
        provider: Option<&Guid>,
        flags: abi::WHV_ALLOCATE_VPCI_RESOURCE_FLAGS,
        descriptor: &VpciResourceDescriptor<'_>,
    ) -> Result<Self> {
        let mut sriov;
        let empty: &[u8] = &[];
        let (data, len): (*const c_void, usize) = match descriptor {
            VpciResourceDescriptor::None => (empty.as_ptr().cast(), 0),
            VpciResourceDescriptor::Sriov(path, id, index) => {
                sriov = abi::WHV_SRIOV_RESOURCE_DESCRIPTOR {
                    PnpInstanceId: [0; 200],
                    VirtualFunctionId: LUID {
                        LowPart: *id as u32,
                        HighPart: (*id >> 32) as i32,
                    },
                    VirtualFunctionIndex: *index,
                    Reserved: 0,
                };
                let path16 =
                    U16CString::from_str(path).map_err(|_| WHvError::ERROR_BAD_PATHNAME)?;
                let path16 = path16.as_slice_with_nul();
                if path16.len() > sriov.PnpInstanceId.len() {
                    return Err(WHvError::ERROR_BAD_PATHNAME);
                }
                sriov.PnpInstanceId[..path16.len()].copy_from_slice(path16);
                (std::ptr::from_ref(&sriov).cast(), size_of_val(&sriov))
            }
            VpciResourceDescriptor::Opaque(d) => (d.as_ptr().cast(), d.len()),
        };
        let mut handle = null_mut();
        let guid_win = provider.map(|g| windows_sys::core::GUID::from(*g));
        // SAFETY: `data` points to `len` initialized bytes (from `sriov` or
        // the caller's descriptor) that outlive the call, `guid_win` outlives
        // the call, and `handle` is a valid out pointer.
        check_hresult(unsafe {
            api::WHvAllocateVpciResource(
                guid_win.as_ref(),
                flags,
                data,
                len.try_into().unwrap(),
                &mut handle,
            )
        })?;
        // SAFETY: on success, WHvAllocateVpciResource returns a new resource
        // handle that is owned by the caller.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }
}

impl AsHandle for VpciResource {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl From<VpciResource> for OwnedHandle {
    fn from(resource: VpciResource) -> Self {
        resource.0
    }
}

impl From<OwnedHandle> for VpciResource {
    fn from(handle: OwnedHandle) -> Self {
        Self(handle)
    }
}

#[derive(Debug)]
pub struct NotificationPortHandle(abi::WHV_NOTIFICATION_PORT_HANDLE);

pub enum NotificationPortParameters {
    Event { connection_id: u32 },
    Doorbell { match_data: DoorbellMatch },
}

#[derive(Debug, Copy, Clone)]
pub struct DoorbellMatch {
    pub guest_address: u64,
    pub value: Option<u64>,
    pub length: Option<u32>,
}

impl DoorbellMatch {
    fn data(&self) -> abi::WHV_DOORBELL_MATCH_DATA {
        abi::WHV_DOORBELL_MATCH_DATA {
            GuestAddress: self.guest_address,
            Value: self.value.unwrap_or(0),
            Length: self.length.unwrap_or(0),
            Flags: self.value.is_some() as u32 | (self.length.is_some() as u32) << 1,
        }
    }
}

#[derive(Debug)]
pub struct TriggerHandle(abi::WHV_TRIGGER_HANDLE);

#[derive(Debug, Copy, Clone)]
pub enum TriggerParameters {
    #[cfg(target_arch = "x86_64")]
    Interrupt {
        interrupt_type: abi::WHV_INTERRUPT_TYPE,
        destination_mode: abi::WHV_INTERRUPT_DESTINATION_MODE,
        trigger_mode: abi::WHV_INTERRUPT_TRIGGER_MODE,
        destination: u32,
        vector: u32,
    },
    SynicEvent {
        vp_index: u32,
        sint: u8,
        flag: u16,
    },
    DeviceInterrupt {
        id: u64,
        address: u64,
        data: u32,
    },
}

impl From<TriggerParameters> for abi::WHV_TRIGGER_PARAMETERS {
    fn from(p: TriggerParameters) -> Self {
        abi::WHV_TRIGGER_PARAMETERS {
            TriggerType: match &p {
                #[cfg(target_arch = "x86_64")]
                TriggerParameters::Interrupt { .. } => abi::WHvTriggerTypeInterrupt,
                TriggerParameters::SynicEvent { .. } => abi::WHvTriggerTypeSynicEvent,
                TriggerParameters::DeviceInterrupt { .. } => abi::WHvTriggerTypeDeviceInterrupt,
            },
            Reserved: 0,
            u: match p {
                #[cfg(target_arch = "x86_64")]
                TriggerParameters::Interrupt {
                    interrupt_type,
                    destination_mode,
                    trigger_mode,
                    destination,
                    vector,
                } => abi::WHV_TRIGGER_PARAMETERS_u {
                    Interrupt: abi::WHV_INTERRUPT_CONTROL {
                        Type: interrupt_type.0.try_into().unwrap(),
                        Modes: abi::WHV_INTERRUPT_CONTROL_MODES::new(
                            destination_mode,
                            trigger_mode,
                        ),
                        Reserved: [0; 6],
                        Destination: destination,
                        Vector: vector,
                    },
                },
                TriggerParameters::SynicEvent {
                    vp_index,
                    sint,
                    flag,
                } => abi::WHV_TRIGGER_PARAMETERS_u {
                    SynicEvent: abi::WHV_SYNIC_EVENT_PARAMETERS {
                        VpIndex: vp_index,
                        TargetSint: sint,
                        Reserved: 0,
                        FlagNumber: flag,
                    },
                },
                TriggerParameters::DeviceInterrupt { id, address, data } => {
                    abi::WHV_TRIGGER_PARAMETERS_u {
                        DeviceInterrupt: abi::WHV_TRIGGER_PARAMETERS_u_DeviceInterrupt {
                            LogicalDeviceId: id,
                            MsiAddress: address,
                            MsiData: data,
                            Reserved: 0,
                        },
                    }
                }
            },
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub struct Device<'a> {
    partition: &'a Partition,
    id: u64,
}

pub enum DeviceNotification {
    MmioRemapping,
    SurpriseRemoval,
}

impl Device<'_> {
    fn get_property<T: FromBytes>(
        &self,
        property: abi::WHV_VPCI_DEVICE_PROPERTY_CODE,
    ) -> Result<T> {
        let mut data = T::new_zeroed();
        let mut size = 0;
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`. The buffer points to `size_of_val(&data)`
        // writable bytes owned by `data` for the duration of the call, and
        // `T: FromBytes`, so any bytes written leave `data` valid.
        check_hresult(unsafe {
            api::WHvGetVpciDeviceProperty(
                self.partition.handle,
                self.id,
                property,
                std::ptr::from_mut(&mut data).cast::<c_void>(),
                size_of_val(&data) as u32,
                &mut size,
            )
        })?;
        Ok(data)
    }

    pub fn hardware_ids(&self) -> Result<abi::WHV_VPCI_HARDWARE_IDS> {
        self.get_property(abi::WHvVpciDevicePropertyCodeHardwareIDs)
    }

    pub fn probed_bars(&self) -> Result<abi::WHV_VPCI_PROBED_BARS> {
        self.get_property(abi::WHvVpciDevicePropertyCodeProbedBARs)
    }

    pub fn get_notification(&self) -> Result<Option<DeviceNotification>> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `notification` is a writable buffer of the
        // given size for the duration of the call.
        unsafe {
            let mut notification = abi::WHV_VPCI_DEVICE_NOTIFICATION::new_zeroed();
            check_hresult(api::WHvGetVpciDeviceNotification(
                self.partition.handle,
                self.id,
                &mut notification,
                size_of_val(&notification) as u32,
            ))?;
            Ok(match notification.NotificationType {
                abi::WHvVpciDeviceNotificationUndefined => None,
                abi::WHvVpciDeviceNotificationMmioRemapping => {
                    Some(DeviceNotification::MmioRemapping)
                }
                abi::WHvVpciDeviceNotificationSurpriseRemoval => {
                    Some(DeviceNotification::SurpriseRemoval)
                }
                _ => panic!(
                    "unknown notification type {:#x}",
                    notification.NotificationType.0
                ),
            })
        }
    }

    pub fn map_mmio(&self) -> Result<Vec<abi::WHV_VPCI_MMIO_MAPPING>> {
        let mut count = 0;
        let mut mappings = null();
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `count` and `mappings` are valid out pointers.
        check_hresult(unsafe {
            api::WHvMapVpciDeviceMmioRanges(
                self.partition.handle,
                self.id,
                &mut count,
                &mut mappings,
            )
        })?;
        if count == 0 {
            // `mappings` may be null when there are no ranges.
            return Ok(Vec::new());
        }
        // SAFETY: on success, WHP returns a pointer to `count` initialized,
        // properly aligned mapping descriptors that remain valid until the
        // ranges are unmapped. They are copied out before returning.
        Ok(unsafe { std::slice::from_raw_parts(mappings, count as usize) }.into())
    }

    pub fn unmap_mmio(&self) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`.
        unsafe {
            check_hresult(api::WHvUnmapVpciDeviceMmioRanges(
                self.partition.handle,
                self.id,
            ))
        }
    }

    pub fn set_power_state(&self, power_state: DEVICE_POWER_STATE) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`.
        unsafe {
            check_hresult(api::WHvSetVpciDevicePowerState(
                self.partition.handle,
                self.id,
                power_state,
            ))
        }
    }

    pub fn read_register(
        &self,
        location: abi::WHV_VPCI_DEVICE_REGISTER_SPACE,
        offset: u64,
        data: &mut [u8],
    ) -> Result<()> {
        let register = abi::WHV_VPCI_DEVICE_REGISTER {
            Location: location,
            SizeInBytes: data.len() as u32,
            OffsetInBytes: offset,
        };
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `data` is a writable buffer of at least
        // `register.SizeInBytes` bytes for the duration of the call.
        unsafe {
            check_hresult(api::WHvReadVpciDeviceRegister(
                self.partition.handle,
                self.id,
                &register,
                data.as_mut_ptr().cast::<c_void>(),
            ))
        }
    }

    pub fn write_register(
        &self,
        location: abi::WHV_VPCI_DEVICE_REGISTER_SPACE,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let register = abi::WHV_VPCI_DEVICE_REGISTER {
            Location: location,
            SizeInBytes: data.len() as u32,
            OffsetInBytes: offset,
        };
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `data` is a readable buffer of at least
        // `register.SizeInBytes` bytes for the duration of the call.
        unsafe {
            check_hresult(api::WHvWriteVpciDeviceRegister(
                self.partition.handle,
                self.id,
                &register,
                data.as_ptr() as *mut c_void,
            ))
        }
    }

    pub fn map_interrupt(
        &self,
        index: u32,
        message_count: u32,
        target: &VpciInterruptTarget,
    ) -> Result<(u64, u32)> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, `target.as_ptr()` points to a complete
        // variable-length interrupt target that outlives the call, and
        // `address` and `data` are valid out pointers.
        unsafe {
            let mut address = 0;
            let mut data = 0;
            check_hresult(api::WHvMapVpciDeviceInterrupt(
                self.partition.handle,
                self.id,
                index,
                message_count,
                target.as_ptr(),
                &mut address,
                &mut data,
            ))?;
            Ok((address, data))
        }
    }

    pub fn unmap_interrupt(&self, index: u32) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`.
        unsafe {
            check_hresult(api::WHvUnmapVpciDeviceInterrupt(
                self.partition.handle,
                self.id,
                index,
            ))
        }
    }

    pub fn retarget_interrupt(
        &self,
        address: u64,
        data: u32,
        target: &VpciInterruptTarget,
    ) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `target.as_ptr()` points to a complete
        // variable-length interrupt target that outlives the call.
        unsafe {
            check_hresult(api::WHvRetargetVpciDeviceInterrupt(
                self.partition.handle,
                self.id,
                address,
                data,
                target.as_ptr(),
            ))
        }
    }

    pub fn get_interrupt_target(
        &self,
        index: u32,
        message_number: u32,
    ) -> Result<VpciInterruptTarget> {
        let mut size = 0;
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`. A null buffer of size zero is used to query the
        // required size, and `size` is a valid out pointer.
        let err = check_hresult(unsafe {
            api::WHvGetVpciDeviceInterruptTarget(
                self.partition.handle,
                self.id,
                index,
                message_number,
                null_mut(),
                0,
                &mut size,
            )
        })
        .unwrap_err();
        if err != WHvError::WHV_E_INSUFFICIENT_BUFFER {
            return Err(err);
        }
        let count = (size as usize)
            .saturating_sub(size_of::<abi::WHV_VPCI_INTERRUPT_TARGET>())
            .div_ceil(size_of::<u32>());
        let mut buf = VpciInterruptTargetBuf::new(abi::WHV_VPCI_INTERRUPT_TARGET::new_zeroed());
        buf.extend(std::iter::repeat_n(0, count));
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`. `buf` is a writable `WHV_VPCI_INTERRUPT_TARGET`
        // followed by enough initialized processor entries to span at least
        // `size` bytes, and `size` is a valid out pointer.
        check_hresult(unsafe {
            api::WHvGetVpciDeviceInterruptTarget(
                self.partition.handle,
                self.id,
                index,
                message_number,
                buf.as_mut_ptr(),
                size,
                &mut size,
            )
        })?;
        Ok(VpciInterruptTarget::from_buffer(buf))
    }

    pub fn interrupt(&self, address: u64, data: u32) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`.
        unsafe {
            check_hresult(api::WHvRequestVpciDeviceInterrupt(
                self.partition.handle,
                self.id,
                address,
                data,
            ))
        }
    }
}

/// A variable-length `WHV_VPCI_INTERRUPT_TARGET`: the fixed header followed
/// by `ProcessorCount` processor indices.
///
/// Invariant: the tail length equals the header's `ProcessorCount`.
pub struct VpciInterruptTarget(VpciInterruptTargetBuf);

/// The tail occupies the space of the header's trailing `Processors` array,
/// matching the layout WHP expects. Targets usually have a single processor,
/// so store one inline to avoid allocating.
type VpciInterruptTargetBuf = HeaderVec<abi::WHV_VPCI_INTERRUPT_TARGET, u32, 1>;

impl VpciInterruptTarget {
    pub fn new(
        vector: u32,
        flags: abi::WHV_VPCI_INTERRUPT_TARGET_FLAGS,
        processors: &[u32],
    ) -> Self {
        let mut buf = VpciInterruptTargetBuf::with_capacity(
            abi::WHV_VPCI_INTERRUPT_TARGET {
                Vector: vector,
                Flags: flags,
                ProcessorCount: processors.len().try_into().unwrap(),
                Processors: [],
            },
            processors.len(),
        );
        buf.extend_tail_from_slice(processors);
        Self(buf)
    }

    /// Wraps a target returned by WHP, validating that the processor count
    /// fits in the buffer and dropping any unused trailing entries.
    fn from_buffer(mut buf: VpciInterruptTargetBuf) -> Self {
        let count = buf.head.ProcessorCount as usize;
        assert!(count <= buf.tail.len());
        buf.truncate_tail(count);
        Self(buf)
    }

    pub fn vector(&self) -> u32 {
        self.0.head.Vector
    }

    pub fn flags(&self) -> abi::WHV_VPCI_INTERRUPT_TARGET_FLAGS {
        self.0.head.Flags
    }

    fn as_ptr(&self) -> *const abi::WHV_VPCI_INTERRUPT_TARGET {
        self.0.as_ptr()
    }

    pub fn processors(&self) -> &[u32] {
        &self.0.tail
    }
}

#[derive(Debug, Copy, Clone)]
pub struct Processor<'a> {
    partition: &'a Partition,
    index: u32,
}

impl<'a> Processor<'a> {
    pub fn partition(&self) -> &'a Partition {
        self.partition
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn cancel_run(&self) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`.
        unsafe {
            check_hresult(api::WHvCancelRunVirtualProcessor(
                self.partition.handle,
                self.index,
                0,
            ))
        }
    }

    pub fn set_registers(
        &self,
        names: &[abi::WHV_REGISTER_NAME],
        values: &[abi::WHV_REGISTER_VALUE],
    ) -> Result<()> {
        assert_eq!(names.len(), values.len());
        if names.is_empty() {
            Ok(())
        } else {
            // SAFETY: the partition handle is valid for the lifetime of
            // `self.partition`, and `names` and `values` both point to
            // `names.len()` initialized elements that outlive the call.
            unsafe {
                check_hresult(api::WHvSetVirtualProcessorRegisters(
                    self.partition.handle,
                    self.index,
                    names.as_ptr(),
                    names.len() as u32,
                    values.as_ptr(),
                ))
            }
        }
    }

    pub fn get_registers(
        &self,
        names: &[abi::WHV_REGISTER_NAME],
        values: &mut [abi::WHV_REGISTER_VALUE],
    ) -> Result<()> {
        if names.len() != values.len() {
            panic!();
        }
        if names.is_empty() {
            Ok(())
        } else {
            // SAFETY: the partition handle is valid for the lifetime of
            // `self.partition`, `names` points to `names.len()` initialized
            // elements, and `values` is a writable buffer of the same number
            // of plain-data register values; both outlive the call.
            unsafe {
                check_hresult(api::WHvGetVirtualProcessorRegisters(
                    self.partition.handle,
                    self.index,
                    names.as_ptr(),
                    names.len() as u32,
                    values.as_mut_ptr(),
                ))
            }
        }
    }

    pub fn get_register<T: RegisterName>(&self, v: T) -> Result<T::Value> {
        get_registers!(self, [v])
    }

    pub fn set_register<T: RegisterName>(&self, n: T, v: T::Value) -> Result<()> {
        set_registers!(self, [(n, v)])
    }

    pub fn get_xsave(&self) -> Result<Vec<u8>> {
        let mut r = vec![0; 4096];
        loop {
            let mut n = 0;
            // SAFETY: the partition handle is valid for the lifetime of
            // `self.partition`, `r` is a writable buffer of `r.len()` bytes,
            // and `n` is a valid out pointer, all for the duration of the call.
            let result = check_hresult(unsafe {
                api::WHvGetVirtualProcessorXsaveState(
                    self.partition.handle,
                    self.index,
                    r.as_mut_ptr(),
                    r.len() as u32,
                    &mut n,
                )
            });
            match result {
                Ok(()) => {
                    // WHP never reports more bytes than fit in the buffer on
                    // success.
                    assert!(n as usize <= r.len());
                    r.truncate(n as usize);
                    break;
                }
                Err(WHvError::WHV_E_INSUFFICIENT_BUFFER) => {
                    r.resize(n as usize, 0);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(r)
    }

    pub fn set_xsave(&self, data: &[u8]) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `data` points to `data.len()` initialized
        // bytes that outlive the call.
        unsafe {
            check_hresult(api::WHvSetVirtualProcessorXsaveState(
                self.partition.handle,
                self.index,
                data.as_ptr(),
                data.len() as u32,
            ))
        }
    }

    pub fn get_apic(&self) -> Result<[u8; 1024]> {
        // Only the first 1024 bytes are used but the API requires a full page,
        // for some unknown reason.
        let mut r = [[0u8; 1024]; 4];
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, `r` is a writable buffer of `size_of_val(&r)`
        // bytes, and `n` is a valid out pointer, all for the duration of the
        // call.
        unsafe {
            let mut n = 0;
            check_hresult(api::WHvGetVirtualProcessorInterruptControllerState2(
                self.partition.handle,
                self.index,
                r.as_mut_ptr().cast(),
                size_of_val(&r) as u32,
                &mut n,
            ))?;
            assert_eq!(n, size_of_val(&r) as u32);
        }
        Ok(r[0])
    }

    pub fn set_apic(&self, data: &[u8; 1024]) -> Result<()> {
        let r = [*data, [0u8; 1024], [0u8; 1024], [0u8; 1024]];
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `r` points to `size_of_val(&r)` initialized
        // bytes that outlive the call.
        unsafe {
            check_hresult(api::WHvSetVirtualProcessorInterruptControllerState2(
                self.partition.handle,
                self.index,
                r.as_ptr().cast(),
                size_of_val(&r) as u32,
            ))
        }
    }

    pub fn get_state(
        &self,
        state_type: abi::WHV_VIRTUAL_PROCESSOR_STATE_TYPE,
        data: &mut [u8],
    ) -> Result<usize> {
        let mut n = 0;
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, `data` is a writable buffer of `data.len()`
        // bytes, and `n` is a valid out pointer, all for the duration of the
        // call.
        unsafe {
            check_hresult(api::WHvGetVirtualProcessorState(
                self.partition.handle,
                self.index,
                state_type,
                data.as_mut_ptr(),
                data.len() as u32,
                &mut n,
            ))?;
        }
        Ok(n as usize)
    }

    pub fn set_state(
        &self,
        state_type: abi::WHV_VIRTUAL_PROCESSOR_STATE_TYPE,
        data: &[u8],
    ) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `data` points to `data.len()` initialized
        // bytes that outlive the call.
        unsafe {
            check_hresult(api::WHvSetVirtualProcessorState(
                self.partition.handle,
                self.index,
                state_type,
                data.as_ptr(),
                data.len() as u32,
            ))
        }
    }

    pub fn runner(&self) -> ProcessorRunner<'a> {
        ProcessorRunner {
            vp: *self,
            // SAFETY: `WHV_RUN_VP_EXIT_CONTEXT` is a `repr(C)` aggregate of
            // integers, integer newtypes, arrays, and unions of such types,
            // for which the all-zero bit pattern is valid.
            ctx: unsafe { std::mem::zeroed() },
        }
    }

    pub fn translate_gva(
        &self,
        gva: u64,
        access_flags: abi::WHV_TRANSLATE_GVA_FLAGS,
    ) -> Result<std::result::Result<u64, abi::WHV_TRANSLATE_GVA_RESULT_CODE>> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `result` and `gpa` are valid out pointers.
        Ok(unsafe {
            let mut result = abi::WHV_TRANSLATE_GVA_RESULT::new_zeroed();
            let mut gpa = 0;

            check_hresult(api::WHvTranslateGva(
                self.partition.handle,
                self.index,
                gva,
                access_flags.0,
                &mut result,
                &mut gpa,
            ))?;
            match result.ResultCode {
                abi::WHvTranslateGvaResultSuccess => Ok(gpa),
                err => Err(err),
            }
        })
    }

    pub fn signal_synic_event(&self, sint: u8, flag: u16) -> Result<bool> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `newly_signaled` is a valid out pointer.
        unsafe {
            let mut newly_signaled = 0;
            check_hresult(api::WHvSignalVirtualProcessorSynicEvent(
                self.partition.handle,
                abi::WHV_SYNIC_EVENT_PARAMETERS {
                    VpIndex: self.index,
                    TargetSint: sint,
                    Reserved: 0,
                    FlagNumber: flag,
                },
                &mut newly_signaled,
            ))?;
            Ok(newly_signaled != 0)
        }
    }

    pub fn post_synic_message(&self, sint: u8, message: &[u8]) -> Result<()> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `message` points to `message.len()`
        // initialized bytes that outlive the call.
        unsafe {
            check_hresult(api::WHvPostVirtualProcessorSynicMessage(
                self.partition.handle,
                self.index,
                sint.into(),
                message.as_ptr(),
                message.len().try_into().expect("message much too big"),
            ))
        }
    }

    pub fn get_cpuid_output(&self, eax: u32, ecx: u32) -> Result<abi::WHV_CPUID_OUTPUT> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.partition`, and `output` is a valid out pointer.
        unsafe {
            let mut output = abi::WHV_CPUID_OUTPUT::new_zeroed();
            check_hresult(api::WHvGetVirtualProcessorCpuidOutput(
                self.partition.handle,
                self.index,
                eax,
                ecx,
                &mut output,
            ))?;
            Ok(output)
        }
    }
}

#[derive(Debug)]
pub struct MigrationHandle(OwnedHandle);

impl MigrationHandle {
    pub fn accept(self) -> Result<MigratingPartition> {
        // SAFETY: `self.0` is an open migration handle for the duration of
        // the call, and `handle` is a valid out pointer.
        unsafe {
            let mut handle = abi::WHV_PARTITION_HANDLE(0);
            check_hresult(api::WHvAcceptPartitionMigration(
                self.0.as_raw_handle(),
                &mut handle,
            ))?;
            Ok(MigratingPartition(Partition { handle }))
        }
    }
}

impl AsHandle for MigrationHandle {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl From<MigrationHandle> for OwnedHandle {
    fn from(handle: MigrationHandle) -> OwnedHandle {
        handle.0
    }
}

impl From<OwnedHandle> for MigrationHandle {
    fn from(handle: OwnedHandle) -> Self {
        Self(handle)
    }
}

#[derive(Debug)]
pub struct MigratingPartition(Partition);

impl MigratingPartition {
    pub fn setup(self) -> Result<Partition> {
        // SAFETY: `self.0` owns a valid partition handle.
        unsafe {
            check_hresult(api::WHvSetupPartition(self.0.handle))?;
        }
        Ok(self.0)
    }
}

pub struct ProcessorRunner<'a> {
    vp: Processor<'a>,
    ctx: abi::WHV_RUN_VP_EXIT_CONTEXT,
}

impl ProcessorRunner<'_> {
    pub fn run(&mut self) -> Result<Exit<'_>> {
        // SAFETY: the partition handle is valid for the lifetime of
        // `self.vp.partition`, and `self.ctx` is a writable buffer of the
        // given size for the duration of the call.
        unsafe {
            check_hresult(api::WHvRunVirtualProcessor(
                self.vp.partition.handle,
                self.vp.index,
                &mut self.ctx,
                size_of_val(&self.ctx) as u32,
            ))?
        }
        Ok(Exit {
            #[cfg(target_arch = "x86_64")]
            vp_context: &self.ctx.VpContext,
            reason: ExitReason::from_context(&self.ctx),
        })
    }
}

impl<'a> ExitReason<'a> {
    #[cfg(target_arch = "x86_64")]
    fn from_context(ctx: &'a abi::WHV_RUN_VP_EXIT_CONTEXT) -> Self {
        match ctx.ExitReason {
            abi::WHvRunVpExitReasonNone => Self::None,
            abi::WHvRunVpExitReasonMemoryAccess => {
                // SAFETY: WHP fills in the `MemoryAccess` member for this exit reason.
                Self::MemoryAccess(unsafe { &ctx.u.MemoryAccess })
            }
            abi::WHvRunVpExitReasonX64IoPortAccess => {
                // SAFETY: WHP fills in the `IoPortAccess` member for this exit reason.
                Self::IoPortAccess(unsafe { &ctx.u.IoPortAccess })
            }
            abi::WHvRunVpExitReasonUnrecoverableException => Self::UnrecoverableException,
            abi::WHvRunVpExitReasonInvalidVpRegisterValue => Self::InvalidVpRegisterValue,
            abi::WHvRunVpExitReasonUnsupportedFeature => Self::UnsupportedFeature,
            abi::WHvRunVpExitReasonX64InterruptWindow => {
                // SAFETY: WHP fills in the `InterruptWindow` member for this exit reason.
                Self::InterruptWindow(unsafe { &ctx.u.InterruptWindow })
            }
            abi::WHvRunVpExitReasonX64Halt => Self::Halt,
            // SAFETY: WHP fills in the `ApicEoi` member for this exit reason.
            abi::WHvRunVpExitReasonX64ApicEoi => Self::ApicEoi(unsafe { &ctx.u.ApicEoi }),
            // SAFETY: WHP fills in the `MsrAccess` member for this exit reason.
            abi::WHvRunVpExitReasonX64MsrAccess => Self::MsrAccess(unsafe { &ctx.u.MsrAccess }),
            // SAFETY: WHP fills in the `CpuidAccess` member for this exit reason.
            abi::WHvRunVpExitReasonX64Cpuid => Self::Cpuid(unsafe { &ctx.u.CpuidAccess }),
            // SAFETY: WHP fills in the `VpException` member for this exit reason.
            abi::WHvRunVpExitReasonException => Self::Exception(unsafe { &ctx.u.VpException }),
            // SAFETY: WHP fills in the `ReadTsc` member for this exit reason.
            abi::WHvRunVpExitReasonX64Rdtsc => Self::Rdtsc(unsafe { &ctx.u.ReadTsc }),
            // SAFETY: WHP fills in the `ApicSmi` member for this exit reason.
            abi::WHvRunVpExitReasonX64ApicSmiTrap => Self::ApicSmiTrap(unsafe { &ctx.u.ApicSmi }),
            // SAFETY: WHP fills in the `Hypercall` member for this exit reason.
            abi::WHvRunVpExitReasonHypercall => Self::Hypercall(unsafe { &ctx.u.Hypercall }),
            abi::WHvRunVpExitReasonX64ApicInitSipiTrap => {
                // SAFETY: WHP fills in the `ApicInitSipi` member for this exit reason.
                Self::ApicInitSipiTrap(unsafe { &ctx.u.ApicInitSipi })
            }
            abi::WHvRunVpExitReasonX64ApicWriteTrap => {
                // SAFETY: WHP fills in the `ApicWrite` member for this exit reason.
                Self::ApicWriteTrap(unsafe { &ctx.u.ApicWrite })
            }
            abi::WHvRunVpExitReasonSynicSintDeliverable => {
                // SAFETY: WHP fills in the `SynicSintDeliverable` member for this exit reason.
                Self::SynicSintDeliverable(unsafe { &ctx.u.SynicSintDeliverable })
            }
            abi::WHvRunVpExitReasonCanceled => Self::Canceled,
            abi::WHV_RUN_VP_EXIT_REASON(reason) => panic!("unknown exit reason: {reason:#x}"),
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn from_context(ctx: &'a abi::WHV_RUN_VP_EXIT_CONTEXT) -> Self {
        match ctx.ExitReason {
            abi::WHvRunVpExitReasonNone => Self::None,
            abi::WHvRunVpExitReasonCanceled => Self::Canceled,
            reason => Self::Hypervisor(reason.0, &ctx.u),
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug)]
pub enum ExitReason<'a> {
    None,
    MemoryAccess(&'a abi::WHV_MEMORY_ACCESS_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    IoPortAccess(&'a abi::WHV_X64_IO_PORT_ACCESS_CONTEXT),
    UnrecoverableException,
    InvalidVpRegisterValue,
    #[cfg(target_arch = "x86_64")]
    UnsupportedFeature,
    #[cfg(target_arch = "x86_64")]
    InterruptWindow(&'a abi::WHV_X64_INTERRUPTION_DELIVERABLE_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    Halt,
    #[cfg(target_arch = "x86_64")]
    ApicEoi(&'a abi::WHV_X64_APIC_EOI_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    MsrAccess(&'a abi::WHV_X64_MSR_ACCESS_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    Cpuid(&'a abi::WHV_X64_CPUID_ACCESS_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    Exception(&'a abi::WHV_VP_EXCEPTION_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    Rdtsc(&'a abi::WHV_X64_RDTSC_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    ApicSmiTrap(&'a abi::WHV_X64_APIC_SMI_CONTEXT),
    Hypercall(&'a abi::WHV_HYPERCALL_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    ApicInitSipiTrap(&'a abi::WHV_X64_APIC_INIT_SIPI_CONTEXT),
    #[cfg(target_arch = "x86_64")]
    ApicWriteTrap(&'a abi::WHV_X64_APIC_WRITE_CONTEXT),
    SynicSintDeliverable(&'a abi::WHV_SYNIC_SINT_DELIVERABLE_CONTEXT),
    #[cfg(target_arch = "aarch64")]
    Arm64Reset(&'a abi::WHV_ARM64_RESET_CONTEXT),
    Canceled,
}

#[cfg(target_arch = "aarch64")]
#[derive(Copy, Clone, Debug)]
pub enum ExitReason<'a> {
    None,
    Hypervisor(u32, &'a abi::WHV_RUN_VP_EXIT_CONTEXT_u),
    Canceled,
}

#[derive(Copy, Clone, Debug)]
pub struct Exit<'a> {
    #[cfg(target_arch = "x86_64")]
    pub vp_context: &'a abi::WHV_VP_EXIT_CONTEXT,
    pub reason: ExitReason<'a>,
}

/// Trait implemented by register value types.
pub trait RegisterValue {
    /// Converts the value into the ABI register value.
    fn as_abi(&self) -> abi::WHV_REGISTER_VALUE;

    /// Extracts the value from the ABI register value.
    ///
    /// This may truncate the input, but as long as the ABI value actually
    /// stores a value associated with this register, no data will be lost.
    fn from_abi(value: &abi::WHV_REGISTER_VALUE) -> Self;
}

impl RegisterValue for u128 {
    fn as_abi(&self) -> abi::WHV_REGISTER_VALUE {
        abi::WHV_REGISTER_VALUE((*self).into())
    }

    fn from_abi(value: &abi::WHV_REGISTER_VALUE) -> Self {
        value.0.into()
    }
}

impl RegisterValue for u64 {
    fn as_abi(&self) -> abi::WHV_REGISTER_VALUE {
        abi::WHV_REGISTER_VALUE((*self).into())
    }

    fn from_abi(value: &abi::WHV_REGISTER_VALUE) -> Self {
        let v: u128 = value.0.into();
        v as u64
    }
}

/// Trait implemented by register name types.
pub trait RegisterName {
    /// The value type associated with the register.
    type Value: RegisterValue;

    /// The ABI register name.
    fn as_abi(&self) -> abi::WHV_REGISTER_NAME;
}

impl RegisterName for Register64 {
    type Value = u64;

    fn as_abi(&self) -> abi::WHV_REGISTER_NAME {
        abi::WHV_REGISTER_NAME(*self as u32)
    }
}

impl RegisterName for Register128 {
    type Value = u128;

    fn as_abi(&self) -> abi::WHV_REGISTER_NAME {
        abi::WHV_REGISTER_NAME(*self as u32)
    }
}

#[doc(hidden)]
pub fn inject_helper<T: RegisterName>(_: T, value: &T::Value) -> abi::WHV_REGISTER_VALUE {
    value.as_abi()
}

#[doc(hidden)]
pub fn extract_helper<T: RegisterName>(_: T, value: &abi::WHV_REGISTER_VALUE) -> T::Value {
    T::Value::from_abi(value)
}

#[doc(hidden)]
pub fn zeroed_register_value() -> abi::WHV_REGISTER_VALUE {
    abi::WHV_REGISTER_VALUE::new_zeroed()
}

#[macro_export]
macro_rules! set_registers {
    ($vp:expr, [$(($name:expr, $value:expr)),+ $(,)? ] $(,)? ) => {
        #[expect(clippy::allow_attributes)]
        #[allow(unused_parens)]
        {
            let names = [$($crate::RegisterName::as_abi(&($name))),+];
            let values = [$($crate::inject_helper(($name), &($value))),+];
            ($vp).set_registers(&names, &values)
        }
    }
}

#[macro_export]
macro_rules! get_registers {
    ($vp:expr, [$($name:expr),+ $(,)? ] $(,)? ) => {
        {
            let names = [$($crate::RegisterName::as_abi(&($name))),+];
            let mut values = [$($crate::get_registers!(@def $name)),+];
            ($vp).get_registers(&names, &mut values).map(|_| {
                let mut vs = &values[..];
                #[expect(clippy::allow_attributes)]
                #[allow(unused_assignments)]
                ($({
                    let n = $name;
                    let v = &vs[0];
                    vs = &vs[1..];
                    { $crate::extract_helper(n, v) }
                }),+)
            })
        }
    };
    (@def $_:expr) => { $crate::zeroed_register_value() };
}

#[cfg(test)]
mod tests {
    use super::VpciInterruptTarget;
    use super::VpciInterruptTargetBuf;
    use super::abi;
    use zerocopy::FromZeros;

    /// Reads the target the way WHP does: through the ABI header and the
    /// trailing processor array.
    fn read_as_abi(target: &VpciInterruptTarget) -> (abi::WHV_VPCI_INTERRUPT_TARGET, Vec<u32>) {
        let p = target.as_ptr();
        // SAFETY: `p` points to a complete, initialized header that is
        // followed by `ProcessorCount` initialized `u32`s, all owned by
        // `target`.
        unsafe {
            let header = p.read();
            let processors = std::slice::from_raw_parts(
                (&raw const (*p).Processors).cast::<u32>(),
                header.ProcessorCount as usize,
            );
            (header, processors.to_vec())
        }
    }

    #[test]
    fn vpci_interrupt_target_layout() {
        let many: Vec<u32> = (0..100).collect();
        for processors in [&[][..], &[7][..], &many[..]] {
            let flags = abi::WHvVpciInterruptTargetFlagMulticast;
            let target = VpciInterruptTarget::new(0x41, flags, processors);
            assert_eq!(target.vector(), 0x41);
            assert_eq!(target.flags().0, flags.0);
            assert_eq!(target.processors(), processors);

            let (header, abi_processors) = read_as_abi(&target);
            assert_eq!(header.Vector, 0x41);
            assert_eq!(header.Flags.0, flags.0);
            assert_eq!(header.ProcessorCount as usize, processors.len());
            assert_eq!(abi_processors, processors);
        }
    }

    #[test]
    fn vpci_interrupt_target_from_padded_buffer() {
        // WHP-provided buffers may be larger than the target they hold.
        let target = VpciInterruptTarget::from_buffer(whp_buffer(5, 2, &[10, 11, 0xdead]));
        assert_eq!(target.vector(), 5);
        assert_eq!(target.processors(), &[10, 11]);
    }

    #[test]
    #[should_panic]
    fn vpci_interrupt_target_from_short_buffer() {
        VpciInterruptTarget::from_buffer(whp_buffer(5, 3, &[10, 11]));
    }

    /// Builds a buffer as WHP might return it, with an arbitrary
    /// `ProcessorCount`.
    fn whp_buffer(vector: u32, count: u32, processors: &[u32]) -> VpciInterruptTargetBuf {
        let mut buf = VpciInterruptTargetBuf::new(abi::WHV_VPCI_INTERRUPT_TARGET::new_zeroed());
        buf.head.Vector = vector;
        buf.head.ProcessorCount = count;
        buf.extend_tail_from_slice(processors);
        buf
    }
}
