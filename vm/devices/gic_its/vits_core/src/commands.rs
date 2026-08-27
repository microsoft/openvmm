// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ITS command decoding and execution.

use crate::env::InvalidateTarget;
use crate::env::ItsEnvironment;
use crate::error::ItsError;
use crate::registers::GITS_COMMAND_SIZE;
use crate::tables::CollectionTable;
use crate::tables::DeviceTable;
use crate::tables::InterruptTranslationTable;
use bitfield_struct::bitfield;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::KnownLayout;

/// Packed target word (DW2, and DW3 in `MOVALL`) for collection and
/// redistributor commands.
#[bitfield(u64)]
#[derive(FromBytes, Immutable, KnownLayout)]
struct CommandTarget {
    #[bits(16)]
    collection_id: u32,
    processor_id: u32,
    #[bits(15)]
    _reserved: u64,
    valid: bool,
}

/// `MAPD` DW1: ITT range size (`Size`, EventID bit width minus one).
#[bitfield(u32)]
struct MapdSize {
    #[bits(5)]
    itt_size: u32,
    #[bits(27)]
    _reserved: u32,
}

/// `MAPD` DW2: ITT base address bits `[51:8]` and valid flag.
#[bitfield(u64)]
struct MapdTarget {
    #[bits(8)]
    _reserved0: u64,
    #[bits(44)]
    itt_base: u64,
    #[bits(11)]
    _reserved1: u64,
    valid: bool,
}

/// GICv3 ITS command queue entry. MAPD reuses the EventID and target fields
/// for the ITT size and address. Only MOVALL uses the destination word.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout)]
struct CommandEntry {
    opcode: u8,
    _reserved: [u8; 3],
    device_id: u32,
    event_id: u32,
    interrupt_id: u32,
    target: CommandTarget,
    destination: CommandTarget,
}

const _: () = assert!(size_of::<CommandEntry>() as u64 == GITS_COMMAND_SIZE);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ItsCommand {
    /// MOVI - Move interrupt
    MoveInterrupt {
        device_id: u32,
        event_id: u32,
        collection_id: u32,
    },
    /// INT - Assert interrupt
    Interrupt { device_id: u32, event_id: u32 },
    /// CLEAR - Clear pending interrupt
    ClearInterrupt { device_id: u32, event_id: u32 },
    /// SYNC - Synchronize state with a specific processor
    Sync { processor_id: u32 },
    /// MAPD - Map device to device table
    MapDevice {
        device_id: u32,
        itt_size: u32,
        itt_base: u64,
        valid: bool,
    },
    /// MAPC - Map collection
    MapCollection {
        collection_id: u32,
        processor_id: u32,
        valid: bool,
    },
    /// MAPTI - Map interrupt with specific interrupt_id
    MapInterruptTranslation {
        device_id: u32,
        event_id: u32,
        interrupt_id: u32,
        collection_id: u32,
    },
    /// MAPI - Map interrupt with interrupt_id = event_id
    MapInterrupt {
        device_id: u32,
        event_id: u32,
        collection_id: u32,
    },
    /// INV - Invalidate by device and event
    Invalidate { device_id: u32, event_id: u32 },
    /// INVALL - Invalidate by collection id
    InvalidateAll { collection_id: u32 },
    /// MOVALL - Move all interrupts
    MoveAllInterrupts {
        src_processor_id: u32,
        dst_processor_id: u32,
    },
    /// DISCARD - Remove an interrupt translation
    DiscardInterrupt { device_id: u32, event_id: u32 },
    /// Unknown or unsupported command
    Unknown { cmd_type: u8 },
}

impl ItsCommand {
    fn decode(entry: &CommandEntry) -> Self {
        let device_id = entry.device_id;
        let event_id = entry.event_id;
        let collection_id = entry.target.collection_id();
        let processor_id = entry.target.processor_id();
        let valid = entry.target.valid();

        match entry.opcode {
            // MOVI DeviceID, EventID, ICID
            0x01 => ItsCommand::MoveInterrupt {
                device_id,
                event_id,
                collection_id,
            },

            // INT DeviceID, EventID
            0x03 => ItsCommand::Interrupt {
                device_id,
                event_id,
            },

            // CLEAR DeviceID, EventID
            0x04 => ItsCommand::ClearInterrupt {
                device_id,
                event_id,
            },

            // SYNC RDbase
            0x05 => ItsCommand::Sync { processor_id },

            // MAPD DeviceID, itt_base, Size, V
            0x08 => {
                let size = MapdSize::from(entry.event_id);
                let target = MapdTarget::from(entry.target.into_bits());
                ItsCommand::MapDevice {
                    device_id,
                    itt_size: size.itt_size(),
                    itt_base: target.itt_base(),
                    valid: target.valid(),
                }
            }

            // MAPC ICID, RDbase, V
            0x09 => ItsCommand::MapCollection {
                collection_id,
                processor_id,
                valid,
            },

            // MAPTI DeviceID, EventID, pINTID, ICID
            0x0A => ItsCommand::MapInterruptTranslation {
                device_id,
                event_id,
                interrupt_id: entry.interrupt_id,
                collection_id,
            },

            // MAPI DeviceID, EventID, ICID
            0x0B => ItsCommand::MapInterrupt {
                device_id,
                event_id,
                collection_id,
            },

            // INV DeviceID, EventID
            0x0C => ItsCommand::Invalidate {
                device_id,
                event_id,
            },

            // INVALL ICID
            0x0D => ItsCommand::InvalidateAll { collection_id },

            // MOVALL RDbase1, RDbase2
            0x0E => ItsCommand::MoveAllInterrupts {
                src_processor_id: processor_id,
                dst_processor_id: entry.destination.processor_id(),
            },

            // DISCARD DeviceID, EventID
            0x0F => ItsCommand::DiscardInterrupt {
                device_id,
                event_id,
            },

            cmd_type => ItsCommand::Unknown { cmd_type },
        }
    }
}

pub(crate) fn process_command<E: ItsEnvironment>(
    raw: &[u64; 4],
    device_table: &mut DeviceTable,
    collection_table: &mut CollectionTable,
    itt_table: &mut InterruptTranslationTable,
    env: &mut E,
) -> Result<(), ItsError> {
    let command = ItsCommand::decode(zerocopy::transmute_ref!(raw));

    tracing::debug!(?command, "processing ITS command");

    match command {
        ItsCommand::MoveInterrupt {
            device_id,
            event_id,
            collection_id,
        } => process_move_interrupt(
            device_id,
            event_id,
            collection_id,
            device_table,
            collection_table,
            itt_table,
        ),
        ItsCommand::Sync { processor_id: _ } => {
            // Commands are processed synchronously.
            Ok(())
        }
        ItsCommand::MapDevice {
            device_id,
            itt_size,
            itt_base,
            valid,
        } => process_mapd(
            device_id,
            itt_size,
            itt_base,
            valid,
            device_table,
            itt_table,
        ),
        ItsCommand::MapCollection {
            collection_id,
            processor_id,
            valid,
        } => process_mapc(collection_id, processor_id, valid, collection_table),
        ItsCommand::MapInterruptTranslation {
            device_id,
            event_id,
            interrupt_id,
            collection_id,
        } => process_mapti(
            device_id,
            event_id,
            interrupt_id,
            collection_id,
            device_table,
            collection_table,
            itt_table,
        ),
        ItsCommand::MapInterrupt {
            device_id,
            event_id,
            collection_id,
        } => process_mapti(
            device_id,
            event_id,
            event_id,
            collection_id,
            device_table,
            collection_table,
            itt_table,
        ),
        ItsCommand::Invalidate {
            device_id,
            event_id,
        } => process_inv(device_id, event_id, itt_table, env),
        ItsCommand::InvalidateAll { collection_id } => process_invall(collection_id, env),
        ItsCommand::DiscardInterrupt {
            device_id,
            event_id,
        } => {
            itt_table.unmap_interrupt(device_id, event_id);
            Ok(())
        }
        ItsCommand::Unknown { cmd_type: _ } => Err(ItsError::InvalidCommand),
        ItsCommand::Interrupt { .. }
        | ItsCommand::ClearInterrupt { .. }
        | ItsCommand::MoveAllInterrupts { .. } => Err(ItsError::CommandNotSupported),
    }
}

fn process_mapd(
    device_id: u32,
    itt_size: u32,
    itt_base: u64,
    valid: bool,
    device_table: &mut DeviceTable,
    itt_table: &mut InterruptTranslationTable,
) -> Result<(), ItsError> {
    tracing::debug!(device_id, itt_size, itt_base, valid, "MAPD");

    if device_id > device_table.max_device_id {
        return Err(ItsError::CommandDeviceIdOutOfRange);
    }

    let status = if valid {
        device_table.map_device(device_id)
    } else {
        device_table.unmap_device(device_id)
    };

    if !status {
        return Err(ItsError::CommandError);
    }

    if !valid {
        itt_table.unmap_device(device_id);
    }

    Ok(())
}

fn process_mapc(
    collection_id: u32,
    processor_id: u32,
    valid: bool,
    collection_table: &mut CollectionTable,
) -> Result<(), ItsError> {
    tracing::debug!(collection_id, processor_id, valid, "MAPC");

    if collection_id > collection_table.max_collection_id {
        return Err(ItsError::CommandCollectionIdOutOfRange);
    }

    let status = if valid {
        collection_table.map_collection(collection_id, processor_id)
    } else {
        collection_table.unmap_collection(collection_id)
    };

    if !status {
        return Err(ItsError::CommandError);
    }

    Ok(())
}

fn process_mapti(
    device_id: u32,
    event_id: u32,
    interrupt_id: u32,
    collection_id: u32,
    device_table: &mut DeviceTable,
    collection_table: &mut CollectionTable,
    itt_table: &mut InterruptTranslationTable,
) -> Result<(), ItsError> {
    tracing::debug!(device_id, event_id, interrupt_id, collection_id, "MAPTI");

    if device_id > device_table.max_device_id {
        return Err(ItsError::CommandDeviceIdOutOfRange);
    }

    // ARM IHI 0069, section 5.3.2 permits ignoring the command instead of stalling.
    if !device_table.is_mapped(device_id) {
        tracelimit::event_ratelimited!(
            tracing::Level::DEBUG,
            device_id,
            event_id,
            "ignoring mapping for unmapped device"
        );
        return Ok(());
    }

    if collection_id > collection_table.max_collection_id {
        return Err(ItsError::CommandCollectionIdOutOfRange);
    }

    if !itt_table.map_interrupt(device_id, event_id, interrupt_id, collection_id) {
        return Err(ItsError::CommandError);
    }

    Ok(())
}

fn process_inv<E: ItsEnvironment>(
    device_id: u32,
    event_id: u32,
    itt_table: &InterruptTranslationTable,
    env: &mut E,
) -> Result<(), ItsError> {
    tracing::debug!(device_id, event_id, "INV");

    let Some(interrupt_id) = itt_table.translate_event(device_id, event_id) else {
        return Err(ItsError::CommandInterruptNotMapped);
    };

    env.invalidate(InvalidateTarget::Interrupt(interrupt_id));
    Ok(())
}

fn process_invall<E: ItsEnvironment>(collection_id: u32, env: &mut E) -> Result<(), ItsError> {
    tracing::debug!(collection_id, "INVALL");

    env.invalidate(InvalidateTarget::Collection(collection_id));
    Ok(())
}

fn process_move_interrupt(
    device_id: u32,
    event_id: u32,
    collection_id: u32,
    device_table: &mut DeviceTable,
    collection_table: &mut CollectionTable,
    itt_table: &mut InterruptTranslationTable,
) -> Result<(), ItsError> {
    tracing::debug!(device_id, event_id, collection_id, "MOVI");

    if device_id > device_table.max_device_id {
        return Err(ItsError::CommandDeviceIdOutOfRange);
    }

    if collection_id > collection_table.max_collection_id {
        return Err(ItsError::CommandCollectionIdOutOfRange);
    }

    let Some(interrupt_id) = itt_table.translate_event(device_id, event_id) else {
        return Err(ItsError::CommandInterruptNotMapped);
    };

    if !itt_table.map_interrupt(device_id, event_id, interrupt_id, collection_id) {
        return Err(ItsError::CommandError);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn decode(raw: &[u64; 4]) -> ItsCommand {
        ItsCommand::decode(zerocopy::transmute_ref!(raw))
    }

    #[test]
    fn decodes_packed_mapd_sync_and_movall_fields() {
        // MAPD: Size in DW1[4:0] (ignoring RES0 bit 5), ITT_addr in DW2[51:8]
        // (ignoring RES0 bits [7:0] and [62:52]), and Valid in DW2[63].
        assert_eq!(
            decode(&[
                0x08 | (0x1_0007 << 32),
                (1 << 5) | 13,
                (1 << 63) | (1 << 52) | (0x0ABC_DEF0_1234 << 8) | 0xFF,
                0,
            ]),
            ItsCommand::MapDevice {
                device_id: 0x1_0007,
                itt_size: 13,
                itt_base: 0x0ABC_DEF0_1234,
                valid: true,
            }
        );

        // SYNC and MOVALL: RDbase processor numbers in DW2[47:16] and DW3[47:16].
        assert_eq!(
            decode(&[0x05, 0, (0x1234_5678 << 16) | 0xFFFF, 0]),
            ItsCommand::Sync {
                processor_id: 0x1234_5678,
            }
        );
        assert_eq!(
            decode(&[
                0x0E,
                0,
                (0x1111_2222 << 16) | 0xFFFF,
                (0x3333_4444 << 16) | 0xFFFF,
            ]),
            ItsCommand::MoveAllInterrupts {
                src_processor_id: 0x1111_2222,
                dst_processor_id: 0x3333_4444,
            }
        );
    }
}
