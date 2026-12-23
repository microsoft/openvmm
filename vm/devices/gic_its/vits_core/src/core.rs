// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core register file and command-queue state machine for the virtual ITS.

use crate::cache::TranslationCache;
use crate::commands::process_command;
use crate::env::CommandQueue;
use crate::env::ItsEnvironment;
use crate::env::Translation;
use crate::error::ItsError;
use crate::registers::*;
use crate::tables::CollectionTable;
use crate::tables::DeviceTable;
use crate::tables::InterruptTranslationTable;
use crate::types::DeviceId;
use crate::types::EventId;

fn merge_low_word(current: u64, low_word: u64) -> u64 {
    (current & 0xFFFF_FFFF_0000_0000) | (low_word & 0xFFFF_FFFF)
}

fn merge_high_word(current: u64, high_word: u64) -> u64 {
    (high_word << 32) | (current & 0xFFFF_FFFF)
}

macro_rules! define_registers {
    ($(($name:ident, $offset:ident, $field_ty:ty, $raw_ty:ty, $write_handler:ident)),* $(,)?) => {
        pub(crate) struct ItsRegisters {
            $(pub $name: $field_ty,)*
        }

        impl ItsRegisters {
            pub fn new() -> Self {
                Self {
                    $($name: <$field_ty>::from(0 as $raw_ty),)*
                }
            }
        }

        impl<E: ItsEnvironment> ItsCore<E> {
            fn read(&self, offset: u32, len: u32) -> Result<u64, ItsError> {
                if len == 0 {
                    return Ok(0);
                }

                if (offset % 4 != 0) || !matches!(len, 4 | 8) {
                    return Err(ItsError::InvalidMemoryAccess);
                }

                let value = match offset {
                    $(
                        $offset => u64::from(<$raw_ty>::from(self.regs.$name)),
                        upper if len == 4 && size_of::<$raw_ty>() == 8 && upper == $offset + 4 =>
                            u64::from(<$raw_ty>::from(self.regs.$name)) >> 32,
                    )*
                    _ => return Err(ItsError::InvalidRegisterAccess),
                };

                if len == 4 {
                    Ok(value & 0xFFFF_FFFF)
                } else {
                    Ok(value)
                }
            }

            fn write(&mut self, offset: u32, len: u32, value: u64) -> Result<(), ItsError> {
                if len == 0 {
                    return Ok(());
                }

                if (offset % 4 != 0) || !matches!(len, 4 | 8) {
                    return Err(ItsError::InvalidMemoryAccess);
                }

                match offset {
                    $(
                        $offset if len == 4 && size_of::<$raw_ty>() == 8 => {
                            let current = u64::from(<$raw_ty>::from(self.regs.$name));
                            self.$write_handler(merge_low_word(current, value))?;
                        }
                        $offset => self.$write_handler(value)?,
                        upper if len == 4 && size_of::<$raw_ty>() == 8 && upper == $offset + 4 => {
                            let current = u64::from(<$raw_ty>::from(self.regs.$name));
                            self.$write_handler(merge_high_word(current, value))?;
                        }
                    )*
                    _ => return Err(ItsError::InvalidRegisterAccess),
                }

                Ok(())
            }
        }
    };
}

define_registers! {
    (gits_ctlr, GITS_CTLR_OFFSET, GitsCtlr, u32, set_gits_ctlr),
    (gits_iidr, GITS_IIDR_OFFSET, u32, u32, set_gits_readonly),
    (gits_typer, GITS_TYPER_OFFSET, GitsTyper, u64, set_gits_readonly),
    (gits_cbaser, GITS_CBASER_OFFSET, GitsCbaser, u64, set_gits_cbaser),
    (gits_cwriter, GITS_CWRITER_OFFSET, GitsCwriter, u64, set_gits_cwriter),
    (gits_creadr, GITS_CREADR_OFFSET, GitsCreadr, u64, set_gits_creadr),
    (gits_device_table_baser, GITS_BASER0_OFFSET, GitsBaser, u64, set_gits_device_table_baser),
    (gits_collection_table_baser, GITS_BASER1_OFFSET, GitsBaser, u64, set_gits_collection_table_baser),
    (gits_pidr2, GITS_PIDR2_OFFSET, u32, u32, set_gits_readonly),
}

/// Virtual GICv3 ITS control-plane state machine.
pub struct ItsCore<E: ItsEnvironment> {
    env: E,
    enabled: bool,
    regs: ItsRegisters,
    device_table: DeviceTable,
    collection_table: CollectionTable,
    interrupt_translation_table: InterruptTranslationTable,
    translation_cache: TranslationCache,
    command_queue: Option<CommandQueue>,
}

impl<E: ItsEnvironment> ItsCore<E> {
    /// Creates a new [`ItsCore`] initialized to its architectural reset state.
    pub fn new(env: E) -> Self {
        let max_device_id = ((1u64 << (u64::from(GITS_TYPER_DEVBITS) + 1)) - 1) as u32;

        Self {
            env,
            enabled: false,
            regs: ItsRegisters::new(),
            device_table: DeviceTable::new(max_device_id),
            // initialize() leaves GITS_TYPER.CIL clear, so accept all 16-bit collection IDs.
            collection_table: CollectionTable::new(u16::MAX.into()),
            interrupt_translation_table: InterruptTranslationTable::new(),
            translation_cache: TranslationCache::new(),
            command_queue: None,
        }
        .initialize()
    }

    /// Returns a reference to the host environment.
    pub fn env(&self) -> &E {
        &self.env
    }

    /// Returns a mutable reference to the host environment.
    pub fn env_mut(&mut self) -> &mut E {
        &mut self.env
    }

    /// Reads an ITS control register at `offset` with access width `len`.
    pub fn read_mmio(&self, offset: u32, len: u32) -> Result<u64, ItsError> {
        self.read(offset, len)
    }

    /// Writes `value` to an ITS control register at `offset` with access width `len`.
    pub fn write_mmio(&mut self, offset: u32, len: u32, value: u64) -> Result<(), ItsError> {
        self.write(offset, len, value)
    }

    fn initialize(mut self) -> Self {
        // Read-only identification registers
        self.regs.gits_iidr = GITS_IIDR_MSFT;
        self.regs.gits_pidr2 = GITS_PIDR2_GICV3;
        self.regs.gits_typer = GitsTyper::new()
            .with_physical(true)
            .with_itt_entry_size(GITS_TYPER_ITTE_SIZE)
            .with_id_bits(GITS_TYPER_IDBITS)
            .with_dev_bits(GITS_TYPER_DEVBITS);

        // Command queue reset values
        self.regs.gits_cbaser = GitsCbaser::new();
        self.regs.gits_cwriter = GitsCwriter::new();
        self.regs.gits_creadr = GitsCreadr::new();

        // Table base register reset values
        let gits_baser = GitsBaser::new()
            .with_table_type(GITS_BASER_TYPE_NONE)
            .with_outer_cache(GITS_BASER_CACHE_SAME_AS_INNER)
            .with_inner_cache(GITS_BASER_CACHE_RA_WB)
            .with_shareability(GITS_BASER_INNER_SHAREABLE);

        self.regs.gits_device_table_baser = gits_baser.with_table_type(GITS_BASER_TYPE_DEVICE);
        self.regs.gits_collection_table_baser =
            gits_baser.with_table_type(GITS_BASER_TYPE_COLLECTION);

        // Control register reset value
        self.regs.gits_ctlr = GitsCtlr::new().with_quiescent(true);
        self.enabled = false;

        tracing::debug!(gits_typer = ?self.regs.gits_typer, "initialized ITS");

        self
    }

    fn set_gits_ctlr(&mut self, value: u64) -> Result<(), ItsError> {
        let its_enabled = GitsCtlr::from(value as u32).enabled();
        self.regs.gits_ctlr = GitsCtlr::new()
            .with_quiescent(true)
            .with_enabled(its_enabled);
        self.enabled = its_enabled;
        tracing::debug!(gits_ctlr = ?self.regs.gits_ctlr, "updated GITS_CTLR");
        Ok(())
    }

    fn set_gits_readonly(&mut self, _value: u64) -> Result<(), ItsError> {
        Err(ItsError::InvalidRegisterAccess)
    }

    fn set_gits_cbaser(&mut self, value: u64) -> Result<(), ItsError> {
        if self.enabled {
            return Ok(());
        }

        let cbaser = GitsCbaser::from(value);
        self.regs.gits_cbaser = cbaser;

        if cbaser.valid() {
            let queue = CommandQueue {
                base_gpa: cbaser.base_gpa(),
                size_bytes: cbaser.size_bytes(),
            };
            if self.command_queue != Some(queue) {
                self.command_queue = Some(queue);
                self.env.command_queue_changed(Some(queue));

                tracing::debug!(
                    base_gpa = queue.base_gpa,
                    size_bytes = queue.size_bytes,
                    "command queue mapped"
                );
            }
        } else if self.command_queue.is_some() {
            self.command_queue = None;
            self.env.command_queue_changed(None);

            tracing::debug!("command queue unmapped");
        }

        Ok(())
    }

    fn set_gits_cwriter(&mut self, value: u64) -> Result<(), ItsError> {
        self.regs.gits_cwriter = GitsCwriter::from(value);

        tracing::debug!(
            cwriter = ?self.regs.gits_cwriter,
            creadr = ?self.regs.gits_creadr,
            "updated GITS_CWRITER"
        );

        if self.enabled {
            self.process_command_queue()?;
        }

        Ok(())
    }

    fn process_command_queue(&mut self) -> Result<(), ItsError> {
        let Some(queue) = self.command_queue else {
            return Ok(());
        };

        if queue.size_bytes == 0 {
            return Ok(());
        }

        let start_offset = self.regs.gits_creadr.index();
        let end_offset = self.regs.gits_cwriter.index();
        let max_entries = queue.size_bytes / GITS_COMMAND_SIZE;
        if start_offset >= max_entries || end_offset >= max_entries {
            return Err(ItsError::InvalidMemoryAccess);
        }

        if start_offset == end_offset {
            return Ok(());
        }

        let mut commands_processed = 0u64;
        let mut current_offset = start_offset;
        while current_offset != end_offset {
            let command = self.read_command_at_offset(&queue, current_offset, max_entries)?;

            process_command(
                &command,
                &mut self.device_table,
                &mut self.collection_table,
                &mut self.interrupt_translation_table,
                &mut self.env,
            )?;

            current_offset = (current_offset + 1) % max_entries;
            commands_processed += 1;
        }

        self.update_translation_cache();
        self.flush_translation_cache();

        self.regs.gits_creadr = GitsCreadr::new().with_index(current_offset);

        tracing::debug!(
            commands_processed,
            start_offset,
            end_offset,
            "processed ITS command queue"
        );

        Ok(())
    }

    fn read_command_at_offset(
        &self,
        queue: &CommandQueue,
        offset: u64,
        max_entries: u64,
    ) -> Result<[u64; 4], ItsError> {
        if offset >= max_entries {
            return Err(ItsError::InvalidMemoryAccess);
        }

        let gpa = queue.base_gpa + offset * GITS_COMMAND_SIZE;

        self.env.read_command(gpa).map_err(|err| {
            tracelimit::warn_ratelimited!(gpa, ?err, "failed to read ITS command");
            ItsError::InvalidMemoryAccess
        })
    }

    fn set_gits_creadr(&mut self, value: u64) -> Result<(), ItsError> {
        if self.enabled {
            return Ok(());
        }

        self.regs.gits_creadr = GitsCreadr::from(value);

        Ok(())
    }

    fn set_gits_device_table_baser(&mut self, value: u64) -> Result<(), ItsError> {
        if self.enabled {
            return Ok(());
        }

        self.regs.gits_device_table_baser = self.regs.gits_device_table_baser.write_guest(value);
        Ok(())
    }

    fn set_gits_collection_table_baser(&mut self, value: u64) -> Result<(), ItsError> {
        if self.enabled {
            return Ok(());
        }

        self.regs.gits_collection_table_baser =
            self.regs.gits_collection_table_baser.write_guest(value);
        Ok(())
    }

    /// Subscribes to translation updates for an interrupt.
    ///
    /// The host is told the interrupt's current translation immediately, and
    /// again whenever a command changes it.
    pub fn subscribe_interrupt(&mut self, device_id: DeviceId, event_id: EventId) {
        self.translation_cache.insert_interrupt(device_id, event_id);
        self.update_translation_cache();
        self.flush_translation_cache();
    }

    /// Unsubscribes from translation updates for an interrupt.
    pub fn unsubscribe_interrupt(&mut self, device_id: DeviceId, event_id: EventId) {
        self.translation_cache.remove_interrupt(device_id, event_id);
    }

    /// Re-resolves every subscribed interrupt, marking those whose translation
    /// has changed.
    ///
    /// This is what handles fan-out: a single `MAPC` or `MOVALL` can retarget
    /// many interrupts at once, and there is no reverse index from a collection
    /// back to its translation table entries.
    fn update_translation_cache(&mut self) {
        for (device_id, event_id) in self.translation_cache.subscribed_interrupts() {
            let translation = self.translate_interrupt(device_id, event_id);
            self.translation_cache
                .update_translation(device_id, event_id, translation);
        }
    }

    /// Resolves `(device_id, event_id)` through the shadow ITT and collection
    /// tables.
    pub fn translate_interrupt(
        &self,
        device_id: DeviceId,
        event_id: EventId,
    ) -> Option<Translation> {
        if !self.device_table.is_mapped(device_id) {
            return None;
        }

        let entry = self
            .interrupt_translation_table
            .get_entry(device_id, event_id)?;

        let interrupt_id = entry.interrupt_id;
        let collection_id = entry.collection_id;

        let entry = self.collection_table.get_collection(collection_id)?;

        Some(Translation {
            processor_id: entry.processor_id,
            interrupt_id,
        })
    }

    /// Reports every changed translation to the host.
    pub fn flush_translation_cache(&mut self) {
        self.translation_cache.flush(&mut self.env);
    }
}
