// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Table-based decoding.

use super::StructMetadata;
use super::TableEncoder;
use crate::Error;
use crate::FieldDecode;
use crate::MessageDecode;
use crate::inplace::InplaceOption;
use crate::protobuf::FieldReader;
use crate::protobuf::MessageReader;
use alloc::slice;
use alloc::vec;
use core::marker::PhantomData;
use core::mem::MaybeUninit;

/// Calls `f` on `item`, splitting the pointer and initialized flag out.
///
/// # Safety
///
/// `f` has exclusive access to the storage during the call. It must respect
/// the initial flag and, on any normal return (including `Err`), leave the
/// flag set only if the storage holds an owned, fully initialized `T`.
unsafe fn run_inplace<T, R>(
    item: &mut InplaceOption<'_, T>,
    f: impl FnOnce(*mut u8, &mut bool) -> R,
) -> R {
    let mut initialized = item.forget();
    let base = item.as_mut_ptr().cast::<u8>();
    let r = f(base, &mut initialized);
    if initialized {
        // SAFETY: the caller ensures that `item` is initialized.
        unsafe { item.set_init_unchecked() };
    }
    r
}

impl<'de, T, R> MessageDecode<'de, T, R> for TableEncoder
where
    T: StructDecodeMetadata<'de, R>,
{
    fn read_message(
        item: &mut InplaceOption<'_, T>,
        reader: MessageReader<'de, '_, R>,
    ) -> crate::Result<()> {
        // SAFETY: T guarantees that the metadata is valid.
        unsafe {
            run_inplace(item, |base, initialized| {
                read_fields(
                    T::NUMBERS,
                    T::DECODERS,
                    T::OFFSETS,
                    base,
                    initialized,
                    reader,
                )
            })
        }
    }
}

impl<'de, T, R> FieldDecode<'de, T, R> for TableEncoder
where
    T: StructDecodeMetadata<'de, R>,
{
    // Override the default implementation to use the table decoder directly.
    // This saves code size by avoiding extra stub functions and vtables.
    const ENTRY: DecoderEntry<'de, T, R> = DecoderEntry::table();

    fn read_field(
        item: &mut InplaceOption<'_, T>,
        reader: FieldReader<'de, '_, R>,
    ) -> crate::Result<()> {
        // SAFETY: T guarantees that the metadata is valid.
        unsafe {
            run_inplace(item, |base, initialized| {
                read_message(
                    T::NUMBERS,
                    T::DECODERS,
                    T::OFFSETS,
                    base,
                    initialized,
                    reader,
                )
            })
        }
    }

    fn default_field(item: &mut InplaceOption<'_, T>) -> crate::Result<()> {
        // SAFETY: T guarantees that the metadata is valid.
        unsafe {
            run_inplace(item, |base, initialized| {
                default_fields(T::DECODERS, T::OFFSETS, base, initialized)
            })
        }
    }
}

/// Read a field as a message from the provided field metadata.
///
/// On return, `struct_initialized` is updated to reflect whether the struct is
/// fully initialized. On failure, any partially initialized fields are dropped.
///
/// # Safety
///
/// `numbers`, `decoders`, and `offsets` must describe every field of the
/// struct at `base` exactly once, with each decoder correct for its aligned
/// field's type and `R`. The reader's data must outlive the decoding lifetime
/// of each entry. Initializing every field must initialize the struct. `base`
/// must be valid for reads and writes of the struct, suitably aligned, and not
/// otherwise accessed for the duration of the call. `*struct_initialized` must
/// be `true` if and only if the struct at `base` is fully initialized.
#[doc(hidden)] // only used publicly in mesh_derive
pub unsafe fn read_message<R>(
    numbers: &[u32],
    decoders: &[ErasedDecoderEntry],
    offsets: &[usize],
    base: *mut u8,
    struct_initialized: &mut bool,
    reader: FieldReader<'_, '_, R>,
) -> Result<(), Error> {
    assert_eq!(numbers.len(), decoders.len());
    assert_eq!(numbers.len(), offsets.len());
    // SAFETY: the pointers come from slices of length `numbers.len()` (checked
    // above), and the caller guarantees the remaining requirements.
    unsafe {
        // Convert the slices to pointers and a single length to shrink
        // code size.
        read_message_by_ptr(
            numbers.len(),
            numbers.as_ptr(),
            decoders.as_ptr(),
            offsets.as_ptr(),
            base,
            struct_initialized,
            reader,
        )
    }
}

/// Like [`read_message`], but takes raw parts to minimize code size.
///
/// # Safety
///
/// `numbers`, `decoders`, and `offsets` must each be valid for reads of
/// `count` elements. Additionally, the requirements of [`read_message`] apply
/// to the slices they describe.
// Don't inline this since it is used by every table decoder instantiation.
#[inline(never)]
unsafe fn read_message_by_ptr<R>(
    count: usize,
    numbers: *const u32,
    decoders: *const ErasedDecoderEntry,
    offsets: *const usize,
    base: *mut u8,
    struct_initialized: &mut bool,
    reader: FieldReader<'_, '_, R>,
) -> Result<(), Error> {
    // SAFETY: the caller guarantees that the pointers are valid for `count`
    // elements and that the resulting slices, `base`, and
    // `struct_initialized` satisfy `read_fields_inline`'s requirements.
    unsafe {
        read_fields_inline(
            slice::from_raw_parts(numbers, count),
            slice::from_raw_parts(decoders, count),
            slice::from_raw_parts(offsets, count),
            base,
            struct_initialized,
            reader.message()?,
        )
    }
}

/// Read a message from the provided field metadata.
///
/// # Safety
///
/// Same as [`read_message`].
unsafe fn read_fields<R>(
    numbers: &[u32],
    decoders: &[ErasedDecoderEntry],
    offsets: &[usize],
    base: *mut u8,
    struct_initialized: &mut bool,
    reader: MessageReader<'_, '_, R>,
) -> Result<(), Error> {
    assert_eq!(numbers.len(), decoders.len());
    assert_eq!(numbers.len(), offsets.len());
    // SAFETY: the pointers come from slices of length `numbers.len()` (checked
    // above), and the caller guarantees the remaining requirements.
    unsafe {
        // Convert the slices to pointers and a single length to shrink
        // code size.
        read_fields_by_ptr(
            numbers.len(),
            numbers.as_ptr(),
            decoders.as_ptr(),
            offsets.as_ptr(),
            base,
            struct_initialized,
            reader,
        )
    }
}

/// Like [`read_fields`], but takes raw parts to minimize code size.
///
/// # Safety
///
/// `numbers`, `decoders`, and `offsets` must each be valid for reads of
/// `count` elements. Additionally, the requirements of [`read_fields`] apply
/// to the slices they describe.
// Don't inline this since it is used by every table decoder instantiation.
#[inline(never)]
unsafe fn read_fields_by_ptr<R>(
    count: usize,
    numbers: *const u32,
    decoders: *const ErasedDecoderEntry,
    offsets: *const usize,
    base: *mut u8,
    struct_initialized: &mut bool,
    reader: MessageReader<'_, '_, R>,
) -> Result<(), Error> {
    // SAFETY: the caller guarantees that the pointers are valid for `count`
    // elements and that the resulting slices, `base`, and
    // `struct_initialized` satisfy `read_fields_inline`'s requirements.
    unsafe {
        read_fields_inline(
            slice::from_raw_parts(numbers, count),
            slice::from_raw_parts(decoders, count),
            slice::from_raw_parts(offsets, count),
            base,
            struct_initialized,
            reader,
        )
    }
}

/// Reads fields from the provided field metadata.
///
/// # Safety
///
/// Same as [`read_message`], except that `decoders` and `offsets` may be
/// longer than `numbers` (extra elements are ignored).
unsafe fn read_fields_inline<R>(
    numbers: &[u32],
    decoders: &[ErasedDecoderEntry],
    offsets: &[usize],
    base: *mut u8,
    struct_initialized: &mut bool,
    reader: MessageReader<'_, '_, R>,
) -> Result<(), Error> {
    const STACK_LIMIT: usize = 32;
    let mut field_init_static;
    let mut field_init_dynamic;
    let field_inits = if numbers.len() <= STACK_LIMIT {
        field_init_static = [false; STACK_LIMIT];
        field_init_static[..numbers.len()].fill(*struct_initialized);
        &mut field_init_static[..numbers.len()]
    } else {
        field_init_dynamic = vec![*struct_initialized; numbers.len()];
        &mut field_init_dynamic[..]
    };

    // SAFETY: the caller guarantees the metadata and `base` are valid, and
    // each element of `field_inits` was set to `*struct_initialized`, which
    // the caller guarantees is the initialization state of every field.
    let r = unsafe { read_fields_inner(numbers, decoders, offsets, base, field_inits, reader) };
    *struct_initialized = true;
    if r.is_err() && !field_inits.iter().all(|&b| b) {
        // Drop any initialized fields.
        for ((field_init, &offset), decoder) in field_inits.iter_mut().zip(offsets).zip(decoders) {
            if *field_init {
                // SAFETY: the caller guarantees that `offset` is the offset of
                // a field within the struct at `base` and that `decoder` is for
                // its type. `read_fields_inner` keeps `field_init` accurate even
                // on failure, so this field is initialized. The struct is
                // marked uninitialized below, so the field is not dropped again.
                unsafe {
                    decoder.drop_field(base.add(offset));
                }
            }
        }
        *struct_initialized = false;
    }
    r
}

/// Reads fields from the provided field metadata, but does not drop any fields
/// of a partially initialized message on failure.
///
/// On return (success or failure), `field_init[i]` is `true` if and only if
/// field `i` is initialized. On success, all fields are initialized.
///
/// # Safety
///
/// Same as [`read_fields_inline`], except that instead of a single
/// `struct_initialized` flag, `field_init[i]` must be `true` if and only if
/// field `i` of the struct at `base` is initialized, and `field_init` must be
/// at least as long as `numbers`.
unsafe fn read_fields_inner<R>(
    numbers: &[u32],
    decoders: &[ErasedDecoderEntry],
    offsets: &[usize],
    base: *mut u8,
    field_init: &mut [bool],
    reader: MessageReader<'_, '_, R>,
) -> Result<(), Error> {
    let decoders = &decoders[..numbers.len()];
    let offsets = &offsets[..numbers.len()];
    let field_init = &mut field_init[..numbers.len()];
    for field in reader {
        let (number, reader) = field?;
        if let Some(index) = numbers.iter().position(|&n| n == number) {
            let decoder = &decoders[index];
            // SAFETY: the caller guarantees that `offsets[index]` is the
            // offset of a field within the struct at `base`, that `decoder` is
            // for that field's type and resource type `R`, and that
            // `field_init[index]` is that field's initialization state.
            unsafe {
                decoder.read_field(base.add(offsets[index]), &mut field_init[index], reader)?;
            }
        }
    }
    for ((field_init, &offset), decoder) in field_init.iter_mut().zip(offsets).zip(decoders) {
        if !*field_init {
            // SAFETY: the caller guarantees that `offset` is the offset of a
            // field within the struct at `base` and that `decoder` is for that
            // field's type, and `field_init` is its (false) initialization
            // state.
            unsafe {
                decoder.default_field(base.add(offset), field_init)?;
            }
            assert!(*field_init);
        }
    }
    Ok(())
}

/// Sets fields to their default values from the provided field metadata.
///
/// On return, `struct_initialized` is updated to reflect whether the struct is
/// fully initialized. On failure, any partially initialized fields are dropped.
///
/// # Safety
///
/// `decoders` and `offsets` must describe every field of the struct at `base`,
/// with each decoder correct for its field's type, such that initializing
/// every field initializes the struct. `base` must be valid for reads and
/// writes of the struct, suitably aligned, and not otherwise accessed for the
/// duration of the call. `*struct_initialized` must be `true` if and only if
/// the struct at `base` is fully initialized.
unsafe fn default_fields(
    decoders: &[ErasedDecoderEntry],
    offsets: &[usize],
    base: *mut u8,
    struct_initialized: &mut bool,
) -> Result<(), Error> {
    assert_eq!(decoders.len(), offsets.len());
    // SAFETY: the pointers come from slices of length `decoders.len()`
    // (checked above), and the caller guarantees the remaining requirements.
    unsafe {
        default_fields_by_ptr(
            decoders.len(),
            decoders.as_ptr(),
            offsets.as_ptr(),
            base,
            struct_initialized,
        )
    }
}

/// Like [`default_fields`], but takes raw parts to minimize code size.
///
/// # Safety
///
/// `decoders` and `offsets` must each be valid for reads of `count` elements.
/// Additionally, the requirements of [`default_fields`] apply to the slices
/// they describe.
#[inline(never)]
unsafe fn default_fields_by_ptr(
    count: usize,
    decoders: *const ErasedDecoderEntry,
    offsets: *const usize,
    base: *mut u8,
    struct_initialized: &mut bool,
) -> Result<(), Error> {
    // SAFETY: the caller guarantees that the pointers are valid for `count`
    // elements and that the resulting slices, `base`, and
    // `struct_initialized` satisfy `default_fields_inline`'s requirements.
    unsafe {
        default_fields_inline(
            slice::from_raw_parts(decoders, count),
            slice::from_raw_parts(offsets, count),
            base,
            struct_initialized,
        )
    }
}

/// # Safety
///
/// Same as [`default_fields`], except that the slice lengths may differ
/// (extra elements of the longer slice are ignored).
unsafe fn default_fields_inline(
    decoders: &[ErasedDecoderEntry],
    offsets: &[usize],
    base: *mut u8,
    struct_initialized: &mut bool,
) -> Result<(), Error> {
    for (i, (&offset, decoder)) in offsets.iter().zip(decoders).enumerate() {
        let mut field_initialized = *struct_initialized;
        // SAFETY: the caller guarantees that `offset` is the offset of a field
        // within the struct at `base` and that `decoder` is for that field's
        // type. Fields before `i` were initialized by previous iterations, and
        // this and later fields are initialized if and only if
        // `*struct_initialized`, so `field_initialized` is accurate.
        let r = unsafe { decoder.default_field(base.add(offset), &mut field_initialized) };
        if let Err(err) = r {
            if !field_initialized || !*struct_initialized {
                // Drop initialized fields.
                let initialized_until = i;
                for (i, (&offset, decoder)) in offsets.iter().zip(decoders).enumerate() {
                    if i < initialized_until
                        || (i == initialized_until && field_initialized)
                        || (i > initialized_until && *struct_initialized)
                    {
                        // SAFETY: the decoder is valid according to the caller, and the field is initialized.
                        unsafe {
                            decoder.drop_field(base.add(offset));
                        }
                    }
                }
                *struct_initialized = false;
            }
            return Err(err);
        }
        assert!(field_initialized);
    }
    *struct_initialized = true;
    Ok(())
}

/// The struct metadata for decoding a struct.
///
/// # Safety
///
/// The implementor must ensure that `DECODERS` has one entry per field
/// described by [`StructMetadata`], in the same order, that each entry is a
/// decoder for that field's exact type, resource type `R` and lifetime `'de`,
/// and that if every field is initialized, then the struct value is valid.
pub unsafe trait StructDecodeMetadata<'de, R>: StructMetadata {
    /// The list of decoder vtables.
    const DECODERS: &'static [ErasedDecoderEntry];
}

/// An entry in the decoder table.
///
/// This contains the metadata necessary to apply an decoder to a field.
///
/// This cannot be instantiated directly; use [`FieldDecode::ENTRY`] to get an
/// instance for a particular decoder.
pub struct DecoderEntry<'a, T, R>(
    ErasedDecoderEntry,
    PhantomData<fn(&mut T, &mut R, &'a mut ())>,
);

impl<'a, T, R> DecoderEntry<'a, T, R> {
    /// # Safety
    /// The erased entry must be valid for `T`, `R` and decoding lifetime `'a`.
    pub(crate) const unsafe fn new_unchecked(entry: ErasedDecoderEntry) -> Self {
        Self(entry, PhantomData)
    }

    pub(crate) const fn custom<E: FieldDecode<'a, T, R>>() -> Self {
        Self(
            ErasedDecoderEntry(
                core::ptr::from_ref(
                    const {
                        &StaticDecoderVtable {
                            read_fn: read_field_dyn::<T, R, E>,
                            default_fn: default_field_dyn::<T, R, E>,
                            drop_fn: if core::mem::needs_drop::<T>() {
                                Some(drop_field_dyn::<T>)
                            } else {
                                None
                            },
                        }
                    },
                )
                .cast(),
            ),
            PhantomData,
        )
    }

    const fn table() -> Self
    where
        T: StructDecodeMetadata<'a, R>,
    {
        Self(
            ErasedDecoderEntry(
                core::ptr::from_ref(
                    const {
                        &DecoderTable {
                            count: T::NUMBERS.len(),
                            numbers: T::NUMBERS.as_ptr(),
                            decoders: T::DECODERS.as_ptr(),
                            offsets: T::OFFSETS.as_ptr(),
                        }
                    },
                )
                .cast::<()>()
                .wrapping_byte_add(ENTRY_IS_TABLE),
            ),
            PhantomData,
        )
    }

    /// Erases the type of the decoder entry.
    pub const fn erase(&self) -> ErasedDecoderEntry {
        self.0
    }
}

/// An entry in a [`StructDecodeMetadata::DECODERS`] table.
//
// Internally, this is a pointer to either a vtable or a table.
// The low bit is used to distinguish between the two.
#[derive(Copy, Clone, Debug)]
pub struct ErasedDecoderEntry(*const ());

// SAFETY: the entry is a pointer to immutable `'static` data (a vtable of
// function pointers, or a table of pointers to immutable `'static` slices of
// integers and further entries), which can be accessed from any thread.
unsafe impl Send for ErasedDecoderEntry {}
// SAFETY: as above; the pointed-to data is never mutated.
unsafe impl Sync for ErasedDecoderEntry {}

const ENTRY_IS_TABLE: usize = 1;

// The tag bit must be free in pointers to both vtables and tables.
const _: () = assert!(align_of::<ErasedDecoderEntry>() > ENTRY_IS_TABLE);
const _: () = assert!(align_of::<StaticDecoderVtable<'_, ()>>() > ENTRY_IS_TABLE);
const _: () = assert!(align_of::<DecoderTable>() > ENTRY_IS_TABLE);

impl ErasedDecoderEntry {
    /// Decodes the entry into either a vtable or a table.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the decoder was for resource type `R` and
    /// lifetime `'de`, or that it only uses the returned vtable's `default_fn`
    /// and `drop_fn`, whose types do not depend on `R` or `'de`.
    unsafe fn decode<'de, R>(&self) -> Result<&StaticDecoderVtable<'de, R>, &DecoderTable> {
        // SAFETY: entries are only constructed by `DecoderEntry::custom` and
        // `DecoderEntry::table`, which point to `'static` constants: an
        // untagged `StaticDecoderVtable` (whose `repr(C)` layout does not
        // depend on `R` or `'de`, with the caller guaranteeing that `read_fn`
        // is only used with the correct `R` and `'de`), or a `DecoderTable`
        // tagged with `ENTRY_IS_TABLE`.
        unsafe {
            if self.0.addr() & ENTRY_IS_TABLE == 0 {
                Ok(&*self.0.cast::<StaticDecoderVtable<'_, R>>())
            } else {
                Err(&*self
                    .0
                    .wrapping_byte_sub(ENTRY_IS_TABLE)
                    .cast::<DecoderTable>())
            }
        }
    }

    /// Reads a field using the decoder metadata.
    ///
    /// On return, `*init` is updated to reflect whether the value is
    /// initialized.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the decoder was created for some type `T`,
    /// resource type `R`, and decoding lifetime `'de`, and that the reader's
    /// data outlives `'de`. `ptr` must point to storage for a `T` that is
    /// suitably aligned, valid for reads and writes, and not otherwise
    /// accessed for the duration of the call. `*init` must be `true` if and
    /// only if the `T` is initialized.
    pub unsafe fn read_field<R>(
        &self,
        ptr: *mut u8,
        init: &mut bool,
        reader: FieldReader<'_, '_, R>,
    ) -> Result<(), Error> {
        // SAFETY: the caller guarantees the entry is for `T` and resource type
        // `R`, and that `ptr` and `init` describe storage for a `T`. A table
        // entry was built from `T`'s `StructDecodeMetadata`, whose pointers
        // are valid for `count` elements and describe every field of `T`.
        unsafe {
            match self.decode::<R>() {
                Ok(vtable) => (vtable.read_fn)(ptr, init, reader),
                Err(table) => read_message_by_ptr(
                    table.count,
                    table.numbers,
                    table.decoders,
                    table.offsets,
                    ptr,
                    init,
                    reader,
                ),
            }
        }
    }

    /// Initializes a value to its default state using the decoder metadata.
    ///
    /// On return, `*init` is updated to reflect whether the value is
    /// initialized.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the decoder was created for some type `T`,
    /// and that `ptr` points to storage for a `T` that is suitably aligned,
    /// valid for reads and writes, and not otherwise accessed for the duration
    /// of the call. `*init` must be `true` if and only if the `T` is
    /// initialized.
    pub unsafe fn default_field(&self, ptr: *mut u8, init: &mut bool) -> Result<(), Error> {
        // SAFETY: only `default_fn` is used, which does not depend on `R`. The
        // caller guarantees the entry is for `T` and that `ptr` and `init`
        // describe storage for a `T`. A table entry was built from `T`'s
        // `StructDecodeMetadata`, whose pointers are valid for `count`
        // elements and describe every field of `T`.
        unsafe {
            match self.decode::<()>() {
                Ok(vtable) => (vtable.default_fn)(ptr, init),
                Err(table) => {
                    default_fields_by_ptr(table.count, table.decoders, table.offsets, ptr, init)
                }
            }
        }
    }

    /// Drops a value in place using the decoder metadata.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the decoder was created for some type `T`,
    /// and that `ptr` points to an initialized `T` that is valid to drop in
    /// place (as for [`core::ptr::drop_in_place`]). The value must not be used
    /// or dropped again afterward.
    pub unsafe fn drop_field(&self, ptr: *mut u8) {
        // SAFETY: only `drop_fn` is used, which does not depend on `R`. The
        // caller guarantees the entry is for `T` and that `ptr` is an
        // initialized `T` to drop. A table entry was built from `T`'s
        // `StructDecodeMetadata`, whose `'static` slices have `count` elements
        // describing every (initialized) field of `T`, each dropped once.
        unsafe {
            match self.decode::<()>() {
                Ok(vtable) => {
                    if let Some(drop_fn) = vtable.drop_fn {
                        drop_fn(ptr);
                    }
                }
                Err(table) => {
                    for i in 0..table.count {
                        let offset = *table.offsets.add(i);
                        let decoder = &*table.decoders.add(i);
                        decoder.drop_field(ptr.add(offset));
                    }
                }
            }
        }
    }
}

/// The raw parts of a type's [`StructDecodeMetadata`] slices, all of length
/// `count`.
struct DecoderTable {
    count: usize,
    numbers: *const u32,
    decoders: *const ErasedDecoderEntry,
    offsets: *const usize,
}

/// A vtable for decoding a message.
#[repr(C)] // to ensure the layout is the same regardless of R
struct StaticDecoderVtable<'de, R> {
    read_fn: unsafe fn(*mut u8, init: &mut bool, FieldReader<'de, '_, R>) -> Result<(), Error>,
    default_fn: unsafe fn(*mut u8, init: &mut bool) -> Result<(), Error>,
    drop_fn: Option<unsafe fn(*mut u8)>,
}

/// # Safety
///
/// `field` must point to storage for a `T` that is suitably aligned, valid for
/// reads and writes, and not otherwise accessed for the duration of the call.
/// `*init` must be `true` if and only if the `T` is initialized.
unsafe fn read_field_dyn<'a, T, R, E: FieldDecode<'a, T, R>>(
    field: *mut u8,
    init: &mut bool,
    reader: FieldReader<'a, '_, R>,
) -> Result<(), Error> {
    // SAFETY: `field` is valid and points to a valid `MaybeUninit<T>` according
    // to the caller.
    let field = unsafe { &mut *field.cast::<MaybeUninit<T>>() };
    let mut field = if *init {
        // SAFETY: the caller attests that the field is initialized.
        unsafe { InplaceOption::new_init_unchecked(field) }
    } else {
        InplaceOption::uninit(field)
    };
    let r = E::read_field(&mut field, reader);
    *init = field.forget();
    r
}

/// # Safety
///
/// Same as [`read_field_dyn`].
unsafe fn default_field_dyn<'a, T, R, E: FieldDecode<'a, T, R>>(
    field: *mut u8,
    init: &mut bool,
) -> Result<(), Error> {
    // SAFETY: `field` is valid and points to a valid `MaybeUninit<T>` according
    // to the caller.
    let field = unsafe { &mut *field.cast::<MaybeUninit<T>>() };
    let mut field = if *init {
        // SAFETY: the caller attests that the field is initialized.
        unsafe { InplaceOption::new_init_unchecked(field) }
    } else {
        InplaceOption::uninit(field)
    };
    let r = E::default_field(&mut field);
    *init = field.forget();
    r
}

/// # Safety
///
/// `field` must point to an initialized `T` that is valid to drop in place (as
/// for [`core::ptr::drop_in_place`]), and it must not be used afterward.
unsafe fn drop_field_dyn<T>(field: *mut u8) {
    let field = field.cast::<T>();
    // SAFETY: `field` is valid and points to a valid `T` according to the
    // caller.
    unsafe { field.drop_in_place() }
}
