// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// Implements DirectoryInformation for a type.
///
/// Takes inputs in the form `type, attr, tag;`, where `attr` is the struct field from which
/// `file_attributes` is returned, and `tag` is the field from which `reparse_tag` is returned.
macro_rules! impl_directory_information {
    ($($type:ty, $attr:ident, $tag:ident;)*) => {$(
        // SAFETY: The directory information structures consist only of
        // integers and arrays of them.
        unsafe impl DirectoryInformation for $type {
            fn file_id(&self) -> i64 {
                self.FileId
            }

            fn file_name<'a>(&self, entry: &'a [u8]) -> Result<UnicodeStringRef<'a>, lx::Error> {
                file_name_from_entry(
                    entry,
                    std::mem::offset_of!($type, FileName),
                    self.FileNameLength,
                )
            }

            fn file_attributes(&self) -> u32 {
                self.$attr
            }

            fn reparse_tag(&self) -> u32 {
                self.$tag
            }
        })*
    };
}
pub(crate) use impl_directory_information;

/// A macro to implement FileInformationClass.
/// Takes any number of inputs of the format `FILE_X_INFORMATION = FileXInformation;`
macro_rules! file_information_classes {
    ($($class:ty = $info:expr;)*) => {
        // SAFETY: The pointer and size cover exactly `self`, which is the
        // Windows definition of the structure for the information class. Its
        // fields are integers, which are valid for any contents, or BOOLEANs
        // (`bool`), which the kernel only sets to TRUE or FALSE.
        $(unsafe impl FileInformationClass for $class {
            fn file_information_class(&self) -> FileSystem::FILE_INFORMATION_CLASS {
                $info
            }

            fn as_ptr_len(&self) -> (*const u8, usize) {
                (ptr::from_ref::<Self>(self).cast::<u8>(), size_of::<Self>())
            }

            fn as_ptr_len_mut(&mut self) -> (*mut u8, usize) {
                (ptr::from_mut::<Self>(self).cast::<u8>(), size_of::<Self>())
            }
        })*
    };
}
pub(crate) use file_information_classes;
