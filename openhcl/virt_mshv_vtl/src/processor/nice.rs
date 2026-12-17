// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: Calling nice.
#![expect(unsafe_code)]

pub(crate) fn nice(i: i32) {
    // SAFETY: `nice` takes an integer by value and only changes the
    // scheduling priority of the calling thread; it has no memory safety
    // requirements.
    unsafe {
        libc::nice(i);
    }
}
