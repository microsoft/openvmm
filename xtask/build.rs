// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Records the rustflags xtask is built with, for `cargo xtask fuzz`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap();
    println!(
        "cargo:rustc-env=XTASK_RUSTFLAGS={}",
        flags.replace('\x1f', " ")
    );
}
