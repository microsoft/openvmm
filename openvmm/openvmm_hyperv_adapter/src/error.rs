// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Display helper for error chains.

use std::error::Error;
use std::fmt;

/// Displays an error and each of its sources, separated by `": "`.
pub struct ErrorChain<'a>(pub &'a (dyn Error + 'static));

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(err) = source {
            write!(f, ": {err}")?;
            source = err.source();
        }
        Ok(())
    }
}
