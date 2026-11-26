pub(crate) mod admin;
pub(crate) mod filters;
pub(crate) mod lifecycle;
pub(crate) mod recipients;
pub(crate) mod rotation;
pub(crate) mod runtime;

use std::io;

use anyhow::Result;
use git_agecrypt::git;

/// Detects whether an error chain was caused by a BrokenPipe (e.g. downstream pager closed).
pub(crate) fn is_broken_pipe(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>()
            && io_err.kind() == io::ErrorKind::BrokenPipe
        {
            return true;
        }
    }
    false
}

pub(crate) fn validate_ring_arg(ring: Option<&str>) -> Result<Option<&str>> {
    match ring {
        None => Ok(None),
        Some(r) => {
            git::validate_ring_name(r)?;
            Ok(Some(r))
        }
    }
}
