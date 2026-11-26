#![forbid(unsafe_code)]

mod enforce;
mod export;
mod inspect;
mod parser;

/// Current repository metadata and local state format version.
pub const FORMAT_VERSION: u32 = 1;

pub use export::{export_secret_to_age_file, standalone_recover_secret_bytes};
pub use inspect::{
    FormatVersionSource, RecipientInspection, RepositoryInspection, RingInspection,
    TrackedFileInspection, TransactionStateReport, inspect_repository,
};
pub(crate) use parser::match_path_to_ring;
pub use parser::{
    ensure_supported_repository_format, parse_and_validate_lock_journal,
    parse_and_validate_repo_pub, parse_format_file_content, parse_gitattributes_rules,
    validate_wrapped_key_envelope,
};
