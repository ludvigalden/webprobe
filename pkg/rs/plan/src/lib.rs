//! Lowering of typed document items into a validated execution plan.
//!
//! The plan crate reads what the generated reader produced and refuses
//! every document the plan rules exclude; it never reaches a browser or
//! the lease layer.

mod capability;
mod class;
pub mod declare;
pub mod fs;
pub mod hosts;
mod locator;
mod lower;
mod no_proxy;
pub mod policy;
mod program;
mod refusal;
mod secret;
mod segment;
mod template;
mod tree;
pub mod urls;

pub use capability::{Capabilities, Capability, Declaration, Support, declare};
pub use class::{Class, ClassSource};
pub use declare::{
    CONSERVATIVE_FIREFOX, CONSERVATIVE_FULL, CONSERVATIVE_LIGHT, CONSERVATIVE_WEBKIT, FIREFOX,
    FULL, LIGHT, VERIFIED, Verified, WEBKIT,
};
pub use fs::{HostFs, NoFs};
pub use locator::{Locator, Match, parse as parse_locator};
pub use lower::{Deny, LowerError, Plan, Purpose, ReserveDecl, denied, lower, lower_segment};
pub use no_proxy::{LIGHT_ALWAYS_DIRECT, light_no_proxy, light_no_proxy_entry};
pub use program::{
    Append, Axis, CaptureStorage, ClientCertRecord, Cond, DOCUMENT_TARGET, ElementKind,
    ExtensionMode, Field, ForcedExtensionRecord, Guards, History, IdentityRecord, Param,
    ProcessOptions, Program, ProxyRecord, Row, Step, TargetVerb, cells,
};
pub use refusal::{Code, Refusal, Site};
pub use secret::{
    ENV_PREFIX, ONEPASSWORD_PREFIX, SecretReference, SecretSource, parse as parse_secret,
};
pub use segment::{
    FORBIDDEN, FieldBinding, OpError, OpValue, PROBE_LEVEL, Wrapped, leading_allow_hosts, lower_op,
    quoted, wrap,
};
pub use template::{
    FILTERS, Interpolation, is_name, next_interpolation, quoted_field, split_filter,
};
pub use tree::{VALUE_CUT, cut_values, plain_number};
