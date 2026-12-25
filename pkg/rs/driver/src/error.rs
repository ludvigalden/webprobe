//! The driver's matchable failures. The binary maps each onto the exit
//! table's infrastructure row by name at its edge.

use thiserror::Error as ThisError;

/// Why a launch, a call, or a teardown failed.
#[derive(Debug, ThisError)]
#[non_exhaustive]
pub enum Error {
    /// No live grant was held for the launch.
    #[error("no grant is held for the launch")]
    LaunchWithoutGrant,
    /// The endpoint never came up: refused, unreachable, or silent past
    /// its deadline.
    #[error("the backend never started: {0}")]
    BackendLaunchFailed(String),
    /// The peer ended after the connection stood: EOF mid-handshake or
    /// mid-run.
    #[error("the backend ended: {0}")]
    BackendCrashed(String),
    /// A command's deadline passed before its reply.
    #[error("the call deadline passed: {0}")]
    CallDeadline(String),
    /// The protocol answered, but not with something usable.
    #[error("the protocol: {0}")]
    Protocol(String),
    /// A script of the page threw while an engine read it.
    #[error("the page read threw: {0}")]
    Threw(String),
    /// The page's own CSS parser refused a selector of the document's.
    #[error("the css of a locator is no selector: {0}")]
    Selector(String),
    /// Teardown could not finish what it owed (for instance the child
    /// could not be reaped).
    #[error("the teardown: {0}")]
    Teardown(String),
}
