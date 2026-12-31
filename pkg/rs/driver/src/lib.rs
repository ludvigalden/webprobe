//! One CDP driver behind one abstraction. Its only class-dependent
//! state is a declared capability set; the engines are their own
//! adapters over the same transport.

pub mod attach;
mod audit;
mod ax;
mod backend;
mod cancel;
mod challenge;
mod context;
mod declare;
mod dom;
mod editable;
pub mod engine;
mod error;
mod files;
mod frames;
mod geometry;
mod har;
pub mod hostguard;
pub mod hostmap;
mod interact;
pub mod launch;
pub mod netcount;
pub mod page;
mod popup;
mod requests;
mod source;
// Public as at the vendoring: the generated types are the protocol
// surface tools construct commands from, and a private module would
// dead-code every type no caller uses yet.
pub mod protocol;
pub mod session;
pub mod tlsfront;
pub mod transport;
mod tripwire;
mod waits;
mod workers;

pub use attach::{NAMES_COOKIES, names_cookies};
pub use ax::{AxMatch, matches_over};
pub use cancel::{Cancel, CancelState};
pub use context::{CookieRecord, CookieWrite, RequestRecord, ResponseRecord, RouteRule};
pub use declare::Identity;
pub use files::SavedFile;
pub use interact::pastes;
// The declarations are the plan crate's data; the driver re-exports
// them so its callers name one source.
pub use engine::{Engine, EngineDriver, EnginePage};
pub use error::Error;
pub use geometry::Shot;
pub use hostmap::HostRule;
pub use launch::{Driver, LaunchConfig, ProxyLaunch, Teardown, VersionProbe};
pub use netcount::{NetCounts, OriginCounts};
pub use page::{
    AXE_ROWS_CAP, Armed, AxeViolation, BrowserDriver, CdpPage, ContextPolicy, DownloadInfo,
    HtmlOptions, ListField, PageError, ProxyCredentials, Scroll, SourceBody, frame_gone,
    left_behind,
};
pub use source::SOURCE_CALL_FAILED;
pub use tlsfront::TlsFront;
pub use transport::{CLOSE_BOUND, CloseReport, Event, Transport};
pub use waits::GuardEvent;
pub use webprobe_plan::{
    CONSERVATIVE_FIREFOX, CONSERVATIVE_FULL, CONSERVATIVE_LIGHT, CONSERVATIVE_WEBKIT, FIREFOX,
    FULL, LIGHT, WEBKIT,
};
pub use webprobe_solver::SolverLaunch;
