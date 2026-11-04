//! webprobe's extensions past the driver: the static server a `serve`
//! header runs. The parent side places the server under a grant; the
//! child side is the server itself, run by the webprobe binary
//! re-executed as its serve child.

pub mod pixels;
pub mod serve;
