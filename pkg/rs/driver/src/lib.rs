//! One CDP driver behind one abstraction. Its only class-dependent state
//! is a declared capability set.

mod declare;
pub mod protocol;

pub use declare::{FULL, LIGHT};
