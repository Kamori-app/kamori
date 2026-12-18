//! The largest answer a client reads from the server.
//!
//! The server sends no read body larger than its lone response cap: its response
//! budget less the largest page, 1 135 permits of 64 KiB at the defaults
//! (`KAMORI_MAX_INFLIGHT_RESPONSE_BYTES` 96 MiB, a page of 8 MiB or one 25 MiB
//! snapshot). A client holds no more than this of one answer; a longer one is not
//! the server's, or comes from a server whose operator raised the budget.

/// The most bytes of one read's body a client holds: 74 383 360 B, about 70.9 MiB.
pub const READ_BODY_MAX_BYTES: u64 = 1_135 * 64 * 1024;
