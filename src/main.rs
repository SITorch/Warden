//! main.rs — thin WARDEN binary entry point.
//!
//! The daemon implementation lives in the library at `src/daemon.rs` so the
//! module tree is compiled once and shared by the binary, library tests, and
//! integration/fuzz harnesses (M-06).

fn main() -> anyhow::Result<()> {
    warden::daemon::main()
}
