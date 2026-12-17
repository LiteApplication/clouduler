//! Compile-time guards for cleanups of state that an earlier release left behind.
//!
//! A cluster is assumed to update to the last patch of a minor version before it
//! moves to the next minor. A cleanup that deletes what an old release created
//! (stale files, rules, alerts, loosened permissions, ...) therefore only has to
//! ship until the end of the minor in which the thing stopped being created.
//! After that it is dead weight on every start or tick.
//!
//! ```ignore
//! // The thing stopped being created in 0.27.x: clean it up through all of 0.27.
//! cl_config::legacy_cleanup!(through = "0.27", {
//!     remove_stale_staging_copy().await;
//! });
//! ```
//!
//! The version compared against is the `clouduler` crate's (see `build.rs`). The
//! body is always type-checked, so it cannot rot, but from the next minor on the
//! condition is a constant `false` and the optimiser drops it.
//!
//! Building with the `keep-legacy-cleanup` cargo feature keeps every guarded
//! cleanup, for recovering a cluster that skipped a minor (see
//! `docs/content/contributing/building.mdx`).

/// The `clouduler` crate version this build belongs to.
pub const CRATE_VERSION: &str = env!("CLOULUDER_CRATE_VERSION");

const fn parse_u32(bytes: &[u8], start: usize) -> (u32, usize) {
    let mut i = start;
    let mut n = 0u32;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        n = n * 10 + (bytes[i] - b'0') as u32;
        i += 1;
    }
    assert!(i > start, "expected a number in a version");
    (n, i)
}

/// `(major, minor)` of an `x.y` or `x.y.z` string; panics (a compile error in
/// const context) on anything else.
const fn major_minor(v: &str) -> (u32, u32) {
    let b = v.as_bytes();
    let (major, i) = parse_u32(b, 0);
    assert!(i < b.len() && b[i] == b'.', "version needs a minor part");
    let (minor, _) = parse_u32(b, i + 1);
    (major, minor)
}

/// Whether a cleanup that runs `through` the given `"major.minor"` is still
/// wanted by this build.
pub const fn active(through: &str) -> bool {
    if cfg!(feature = "keep-legacy-cleanup") {
        return true;
    }
    let (cm, cn) = major_minor(CRATE_VERSION);
    let (tm, tn) = major_minor(through);
    cm < tm || (cm == tm && cn <= tn)
}

/// `legacy_active!("0.27")`: a constant bool, for guarding data rather than a block.
#[macro_export]
macro_rules! legacy_active {
    ($through:literal) => {
        const { $crate::legacy::active($through) }
    };
}

/// `legacy_cleanup!(through = "0.27", { ... })`: runs the block only in builds up
/// to and including that minor. See the [module docs](crate::legacy).
#[macro_export]
macro_rules! legacy_cleanup {
    (through = $through:literal, { $($body:tt)* }) => {
        if $crate::legacy_active!($through) {
            $($body)*
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_major_and_minor() {
        assert_eq!(major_minor("0.27.7"), (0, 27));
        assert_eq!(major_minor("1.3"), (1, 3));
        assert_eq!(major_minor("0.27.0-rc.1"), (0, 27));
    }

    #[test]
    fn guards_follow_the_crate_minor() {
        let (major, minor) = major_minor(CRATE_VERSION);
        let this = format!("{major}.{minor}");
        let earlier = format!("{major}.{}", minor.saturating_sub(1));
        assert!(active(&this));
        assert!(active(&format!("{major}.{}", minor + 1)));
        if minor > 0 {
            assert_eq!(active(&earlier), cfg!(feature = "keep-legacy-cleanup"));
        }
    }
}
