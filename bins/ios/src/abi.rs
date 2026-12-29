use std::ffi::c_void;
use std::num::{NonZeroU64, NonZeroUsize};
use std::panic::{AssertUnwindSafe, catch_unwind};

use concord_embed::{Log, Process};
use concord_engine::HostProfile;
use concord_ffi::{Callback, Deliver, Release};

use crate::core::{Core, DEFAULT_WORKERS};
use crate::log;

/// What the extension may choose for its core. A zero field keeps the core's own value.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConcordIosOptions {
    /// Runtime worker threads.
    pub worker_threads: u32,
    /// Bytes of memory the watchdog works to.
    pub memory_limit: u64,
    /// Bytes below `memory_limit` at which the watchdog triggers.
    pub memory_safety_margin: u64,
    /// Nonzero lets a profile's `mitm` section run, which the iOS host profile otherwise applies as off.
    pub mitm: u32,
    /// Nonzero runs the core for the app, with no memory watchdog and the memory fields ignored,
    /// and no `dns.listen`, which is the tunnel's.
    pub app: u32,
}

impl ConcordIosOptions {
    fn resolve(self) -> (HostProfile, NonZeroUsize) {
        let mut host = HostProfile::ios();
        host.mitm = self.mitm != 0;
        if self.app != 0 {
            host.resources.memory = None;
            host.dns_server = false;
        }
        if let Some(memory) = &mut host.resources.memory {
            if let Some(limit) = NonZeroU64::new(self.memory_limit) {
                memory.limit = limit;
            }
            if let Some(margin) = NonZeroU64::new(self.memory_safety_margin) {
                memory.safety_margin = margin;
            }
        }
        let roomy = host
            .resources
            .memory
            .is_none_or(|memory| memory.limit.get() >= EXTENDED_MITM_BUDGET);
        if roomy {
            host.mitm_ceiling = HostProfile::ios_extended().mitm_ceiling;
        }
        if host.mitm {
            tracing::info!("mitm tier {}", if roomy { "extended" } else { "strict" });
        }
        let workers = usize::try_from(self.worker_threads)
            .ok()
            .and_then(NonZeroUsize::new)
            .unwrap_or(DEFAULT_WORKERS);
        (host, workers)
    }
}

/// The smallest memory budget the extended MITM tier runs under.
const EXTENDED_MITM_BUDGET: u64 = 176 << 20;

static CORE: Process<Core> = Process::new();

/// Starts the core, once per process; later calls only report whether it runs, whatever their
/// options. Null `options` is all zero. Returns 0 when the core runs, -1 when it could not start.
///
/// # Safety
/// `options` is null or points to a valid `ConcordIosOptions`; it is read before the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_start(options: *const ConcordIosOptions) -> i32 {
    // SAFETY: forwarded from this function's contract.
    let options = unsafe { options.as_ref() }.copied().unwrap_or_default();
    let log = Log {
        info: log::info,
        error: log::error,
    };
    let build = move || {
        let (host, workers) = options.resolve();
        Core::new(host, workers)
    };
    if CORE.start(log, build) { 0 } else { -1 }
}

/// The system's memory pressure as `core.setPressure` takes it: 0 none, 2 warning, 3 critical.
/// Does nothing before the core runs.
#[unsafe(no_mangle)]
pub extern "C" fn concord_memory_pressure(level: i32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(core) = CORE.get() {
            core.set_pressure(level);
        }
    }));
}

/// # Safety
/// The callbacks must be safe to call from any thread with `context` until `release` has run.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_watch_notifications(
    deliver: Deliver,
    context: *mut c_void,
    release: Option<Release>,
) -> i32 {
    // SAFETY: forwarded from this function's contract.
    let receiver = Box::new(unsafe { Callback::new(deliver, context, release) });
    catch_unwind(AssertUnwindSafe(move || match CORE.get() {
        Some(core) => {
            core.watch_notifications(receiver);
            0
        }
        None => -1,
    }))
    .unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use concord_engine::MemoryBudget;

    use super::*;

    fn budget(limit: u64, safety_margin: u64) -> Option<MemoryBudget> {
        Some(MemoryBudget {
            limit: NonZeroU64::new(limit)?,
            safety_margin: NonZeroU64::new(safety_margin)?,
        })
    }

    #[test]
    fn zero_options_are_the_ios_profile_on_the_default_workers() {
        assert_eq!(
            ConcordIosOptions::default().resolve(),
            (HostProfile::ios(), DEFAULT_WORKERS)
        );
    }

    #[test]
    fn each_option_replaces_its_own_value() {
        let own = HostProfile::ios().resources.memory.unwrap();
        let (host, workers) = ConcordIosOptions {
            worker_threads: 3,
            memory_limit: 30 << 20,
            memory_safety_margin: 0,
            mitm: 0,
            app: 0,
        }
        .resolve();
        assert_eq!(workers.get(), 3);
        assert_eq!(
            host.resources.memory,
            budget(30 << 20, own.safety_margin.get())
        );

        let (host, workers) = ConcordIosOptions {
            memory_safety_margin: 4 << 20,
            ..Default::default()
        }
        .resolve();
        assert_eq!(workers, DEFAULT_WORKERS);
        assert_eq!(host.resources.memory, budget(own.limit.get(), 4 << 20));
    }

    #[test]
    fn mitm_stays_off_unless_the_host_asks() {
        let (host, _) = ConcordIosOptions::default().resolve();
        assert!(!host.mitm);
    }

    #[test]
    fn an_app_core_has_no_memory_watchdog() {
        let options = ConcordIosOptions {
            app: 1,
            memory_limit: 30 << 20,
            ..Default::default()
        };
        let (host, _) = options.resolve();
        assert!(host.resources.memory.is_none());
        let (host, _) = ConcordIosOptions::default().resolve();
        assert!(host.resources.memory.is_some());
    }

    #[test]
    fn an_app_core_leaves_the_dns_server_to_the_tunnel() {
        let options = ConcordIosOptions {
            app: 1,
            ..Default::default()
        };
        assert!(!options.resolve().0.dns_server);
        assert!(ConcordIosOptions::default().resolve().0.dns_server);
    }

    #[test]
    fn the_options_keep_the_layout_the_hosts_declare() {
        assert_eq!(std::mem::size_of::<ConcordIosOptions>(), 32);
        assert_eq!(std::mem::offset_of!(ConcordIosOptions, app), 28);
    }

    #[test]
    fn a_host_that_sets_mitm_lets_the_profile_section_run() {
        let options = ConcordIosOptions {
            mitm: 1,
            ..Default::default()
        };
        let (host, _) = options.resolve();
        assert!(host.mitm);
    }

    fn ceiling(options: ConcordIosOptions) -> Option<concord_engine::MitmLimits> {
        options.resolve().0.mitm_ceiling
    }

    #[test]
    fn a_budget_from_176_mib_takes_the_extended_tier() {
        let extended = HostProfile::ios_extended().mitm_ceiling;
        assert!(extended.is_some());
        let options = ConcordIosOptions {
            memory_limit: 176 << 20,
            ..Default::default()
        };
        assert_eq!(ceiling(options), extended);
    }

    #[test]
    fn a_smaller_budget_takes_the_strict_tier() {
        let strict = HostProfile::ios().mitm_ceiling;
        assert!(strict.is_some());
        assert_ne!(strict, HostProfile::ios_extended().mitm_ceiling);
        for memory_limit in [0, 128 << 20, 175 << 20] {
            let options = ConcordIosOptions {
                memory_limit,
                ..Default::default()
            };
            assert_eq!(ceiling(options), strict);
        }
    }

    #[test]
    fn the_app_core_takes_the_extended_tier() {
        let options = ConcordIosOptions {
            app: 1,
            ..Default::default()
        };
        assert_eq!(ceiling(options), HostProfile::ios_extended().mitm_ceiling);
    }
}
