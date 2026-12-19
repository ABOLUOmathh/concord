pub use concord_config::Platform;

/// What the embedding host's platform lets the core do, and what it does for the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProfile {
    /// Which platform's rules a profile is read and reported by, and what `core.hello` names.
    pub platform: Platform,
    pub tun: TunOwner,
    pub loopback_guard: bool,
    pub can_set_clock: bool,
    pub resources: ResourceProfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunOwner {
    /// The core opens the device and a config reload reconciles it.
    Core,
    /// The host's VPN service hands the core a descriptor, and a config reload leaves it alone.
    Host,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceProfile {}

impl HostProfile {
    /// A process of the system it was built for, with nothing between it and that system.
    pub fn native() -> Self {
        HostProfile {
            platform: Platform::TARGET,
            tun: TunOwner::Core,
            loopback_guard: true,
            can_set_clock: true,
            resources: ResourceProfile::default(),
        }
    }

    /// The core inside an Android app's `VpnService` process.
    pub fn android() -> Self {
        HostProfile {
            platform: Platform::Android,
            tun: TunOwner::Host,
            loopback_guard: false,
            can_set_clock: false,
            resources: ResourceProfile::default(),
        }
    }

    /// The core inside a HarmonyOS app's VPN extension process.
    pub fn ohos() -> Self {
        HostProfile {
            platform: Platform::Ohos,
            ..Self::android()
        }
    }
}
