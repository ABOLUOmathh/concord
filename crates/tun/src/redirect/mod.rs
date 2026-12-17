//! `auto-redirect`: nftables, or iptables where the host has none, takes TCP to a local
//! listener, so it skips the TUN's stack.

#[cfg(target_os = "linux")]
mod docker;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the tests run it off Linux")
)]
mod fw4;
#[cfg(target_os = "linux")]
mod iptables;
#[cfg(target_os = "linux")]
mod lease;
#[cfg(target_os = "linux")]
mod listener;
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "nfnetlink is spoken over a raw socket, which has no safe wrapper here"
)]
mod netfilter;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the tests run it off Linux")
)]
mod rules;
#[cfg(target_os = "linux")]
mod runtime;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the tests run it off Linux")
)]
mod wire;

use concord_common::cidr::IpCidrSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Nftables,
    Iptables,
    Unavailable,
}

/// Changes nothing on the host. A probe that fails says nftables: the start then reports the
/// failure.
pub fn redirect_backend() -> Backend {
    #[cfg(target_os = "linux")]
    return runtime::backend().unwrap_or(Backend::Nftables);
    #[cfg(not(target_os = "linux"))]
    Backend::Nftables
}

/// Removes the `auto-redirect` rules that a process which was killed left on the host.
#[cfg(target_os = "linux")]
pub async fn remove_stale_redirect() {
    runtime::remove_stale().await;
}

/// What the log says of a TUN that was asked to redirect and does not.
pub const REDIRECT_OFF: &str = "[TUN] auto-redirect is off: it needs nftables, or iptables and no \
                                route address sets, and TCP goes through the TUN";

#[cfg(target_os = "linux")]
pub(crate) use lease::Lease;
#[cfg(target_os = "linux")]
pub(crate) use runtime::{AutoRedirect, Start, backend, claim};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectOptions {
    /// TCP whose route leads to the device is redirected.
    Device,
    /// As `Device`, with the rules in iptables. [`settle`] is what chooses it.
    Iptables,
    /// Connections are told apart by firewall mark; the address sets need it, as they decide
    /// before any route does.
    Mark(Marks),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marks {
    input: u32,
    output: u32,
    fallback_rule_index: u32,
}

impl Default for Marks {
    fn default() -> Self {
        Marks {
            input: 0x2023,
            output: 0x2024,
            fallback_rule_index: 32768,
        }
    }
}

impl Marks {
    /// A zero stands for the default, as in sing-tun.
    pub fn new(input: u32, output: u32, fallback_rule_index: u32) -> Result<Self, Refusal> {
        let defaults = Marks::default();
        let or = |value: u32, default: u32| if value == 0 { default } else { value };
        let marks = Marks {
            input: or(input, defaults.input),
            output: or(output, defaults.output),
            fallback_rule_index: or(fallback_rule_index, defaults.fallback_rule_index),
        };
        if marks.input == marks.output {
            return Err(Refusal::EqualMarks(marks.input));
        }
        Ok(marks)
    }

    pub(crate) fn input(&self) -> u32 {
        self.input
    }

    pub(crate) fn output(&self) -> u32 {
        self.output
    }

    pub(crate) fn fallback_rule_index(&self) -> u32 {
        self.fallback_rule_index
    }

    pub(crate) fn mask(&self) -> u32 {
        self.input | self.output
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("auto-redirect needs auto-route")]
    NoAutoRoute,
    #[error(
        "auto-redirect-input-mark and auto-redirect-output-mark are both {0:#x}, and must differ"
    )]
    EqualMarks(u32),
    #[error(
        "routing-mark {routing:#x} conflicts with auto-redirect-output-mark {output:#x}: with route \
         address sets every connection of the core carries the output mark"
    )]
    RoutingMark { routing: u32, output: u32 },
}

/// What a TUN asked to `auto-redirect` runs as: `None` is a plain TUN. Route address sets are
/// matched in nftables only, so without it a request for them is a plain TUN, and nothing else
/// about the request is looked at.
pub fn settle<E: From<Refusal>>(
    auto_route: bool,
    routing_mark: u32,
    backend: impl FnOnce() -> Result<Backend, E>,
    requested: impl FnOnce() -> Result<RedirectOptions, Refusal>,
) -> Result<Option<RedirectOptions>, E> {
    if !auto_route {
        return Err(Refusal::NoAutoRoute.into());
    }
    match backend()? {
        Backend::Unavailable => return Ok(None),
        Backend::Iptables => {
            let plain = matches!(
                requested(),
                Ok(RedirectOptions::Device | RedirectOptions::Iptables)
            );
            return Ok(plain.then_some(RedirectOptions::Iptables));
        }
        Backend::Nftables => {}
    }
    let redirect = match requested()? {
        RedirectOptions::Iptables => RedirectOptions::Device,
        other => other,
    };
    match &redirect {
        RedirectOptions::Mark(marks) if routing_mark != 0 && routing_mark != marks.output => {
            Err(Refusal::RoutingMark {
                routing: routing_mark,
                output: marks.output,
            }
            .into())
        }
        _ => Ok(Some(redirect)),
    }
}

/// What the rule providers of `route-address-set` and `route-exclude-address-set` hold. `None`
/// is a key that names none; a named provider that has loaded nothing is an empty set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressSets {
    pub include: Option<IpCidrSet>,
    pub exclude: Option<IpCidrSet>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settled(
        backend: Backend,
        requested: Result<RedirectOptions, Refusal>,
    ) -> Result<Option<RedirectOptions>, Refusal> {
        settle(true, 0, || Ok(backend), || requested)
    }

    #[test]
    fn without_nftables_a_plain_request_is_redirected_by_iptables() {
        assert_eq!(
            settled(Backend::Iptables, Ok(RedirectOptions::Device)),
            Ok(Some(RedirectOptions::Iptables))
        );
        assert_eq!(
            settled(Backend::Unavailable, Ok(RedirectOptions::Device)),
            Ok(None)
        );
    }

    #[test]
    fn route_address_sets_are_not_redirected_by_iptables() {
        let marked = Ok(RedirectOptions::Mark(Marks::default()));
        assert_eq!(settled(Backend::Iptables, marked), Ok(None));
        let refused = Err(Refusal::EqualMarks(7));
        assert_eq!(settled(Backend::Iptables, refused.clone()), Ok(None));
        assert_eq!(
            settled(Backend::Nftables, refused),
            Err(Refusal::EqualMarks(7))
        );
    }

    #[test]
    fn zero_marks_and_a_zero_rule_index_are_the_defaults() {
        assert_eq!(Marks::new(0, 0, 0), Ok(Marks::default()));
        assert_eq!(Marks::new(0x2023, 0x2024, 32768), Ok(Marks::default()));
        let custom = Marks::new(1, 2, 3).unwrap();
        assert_eq!(
            (
                custom.input(),
                custom.output(),
                custom.fallback_rule_index()
            ),
            (1, 2, 3)
        );
    }

    #[test]
    fn marks_that_are_equal_once_the_defaults_are_in_are_refused() {
        for (input, output, both) in [(7, 7, 7), (0, 0x2023, 0x2023), (0x2024, 0, 0x2024)] {
            assert_eq!(Marks::new(input, output, 0), Err(Refusal::EqualMarks(both)));
        }
    }
}
