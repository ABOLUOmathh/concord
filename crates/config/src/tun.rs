use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::keys::{self, Tier};
use crate::lenient::Fields;
use crate::net::{IpCidr, parse_cidr};
use crate::raw::{RawConfig, asks_for_something};
use crate::report::{Cause, IGNORED, Kind, LoadReport, Notice, Platform};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
    pub device: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub dns_hijack: Vec<String>,
    pub route_address: Vec<IpCidr>,
    pub route_exclude_address: Vec<IpCidr>,
    pub strict_route: bool,
    pub mtu: u32,
    pub congestion_controller: String,
    pub udp_timeout: i64,
    pub disable_icmp_forwarding: bool,
    /// `None` when the profile does not say.
    pub gso: Option<bool>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<u32>,
    pub exclude_uid: Vec<u32>,
    pub exclude_src_port: Vec<u16>,
    pub exclude_dst_port: Vec<u16>,
    pub auto_redirect: bool,
    /// Zero marks and a zero rule index ask for the defaults.
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_iproute2_fallback_rule_index: u32,
    /// Names of `ipcidr` rule providers.
    pub route_address_set: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
}

const SET_KEYS: [&str; 2] = ["route-address-set", "route-exclude-address-set"];

/// The `auto-redirect` keys, decoded once: the values, and the keys whose value is unusable.
#[derive(Default)]
struct RedirectKeys {
    input_mark: u32,
    output_mark: u32,
    fallback_rule_index: u32,
    sets: [Vec<String>; 2],
    unusable: Vec<&'static str>,
}

impl RedirectKeys {
    /// Where `auto-redirect` does not run, a bad value only leaves its key unset.
    fn read(map: &Map, f: &mut Fields<'_>, runs: bool) -> Result<Self> {
        let mut keys = RedirectKeys::default();
        let mut number = |key: &'static str| -> Result<u32> {
            match f.u32(key) {
                Err(err) if runs => Err(err),
                Err(_) => {
                    keys.unusable.push(key);
                    Ok(0)
                }
                read => read,
            }
        };
        let input_mark = number("auto-redirect-input-mark")?;
        let output_mark = number("auto-redirect-output-mark")?;
        let fallback_rule_index = number("auto-redirect-iproute2-fallback-rule-index")?;
        (keys.input_mark, keys.output_mark) = (input_mark, output_mark);
        keys.fallback_rule_index = fallback_rule_index;
        for (slot, key) in keys.sets.iter_mut().zip(SET_KEYS) {
            let Some(value) = map.get(key).filter(|value| !value.is_null()) else {
                continue;
            };
            let names = value.as_array().and_then(|values| {
                let text = |value: &Value| value.as_str().map(str::to_owned);
                values.iter().map(text).collect::<Option<Vec<_>>>()
            });
            match names {
                Some(names) => *slot = names,
                None if runs => {
                    return Err(ConfigError::new(format!(
                        "cannot parse 'tun.{key}' as a list of rule provider names"
                    )));
                }
                None => keys.unusable.push(key),
            }
        }
        Ok(keys)
    }
}

fn cidrs(f: &mut Fields<'_>, key: &str) -> Result<Vec<IpCidr>> {
    f.strings(key)?
        .iter()
        .enumerate()
        .map(|(index, text)| {
            parse_cidr(text).map_err(|err| err.prefixed(&format!("tun.{key}[{index}]: ")))
        })
        .collect()
}

/// mihomo still appends the old per-family keys to the merged lists (`listener/sing_tun/server.go`).
fn routes(f: &mut Fields<'_>, key: &str, inet4: &str, inet6: &str) -> Result<Vec<IpCidr>> {
    let mut out = cidrs(f, key)?;
    out.extend(cidrs(f, inet4)?);
    out.extend(cidrs(f, inet6)?);
    Ok(out)
}

fn narrow<T: TryFrom<i128>>(values: Vec<i128>) -> Vec<T> {
    values
        .into_iter()
        .filter_map(|n| T::try_from(n).ok())
        .collect()
}

pub(crate) fn load(
    raw: &RawConfig,
    platform: Platform,
    report: &mut LoadReport,
) -> Result<TunConfig> {
    let (tun, unusable) = TunConfig::decode(&raw.tun, platform).map_err(|err| err.within("tun"))?;
    for key in &unusable {
        let (kind, text) = invalid();
        report.add(Notice::ignored_key(kind, format!("tun.{key}"), text));
    }
    for (key, value) in &raw.tun {
        if !asks_for_something(value) {
            continue;
        }
        if keys::TUN.of(key) == Some(Tier::T2) {
            report.add(ignored(key, value, raw, &tun));
        } else if let Some(notice) =
            redirect_key(key, value, &tun, unusable.contains(&key.as_str()))
        {
            report.add(notice);
        }
    }
    Ok(tun)
}

fn invalid() -> (Kind, &'static str) {
    (
        Kind::Warn(Cause::TunInvalid),
        "mihomo rejects this value and this core ignores it",
    )
}

fn redirect_key(key: &str, value: &Value, tun: &TunConfig, unusable: bool) -> Option<Notice> {
    let (kind, text) = match key {
        "auto-redirect" if !value.is_boolean() => invalid(),
        key if SET_KEYS.contains(&key) && !unusable => {
            if tun.auto_route && tun.auto_redirect {
                return None;
            }
            (Kind::Info("unsupported_key"), IGNORED)
        }
        _ => return None,
    };
    Some(Notice::ignored_key(kind, format!("tun.{key}"), text))
}

/// mihomo decodes the lists before it decides whether to apply them.
fn ignored(key: &str, value: &Value, raw: &RawConfig, tun: &TunConfig) -> Notice {
    let info = Kind::Info("unsupported_key");
    let address = (Kind::Warn(Cause::TunAddress), IGNORED);
    let capture = (Kind::Warn(Cause::TunCapture), IGNORED);
    let list = |valid: fn(&Value) -> bool| value.as_array().is_some_and(|v| v.iter().all(valid));
    let prefix = |v: &Value| v.as_str().and_then(IpCidr::parse).is_some();
    let (kind, text) = match key {
        // These move what the TUN captures too, but there the host picks the apps.
        "include-package" | "exclude-package" | "include-android-user" => (
            info,
            "key is not supported by this core and is ignored, so the TUN captures other apps than the profile says; an app that embeds the core picks the apps itself",
        ),
        "inet6-address"
            if raw.general.get("ipv6") != Some(&Value::Bool(false)) || !list(prefix) =>
        {
            address
        }
        "loopback-address" => address,
        "include-mac-address"
        | "exclude-mac-address"
        | "include-uid-range"
        | "exclude-uid-range"
        | "exclude-src-port-range"
        | "exclude-dst-port-range" => {
            if list(Value::is_string) {
                capture
            } else {
                invalid()
            }
        }
        // mihomo then leaves the system's resolver alone (sing-tun `tun.go` `DNSModeOrDefault`);
        // this core takes it over whenever `auto-route` is on.
        "dns-mode" if tun.auto_route && value.as_str() == Some("disabled") => {
            (Kind::Warn(Cause::TunDnsMode), IGNORED)
        }
        _ => (info, IGNORED),
    };
    Notice::ignored_key(kind, format!("tun.{key}"), text)
}

impl TunConfig {
    pub fn from_map(map: &Map) -> Result<TunConfig> {
        Ok(Self::decode(map, Platform::TARGET)?.0)
    }

    fn decode(map: &Map, platform: Platform) -> Result<(TunConfig, Vec<&'static str>)> {
        let mut f = Fields::new(map, "tun", false);
        let enable = f.boolean("enable")?;
        let auto_redirect = map.get("auto-redirect") == Some(&Value::Bool(true));
        let runs = enable && auto_redirect && platform == Platform::Linux;
        let redirect = RedirectKeys::read(map, &mut f, runs)?;
        let [route_address_set, route_exclude_address_set] = redirect.sets;
        let tun = TunConfig {
            enable,
            device: f.string("device")?,
            auto_route: f.boolean("auto-route")?,
            auto_detect_interface: f.boolean("auto-detect-interface")?,
            dns_hijack: f.strings("dns-hijack")?,
            route_address: routes(
                &mut f,
                "route-address",
                "inet4-route-address",
                "inet6-route-address",
            )?,
            route_exclude_address: routes(
                &mut f,
                "route-exclude-address",
                "inet4-route-exclude-address",
                "inet6-route-exclude-address",
            )?,
            strict_route: f.boolean("strict-route")?,
            mtu: f.u32("mtu")?,
            congestion_controller: f.string("congestion-controller")?,
            udp_timeout: f.i64("udp-timeout")?,
            disable_icmp_forwarding: f.boolean("disable-icmp-forwarding")?,
            gso: f.opt_bool("gso")?,
            include_interface: f.strings("include-interface")?,
            exclude_interface: f.strings("exclude-interface")?,
            include_uid: narrow(f.ints("include-uid", 0, i128::from(u32::MAX))?),
            exclude_uid: narrow(f.ints("exclude-uid", 0, i128::from(u32::MAX))?),
            exclude_src_port: narrow(f.ints("exclude-src-port", 0, i128::from(u16::MAX))?),
            exclude_dst_port: narrow(f.ints("exclude-dst-port", 0, i128::from(u16::MAX))?),
            auto_redirect,
            auto_redirect_input_mark: redirect.input_mark,
            auto_redirect_output_mark: redirect.output_mark,
            auto_redirect_iproute2_fallback_rule_index: redirect.fallback_rule_index,
            route_address_set,
            route_exclude_address_set,
        };
        Ok((tun, redirect.unusable))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tun_defaults;
    use serde_json::json;

    #[test]
    fn the_defaults_route_and_hijack_dns() {
        let tun = TunConfig::from_map(&tun_defaults()).unwrap();
        assert!(!tun.enable && tun.auto_route && tun.auto_detect_interface);
        assert_eq!(tun.dns_hijack, ["0.0.0.0:53"]);
    }

    #[test]
    fn route_lists_are_validated() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8", "::/0"]));
        map.insert("exclude-dst-port".into(), json!([53, "853"]));
        map.insert("mtu".into(), json!(1500));
        let tun = TunConfig::from_map(&map).unwrap();
        assert_eq!(tun.route_address.len(), 2);
        assert_eq!(tun.exclude_dst_port, [53, 853]);
        assert_eq!(tun.mtu, 1500);
        map.insert("route-address".into(), json!(["10.0.0.0"]));
        assert!(TunConfig::from_map(&map).is_err());
    }

    #[test]
    fn a_bad_redirect_number_fails_the_load_only_where_auto_redirect_runs() {
        let keys = [
            "auto-redirect-input-mark",
            "auto-redirect-output-mark",
            "auto-redirect-iproute2-fallback-rule-index",
        ];
        for key in keys {
            for bad in [
                json!(-1),
                json!(1_u64 << 32),
                json!({"mark": 1}),
                json!([1]),
            ] {
                for platform in Platform::ALL {
                    for (enable, redirect) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        let mut map = tun_defaults();
                        map.insert("enable".into(), json!(enable));
                        map.insert("auto-redirect".into(), json!(redirect));
                        map.insert(key.into(), bad.clone());
                        let decoded = TunConfig::decode(&map, platform);
                        if enable && redirect && platform == Platform::Linux {
                            assert!(decoded.is_err(), "{key}: {bad}");
                        } else {
                            let (tun, unusable) = decoded.unwrap();
                            assert_eq!(unusable, [key], "{key}: {bad}");
                            assert_eq!(tun.auto_redirect_input_mark, 0);
                            assert_eq!(tun.auto_redirect_output_mark, 0);
                            assert_eq!(tun.auto_redirect_iproute2_fallback_rule_index, 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_route_set_that_is_no_list_of_names_fails_the_load_only_where_auto_redirect_runs() {
        for key in SET_KEYS {
            for bad in [json!("cn"), json!(["cn", {"name": "other"}]), json!(7)] {
                for platform in Platform::ALL {
                    for (enable, redirect) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        let mut map = tun_defaults();
                        map.insert("enable".into(), json!(enable));
                        map.insert("auto-redirect".into(), json!(redirect));
                        map.insert(key.into(), bad.clone());
                        let decoded = TunConfig::decode(&map, platform);
                        if enable && redirect && platform == Platform::Linux {
                            let err = decoded.unwrap_err().to_string();
                            assert!(err.contains(key), "{key}: {bad}: {err}");
                        } else {
                            let (tun, unusable) = decoded.unwrap();
                            assert_eq!(unusable, [key], "{key}: {bad}");
                            assert!(tun.route_address_set.is_empty());
                            assert!(tun.route_exclude_address_set.is_empty());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_old_per_family_route_keys_add_to_the_merged_lists() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8"]));
        map.insert("inet4-route-address".into(), json!(["0.0.0.0/1"]));
        map.insert("inet6-route-address".into(), json!(["::/1"]));
        map.insert(
            "inet4-route-exclude-address".into(),
            json!(["192.168.0.0/16"]),
        );
        let tun = TunConfig::from_map(&map).unwrap();
        let text = |list: &[IpCidr]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            text(&tun.route_address),
            ["10.0.0.0/8", "0.0.0.0/1", "::/1"]
        );
        assert_eq!(text(&tun.route_exclude_address), ["192.168.0.0/16"]);
    }
}
