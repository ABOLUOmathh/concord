//! The apply a host made last, saved in its home so that a start the host does not drive runs
//! it again as it was accepted: a header, [`HEADER`], whose replacement commits it, and an
//! immutable body under [`BODY_DIR`] with the profile and every file the apply read. The body is
//! durable before a header names it; a body no durable header names is swept.

use std::collections::BTreeMap;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::sync::Arc;

use bytes::Bytes;
use concord_common::CoreOptions;
use concord_common::mesh::InboundPorts;
use concord_config::general::ControllerCors;
use concord_config::mitm::modules::{ModuleTexts, Unreadable as ModuleUnreadable};
use concord_mitm::{LineError, PinKey, PinRead, Pins};
use concord_platform::{HomeDir, HomeEntry, ReplaceError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::{TunPatch, UpdateRequest};
use crate::error::Failure;

mod target;
#[cfg(test)]
#[path = "accepted_tests.rs"]
mod tests;

pub(crate) use target::{Kept, Target};

pub(crate) const HEADER: &str = "accepted.json";
pub(crate) const BODY_DIR: &str = "accepted";
const VERSION: u32 = 1;

/// What a host's last apply settled on, and how its later changes moved it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Header {
    version: u32,
    pub(crate) outcome: Saved,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) body: Option<BodyRef>,
    pub(crate) settings: Settings,
    #[serde(default)]
    pub(crate) selection: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) inbound: Inbound,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum Saved {
    Accepted,
    /// The built-in default, in place of a profile that did not load or a host could not make.
    Fallback {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BodyRef {
    generation: String,
    len: u64,
    sha256: String,
    sections: Vec<Section>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Section {
    kind: Kind,
    name: String,
    offset: u64,
    len: u64,
    /// For a resource: the parameter that names it, and whether it is read whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    param: Option<String>,
    #[serde(default)]
    whole: bool,
    /// Why the file could not be read when the apply read it; the section is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    missing: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Kind {
    Profile,
    Module,
    Resource,
}

/// The settings the apply and the patches since have set, over what the profile says.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Settings {
    /// What `config.patch` has set since the apply, field by field; a later patch replaces an
    /// earlier one's value.
    #[serde(default)]
    pub(crate) general: GeneralPatch,
    #[serde(default)]
    pub(crate) options: SavedOptions,
    /// Where the external controller listens; its secret is never saved.
    #[serde(default)]
    pub(crate) controller: SavedController,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GeneralPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tun: Option<SavedTun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_lan: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bind_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan_allowed_ips: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan_disallowed_ips: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mixed_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    find_process_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp_concurrent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unified_delay: Option<bool>,
    /// `user:password` lines, as the profile's own `authentication` is kept in the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authentication: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    geo_auto_update: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    geo_update_interval: Option<i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    geox_url: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SavedTun {
    enable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_route: Option<bool>,
}

impl GeneralPatch {
    /// Takes every value `request` sets over this one's.
    pub(crate) fn fold(&mut self, request: &UpdateRequest) {
        fn take<T: Clone>(into: &mut Option<T>, from: Option<&T>) {
            if let Some(value) = from {
                *into = Some(value.clone());
            }
        }
        if let Some(tun) = &request.tun {
            let before = self.tun.take();
            self.tun = Some(SavedTun {
                enable: tun.enable,
                device: tun
                    .device
                    .clone()
                    .or_else(|| before.as_ref().and_then(|tun| tun.device.clone())),
                auto_route: tun
                    .auto_route
                    .or_else(|| before.as_ref().and_then(|tun| tun.auto_route)),
            });
        }
        take(&mut self.allow_lan, request.allow_lan.as_ref());
        take(&mut self.bind_address, request.bind_address.as_ref());
        let texts = |prefixes: &Option<Vec<concord_config::net::IpCidr>>| {
            prefixes.as_deref().map(crate::lan::texts)
        };
        take(
            &mut self.lan_allowed_ips,
            texts(&request.lan_allowed_ips).as_ref(),
        );
        take(
            &mut self.lan_disallowed_ips,
            texts(&request.lan_disallowed_ips).as_ref(),
        );
        take(&mut self.mixed_port, request.mixed_port.as_ref());
        let mode = request
            .find_process_mode
            .map(|mode| mode.as_str().to_owned());
        take(&mut self.find_process_mode, mode.as_ref());
        let mode = request.mode.map(|mode| mode.as_str().to_owned());
        take(&mut self.mode, mode.as_ref());
        let level = request.log_level.map(|level| level.as_str().to_owned());
        take(&mut self.log_level, level.as_ref());
        take(&mut self.ipv6, request.ipv6.as_ref());
        take(&mut self.tcp_concurrent, request.tcp_concurrent.as_ref());
        take(&mut self.unified_delay, request.unified_delay.as_ref());
        take(&mut self.authentication, request.authentication.as_ref());
        take(&mut self.geo_auto_update, request.geo_auto_update.as_ref());
        take(
            &mut self.geo_update_interval,
            request.geo_update_interval.as_ref(),
        );
        for (kind, link) in &request.geox_url {
            self.geox_url.insert(kind.clone(), link.clone());
        }
    }

    pub(crate) fn geox_url(&self) -> &BTreeMap<String, String> {
        &self.geox_url
    }

    /// The patch that sets every value saved here; a value that no longer reads is left out.
    pub(crate) fn request(&self) -> UpdateRequest {
        let prefixes = |texts: &Option<Vec<String>>| {
            texts
                .as_ref()
                .map(|texts| texts.iter().filter_map(|text| text.parse().ok()).collect())
        };
        UpdateRequest {
            tun: self.tun.as_ref().map(|tun| TunPatch {
                enable: tun.enable,
                device: tun.device.clone(),
                auto_route: tun.auto_route,
            }),
            allow_lan: self.allow_lan,
            bind_address: self.bind_address.clone(),
            lan_allowed_ips: prefixes(&self.lan_allowed_ips),
            lan_disallowed_ips: prefixes(&self.lan_disallowed_ips),
            mixed_port: self.mixed_port,
            find_process_mode: self
                .find_process_mode
                .as_deref()
                .and_then(concord_common::FindProcessMode::parse),
            mode: self
                .mode
                .as_deref()
                .and_then(concord_common::TunnelMode::parse),
            log_level: self
                .log_level
                .as_deref()
                .and_then(concord_common::LogLevel::parse),
            ipv6: self.ipv6,
            tcp_concurrent: self.tcp_concurrent,
            unified_delay: self.unified_delay,
            authentication: self.authentication.clone(),
            geo_auto_update: self.geo_auto_update,
            geo_update_interval: self.geo_update_interval,
            geox_url: self.geox_url.clone(),
            ..UpdateRequest::default()
        }
    }
}

/// The options in force once the apply or patch committed, the CA the device trusts left out:
/// a replay takes that from the platform.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SavedOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    test_url: Option<String>,
    #[serde(default)]
    skip_cert_verify: bool,
    #[serde(default)]
    delay_test_timeout: i64,
    #[serde(default)]
    mitm_capture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_watchdog: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_safety_margin: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_report_only: Option<bool>,
}

impl SavedOptions {
    pub(crate) fn of(options: &CoreOptions) -> Self {
        SavedOptions {
            test_url: options.test_url.as_deref().map(str::to_owned),
            skip_cert_verify: options.skip_cert_verify,
            delay_test_timeout: options.delay_test_timeout,
            mitm_capture: options.mitm_capture,
            memory_watchdog: options.memory_watchdog,
            memory_limit: options.memory_limit,
            memory_safety_margin: options.memory_safety_margin,
            memory_report_only: options.memory_report_only,
        }
    }

    pub(crate) fn options(&self, mitm_trusted_ca: Option<String>) -> CoreOptions {
        CoreOptions {
            test_url: self
                .test_url
                .as_deref()
                .and_then(concord_common::TestUrl::new),
            skip_cert_verify: self.skip_cert_verify,
            delay_test_timeout: self.delay_test_timeout,
            mitm_capture: self.mitm_capture,
            mitm_trusted_ca,
            memory_watchdog: self.memory_watchdog,
            memory_limit: self.memory_limit,
            memory_safety_margin: self.memory_safety_margin,
            memory_report_only: self.memory_report_only,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SavedController {
    #[serde(default)]
    pub address: String,
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
}

impl Default for SavedController {
    fn default() -> Self {
        SavedController::of(String::new(), ControllerCors::default())
    }
}

impl SavedController {
    pub fn of(address: String, cors: ControllerCors) -> Self {
        SavedController {
            address,
            allow_origins: cors.allow_origins,
            allow_private_network: cors.allow_private_network,
        }
    }

    pub fn cors(&self) -> ControllerCors {
        ControllerCors {
            allow_origins: self.allow_origins.clone(),
            allow_private_network: self.allow_private_network,
        }
    }
}

/// What a request changes of where the controller listens; an absent part keeps what is saved.
#[derive(Clone, Debug, Default)]
pub struct ControllerPatch {
    pub address: Option<String>,
    pub cors: Option<ControllerCors>,
}

impl ControllerPatch {
    pub(crate) fn fold(&self, saved: &mut SavedController) {
        if let Some(address) = &self.address {
            saved.address.clone_from(address);
        }
        if let Some(cors) = &self.cors {
            *saved = SavedController::of(std::mem::take(&mut saved.address), cors.clone());
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inbound {
    #[serde(default)]
    tcp: Vec<u16>,
    #[serde(default)]
    udp: Vec<u16>,
}

impl Inbound {
    pub(crate) fn of(ports: &InboundPorts) -> Self {
        Inbound {
            tcp: ports.tcp.iter().copied().collect(),
            udp: ports.udp.iter().copied().collect(),
        }
    }

    pub(crate) fn ports(&self) -> InboundPorts {
        InboundPorts {
            tcp: self.tcp.iter().copied().collect(),
            udp: self.udp.iter().copied().collect(),
        }
    }
}

impl Header {
    /// What a host's apply settles on before its profile is read: no body, and nothing patched.
    pub(crate) fn new(
        options: &CoreOptions,
        controller: SavedController,
        selection: BTreeMap<String, String>,
        inbound: &InboundPorts,
    ) -> Self {
        Header {
            version: VERSION,
            outcome: Saved::Accepted,
            body: None,
            settings: Settings {
                general: GeneralPatch::default(),
                options: SavedOptions::of(options),
                controller,
            },
            selection,
            inbound: Inbound::of(inbound),
        }
    }
}

/// What a host apply keeps in its body.
#[derive(Default)]
pub(crate) struct Content {
    /// The profile as the core parsed it, the keys a host owns left out.
    pub(crate) profile: Vec<u8>,
    /// Each module the profile names by a path, as it was read, or why it was not.
    pub(crate) modules: ModuleTexts,
    pub(crate) resources: Vec<(PinKey, Result<PinRead, LineError>)>,
}

/// The profile, modules and resources of a body, as an apply reads them.
pub(crate) struct Loaded {
    pub(crate) profile: Vec<u8>,
    pub(crate) modules: ModuleTexts,
    pub(crate) pins: Pins,
}

fn body_path(generation: &str) -> String {
    format!("{BODY_DIR}/{generation}.body")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Writes `content` as a new body and makes it durable; the pins name its resources where the
/// body holds them. A body no header names yet is swept by the next commit.
pub(crate) fn write_body(
    home: &Arc<HomeDir>,
    content: Content,
) -> Result<(BodyRef, Pins), Failure> {
    let generation = hex(&rand::random::<[u8; 16]>());
    let relative = body_path(&generation);
    let Content {
        profile,
        modules,
        resources,
    } = content;
    let mut sections = Vec::new();
    let mut kept = Vec::new();
    let mut out = BodyWriter {
        hash: Sha256::new(),
        len: 0,
    };
    let written = home.replace_private_with(&relative, |file| {
        let (offset, size) = out.put(file, &profile)?;
        sections.push(section(Kind::Profile, String::new(), offset, size));
        for (name, text) in modules {
            match text {
                Ok(text) => {
                    let (offset, size) = out.put(file, text.as_bytes())?;
                    sections.push(section(Kind::Module, name, offset, size));
                }
                Err(ModuleUnreadable(reason)) => {
                    let mut missing = section(Kind::Module, name, out.len, 0);
                    missing.missing = Some(reason);
                    sections.push(missing);
                }
            }
        }
        for (key, read) in resources {
            let mut entry = section(Kind::Resource, key.name().to_owned(), out.len, 0);
            entry.param = Some(key.param().to_owned());
            entry.whole = key.whole();
            match read {
                Ok(PinRead::Bytes(bytes)) => {
                    let (offset, size) = out.put(file, &bytes)?;
                    (entry.offset, entry.len) = (offset, size);
                    kept.push((key, Ok(Some(bytes)), offset, size));
                }
                Ok(PinRead::File { file: source, len }) => {
                    let offset = out.len;
                    let mut reader = source.take(len);
                    let mut piece = vec![0; 64 << 10];
                    loop {
                        let read = reader.read(&mut piece)?;
                        if read == 0 {
                            break;
                        }
                        out.put(file, &piece[..read])?;
                    }
                    if out.len - offset == len {
                        (entry.offset, entry.len) = (offset, len);
                        kept.push((key, Ok(None), offset, len));
                    } else {
                        let reason = format!(
                            "{} {} changed while it was read",
                            key.param(),
                            concord_config::mitm::text::quote(key.name())
                        );
                        entry.offset = out.len;
                        entry.missing = Some(reason.clone());
                        kept.push((key, Err(reason), 0, 0));
                    }
                }
                Err(err) => {
                    entry.missing = Some(err.message.clone());
                    kept.push((key, Err(err.message), 0, 0));
                }
            }
            sections.push(entry);
        }
        Ok(())
    });
    written.map_err(|err| match err {
        ReplaceError::Kept(err) | ReplaceError::Unsynced(err) => {
            Failure::core(format!("saving the applied profile: {err}"))
        }
    })?;
    let path = home.join(&relative);
    let mut pins = Pins::default();
    for (key, kept, offset, size) in kept {
        match kept {
            Ok(Some(bytes)) => pins.bytes(key, bytes),
            Ok(None) => pins.slice(key, home.clone(), path.clone(), offset, size),
            Err(reason) => pins.missing(key, reason),
        }
    }
    let body = BodyRef {
        generation,
        len: out.len,
        sha256: hex(&out.hash.finalize()),
        sections,
    };
    Ok((body, pins))
}

struct BodyWriter {
    hash: Sha256,
    len: u64,
}

impl BodyWriter {
    /// Where `bytes` went in the body, and how many.
    fn put(&mut self, file: &mut std::fs::File, bytes: &[u8]) -> io::Result<(u64, u64)> {
        file.write_all(bytes)?;
        self.hash.update(bytes);
        let at = self.len;
        self.len += bytes.len() as u64;
        Ok((at, bytes.len() as u64))
    }
}

fn section(kind: Kind, name: String, offset: u64, len: u64) -> Section {
    Section {
        kind,
        name,
        offset,
        len,
        param: None,
        whole: false,
        missing: None,
    }
}

/// Why a home's saved apply cannot be replayed.
#[derive(Debug)]
pub(crate) enum Unreadable {
    Absent,
    Damaged(String),
}

impl Unreadable {
    pub(crate) fn failure(self) -> Failure {
        Failure::NoSavedApply {
            damaged: match self {
                Unreadable::Absent => None,
                Unreadable::Damaged(reason) => Some(reason),
            },
        }
    }
}

/// The saved header, checked; `Absent` when the home has none.
pub(crate) fn read_header(home: &HomeDir) -> Result<Header, Unreadable> {
    let bytes = match home.read(HEADER) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(Unreadable::Absent),
        Err(err) => return Err(Unreadable::Damaged(err.to_string())),
    };
    let header: Header = serde_json::from_slice(&bytes)
        .map_err(|err| Unreadable::Damaged(format!("{HEADER}: {err}")))?;
    if header.version != VERSION {
        return Err(Unreadable::Damaged(format!(
            "{HEADER}: version {} is not one this core reads",
            header.version
        )));
    }
    match (&header.outcome, &header.body) {
        (Saved::Accepted, None) => Err(Unreadable::Damaged(format!("{HEADER}: no body"))),
        (Saved::Fallback { .. }, Some(_)) => Err(Unreadable::Damaged(format!(
            "{HEADER}: a fallback with a body"
        ))),
        _ => Ok(header),
    }
}

/// The body `body` names, opened once its name, length and sections agree with the header.
fn open_body(home: &HomeDir, body: &BodyRef) -> Result<(std::fs::File, String), Unreadable> {
    let damaged = |reason: String| Unreadable::Damaged(reason);
    let named = body.generation.len() == 32
        && body
            .generation
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !named {
        return Err(damaged(format!("{HEADER}: a body name that is not one")));
    }
    let relative = body_path(&body.generation);
    let file = home
        .open_read(&relative)
        .map_err(|err| damaged(format!("{relative}: {err}")))?;
    let size = file
        .metadata()
        .map_err(|err| damaged(format!("{relative}: {err}")))?
        .len();
    if size != body.len {
        return Err(damaged(format!(
            "{relative}: {size} bytes where {} were saved",
            body.len
        )));
    }
    let mut end = 0;
    for section in &body.sections {
        let fits = section.offset >= end
            && section
                .offset
                .checked_add(section.len)
                .is_some_and(|stop| stop <= size);
        if !fits {
            return Err(damaged(format!(
                "{relative}: sections out of order or bounds"
            )));
        }
        end = section.offset + section.len;
    }
    Ok((file, relative))
}

/// `section` of the body `file` holds, its bounds checked by [`open_body`].
fn read_section(
    file: &mut std::fs::File,
    relative: &str,
    section: &Section,
) -> Result<Vec<u8>, Unreadable> {
    let mut bytes = vec![0; usize::try_from(section.len).unwrap_or(usize::MAX)];
    file.seek(io::SeekFrom::Start(section.offset))
        .and_then(|_| file.read_exact(&mut bytes))
        .map_err(|err| Unreadable::Damaged(format!("{relative}: {err}")))?;
    Ok(bytes)
}

pub(crate) fn read_body(home: &Arc<HomeDir>, body: &BodyRef) -> Result<Loaded, Unreadable> {
    let damaged = |reason: String| Unreadable::Damaged(reason);
    let (mut file, relative) = open_body(home, body)?;
    let size = body.len;
    let mut hash = Sha256::new();
    io::copy(&mut (&mut file).take(size), &mut HashWriter(&mut hash))
        .map_err(|err| damaged(format!("{relative}: {err}")))?;
    if hex(&hash.finalize()) != body.sha256 {
        return Err(damaged(format!(
            "{relative}: its content is not what was saved"
        )));
    }
    let mut profile = None;
    let mut modules = ModuleTexts::new();
    let mut pins = Pins::default();
    let path = home.join(&relative);
    for section in &body.sections {
        let mut read = || read_section(&mut file, &relative, section);
        match section.kind {
            Kind::Profile if profile.is_none() => profile = Some(read()?),
            Kind::Profile => return Err(damaged(format!("{relative}: two profiles"))),
            Kind::Module => {
                let text = match &section.missing {
                    Some(reason) => Err(ModuleUnreadable(reason.clone())),
                    None => Ok(String::from_utf8(read()?)
                        .map_err(|_| damaged(format!("{relative}: a module that is not text")))?),
                };
                modules.insert(section.name.clone(), text);
            }
            Kind::Resource => {
                let key = section
                    .param
                    .as_deref()
                    .and_then(|param| PinKey::new(param, &section.name, section.whole))
                    .ok_or_else(|| damaged(format!("{relative}: a resource of no kind")))?;
                match &section.missing {
                    Some(reason) => pins.missing(key, reason.clone()),
                    None if section.whole || !Pins::streamed(section.len) => {
                        pins.bytes(key, Bytes::from(read()?));
                    }
                    None => {
                        pins.slice(key, home.clone(), path.clone(), section.offset, section.len)
                    }
                }
            }
        }
    }
    let profile = profile.ok_or_else(|| damaged(format!("{relative}: no profile")))?;
    Ok(Loaded {
        profile,
        modules,
        pins,
    })
}

/// The profile section of `body`, for a lookup that is not a replay.
pub(crate) fn read_profile_section(home: &HomeDir, body: &BodyRef) -> Result<Vec<u8>, Failure> {
    let (mut file, relative) = open_body(home, body).map_err(Unreadable::failure)?;
    let section = body
        .sections
        .iter()
        .find(|section| section.kind == Kind::Profile)
        .ok_or_else(|| Unreadable::Damaged(format!("{relative}: no profile")).failure())?;
    read_section(&mut file, &relative, section).map_err(Unreadable::failure)
}

struct HashWriter<'a>(&'a mut Sha256);

impl io::Write for HashWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether a saved header is known to outlast a power loss, so what it replaced may go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Durable {
    Yes,
    NotYet,
}

/// Commits `header`: once this returns, a start reads it. A header that could not replace the
/// one saved fails and leaves that one in force.
pub(crate) fn save_header(home: &HomeDir, header: &Header) -> Result<Durable, Failure> {
    let bytes = serde_json::to_vec(header).map_err(|err| Failure::core(err.to_string()))?;
    match home.replace_private(HEADER, &bytes) {
        Ok(()) => Ok(Durable::Yes),
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("the applied config was saved and may not survive a power loss: {err}");
            Ok(Durable::NotYet)
        }
        Err(ReplaceError::Kept(err)) => {
            Err(Failure::core(format!("saving the applied config: {err}")))
        }
    }
}

/// Removes every body but the one `keep` names, and what an interrupted write left beside them.
pub(crate) fn sweep(home: &HomeDir, keep: Option<&BodyRef>) {
    let keep = keep.map(|body| format!("{}.body", body.generation));
    let entries = match home.open_read_entry(BODY_DIR) {
        Ok(HomeEntry::Dir(dir)) => dir.read_entries(),
        Ok(HomeEntry::File { .. }) => return,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => Err(err),
    };
    let entries = match entries {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!("listing saved bodies: {err}");
            return;
        }
    };
    for (name, is_dir) in entries {
        if is_dir || keep.as_deref() == Some(name.as_str()) {
            continue;
        }
        if let Err(err) = home.remove_file(format!("{BODY_DIR}/{name}")) {
            tracing::warn!("removing the saved body {name}: {err}");
        }
    }
}
