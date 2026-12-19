use std::io;
use std::sync::Arc;

use concord_config::mitm::modules::{ModuleTexts, Unreadable};
use concord_config::{ConfigError, LoadOptions, Profile, RawConfig};
use concord_platform::{HomeDir, ReplaceError};

use super::{ApplyError, Shared, capabilities};
use crate::error::Failure;
use crate::ops::{LoadContext, PROFILE_FILE_LIMIT, on_parse_stack};

type Staged = Result<(RawConfig, Saves), ApplyError>;

/// What of a source an apply saves once it is installed.
enum Saves {
    Nothing,
    /// The text as its caller gave it, which a core that owns its profile keeps.
    Given(Vec<u8>),
    /// The text the parsed profile writes.
    Parsed,
}

/// A [`ProfileSource`](crate::ProfileSource) once every file its caller names has been read.
pub(crate) enum Source {
    Working,
    Started,
    Merged {
        path: String,
        read: io::Result<Vec<u8>>,
        overlay: String,
    },
    Replacement(Vec<u8>),
    /// A host's whole profile; one that does not load leaves the built-in default.
    Whole(Vec<u8>),
    /// The body of the home's saved apply.
    Saved {
        profile: Vec<u8>,
        modules: ModuleTexts,
    },
}

/// What a profile that replaces the working one saves: the text, and each module it read by a
/// path or why it could not. Under a host the text is the profile as parsed, without the keys a
/// host owns.
pub(crate) type ToSave = (Vec<u8>, ModuleTexts);

/// A profile as an apply read it.
pub(crate) struct Read {
    pub(crate) profile: Profile,
    pub(crate) save: Option<ToSave>,
}

/// A profile that replaces the working one must read and parse, or the apply changes nothing.
fn replacement(bytes: &[u8]) -> Result<RawConfig, Failure> {
    if bytes.is_empty() {
        return Err(Failure::Config(concord_config::ConfigError::new(
            "the profile is empty",
        )));
    }
    concord_config::parse_raw(bytes).map_err(Failure::Config)
}

fn merged(path: String, read: io::Result<Vec<u8>>, overlay: &str) -> Staged {
    let source_bytes = read.map_err(|source| ApplyError::Open { path, source })?;
    let merged = concord_config::merge_document(&source_bytes, overlay, None)?;
    drop(source_bytes);
    Ok((RawConfig::from_document(merged)?, Saves::Parsed))
}

fn working(home: &HomeDir, path: &std::path::Path) -> Staged {
    let read = home.read_bounded(path, PROFILE_FILE_LIMIT);
    let bytes = read.map_err(|err| ApplyError::Open {
        path: path.display().to_string(),
        source: err,
    })?;
    Ok((concord_config::parse_raw(&bytes)?, Saves::Nothing))
}

fn whole(bytes: Vec<u8>) -> Staged {
    if bytes.is_empty() {
        return Err(ApplyError::from(ConfigError::new("the profile is empty")));
    }
    Ok((concord_config::parse_raw(&bytes)?, Saves::Given(bytes)))
}

/// The profile a host's apply saves: as the core parsed it, with no key a host owns.
fn host_text(raw: &RawConfig) -> Vec<u8> {
    let mut kept = raw.clone();
    let general = kept.general_mut();
    for key in crate::views::HOST_OWNED_KEYS {
        general.remove(key);
    }
    concord_config::raw_to_yaml(&kept).into_bytes()
}

/// The profile, and what to save once it is installed. A profile that replaces the working one
/// and does not load is a `Failure`; the built-in default may stand in for one rejected with an
/// `ApplyError`. `host` saves the text a host's apply keeps.
pub(crate) async fn read_profile(
    shared: &Shared,
    home: &Arc<HomeDir>,
    source: Source,
    host: bool,
) -> Result<Result<Read, ApplyError>, Failure> {
    let platform = shared.host.platform;
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        let mut saved_modules = None;
        let (staged, replaces) = match source {
            // Under a host the working profile is saved as an apply of it parsed it.
            Source::Working => {
                let saves = if host { Saves::Parsed } else { Saves::Nothing };
                let staged = working(&home, &path).map(|(raw, _)| (raw, saves));
                (staged, false)
            }
            Source::Merged {
                path,
                read,
                overlay,
            } => (merged(path, read, &overlay), false),
            Source::Whole(bytes) => (whole(bytes), false),
            Source::Replacement(bytes) => (Ok((replacement(&bytes)?, Saves::Given(bytes))), true),
            Source::Started => {
                let read = home.read_bounded(&path, PROFILE_FILE_LIMIT);
                let bytes = read.map_err(|source| Failure::Open {
                    path: path.display().to_string(),
                    source,
                })?;
                (Ok((replacement(&bytes)?, Saves::Nothing)), true)
            }
            Source::Saved { profile, modules } => {
                saved_modules = Some(modules);
                let raw = concord_config::parse_raw(&profile).map_err(ApplyError::from);
                (raw.map(|raw| (raw, Saves::Nothing)), false)
            }
        };
        let (raw, saves) = match staged {
            Ok(staged) => staged,
            Err(err) => return Ok(Err(err)),
        };
        let text = match saves {
            Saves::Nothing => None,
            _ if host => Some(host_text(&raw)),
            Saves::Given(bytes) => Some(bytes),
            Saves::Parsed => Some(concord_config::raw_to_yaml(&raw).into_bytes()),
        };
        let modules = saved_modules.unwrap_or_else(|| module_texts(&home, &raw.mitm));
        let save = text.map(|text| (text, modules.clone()));
        let context = LoadContext {
            home: Some(home.clone()),
            platform,
        };
        match load_with(raw, &context, modules) {
            Ok(profile) => Ok(Ok(Read { profile, save })),
            Err(err) if replaces => Err(Failure::Config(err)),
            Err(err) => Ok(Err(ApplyError::from(err))),
        }
    })
    .await?
}

/// Loads `raw` as an apply does, with the modules the MITM section names read from the context's
/// home when it has one.
pub(crate) fn load(raw: RawConfig, context: &LoadContext) -> Result<Profile, ConfigError> {
    let modules = context
        .home
        .as_deref()
        .map(|home| module_texts(home, &raw.mitm))
        .unwrap_or_default();
    load_with(raw, context, modules)
}

fn load_with(
    raw: RawConfig,
    context: &LoadContext,
    modules: ModuleTexts,
) -> Result<Profile, ConfigError> {
    let options = LoadOptions {
        capabilities: capabilities(),
        platform: context.platform,
        age_secret_key: None,
        modules,
    };
    concord_config::load_raw(raw, &options)
}

pub(crate) async fn save_profile(home: &Arc<HomeDir>, bytes: Vec<u8>) -> Result<(), Failure> {
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        match home.replace_private(&path, &bytes) {
            Ok(()) => Ok(()),
            Err(ReplaceError::Unsynced(err)) => {
                tracing::warn!("the profile was saved and may not survive a power loss: {err}");
                Ok(())
            }
            Err(ReplaceError::Kept(err)) => Err(Failure::core(ApplyError::Save(err).to_string())),
        }
    })
    .await?
}

/// The text of each module the `mitm` section names by a path in the MITM directory, or why
/// it cannot be read.
fn module_texts(home: &HomeDir, section: &concord_config::Map) -> ModuleTexts {
    let dir = home.join(concord_config::mitm::modules::MITM_DIR);
    concord_config::mitm::modules::module_paths(section)
        .into_iter()
        .map(|(name, path)| {
            let inside = std::path::Path::new(&path)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
            let text = if inside {
                home.read(dir.join(&path))
                    .map_err(|err| Unreadable(err.to_string()))
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|err| Unreadable(err.to_string()))
                    })
            } else {
                Err(Unreadable(format!(
                    "{path} is not a path inside the MITM directory"
                )))
            };
            (name, text)
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn a_save_that_replaced_the_profile_succeeds_without_a_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        // Write and search permission let the rename through and refuse the open that syncs
        // the directory.
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o300)).unwrap();
        let sync_open = std::fs::File::open(dir.path()).map(drop);
        assert_eq!(
            sync_open.map_err(|err| err.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "this user bypasses file modes, so the save would never miss its sync"
        );
        let saved = save_profile(&home, b"mode: rule\n".to_vec()).await;
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        saved.unwrap();
        let written = std::fs::read(dir.path().join("config.yaml")).unwrap();
        assert_eq!(written, b"mode: rule\n");
    }

    #[tokio::test]
    async fn a_save_that_kept_the_old_profile_fails() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        std::fs::create_dir_all(dir.path().join("config.yaml/occupied")).unwrap();
        assert!(save_profile(&home, b"mode: rule\n".to_vec()).await.is_err());
    }
}
