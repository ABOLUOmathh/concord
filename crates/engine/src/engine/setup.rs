//! An apply from its request to its commit: what it reads before the config guard, what it
//! plans and saves under it, and what it hands over to install.

use super::*;

/// A request's source once its files are read.
pub(super) enum Requested {
    Profile(candidate::Input),
    Replay(Option<Legacy>),
}

/// What an apply installs, settled under the config guard.
struct Plan {
    input: candidate::Input,
    selected: BTreeMap<String, String>,
    options: CoreOptions,
    inbound: concord_common::mesh::InboundPorts,
    /// What patches set over the profile since it was accepted.
    patch: crate::accepted::GeneralPatch,
    accept: Accept,
}

/// How an apply's config is accepted.
enum Accept {
    /// A core that owns its profile accepts it as its working profile.
    Own,
    /// A host's own profile, saved as `header` once the candidate says what was accepted;
    /// a fallback keeps `controller`, the one in force.
    Fresh {
        header: crate::accepted::Header,
        controller: crate::accepted::SavedController,
    },
    /// What the home saved, installed again with the resources it pinned, or a host's legacy
    /// setup over the home's `config.yaml`, which pins none.
    Replay(crate::accepted::Target, Arc<concord_mitm::Pins>),
}

impl Accept {
    /// Where a host's controller listens once the config is in force.
    fn controller(&self) -> Option<&str> {
        let settings = match self {
            Accept::Own => return None,
            Accept::Fresh { header, .. } => &header.settings,
            Accept::Replay(target, _) => &target.header.settings,
        };
        Some(&settings.controller.address)
    }
}

/// The target's lock, held by a replay from the header it reads to its commit.
pub(super) type HeldTarget = tokio::sync::OwnedMutexGuard<Option<crate::accepted::Target>>;

/// What a host's request says of the ports peers may reach and of its controller.
type Host<'a> = (
    &'a concord_common::mesh::InboundPorts,
    &'a crate::accepted::ControllerPatch,
);

/// What a commit writes before its config is in force.
pub(crate) enum Save {
    Nothing,
    /// The working profile of a core that owns it.
    Working(Vec<u8>),
    /// A host's apply, its body already durable.
    Header(Box<crate::accepted::Header>),
}

/// What a commit writes, what the config is accepted as, and the resources pinned for it.
type Saving = (
    Save,
    Option<crate::accepted::Target>,
    Arc<concord_mitm::Pins>,
);

impl Engine {
    /// Reads what a request names before its apply is admitted, so no caller's file is waited
    /// for under the config guard. The home returned must still be in force at admission.
    pub(super) async fn read_source(
        &self,
        ticket: LifeTicket,
        source: ProfileSource,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let profile = |source| Requested::Profile(candidate::Input::Profile(source));
        Ok(match source {
            ProfileSource::Working => (profile(apply::Source::Working), None),
            ProfileSource::Started => (profile(apply::Source::Started), None),
            ProfileSource::Text(bytes) => (profile(apply::Source::Replacement(bytes)), None),
            ProfileSource::File(file) => (
                profile(apply::Source::Replacement(file.bytes)),
                Some(file.home),
            ),
            ProfileSource::Fallback { reason } => {
                (Requested::Profile(candidate::Input::Default(reason)), None)
            }
            ProfileSource::Replay { legacy } => (Requested::Replay(legacy), None),
            ProfileSource::Merged { path, overlay } => {
                // A request of an ended lifetime is refused without opening its file.
                self.lifetime.still(ticket)?;
                let name = path.clone();
                let (home, read) = self
                    .read_in_home(move |home| home.read_caller(&name, ops::PROFILE_FILE_LIMIT))
                    .await?;
                let source = apply::Source::Merged {
                    path,
                    read,
                    overlay,
                };
                (profile(source), Some(home))
            }
            ProfileSource::Whole { path } => {
                self.lifetime.still(ticket)?;
                let (home, read) = self
                    .read_in_home(move |home| {
                        let read = home.read_caller(&path, ops::PROFILE_FILE_LIMIT);
                        read.map_err(|source| Failure::Open { path, source })
                    })
                    .await?;
                (profile(apply::Source::Whole(read?)), Some(home))
            }
        })
    }

    pub fn home(&self) -> Option<Arc<HomeDir>> {
        self.mitm.current_home()
    }

    pub fn host(&self) -> &crate::HostProfile {
        &self.shared.host
    }

    pub async fn setup(self: &Arc<Self>, request: SetupRequest) -> Result<(), Failure> {
        self.setup_as(Origin::Host, request).await
    }

    pub async fn setup_as(
        self: &Arc<Self>,
        origin: Origin,
        request: SetupRequest,
    ) -> Result<(), Failure> {
        let ticket = self.life_ticket()?;
        self.setup_with(ticket, origin, request, None, None)
            .await
            .map(drop)
    }

    /// Returns the warnings of the profile it installed. `host_credential` takes effect with
    /// the request's own profile, before its listeners start.
    pub async fn setup_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
    ) -> Result<Vec<crate::views::WarningView>, Failure> {
        let admission = PeerAdmission::default();
        self.setup_admitting(
            ticket,
            origin,
            request,
            host_credential,
            on_committed,
            admission,
        )
        .await
    }

    /// As [`Engine::setup_with`], for a request that also says what tailnet peers may reach.
    pub async fn setup_admitting(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
        admission: PeerAdmission,
    ) -> Result<Vec<crate::views::WarningView>, Failure> {
        let SetupRequest {
            source,
            selected,
            options,
        } = request;
        let (requested, read_in) = self.read_source(ticket, source).await?;
        let state = self.admitted(ticket).await?;
        let mitm_term = self.mitm.snapshot_active()?;
        let home = Arc::clone(mitm_term.home());
        if read_in.is_some_and(|read_in| !Arc::ptr_eq(&read_in, &home)) {
            return Err(Failure::core("the home changed after the profile was read"));
        }
        let standalone = self.profile_controller.load(Ordering::Relaxed);
        let previous = state.as_ref();
        let replay = matches!(requested, Requested::Replay(_));
        let host = (&admission.host_ports, &admission.host_controller);
        let request = (requested, selected, &options, host);
        let (plan, held) = self.plan_held(&home, standalone, request).await?;
        let selections = Arc::new(SelectionStore::new());
        if !standalone {
            selections.replace_all(plan.selected.clone());
        }
        let ports = peer_ports::Source::of(standalone, &plan.inbound);
        let candidate::Candidate {
            mut built,
            limits: mitm_limits,
            save,
            fallback,
        } = self
            .candidate(
                &home,
                plan.input,
                &plan.patch,
                &ports,
                &selections,
                &plan.options,
                previous,
            )
            .await?;
        let accepted = fallback.is_none();
        // A replay replaces the loopback credential whatever it installs; a request's own
        // credential takes effect only with its own profile.
        let host_credential = host_credential.filter(|_| replay || accepted);
        let kept = previous.filter(|_| admission.keep_listener_settings && accepted);
        shape(&mut built, standalone, kept);
        let controller = match plan.accept.controller() {
            Some(address) => address.to_owned(),
            None => (admission.controller)(&built.applied.general),
        };
        let applied = &built.applied;
        peer_ports::refuse_own_ports(applied, &applied.general, &controller)?;
        #[cfg(any(test, feature = "test-support"))]
        self.pause_after_setup_read().await;
        let (save, target, pins) = self
            .saving(
                &home,
                &mitm_term,
                &built,
                save,
                fallback.as_ref(),
                plan.accept,
            )
            .await?;
        let prepared_mitm = self
            .mitm
            .prepare_apply(
                mitm_term,
                &built.mitm,
                std::mem::take(&mut built.modules),
                mitm_limits,
                built.trust.clone(),
                pins,
                self.shared.proxy_tasks.tasks(),
            )
            .await?;

        let engine = Arc::clone(self);
        let returned = built.warnings.read();
        self.hand_over(async move {
            let committed = Arc::clone(&engine)
                .commit_prepared_setup(
                    state,
                    home,
                    origin,
                    plan.options,
                    selections,
                    built,
                    prepared_mitm,
                    super::update::Accepting { save, target, held },
                    host_credential,
                    on_committed,
                    controller,
                )
                .await;
            engine.lifecycle_changed();
            committed
        })
        .await?;
        match fallback.and_then(|fallback| fallback.rejected) {
            Some(rejected) => Err(rejected),
            None => Ok(returned),
        }
    }

    /// [`Self::plan`] against the target in force. A replay reads the saved header and installs
    /// it under the target's lock, held from here, so no pick is saved between the two; another
    /// apply takes the lock only to commit.
    async fn plan_held(
        &self,
        home: &Arc<HomeDir>,
        standalone: bool,
        request: (Requested, BTreeMap<String, String>, &CoreOptions, Host<'_>),
    ) -> Result<(Plan, Option<HeldTarget>), Failure> {
        if let Requested::Replay(_) = request.0 {
            let held = self.accepted.clone().lock_owned().await;
            let plan = self.plan(home, standalone, request, &held).await?;
            return Ok((plan, Some(held)));
        }
        let current = self.accepted.lock().await.clone();
        Ok((self.plan(home, standalone, request, &current).await?, None))
    }

    /// What an apply installs and how it is accepted, settled under the config guard against
    /// `current`, the target in force.
    async fn plan(
        &self,
        home: &Arc<HomeDir>,
        standalone: bool,
        (requested, selected, options, host): (
            Requested,
            BTreeMap<String, String>,
            &CoreOptions,
            Host<'_>,
        ),
        current: &Option<crate::accepted::Target>,
    ) -> Result<Plan, Failure> {
        match requested {
            Requested::Profile(candidate::Input::Default(_)) if standalone => {
                Err(Failure::InvalidArguments(
                    "a core that owns its profile falls back on its own".into(),
                ))
            }
            Requested::Replay(_) if standalone => Err(Failure::InvalidArguments(
                "a core that owns its profile saves no apply to replay".into(),
            )),
            Requested::Profile(input) => {
                let request = (selected, options, host);
                self.plan_profile(input, standalone, request, current.as_ref())
            }
            Requested::Replay(legacy) => self.plan_replay(home, legacy, options).await,
        }
    }

    /// A request's own profile: under a host, accepted as the target the request and the
    /// controller in force make.
    fn plan_profile(
        &self,
        input: candidate::Input,
        standalone: bool,
        (selected, options, (host_ports, host_controller)): (
            BTreeMap<String, String>,
            &CoreOptions,
            Host<'_>,
        ),
        current: Option<&crate::accepted::Target>,
    ) -> Result<Plan, Failure> {
        let mut plan = Plan {
            input,
            selected,
            options: self.merge_options(options),
            inbound: host_ports.clone(),
            patch: Default::default(),
            accept: Accept::Own,
        };
        if standalone {
            return Ok(plan);
        }
        let in_force = current
            .map(|target| target.header.settings.controller.clone())
            .unwrap_or_default();
        let mut controller = in_force.clone();
        host_controller.fold(&mut controller);
        let header = crate::accepted::Header::new(
            &plan.options,
            controller,
            plan.selected.clone(),
            &plan.inbound,
        );
        plan.accept = Accept::Fresh {
            header,
            controller: in_force,
        };
        Ok(plan)
    }

    /// The home's saved apply, or `legacy` while the home holds none that reads.
    async fn plan_replay(
        &self,
        home: &Arc<HomeDir>,
        legacy: Option<Legacy>,
        options: &CoreOptions,
    ) -> Result<Plan, Failure> {
        use crate::accepted::{Kept, Saved, Target};
        let reader = home.clone();
        let read = ops::on_parse_stack(move || -> Result<_, crate::accepted::Unreadable> {
            let header = crate::accepted::read_header(&reader)?;
            let body = match &header.body {
                Some(body) => Some(crate::accepted::read_body(&reader, body)?),
                None => None,
            };
            Ok((header, body))
        })
        .await?;
        let (header, body) = match read {
            Ok(read) => read,
            Err(unreadable) => {
                let Some(legacy) = legacy else {
                    return Err(unreadable.failure());
                };
                return self.plan_legacy(home, legacy, unreadable).await;
            }
        };
        let (input, pins) = match (&header.outcome, body) {
            (_, Some(loaded)) => (
                candidate::Input::Profile(apply::Source::Saved {
                    profile: loaded.profile,
                    modules: loaded.modules,
                }),
                loaded.pins,
            ),
            (Saved::Fallback { reason }, None) => (
                candidate::Input::Default(reason.clone()),
                Default::default(),
            ),
            (Saved::Accepted, None) => unreachable!("a checked header has a body"),
        };
        let settings = &header.settings;
        Ok(Plan {
            input,
            selected: header.selection.clone(),
            options: settings.options.options(options.mitm_trusted_ca.clone()),
            inbound: header.inbound.ports(),
            patch: settings.general.clone(),
            accept: Accept::Replay(
                Target {
                    header,
                    kept: Kept::Saved(home.clone()),
                },
                Arc::new(pins),
            ),
        })
    }

    /// The working profile with the parameters a host kept for it, saved nowhere; only while
    /// the home's `config.yaml` opens, and refused as `unreadable` otherwise.
    async fn plan_legacy(
        &self,
        home: &Arc<HomeDir>,
        legacy: Legacy,
        unreadable: crate::accepted::Unreadable,
    ) -> Result<Plan, Failure> {
        use crate::accepted::{Header, Kept, SavedController};
        let opener = home.clone();
        let opens = ops::on_parse_stack(move || opener.open_read("config.yaml").is_ok()).await?;
        if !opens {
            return Err(unreadable.failure());
        }
        let (tcp, udp) = &legacy.tailscale_inbound;
        let inbound = crate::inbound_table("legacy.tailscaleInbound", tcp, udp)
            .map_err(|err| Failure::InvalidArguments(err.to_string()))?;
        if let crate::accepted::Unreadable::Damaged(reason) = unreadable {
            tracing::warn!("the saved apply cannot be read, so the legacy setup runs: {reason}");
        }
        let options = self.merge_options(&legacy.options);
        let mut controller = SavedController::default();
        legacy.controller.fold(&mut controller);
        let header = Header::new(&options, controller, legacy.selected.clone(), &inbound);
        Ok(Plan {
            input: candidate::Input::Profile(apply::Source::Working),
            selected: legacy.selected,
            options,
            inbound,
            patch: Default::default(),
            accept: Accept::Replay(
                crate::accepted::Target {
                    header,
                    kept: Kept::Legacy(home.clone()),
                },
                Arc::default(),
            ),
        })
    }

    /// What the commit saves. A host's own profile is saved with every file it read, in a
    /// body made durable here; the header the commit writes names it. A replay and a legacy
    /// setup save nothing.
    async fn saving(
        &self,
        home: &Arc<HomeDir>,
        mitm_term: &mitm::ActiveTerm,
        built: &apply::Built,
        save: Option<apply::ToSave>,
        fallback: Option<&candidate::Fallback>,
        accept: Accept,
    ) -> Result<Saving, Failure> {
        use crate::accepted::{Kept, Saved, Target};
        let (mut header, in_force) = match accept {
            Accept::Own => {
                let save = save.map_or(Save::Nothing, |(text, _)| Save::Working(text));
                return Ok((save, None, Arc::default()));
            }
            Accept::Replay(target, pins) => return Ok((Save::Nothing, Some(target), pins)),
            Accept::Fresh { header, controller } => (header, controller),
        };
        let pins = match (fallback, save) {
            (Some(fallback), _) => {
                header.outcome = Saved::Fallback {
                    reason: fallback.reason.clone(),
                };
                // A request's own controller takes effect only with its own profile.
                header.settings.controller = in_force;
                Arc::default()
            }
            (None, Some((profile, modules))) => {
                let read = mitm_term.pin_reader(&built.mitm, &built.modules);
                let home = home.clone();
                let (body, pins) = ops::on_parse_stack(move || {
                    let content = crate::accepted::Content {
                        profile,
                        modules,
                        resources: read(),
                    };
                    crate::accepted::write_body(&home, content)
                })
                .await??;
                header.body = Some(body);
                Arc::new(pins)
            }
            (None, None) => return Err(Failure::core("a host's profile left nothing to save")),
        };
        let save = Save::Header(Box::new(header.clone()));
        let target = Target {
            header,
            kept: Kept::Saved(home.clone()),
        };
        Ok((save, Some(target), pins))
    }
}

/// Settles what `built` takes from the core's mode and from `kept`, the config whose listener
/// settings it keeps.
fn shape(built: &mut apply::Built, standalone: bool, kept: Option<&Applied>) {
    built.restore_selections &= standalone;
    built.applied.inbound_tls = reconcile::InboundTls::from_trust(built.trust.clone());
    if let Some(kept) = kept {
        keep_listener_settings(&mut built.applied.general, &kept.general);
    }
    if !standalone {
        let settled = &mut built.warnings.settled;
        crate::views::host_owns_controller(&mut built.applied.general, settled);
    }
}
