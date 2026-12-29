use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_api::{Delivery, EventBus};
use concord_common::sync::lock;
use concord_ffi::Receiver;
use concord_proto::types::CoreEvent;
use futures_util::{Stream, StreamExt};
use tokio::runtime::Handle;
use tokio::task::AbortHandle;

/// What a script posts within this long of its last post that reached the host is dropped.
const SCRIPT_QUIET: Duration = Duration::from_secs(1);

/// The one host receiver the scripts' `$notification.post` reach while the app is not running.
#[derive(Default)]
pub struct Notifications {
    watcher: Mutex<Option<AbortHandle>>,
}

impl Notifications {
    /// Replaces the receiver before, which is released once its task has stopped.
    pub fn watch(&self, runtime: &Handle, bus: &Arc<EventBus>, receiver: Box<dyn Receiver>) {
        let bus = bus.clone();
        let subscribe = move || bus.watch_events(false, false);
        let events = subscribe();
        let task = runtime.spawn(forward(subscribe, events, receiver));
        if let Some(before) = lock(&self.watcher).replace(task.abort_handle()) {
            before.abort();
        }
    }
}

async fn forward<S>(subscribe: impl Fn() -> S, mut events: S, mut receiver: Box<dyn Receiver>)
where
    S: Stream<Item = Delivery<CoreEvent>> + Unpin,
{
    let mut heard: HashMap<String, Instant> = HashMap::new();
    loop {
        loop {
            match events.next().await {
                None => return,
                Some(Delivery::Resync) => break,
                Some(Delivery::Event { data, .. }) => {
                    if !hand(&mut heard, receiver.as_mut(), data) {
                        return;
                    }
                }
            }
        }
        events = subscribe();
    }
}

/// False when the receiver declined to hear more.
fn hand(
    heard: &mut HashMap<String, Instant>,
    receiver: &mut dyn Receiver,
    event: CoreEvent,
) -> bool {
    let CoreEvent::ScriptNotification {
        script,
        title,
        subtitle,
        body,
        url,
        ..
    } = event
    else {
        return true;
    };
    let now = Instant::now();
    if heard
        .get(&script)
        .is_some_and(|last| now.duration_since(*last) < SCRIPT_QUIET)
    {
        tracing::debug!(
            "script {script} posted again within a second; the notification is dropped"
        );
        return true;
    }
    let message = serde_json::json!({
        "script": script,
        "title": title,
        "subtitle": subtitle,
        "body": body,
        "url": url,
    });
    heard.insert(script, now);
    receiver.deliver(message.to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Sender, channel};
    use std::time::{Duration, SystemTime};

    use concord_common::{CoreEvent, EventSink, ScriptNotification};
    use concord_engine::HostProfile;
    use concord_ffi::Receiver;
    use serde_json::Value;

    use crate::core::{Core, DEFAULT_WORKERS};

    struct Tap(Sender<Vec<u8>>, bool);

    impl Receiver for Tap {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.0.send(message).is_ok() && self.1
        }
    }

    struct Released(Sender<()>);

    impl Drop for Released {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    struct Declining(#[expect(dead_code, reason = "dropped with the receiver")] Released);

    impl Receiver for Declining {
        fn deliver(&mut self, _: Vec<u8>) -> bool {
            false
        }
    }

    fn post(core: &Core, script: &str, title: &str) {
        core.as_ref()
            .bus()
            .publish(CoreEvent::ScriptNotification(ScriptNotification {
                script: script.to_owned(),
                title: title.to_owned(),
                subtitle: String::new(),
                body: "the body".to_owned(),
                url: "https://example.com/open".to_owned(),
                at: SystemTime::now(),
                connection: None,
                exchange: None,
            }));
    }

    fn json(message: Vec<u8>) -> Value {
        serde_json::from_slice(&message).unwrap()
    }

    #[test]
    fn a_script_notification_reaches_the_watcher_as_json() {
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        let (sender, inbox) = channel();
        core.watch_notifications(Box::new(Tap(sender, true)));
        post(&core, "check", "posted");
        let heard = json(inbox.recv_timeout(Duration::from_secs(10)).unwrap());
        assert_eq!(heard["script"], "check");
        assert_eq!(heard["title"], "posted");
        assert_eq!(heard["subtitle"], "");
        assert_eq!(heard["body"], "the body");
        assert_eq!(heard["url"], "https://example.com/open");
    }

    #[test]
    fn one_script_is_heard_at_most_once_a_second() {
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        let (sender, inbox) = channel();
        core.watch_notifications(Box::new(Tap(sender, true)));
        for title in ["first", "second", "third"] {
            post(&core, "check", title);
        }
        post(&core, "other", "fourth");
        let titles: Vec<Value> = (0..2)
            .map(|_| json(inbox.recv_timeout(Duration::from_secs(10)).unwrap())["title"].clone())
            .collect();
        assert_eq!(titles, ["first", "fourth"]);
        assert!(inbox.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn a_watcher_that_declines_is_released() {
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        let (sender, released) = channel();
        core.watch_notifications(Box::new(Declining(Released(sender))));
        post(&core, "check", "posted");
        released.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    #[test]
    fn a_new_watcher_releases_the_one_before() {
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        let (sender, released) = channel();
        core.watch_notifications(Box::new(Declining(Released(sender))));
        let (sender, inbox) = channel();
        core.watch_notifications(Box::new(Tap(sender, true)));
        released.recv_timeout(Duration::from_secs(10)).unwrap();
        post(&core, "check", "posted");
        assert_eq!(
            json(inbox.recv_timeout(Duration::from_secs(10)).unwrap())["title"],
            "posted"
        );
    }
}
