use std::sync::Arc;

use concord_api::{Control, ControlOptions, ControlService, EventBus};
use concord_engine::{Engine, EngineConfig, HostProfile};
use concord_platform::NativePlatform;
use concord_proto::types::*;

async fn control(home: &std::path::Path) -> Arc<Control> {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host: HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    let control = Control::new(engine, bus, ControlOptions::default());
    control
        .core_init(CoreInitParams {
            home: home.to_str().unwrap().to_string(),
            sdk_int: None,
        })
        .await
        .unwrap();
    control
}

fn fingerprint(answer: MitmCertificate) -> Option<String> {
    answer
        .certificate
        .map(|certificate| certificate.fingerprint)
}

#[tokio::test]
async fn mitm_reload_certificate_answers_with_the_certificate_another_core_renewed() {
    let home = tempfile::tempdir().unwrap();
    let (app, tunnel) = (control(home.path()).await, control(home.path()).await);
    let first = fingerprint(app.mitm_generate_certificate(Empty {}).await.unwrap());
    assert_eq!(
        fingerprint(tunnel.mitm_reload_certificate(Empty {}).await.unwrap()),
        first
    );

    let renewed = fingerprint(app.mitm_generate_certificate(Empty {}).await.unwrap());
    assert_ne!(renewed, first);
    assert_eq!(
        fingerprint(tunnel.mitm_certificate(Empty {}).await.unwrap()),
        first
    );
    assert_eq!(
        fingerprint(tunnel.mitm_reload_certificate(Empty {}).await.unwrap()),
        renewed
    );
    assert_eq!(
        fingerprint(tunnel.mitm_certificate(Empty {}).await.unwrap()),
        renewed
    );
    app.shutdown().await;
    tunnel.shutdown().await;
}

#[tokio::test]
async fn mitm_reload_certificate_answers_none_while_no_core_made_one() {
    let home = tempfile::tempdir().unwrap();
    let tunnel = control(home.path()).await;
    let answer = tunnel.mitm_reload_certificate(Empty {}).await.unwrap();
    assert!(answer.certificate.is_none());
    tunnel.shutdown().await;
}
