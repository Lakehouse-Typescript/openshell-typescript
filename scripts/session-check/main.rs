use openshell_core::jwt::{
    SessionJwtVerifier, SessionTokenProfile, SessionVerificationKey, SystemJwtClock,
};
use openshell_core::{
    dynamic_credential_key::DynamicCredentialKey,
    policy_identity::provider_token_grant_owners,
    proto::{NetworkBinary, NetworkEndpoint, NetworkPolicyRule},
};
use std::{
    io::{self, Read},
    sync::Arc,
};

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let mut rows = input.lines();
    let gateway_id = rows.next().unwrap();
    let key_id = rows.next().unwrap();
    let sandbox_id = rows.next().unwrap();
    let gateway_token = rows.next().unwrap();
    let sandbox_token = rows.next().unwrap();
    let expected_key = rows.next().unwrap();
    let pem = rows.collect::<Vec<_>>().join("\n") + "\n";
    let verifier = |profile| {
        SessionJwtVerifier::new(
            gateway_id,
            profile,
            [SessionVerificationKey {
                key_id: key_id.to_owned(),
                public_key_pem: pem.as_bytes().to_vec(),
            }],
            Arc::new(SystemJwtClock),
        )
        .unwrap()
    };
    let gateway = verifier(SessionTokenProfile::Gateway);
    let sandbox = verifier(SessionTokenProfile::Sandbox);
    let first = gateway.verify(gateway_token).unwrap();
    let second = sandbox.verify(sandbox_token).unwrap();
    assert_eq!(first.sandbox_id.as_str(), sandbox_id);
    assert_eq!(first.sandbox_id, second.sandbox_id);
    assert_eq!(first.auth_epoch, second.auth_epoch);
    assert_eq!(first.runtime_generation, second.runtime_generation);
    assert_eq!(first.expires_at, second.expires_at);
    assert_ne!(first.token_id, second.token_id);
    assert!(gateway.verify(sandbox_token).is_err());
    assert!(sandbox.verify(gateway_token).is_err());
    println!("Verified both session profiles with openshell-core");

    let rule = NetworkPolicyRule {
        endpoints: vec![NetworkEndpoint {
            host: "api.example.org".into(),
            port: 443,
            protocol: "rest".into(),
            enforcement: 1,
            access: 2,
            ..Default::default()
        }],
        binaries: vec![NetworkBinary {
            path: "/usr/bin/curl".into(),
        }],
        ..Default::default()
    };
    let owners = provider_token_grant_owners("test-id", &rule);
    let key = DynamicCredentialKey::new(
        "api.example.org",
        443,
        "",
        &owners[0],
        "demo",
        "access_token",
    )
    .unwrap();
    assert_eq!(key.encode(), expected_key);
    println!("Verified dynamic credential ownership and encoding with openshell-core");
}
