use redauth::attacks::pkce::{
    CodeChallengeSubstitutionAttack, MissingVerifierAcceptanceAttack, PkceDowngradeAttack,
    PlainMethodDowngradeAttack,
};
use redauth::attacks::Attack;
use redauth::browser::driver::BrowserDriver;
use redauth::config::{OauthSection, TargetConfig, TargetSection};
use redauth::flow::extractor::AuthParams;
use redauth::flow::runner::BaselineFlowResult;

mod mock_server;
use mock_server::handlers::{MockOauthServer, ServerType};

use std::sync::Arc;

async fn setup_test_env(server_type: ServerType) -> (TargetConfig, BrowserDriver, BaselineFlowResult, String) {
    let mock_server = MockOauthServer::new(server_type).await;
    let auth_url = mock_server.authorization_endpoint();
    let token_url = mock_server.token_endpoint();

    let config = TargetConfig {
        target: TargetSection {
            name: "Test Target".to_string(),
            base_url: "http://localhost".to_string(),
            login_url: "http://localhost/login".to_string(),
        },
        oauth: OauthSection {
            authorization_endpoint: auth_url.clone(),
            token_endpoint: token_url.clone(),
            client_id: mock_server.valid_client_id.clone(),
            redirect_uri: mock_server.valid_redirect_uris[0].clone(),
            scopes: vec!["openid".to_string()],
            response_type: "code".to_string(),
            pkce_enabled: true,
        },
        credentials: None,
        attacks: Default::default(),
        output: Default::default(),
    };

    let driver = BrowserDriver::new().await.unwrap();

    let baseline = BaselineFlowResult {
        auth_request_url: format!("{}?client_id={}&redirect_uri={}&response_type=code&code_challenge=xyz&code_challenge_method=S256", auth_url, config.oauth.client_id, config.oauth.redirect_uri),
        auth_params: AuthParams {
            client_id: config.oauth.client_id.clone(),
            redirect_uri: config.oauth.redirect_uri.clone(),
            response_type: "code".to_string(),
            scope: "openid".to_string(),
            state: Some("test_state".to_string()),
            code_challenge: Some("xyz".to_string()),
            code_challenge_method: Some("S256".to_string()),
        },
        callback_url: format!("{}?code=valid_code", config.oauth.redirect_uri),
        code: "valid_code".to_string(),
        state: Some("test_state".to_string()),
    };

    // Pre-seed the code in the mock server state for tests that consume it directly
    {
        let mut codes = mock_server.issued_codes.lock().unwrap();
        codes.insert("valid_code".to_string(), mock_server::handlers::AuthState {
            client_id: config.oauth.client_id.clone(),
            redirect_uri: config.oauth.redirect_uri.clone(),
            response_type: "code".to_string(),
            scope: "openid".to_string(),
            state: Some("test_state".to_string()),
            code_challenge: Some("xyz".to_string()),
            code_challenge_method: Some("S256".to_string()),
            code: "valid_code".to_string(),
            used: false,
        });
    }

    (config, driver, baseline, mock_server.server.uri().to_string())
}

#[tokio::test]
async fn test_pkce_downgrade_detected_on_vulnerable_server() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::NoPkceValidation).await;
    let attack = PkceDowngradeAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected server to be vulnerable to PKCE Downgrade");
}

#[tokio::test]
async fn test_pkce_downgrade_safe_on_secure_server() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::SecureServer).await;
    let attack = PkceDowngradeAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(!result.vulnerable, "Expected server to be safe from PKCE Downgrade");
}

#[tokio::test]
async fn test_plain_method_downgrade_detected() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::NoPkceValidation).await;
    let attack = PlainMethodDowngradeAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected server to be vulnerable to Plain Method Downgrade");
}

#[tokio::test]
async fn test_missing_verifier_detected() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::NoPkceValidation).await;
    let attack = MissingVerifierAcceptanceAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected server to be vulnerable to Missing Verifier Acceptance");
}
