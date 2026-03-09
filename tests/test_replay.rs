use redauth::attacks::replay::AuthorizationCodeReplayAttack;
use redauth::attacks::Attack;
use redauth::browser::driver::BrowserDriver;
use redauth::config::{OauthSection, TargetConfig, TargetSection};
use redauth::flow::extractor::AuthParams;
use redauth::flow::runner::BaselineFlowResult;

mod mock_server;
use mock_server::handlers::{MockOauthServer, ServerType};

async fn setup_test_env(server_type: ServerType) -> (TargetConfig, BrowserDriver, BaselineFlowResult) {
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
        auth_request_url: format!("{}?client_id={}&redirect_uri={}&response_type=code", auth_url, config.oauth.client_id, config.oauth.redirect_uri),
        auth_params: AuthParams {
            client_id: config.oauth.client_id.clone(),
            redirect_uri: config.oauth.redirect_uri.clone(),
            response_type: "code".to_string(),
            scope: "openid".to_string(),
            state: Some("test_state".to_string()),
            code_challenge: None,
            code_challenge_method: None,
        },
        callback_url: format!("{}?code=valid_code", config.oauth.redirect_uri),
        code: "valid_code".to_string(),
        state: Some("test_state".to_string()),
    };

    // Pre-seed code in used state
    {
        let mut codes = mock_server.issued_codes.lock().unwrap();
        codes.insert("valid_code".to_string(), mock_server::handlers::AuthState {
            client_id: config.oauth.client_id.clone(),
            redirect_uri: config.oauth.redirect_uri.clone(),
            response_type: "code".to_string(),
            scope: "openid".to_string(),
            state: Some("test_state".to_string()),
            code_challenge: None,
            code_challenge_method: None,
            code: "valid_code".to_string(),
            used: true,
        });
    }

    (config, driver, baseline)
}

#[tokio::test]
async fn test_code_replay_detected() {
    let (config, driver, baseline) = setup_test_env(ServerType::AllowsCodeReplay).await;
    let attack = AuthorizationCodeReplayAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected vulnerability when code replay is allowed");
}

#[tokio::test]
async fn test_code_replay_safe_after_invalidation() {
    let (config, driver, baseline) = setup_test_env(ServerType::SecureServer).await;
    let attack = AuthorizationCodeReplayAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(!result.vulnerable, "Expected safe result when code is rejected on replay");
}
