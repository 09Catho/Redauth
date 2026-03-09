use redauth::attacks::redirect_uri::{OpenRedirectPathTraversalAttack, SubdomainConfusionAttack};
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

    (config, driver, baseline)
}

#[tokio::test]
async fn test_path_traversal_detected() {
    let (config, driver, baseline) = setup_test_env(ServerType::AcceptsAnyRedirectUri).await;
    let attack = OpenRedirectPathTraversalAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected server to be vulnerable to Path Traversal Redirect URI Attack");
}

#[tokio::test]
async fn test_subdomain_confusion_detected() {
    let (config, driver, baseline) = setup_test_env(ServerType::AcceptsAnyRedirectUri).await;
    let attack = SubdomainConfusionAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected server to be vulnerable to Subdomain Confusion Attack");
}

#[tokio::test]
async fn test_strict_uri_match_is_safe() {
    let (config, driver, baseline) = setup_test_env(ServerType::SecureServer).await;
    let attack = OpenRedirectPathTraversalAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(!result.vulnerable, "Expected secure server to be safe from Redirect URI Attacks");
}
