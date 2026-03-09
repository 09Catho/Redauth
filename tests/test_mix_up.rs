use redauth::attacks::mix_up::CrossIdpCodeInjectionAttack;
use redauth::attacks::Attack;
use redauth::browser::driver::BrowserDriver;
use redauth::config::{AttacksSection, OauthSection, TargetConfig, TargetSection};
use redauth::flow::extractor::AuthParams;
use redauth::flow::runner::BaselineFlowResult;

mod mock_server;
use mock_server::handlers::{MockOauthServer, ServerType};

async fn setup_test_env(server_type: ServerType, enable_mixup: bool) -> (TargetConfig, BrowserDriver, BaselineFlowResult) {
    let mock_server = MockOauthServer::new(server_type).await;
    let auth_url = mock_server.authorization_endpoint();
    let token_url = mock_server.token_endpoint();
    let base_uri = mock_server.server.uri();

    let config = TargetConfig {
        target: TargetSection {
            name: "Test Target".to_string(),
            base_url: base_uri.clone(),
            login_url: format!("{}/login", base_uri),
        },
        oauth: OauthSection {
            authorization_endpoint: auth_url.clone(),
            token_endpoint: token_url.clone(),
            client_id: mock_server.valid_client_id.clone(),
            redirect_uri: format!("{}/callback", base_uri),
            scopes: vec!["openid".to_string()],
            response_type: "code".to_string(),
            pkce_enabled: true,
        },
        credentials: None,
        attacks: AttacksSection {
             mix_up: enable_mixup,
             ..Default::default()
        },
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

    (config, driver, baseline)
}

#[tokio::test]
async fn test_mix_up_detected() {
    let (config, driver, baseline) = setup_test_env(ServerType::CrossIdpMixUp, true).await;
    let attack = CrossIdpCodeInjectionAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(result.vulnerable, "Expected server to be vulnerable to IdP Mix-Up");
}

#[tokio::test]
async fn test_mix_up_safe_disabled() {
    let (config, driver, baseline) = setup_test_env(ServerType::CrossIdpMixUp, false).await;
    let attack = CrossIdpCodeInjectionAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(!result.vulnerable, "Expected attack to be safe because mix_up was disabled in config");
}

#[tokio::test]
async fn test_mix_up_safe_secure_server() {
    let (config, driver, baseline) = setup_test_env(ServerType::SecureServer, true).await;
    let attack = CrossIdpCodeInjectionAttack;
    let result = attack.run(&baseline, &driver, &config).await;
    assert!(!result.vulnerable, "Expected secure server to safely handle mix-up attempts");
}