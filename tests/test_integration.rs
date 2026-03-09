use redauth::attacks::pkce::PkceDowngradeAttack;
use redauth::attacks::redirect_uri::OpenRedirectPathTraversalAttack;
use redauth::attacks::replay::AuthorizationCodeReplayAttack;
use redauth::attacks::state::MissingStateValidationAttack;
use redauth::attacks::Attack;
use redauth::browser::driver::BrowserDriver;
use redauth::config::{OauthSection, OutputSection, TargetConfig, TargetSection};
use redauth::flow::extractor::AuthParams;
use redauth::flow::runner::BaselineFlowResult;
use redauth::report::generator::{FinalReport, ReportGenerator};
use std::fs;

mod mock_server;
use mock_server::handlers::{MockOauthServer, ServerType};

async fn setup_test_env(server_type: ServerType) -> (TargetConfig, BrowserDriver, BaselineFlowResult, String) {
    let mock_server = MockOauthServer::new(server_type).await;
    let auth_url = mock_server.authorization_endpoint();
    let token_url = mock_server.token_endpoint();

    let config = TargetConfig {
        target: TargetSection {
            name: "Integration Target".to_string(),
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
        output: OutputSection {
            report_path: "./test_report.html".to_string(),
            json_path: "./test_results.json".to_string(),
        },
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

    // Pre-seed code in used state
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
            used: true,
        });
    }

    (config, driver, baseline, mock_server.server.uri().to_string())
}

#[tokio::test]
async fn test_full_run_against_vulnerable_server_finds_issues() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::NoPkceValidation).await;

    let mut results = Vec::new();
    let attacks: Vec<Box<dyn Attack>> = vec![
        Box::new(PkceDowngradeAttack),
        Box::new(MissingStateValidationAttack), // uses static checking of baseline
    ];

    for attack in attacks {
        results.push(attack.run(&baseline, &driver, &config).await);
    }

    let report = ReportGenerator::build_report(&config.target.name, results);
    assert!(report.vulnerable > 0, "Expected to find vulnerabilities against NoPkceValidation server");
}

#[tokio::test]
async fn test_full_run_against_secure_server_finds_nothing() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::SecureServer).await;

    let mut results = Vec::new();
    let attacks: Vec<Box<dyn Attack>> = vec![
        Box::new(PkceDowngradeAttack),
        Box::new(AuthorizationCodeReplayAttack),
        Box::new(OpenRedirectPathTraversalAttack),
    ];

    for attack in attacks {
        results.push(attack.run(&baseline, &driver, &config).await);
    }

    let report = ReportGenerator::build_report(&config.target.name, results);
    assert_eq!(report.vulnerable, 0, "Expected to find NO vulnerabilities against SecureServer");
}

#[tokio::test]
async fn test_json_output_schema_valid() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::NoPkceValidation).await;
    let attack = PkceDowngradeAttack;
    let result = attack.run(&baseline, &driver, &config).await;

    let report = ReportGenerator::build_report(&config.target.name, vec![result]);
    let generator = ReportGenerator::new().unwrap();

    generator.generate_json(&report, &config.output.json_path).unwrap();

    let content = fs::read_to_string(&config.output.json_path).unwrap();
    let parsed: FinalReport = serde_json::from_str(&content).unwrap();

    assert_eq!(parsed.target, "Integration Target");
    assert!(parsed.vulnerable > 0);
    assert_eq!(parsed.summary.critical, 1);

    fs::remove_file(&config.output.json_path).unwrap();
}

#[tokio::test]
async fn test_html_report_generated() {
    let (config, driver, baseline, _) = setup_test_env(ServerType::SecureServer).await;
    let attack = PkceDowngradeAttack;
    let result = attack.run(&baseline, &driver, &config).await;

    let report = ReportGenerator::build_report(&config.target.name, vec![result]);
    let generator = ReportGenerator::new().unwrap();

    generator.generate_html(&report, &config.output.report_path).unwrap();

    let content = fs::read_to_string(&config.output.report_path).unwrap();
    assert!(content.contains("Redauth Vulnerability Report - Integration Target"));
    assert!(content.contains("No vulnerabilities were found across the enabled attack suite."));

    fs::remove_file(&config.output.report_path).unwrap();
}
