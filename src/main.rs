use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;
use redauth::attacks::{
    implicit_downgrade::ResponseTypeDowngradeAttack,
    mix_up::CrossIdpCodeInjectionAttack,
    open_redirect::PostLoginRedirectInjectionAttack,
    pkce::{
        CodeChallengeSubstitutionAttack, MissingVerifierAcceptanceAttack, PkceDowngradeAttack,
        PlainMethodDowngradeAttack,
    },
    redirect_uri::{OpenRedirectPathTraversalAttack, SubdomainConfusionAttack},
    referrer_leakage::ReferrerLeakageAttack,
    replay::AuthorizationCodeReplayAttack,
    state::{MissingStateValidationAttack, StateEntropyCheckAttack},
    token_substitution::AuthCodeSubstitutionAttack,
    Attack, Severity,
};
use redauth::browser::driver::BrowserDriver;
use redauth::config::TargetConfig;
use redauth::flow::runner::FlowRunner;
use redauth::proxy::mitm::MitmProxy;
use redauth::report::generator::{FinalReport, ReportGenerator};
use std::fs;

#[derive(Parser)]
#[command(name = "redauth")]
#[command(about = "Adversarial OAuth 2.0 and OIDC testing engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run all or selected attacks against a target
    Run {
        #[arg(long)]
        config: String,
        #[arg(long)]
        only: Option<String>,
    },
    /// Run baseline flow only to verify configuration
    Probe {
        #[arg(long)]
        config: String,
    },
    /// List all available attack modules
    ListAttacks,
    /// Generate a report from an existing JSON result file
    Report {
        #[arg(long)]
        input: String,
        #[arg(long)]
        output: String,
    },
}

fn available_attacks() -> Vec<Box<dyn Attack>> {
    vec![
        Box::new(PkceDowngradeAttack),
        Box::new(PlainMethodDowngradeAttack),
        Box::new(CodeChallengeSubstitutionAttack),
        Box::new(MissingVerifierAcceptanceAttack),
        Box::new(OpenRedirectPathTraversalAttack),
        Box::new(SubdomainConfusionAttack),
        Box::new(MissingStateValidationAttack),
        Box::new(StateEntropyCheckAttack),
        Box::new(AuthCodeSubstitutionAttack),
        Box::new(AuthorizationCodeReplayAttack),
        Box::new(ReferrerLeakageAttack),
        Box::new(ResponseTypeDowngradeAttack),
        Box::new(CrossIdpCodeInjectionAttack),
        Box::new(PostLoginRedirectInjectionAttack),
    ]
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    match &cli.command {
        Commands::Run { config, only } => {
            let config_path = config;
            let target_config = TargetConfig::load(config_path)?;

            println!("{} Starting REDAUTH run against {}", "[*]".blue(), target_config.target.name.bold());

            let (proxy, _proxy_url) = MitmProxy::new().await?;
            let driver = BrowserDriver::new().await?;

            println!("{} Establishing baseline flow...", "[*]".blue());
            let runner = FlowRunner::new(target_config.clone(), driver, Some(proxy));
            let baseline = runner.run_baseline_flow().await?;
            println!("{} Baseline flow successful! Code: {}", "[+]".green(), baseline.code);

            let mut all_attacks = available_attacks();

            if let Some(filter) = only {
                let filter_lower = filter.to_lowercase();
                all_attacks.retain(|a| {
                     let name_lower = a.name().to_lowercase();
                     name_lower.contains(&filter_lower) || filter_lower.contains("pkce") && name_lower.contains("pkce") || filter_lower.contains("redirect") && name_lower.contains("redirect") || filter_lower.contains("state") && name_lower.contains("state")
                });
            }

            let mut results = Vec::new();

            for attack in all_attacks {
                print!("Running {}... ", attack.name().bold());
                let new_driver = BrowserDriver::new().await?;
                let result = attack.run(&baseline, &new_driver, &target_config).await;

                if result.vulnerable {
                    let sev_color = match result.severity {
                        Severity::Critical => "🔴",
                        Severity::High => "🟠",
                        Severity::Medium => "🟡",
                        Severity::Low => "🔵",
                    };
                    println!("VULNERABLE {}", sev_color);
                } else {
                    println!("SAFE ✅");
                }

                results.push(result);
            }

            let report = ReportGenerator::build_report(&target_config.target.name, results);
            let generator = ReportGenerator::new()?;

            generator.generate_json(&report, &target_config.output.json_path)?;
            generator.generate_html(&report, &target_config.output.report_path)?;

            println!("\n{} Run complete! Report saved to {}", "[+]".green(), target_config.output.report_path.bold());
        }
        Commands::Probe { config } => {
            let target_config = TargetConfig::load(config)?;
            println!("{} Probing baseline flow for {}", "[*]".blue(), target_config.target.name.bold());

            let driver = BrowserDriver::new().await?;
            let runner = FlowRunner::new(target_config.clone(), driver, None);

            match runner.run_baseline_flow().await {
                Ok(baseline) => {
                     println!("{} Probe successful!", "[+]".green());
                     println!("  Auth Request URL: {}", baseline.auth_request_url);
                     println!("  Callback URL: {}", baseline.callback_url);
                     println!("  Extracted Code: {}", baseline.code);
                     if let Some(state) = baseline.state {
                          println!("  Extracted State: {}", state);
                     }
                }
                Err(e) => {
                     println!("{} Probe failed: {}", "[-]".red(), e);
                     std::process::exit(1);
                }
            }
        }
        Commands::ListAttacks => {
            println!("Available Attacks:\n");
            for attack in available_attacks() {
                println!("- {}", attack.name().bold());
                println!("  Description: {}", attack.description());
                let rfcs = attack.rfc_references().join(", ");
                if !rfcs.is_empty() {
                    println!("  RFCs: {}", rfcs);
                }
                println!();
            }
        }
        Commands::Report { input, output } => {
            let content = fs::read_to_string(input)?;
            let report: FinalReport = serde_json::from_str(&content)?;
            let generator = ReportGenerator::new()?;
            generator.generate_html(&report, output)?;
            println!("{} Generated HTML report from JSON.", "[+]".green());
        }
    }

    Ok(())
}
