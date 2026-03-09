use crate::attacks::{AttackResult, Severity};
use anyhow::{Context, Result};
use minijinja::{Environment, context};
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Serialize, Deserialize)]
pub struct ReportSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

use crate::report::scorer::RewardScorer;

#[derive(Debug, Serialize, Deserialize)]
pub struct FinalReport {
    pub target: String,
    pub tested_at: String,
    pub total_attacks: usize,
    pub vulnerable: usize,
    pub score: u32,
    pub summary: ReportSummary,
    pub findings: Vec<AttackResult>,
}

pub struct ReportGenerator {
    env: Environment<'static>,
}

impl ReportGenerator {
    pub fn new() -> Result<Self> {
        let mut env = Environment::new();
        env.add_template("report", include_str!("templates/report.html.j2"))
            .context("Failed to load report template")?;
        env.add_template("finding", include_str!("templates/finding.html.j2"))
            .context("Failed to load finding template")?;
        Ok(Self { env })
    }

    pub fn generate_json(&self, report: &FinalReport, path: &str) -> Result<()> {
        let json_str = serde_json::to_string_pretty(report).context("Failed to serialize report to JSON")?;
        fs::write(path, json_str).context(format!("Failed to write JSON report to {}", path))?;
        Ok(())
    }

    pub fn generate_html(&self, report: &FinalReport, path: &str) -> Result<()> {
        let template = self.env.get_template("report").context("Failed to get report template")?;
        let rendered = template.render(context! {
            report => report,
        }).context("Failed to render HTML report")?;
        fs::write(path, rendered).context(format!("Failed to write HTML report to {}", path))?;
        Ok(())
    }

    pub fn build_report(target_name: &str, results: Vec<AttackResult>) -> FinalReport {
        let mut summary = ReportSummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
        };

        let mut vulnerable_count = 0;

        for res in &results {
            if res.vulnerable {
                vulnerable_count += 1;
                match res.severity {
                    Severity::Critical => summary.critical += 1,
                    Severity::High => summary.high += 1,
                    Severity::Medium => summary.medium += 1,
                    Severity::Low => summary.low += 1,
                }
            }
        }

        let tested_at = chrono::Utc::now().to_rfc3339();
        let score = RewardScorer::calculate_score(&results);

        FinalReport {
            target: target_name.to_string(),
            tested_at,
            total_attacks: results.len(),
            vulnerable: vulnerable_count,
            score,
            summary,
            findings: results.into_iter().filter(|r| r.vulnerable).collect(),
        }
    }
}
