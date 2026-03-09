use crate::attacks::{AttackResult, Severity};

pub struct RewardScorer;

impl RewardScorer {
    pub fn calculate_score(results: &[AttackResult]) -> u32 {
        let mut score: u32 = 100;

        for result in results {
            if result.vulnerable {
                let penalty = match result.severity {
                    Severity::Critical => 25,
                    Severity::High => 15,
                    Severity::Medium => 10,
                    Severity::Low => 5,
                };

                score = score.saturating_sub(penalty);
            }
        }

        score
    }
}
