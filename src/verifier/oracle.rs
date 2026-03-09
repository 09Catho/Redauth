use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::proxy::mitm::RecordedExchange;

pub struct Oracle<'a> {
    pub config: &'a TargetConfig,
    pub driver: &'a BrowserDriver,
}

impl<'a> Oracle<'a> {
    pub fn new(config: &'a TargetConfig, driver: &'a BrowserDriver) -> Self {
        Self { config, driver }
    }

    pub async fn is_authenticated(&self) -> bool {
        let current_url = self.driver.current_url().await.unwrap_or_default();
        if current_url.contains("login") {
            return false;
        }

        if let Ok(cookies) = self.driver.get_cookies().await {
            for cookie in cookies {
                if cookie.name.to_lowercase().contains("auth") || cookie.name.to_lowercase().contains("session") {
                    return true;
                }
            }
        }
        true
    }

    pub fn was_rejected(&self, exchange: &RecordedExchange) -> bool {
        exchange.response.contains("HTTP/1.1 4") || exchange.response.contains("HTTP/1.1 5")
    }

    pub fn redirect_destination(&self, exchange: &RecordedExchange) -> Option<String> {
        for line in exchange.response.lines() {
            if line.to_lowercase().starts_with("location: ") {
                return Some(line[10..].trim().to_string());
            }
        }
        None
    }

    pub fn code_reused(&self, second_exchange: &RecordedExchange) -> bool {
        second_exchange.response.contains("HTTP/1.1 200")
    }
}