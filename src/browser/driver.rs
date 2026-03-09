use anyhow::{Context, Result};
use chromiumoxide::{
    browser::{Browser, BrowserConfig},
    cdp::browser_protocol::network::Cookie,
    Page,
};
use futures::StreamExt;

pub struct BrowserDriver {
    pub browser: Browser,
    pub page: Page,
}

impl BrowserDriver {
    pub async fn new() -> Result<Self> {
        let (browser, mut handler) = Browser::launch(
            BrowserConfig::builder()
                .build()
                .map_err(|e| anyhow::anyhow!("Failed to build browser config: {:?}", e))?,
        )
        .await
        .context("Failed to launch browser")?;

        // Delay to ensure browser process is fully up
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        tokio::spawn(async move {
            while let Some(h) = handler.next().await {
                if h.is_err() {
                    break;
                }
            }
        });

        let page = browser
            .new_page("about:blank")
            .await
            .context("Failed to create new page")?;

        Ok(Self { browser, page })
    }

    pub async fn navigate(&self, url: &str) -> Result<()> {
        self.page.goto(url).await.context("Failed to navigate to url")?;
        self.page.wait_for_navigation().await.context("Wait for navigation failed")?;
        Ok(())
    }

    pub async fn fill_field(&self, selector: &str, value: &str) -> Result<()> {
        let element = self.page.find_element(selector).await.context("Failed to find element")?;
        element.click().await.context("Failed to click element")?;
        element.type_str(value).await.context("Failed to type into element")?;
        Ok(())
    }

    pub async fn click(&self, selector: &str) -> Result<()> {
        let element = self.page.find_element(selector).await.context("Failed to find element")?;
        element.click().await.context("Failed to click element")?;
        Ok(())
    }

    pub async fn current_url(&self) -> Result<String> {
        self.page.url().await.context("Failed to get current url").map(|url| url.unwrap_or_default())
    }

    pub async fn get_cookies(&self) -> Result<Vec<Cookie>> {
        self.page.get_cookies().await.context("Failed to get cookies")
    }

    pub async fn get_local_storage(&self, key: &str) -> Result<Option<String>> {
        let val = self.page.evaluate(format!("localStorage.getItem('{}')", key)).await.context("Failed to evaluate javascript")?;
        let result = val.value().and_then(|v| v.as_str().map(|s| s.to_string()));
        Ok(result)
    }
}