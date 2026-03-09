use anyhow::Result;
use chromiumoxide::cdp::browser_protocol::network::{
    EventRequestWillBeSent, EventResponseReceived,
};
use chromiumoxide::Page;
use futures::StreamExt;

#[derive(Debug, Clone)]
pub struct InterceptedRequest {
    pub url: String,
    pub method: String,
}

#[derive(Debug, Clone)]
pub struct InterceptedResponse {
    pub url: String,
    pub status: u16,
}

pub struct Interceptor {}

impl Interceptor {
    pub async fn intercept_next_request(
        page: &Page,
        url_pattern: &str,
    ) -> Result<InterceptedRequest> {
        let mut events = page.event_listener::<EventRequestWillBeSent>().await?;

        while let Some(event) = events.next().await {
            let url = event.request.url.clone();
            if url.contains(url_pattern) {
                return Ok(InterceptedRequest {
                    url,
                    method: event.request.method.clone(),
                });
            }
        }

        anyhow::bail!("Request not found")
    }

    pub async fn intercept_next_response(
        page: &Page,
        url_pattern: &str,
    ) -> Result<InterceptedResponse> {
        let mut events = page.event_listener::<EventResponseReceived>().await?;

        while let Some(event) = events.next().await {
            let url = event.response.url.clone();
            if url.contains(url_pattern) {
                return Ok(InterceptedResponse {
                    url,
                    status: event.response.status as u16,
                });
            }
        }

        anyhow::bail!("Response not found")
    }
}