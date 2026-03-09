use anyhow::Result;
use axum::{
    extract::Request,
    routing::any,
    Router,
};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct RecordedExchange {
    pub url: String,
    pub request: String,
    pub response: String,
}

pub trait RequestMutation: Send + Sync {
    fn mutate(&self, request: Request) -> Request;
}

pub struct InterceptRule {
    pub url_pattern: String,
    pub mutation: Box<dyn RequestMutation>,
}

pub struct MitmProxy {
    pub intercept_rules: Arc<Mutex<Vec<InterceptRule>>>,
    pub recorded: Arc<Mutex<Vec<RecordedExchange>>>,
}

impl MitmProxy {
    pub async fn new() -> Result<(Self, String)> {
        let intercept_rules = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::new(Mutex::new(Vec::new()));

        let proxy = Self {
            intercept_rules: Arc::clone(&intercept_rules),
            recorded: Arc::clone(&recorded),
        };

        let app = Router::new()
            .route("/*path", any(handle_request))
            .with_state(ProxyState {
                intercept_rules,
                recorded,
            });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let url = format!("http://{}", addr);

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        Ok((proxy, url))
    }
}

#[derive(Clone)]
struct ProxyState {
    intercept_rules: Arc<Mutex<Vec<InterceptRule>>>,
    recorded: Arc<Mutex<Vec<RecordedExchange>>>,
}

async fn handle_request(
    axum::extract::State(_state): axum::extract::State<ProxyState>,
    _request: Request,
) -> axum::response::Response {
    let response = axum::response::Response::builder()
        .status(502)
        .body(axum::body::Body::from("MITM Proxy Not Fully Implemented"))
        .unwrap();

    response
}