use super::extractor::AuthParams;

#[derive(Debug, Clone)]
pub enum FlowState {
    NotStarted,
    LoginPageLoaded,
    CredentialsSubmitted,
    AuthorizationRequested { params: AuthParams },
    CallbackReceived { code: String, state: Option<String> },
    TokenExchanged { access_token: String },
    Authenticated,
    Failed { reason: String },
}