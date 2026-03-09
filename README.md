# REDAUTH

REDAUTH is a production-grade adversarial OAuth 2.0 and OIDC testing engine written in Rust. It drives real browser-based auth flows using a headless browser, systematically mutates every trust boundary in the OAuth specification, and produces a structured vulnerability report per attack class.

It is designed to automate the manual, tribal-knowledge-heavy testing processes historically done via Burp Suite, allowing security engineers and developers to evaluate the resilience of their authentication implementation directly.

## Supported Attack Vectors

REDAUTH evaluates the target implementation against 24 common attack vectors, primarily documented across RFC 6749, RFC 7636 (PKCE), and RFC 9700.

1. **PKCE Downgrade**: Stripping `code_challenge` from the auth request.
2. **Plain Method Downgrade**: Forcing `code_challenge_method=plain` and providing the raw challenge.
3. **Code Challenge Substitution**: Submitting a valid `code_verifier` that does not match the original `code_challenge`.
4. **Missing Verifier Acceptance**: Attempting to exchange an authorization code that was provisioned with PKCE without supplying a `code_verifier`.
5. **Open Redirect via Path Traversal**: Testing directory traversal sequences in the `redirect_uri`.
6. **Subdomain Confusion**: Testing if the authorization server loosely validates `redirect_uri` host names.
7. **Registered URI Prefix Match Exploitation**: Testing prefix-based `redirect_uri` parsing flaws.
8. **Parameter Pollution**: Appending multiple `redirect_uri` parameters to the request.
9. **Fragment-Based Leakage**: Testing fragment-based data extraction on `redirect_uri`.
10. **Wildcard Scope Exploitation**: Testing wildcard acceptance in `redirect_uri` domains.
11. **Missing State Validation**: Examining the application's CSRF resilience by observing state usage.
12. **State Fixation**: Trick the flow into using an attacker-controlled state.
13. **State Entropy Check**: Measuring the Shannon entropy of the state parameter to ensure it is sufficiently unpredictable.
14. **Authorization Code Substitution**: Exchanging authorization codes between active sessions.
15. **ID Token Substitution (OIDC)**: Exchanging ID Tokens between sessions or audiences.
16. **Authorization Code Replay**: Re-submitting an already used authorization code to the token endpoint.
17. **Access Token Replay After Logout**: Using access tokens after session termination.
18. **Token in URL Fragment Leakage**: Testing for implicit/hybrid token leakage in URL fragments.
19. **Authorization Code in Referer**: Analyzing out-of-band requests that might leak the auth code via the Referer header.
20. **Response Type Downgrade**: Switching from `response_type=code` to `response_type=token` to inappropriately extract tokens.
21. **Hybrid Flow Injection**: Forcing hybrid flows (`response_type=code token`).
22. **Cross-IdP Code Injection (Mix-Up)**: Injecting codes from foreign Identity Providers.
23. **Post-Login Redirect Injection**: Exploiting `?next=` or `?returnTo=` open redirect flaws post-authentication.
24. **Token Leakage via Unvalidated PostMessage**: (Future extension)

## Quickstart

```bash
# 1. Build the engine
cargo build --release

# 2. Setup your target configuration
cp examples/test_keycloak.toml config/target.toml

# 3. Edit config/target.toml with your client_id, endpoints, and test credentials
# DO NOT RUN THIS AGAINST PRODUCTION ACCOUNTS.

# 4. Probe the configuration to ensure REDAUTH can successfully navigate the baseline flow
./target/release/redauth probe --config config/target.toml

# 5. Run the attack suite
./target/release/redauth run --config config/target.toml
```

## Architecture

REDAUTH is designed around three distinct layers to provide maximum flexibility and accuracy during testing:

1. **Browser Driver & MITM Proxy**: Uses `chromiumoxide` to execute the authentication flows in a real headless Chrome environment. An integrated `axum` proxy intercepts traffic, allowing REDAUTH to modify requests on the fly or inspect server responses accurately.
2. **Attack Modules**: Implements a modular `Attack` trait. Each attack acts upon the recorded baseline flow, modifies parameters according to its exploit vector, and executes the manipulated request.
3. **Oracle & Report Generator**: The Oracle examines the HTTP responses, redirects, and DOM state to determine if an attack succeeded. The Report Generator formats these findings into structured JSON and self-contained HTML reports with clear remediation steps.

## Adding Custom Attacks

You can easily extend REDAUTH with new attack vectors by implementing the `Attack` trait:

```rust
#[async_trait]
pub trait Attack {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn cve_references(&self) -> Vec<&'static str>;
    fn rfc_references(&self) -> Vec<&'static str>;

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult;
}
```

## Limitations

- **Requires Test Credentials**: REDAUTH performs real logins against the target application and therefore requires valid test credentials. **Never use production credentials.**
- **Application Architecture Specificity**: Certain attacks are only relevant for specific architectures. For instance, the IdP Mix-Up attack requires an application that supports multiple Identity Providers simultaneously.
- **Not a Silver Bullet**: Automated testing engines cannot identify deep logic flaws or multi-stage vulnerabilities that are heavily contextual to your specific business logic. REDAUTH is a complement to, not a replacement for, manual penetration testing and secure architecture reviews.
