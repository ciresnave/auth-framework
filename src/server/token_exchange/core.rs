// SPDX-License-Identifier: MIT OR Apache-2.0
//! OAuth 2.0 Token Exchange (RFC 8693) - Basic Implementation
//!
//! This module implements RFC 8693, which defines a protocol for exchanging
//! one security token for another, enabling delegation and acting-as scenarios.
//!
//! This is the **basic** implementation suitable for simple token exchange scenarios.
//! For enterprise-grade features like multi-party chains, audit trails, and session
//! integration, use `AdvancedTokenExchangeManager` instead.
//!
//! ## When to Use This Manager
//!
//! Use `TokenExchangeManager` when you need:
//! - Simple RFC 8693 compliant token exchange
//! - Lightweight implementation with minimal dependencies
//! - Basic delegation scenarios (OnBehalfOf, ActingAs)
//! - Client-specific policies
//! - Standard token validation (JWT, SAML)
//!
//! ## When to Use Advanced Manager
//!
//! Use `AdvancedTokenExchangeManager` when you need:
//! - Multi-party delegation chains
//! - Context preservation across exchanges
//! - Comprehensive audit trails
//! - Session integration and step-up authentication
//! - Policy-driven exchange control
//! - Cross-domain exchanges
//! - JWT cryptographic operations
//!
//! ## Example Usage
//!
//! ```rust,no_run
//! use auth_framework::server::token_exchange::{TokenExchangeManager, TokenExchangeRequest};
//! use auth_framework::{SecureJwtValidator, SecureJwtConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Default generates a cryptographically random per-instance secret.
//! // For stable keys shared across nodes, set `jwt_secret` explicitly.
//! let jwt_validator = SecureJwtValidator::new(SecureJwtConfig {
//!     jwt_secret: std::env::var("JWT_SECRET").expect("JWT_SECRET must be set").into(),
//!     ..SecureJwtConfig::default()
//! })?;
//! let mut manager = TokenExchangeManager::new(jwt_validator);
//!
//! let request = TokenExchangeRequest {
//!     grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
//!     subject_token: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9...".to_string(),
//!     subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
//!     requested_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_string()),
//!     // ... other fields
//!     # actor_token: None,
//!     # actor_token_type: None,
//!     # audience: None,
//!     # scope: None,
//!     # resource: None,
//! };
//!
//! let response = manager.exchange_token(request, "client_123").await?;
//! # Ok(())
//! # }
//! ```

use crate::errors::{AuthError, Result};
#[cfg(feature = "saml")]
use crate::methods::saml::{SamlTrustAnchors, verify_signed_assertion};
use crate::security::secure_jwt::{SecureJwtClaims, SecureJwtValidator};
use crate::server::token_exchange::token_exchange_common::expiry_from_claim;
use crate::server::token_exchange::token_exchange_common::{
    ServiceComplexityLevel, TokenExchangeCapabilities, TokenExchangeService, TokenValidationResult,
    ValidationUtils,
};
use async_trait::async_trait;
use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Algorithm, Header, encode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Token Exchange Request (RFC 8693)
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenExchangeRequest {
    /// Grant type (must be "urn:ietf:params:oauth:grant-type:token-exchange")
    pub grant_type: String,

    /// Security token to be exchanged
    pub subject_token: String,

    /// Type of the subject token
    pub subject_token_type: String,

    /// Optional actor token (for delegation scenarios)
    pub actor_token: Option<String>,

    /// Type of the actor token
    pub actor_token_type: Option<String>,

    /// Type of the requested security token
    pub requested_token_type: Option<String>,

    /// Intended audience for the requested token
    pub audience: Option<String>,

    /// Scope of the access token
    pub scope: Option<String>,

    /// Requested resource for the exchanged token
    pub resource: Option<String>,
}

impl std::fmt::Debug for TokenExchangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("TokenExchangeRequest");
        d.field("grant_type", &self.grant_type);
        d.field(
            "subject_token",
            &crate::utils::redact::redacted(&self.subject_token),
        );
        d.field("subject_token_type", &self.subject_token_type);
        d.field(
            "actor_token",
            &crate::utils::redact::redacted(&self.actor_token),
        );
        d.field("actor_token_type", &self.actor_token_type);
        d.field("requested_token_type", &self.requested_token_type);
        d.field("audience", &self.audience);
        d.field("scope", &self.scope);
        d.field("resource", &self.resource);
        d.finish()
    }
}

/// Token Exchange Response (RFC 8693)
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenExchangeResponse {
    /// The security token issued by the authorization server
    pub access_token: String,

    /// Token type (typically "Bearer")
    pub token_type: String,

    /// Expires in seconds
    pub expires_in: Option<i64>,

    /// Refresh token (optional)
    pub refresh_token: Option<String>,

    /// Scope of the access token
    pub scope: Option<String>,

    /// Type of the issued token
    pub issued_token_type: Option<String>,
}

impl std::fmt::Debug for TokenExchangeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("TokenExchangeResponse");
        d.field(
            "access_token",
            &crate::utils::redact::redacted(&self.access_token),
        );
        d.field("token_type", &self.token_type);
        d.field("expires_in", &self.expires_in);
        d.field(
            "refresh_token",
            &crate::utils::redact::redacted(&self.refresh_token),
        );
        d.field("scope", &self.scope);
        d.field("issued_token_type", &self.issued_token_type);
        d.finish()
    }
}

/// Token types defined in RFC 8693
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenType {
    /// JWT access token
    #[serde(rename = "urn:ietf:params:oauth:token-type:access_token")]
    AccessToken,

    /// JWT refresh token
    #[serde(rename = "urn:ietf:params:oauth:token-type:refresh_token")]
    RefreshToken,

    /// OIDC ID token
    #[serde(rename = "urn:ietf:params:oauth:token-type:id_token")]
    IdToken,

    /// SAML 2.0 assertion
    #[serde(rename = "urn:ietf:params:oauth:token-type:saml2")]
    Saml2,

    /// SAML 1.1 assertion
    #[serde(rename = "urn:ietf:params:oauth:token-type:saml1")]
    Saml1,

    /// JWT token (generic)
    #[serde(rename = "urn:ietf:params:oauth:token-type:jwt")]
    Jwt,
}

/// Token exchange context for validation
#[derive(Debug, Clone)]
pub struct TokenExchangeContext {
    /// Subject token claims
    pub subject_claims: SecureJwtClaims,

    /// Actor token claims (if present)
    pub actor_claims: Option<SecureJwtClaims>,

    /// Client identifier
    pub client_id: String,

    /// Requested audience
    pub audience: Option<String>,

    /// Requested scope
    pub scope: Option<Vec<String>>,

    /// Resource parameter
    pub resource: Option<String>,
}

/// Token exchange policy
#[derive(Debug, Clone)]
pub struct TokenExchangePolicy {
    /// Allowed subject token types
    pub allowed_subject_token_types: Vec<TokenType>,

    /// Allowed actor token types
    pub allowed_actor_token_types: Vec<TokenType>,

    /// Allowed token exchange scenarios
    pub allowed_scenarios: Vec<ExchangeScenario>,

    /// Maximum token lifetime for exchanged tokens
    pub max_token_lifetime: SignedDuration,

    /// Whether to require actor tokens for delegation
    pub require_actor_for_delegation: bool,

    /// Allowed audience values
    pub allowed_audiences: Vec<String>,

    /// Scope mapping rules
    pub scope_mapping: HashMap<String, Vec<String>>,
}

impl TokenExchangePolicy {
    /// Create a builder for `TokenExchangePolicy` starting from defaults.
    ///
    /// # Example
    /// ```rust
    /// use auth_framework::server::token_exchange::TokenExchangePolicy;
    ///
    /// let policy = TokenExchangePolicy::builder()
    ///     .max_token_lifetime(jiff::SignedDuration::from_mins(30))
    ///     .require_actor_for_delegation(false)
    ///     .audience("api.example.com")
    ///     .build();
    /// ```
    pub fn builder() -> TokenExchangePolicyBuilder {
        TokenExchangePolicyBuilder {
            inner: Self::default(),
        }
    }

    /// Preset: JWT-only token exchange policy.
    ///
    /// Only allows JWT and access-token subject types, JWT requested types,
    /// and delegation/audience-restriction scenarios.
    pub fn jwt_only() -> Self {
        Self {
            allowed_subject_token_types: vec![TokenType::Jwt, TokenType::AccessToken],
            allowed_actor_token_types: vec![TokenType::AccessToken],
            allowed_scenarios: vec![
                ExchangeScenario::OnBehalfOf,
                ExchangeScenario::AudienceRestriction,
            ],
            max_token_lifetime: SignedDuration::from_hours(1),
            require_actor_for_delegation: true,
            allowed_audiences: Vec::new(),
            scope_mapping: HashMap::new(),
        }
    }
}

/// Builder for [`TokenExchangePolicy`].
pub struct TokenExchangePolicyBuilder {
    inner: TokenExchangePolicy,
}

impl TokenExchangePolicyBuilder {
    /// Set the allowed subject token types.
    pub fn subject_token_types(mut self, types: Vec<TokenType>) -> Self {
        self.inner.allowed_subject_token_types = types;
        self
    }

    /// Set the allowed actor token types.
    pub fn actor_token_types(mut self, types: Vec<TokenType>) -> Self {
        self.inner.allowed_actor_token_types = types;
        self
    }

    /// Set the allowed exchange scenarios.
    pub fn scenarios(mut self, scenarios: Vec<ExchangeScenario>) -> Self {
        self.inner.allowed_scenarios = scenarios;
        self
    }

    /// Set the maximum token lifetime for exchanged tokens.
    pub fn max_token_lifetime(mut self, lifetime: SignedDuration) -> Self {
        self.inner.max_token_lifetime = lifetime;
        self
    }

    /// Set whether actor tokens are required for delegation.
    pub fn require_actor_for_delegation(mut self, required: bool) -> Self {
        self.inner.require_actor_for_delegation = required;
        self
    }

    /// Add a single allowed audience.
    pub fn audience(mut self, aud: impl Into<String>) -> Self {
        self.inner.allowed_audiences.push(aud.into());
        self
    }

    /// Set all allowed audiences.
    pub fn audiences(mut self, auds: Vec<String>) -> Self {
        self.inner.allowed_audiences = auds;
        self
    }

    /// Add a scope mapping entry (source scope → allowed target scopes).
    pub fn scope_map(mut self, source: impl Into<String>, targets: Vec<String>) -> Self {
        self.inner.scope_mapping.insert(source.into(), targets);
        self
    }

    /// Build the [`TokenExchangePolicy`].
    pub fn build(self) -> TokenExchangePolicy {
        self.inner
    }
}

/// Token exchange scenarios
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeScenario {
    /// Acting as the subject (impersonation)
    ActingAs,

    /// Acting on behalf of the subject (delegation)
    OnBehalfOf,

    /// Token format conversion
    TokenConversion,

    /// Audience restriction
    AudienceRestriction,

    /// Scope reduction
    ScopeReduction,
}

/// Token Exchange Manager
pub struct TokenExchangeManager {
    /// JWT validator for token validation
    jwt_validator: SecureJwtValidator,

    /// Token exchange policies
    policies: tokio::sync::RwLock<HashMap<String, TokenExchangePolicy>>,

    /// Active exchanges for tracking
    active_exchanges: tokio::sync::RwLock<HashMap<String, TokenExchangeContext>>,

    /// Where revoked token ids are looked up (`revoked_token:{jti}`). Without one,
    /// revocation is not consulted.
    revocation_store: Option<std::sync::Arc<dyn crate::storage::AuthStorage>>,

    /// The certificates SAML subject tokens are accepted under, per issuer. Empty means no SAML
    /// subject token is accepted.
    #[cfg(feature = "saml")]
    saml_trust: SamlTrustAnchors,
}

impl TokenExchangeManager {
    /// Supported subject token types
    const SUBJECT_TOKEN_TYPES: &'static [&'static str] = &[
        "urn:ietf:params:oauth:token-type:jwt",
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:id_token",
        "urn:ietf:params:oauth:token-type:saml1",
        "urn:ietf:params:oauth:token-type:saml2",
    ];

    /// Supported requested token types
    const REQUESTED_TOKEN_TYPES: &'static [&'static str] = &[
        "urn:ietf:params:oauth:token-type:jwt",
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:refresh_token",
    ];

    /// Create a new token exchange manager
    pub fn new(jwt_validator: SecureJwtValidator) -> Self {
        Self {
            jwt_validator,
            policies: tokio::sync::RwLock::new(HashMap::new()),
            active_exchanges: tokio::sync::RwLock::new(HashMap::new()),
            revocation_store: None,
            #[cfg(feature = "saml")]
            saml_trust: SamlTrustAnchors::new(),
        }
    }

    /// Accept SAML subject tokens issued by `issuer` (the `saml:Issuer` they name) when they are
    /// signed under `certificate` (PEM `CERTIFICATE` or bare base64 DER). Call again to pin a second
    /// certificate for a rollover. A SAML subject token from any other issuer, or signed under any
    /// other key (including one the token carries itself), is refused; with none configured, every
    /// SAML subject token is.
    #[cfg(feature = "saml")]
    pub fn with_trusted_saml_issuer(
        mut self,
        issuer: impl Into<String>,
        certificate: &str,
    ) -> Result<Self> {
        self.saml_trust.trust_pem(issuer, certificate)?;
        Ok(self)
    }

    /// Consult the framework's revocation list (written by logout and revocation) so that
    /// revoked tokens cannot be presented as subject or actor tokens. An unreadable list
    /// rejects the token.
    pub fn with_revocation_store(
        mut self,
        store: std::sync::Arc<dyn crate::storage::AuthStorage>,
    ) -> Self {
        self.revocation_store = Some(store);
        self
    }

    /// Register a token exchange policy for a client
    pub async fn register_policy(&self, client_id: String, policy: TokenExchangePolicy) {
        let mut policies = self.policies.write().await;
        policies.insert(client_id, policy);
    }

    /// Process a token exchange request
    pub async fn exchange_token(
        &self,
        request: TokenExchangeRequest,
        client_id: &str,
    ) -> Result<TokenExchangeResponse> {
        // Validate grant type
        if request.grant_type != "urn:ietf:params:oauth:grant-type:token-exchange" {
            return Err(AuthError::auth_method(
                "token_exchange",
                "Invalid grant type for token exchange",
            ));
        }

        // Get client policy
        let policies = self.policies.read().await;
        let policy = policies.get(client_id).ok_or_else(|| {
            AuthError::auth_method("token_exchange", "No token exchange policy for client")
        })?;

        // Validate and parse subject token
        let subject_claims = self.validate_subject_token(&request, policy).await?;

        // Validate and parse actor token (if present)
        let actor_claims = if let Some(ref actor_token) = request.actor_token {
            Some(
                self.validate_actor_token(actor_token, &request.actor_token_type, policy)
                    .await?,
            )
        } else {
            None
        };

        // Create exchange context
        let context = TokenExchangeContext {
            subject_claims,
            actor_claims,
            client_id: client_id.to_string(),
            audience: request.audience.clone(),
            scope: request
                .scope
                .as_ref()
                .map(|s| s.split(' ').map(String::from).collect()),
            resource: request.resource.clone(),
        };

        // Validate exchange scenario
        let scenario = self.determine_exchange_scenario(&context, policy)?;
        self.validate_exchange_scenario(&scenario, &context, policy)?;

        // Generate new token
        let response = self
            .generate_exchanged_token(&context, &request, policy)
            .await?;

        // Track the exchange
        let exchange_id = uuid::Uuid::new_v4().to_string();
        let mut exchanges = self.active_exchanges.write().await;
        exchanges.insert(exchange_id, context);

        Ok(response)
    }

    /// Validate subject token
    async fn validate_subject_token(
        &self,
        request: &TokenExchangeRequest,
        policy: &TokenExchangePolicy,
    ) -> Result<SecureJwtClaims> {
        // Parse token type
        let token_type = self.parse_token_type(&request.subject_token_type)?;

        // Check if token type is allowed
        if !policy.allowed_subject_token_types.contains(&token_type) {
            return Err(AuthError::auth_method(
                "token_exchange",
                "Subject token type not allowed",
            ));
        }

        // Validate JWT token (simplified - would need different validation for different types)
        match token_type {
            TokenType::AccessToken
            | TokenType::RefreshToken
            | TokenType::IdToken
            | TokenType::Jwt => {
                // For JWT tokens, validate using JWT validator
                // In a real implementation, you'd need appropriate decoding keys.
                // Only a subject token declared as a refresh token may be one.
                self.validate_jwt_token(
                    &request.subject_token,
                    token_type == TokenType::RefreshToken,
                )
                .await
            }
            TokenType::Saml2 | TokenType::Saml1 => {
                // For SAML tokens, perform basic validation
                self.validate_saml_token(&request.subject_token, &token_type)
                    .await
            }
        }
    }

    /// Validate actor token
    async fn validate_actor_token(
        &self,
        actor_token: &str,
        actor_token_type: &Option<String>,
        policy: &TokenExchangePolicy,
    ) -> Result<SecureJwtClaims> {
        let token_type_str = actor_token_type
            .as_ref()
            .ok_or_else(|| AuthError::auth_method("token_exchange", "Actor token type required"))?;

        let token_type = self.parse_token_type(token_type_str)?;

        if !policy.allowed_actor_token_types.contains(&token_type) {
            return Err(AuthError::auth_method(
                "token_exchange",
                "Actor token type not allowed",
            ));
        }

        self.validate_jwt_token(actor_token, false).await
    }

    /// Validate JWT token using SECURE cryptographic verification
    async fn validate_jwt_token(
        &self,
        token: &str,
        allow_refresh: bool,
    ) -> Result<SecureJwtClaims> {
        // Delegate to SecureJwtValidator::validate which handles algorithm allow-list
        // enforcement, key selection, and full claims validation.
        let claims = self.jwt_validator.validate(token).map_err(|e| {
            AuthError::auth_method("token_exchange", format!("JWT validation failed: {}", e))
        })?;

        // A refresh token is only acceptable where a refresh token was declared.
        if !allow_refresh && crate::security::secure_jwt::is_refresh_typ(&claims.typ) {
            return Err(AuthError::auth_method(
                "token_exchange",
                "A refresh token cannot be used here",
            ));
        }

        // Revoked tokens (logout / revocation) are refused; an unreadable list fails closed.
        if let Some(store) = &self.revocation_store {
            match store.get_kv(&format!("revoked_token:{}", claims.jti)).await {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(AuthError::auth_method(
                        "token_exchange",
                        "The token has been revoked",
                    ));
                }
                Err(e) => {
                    tracing::error!("Could not check token revocation list: {}", e);
                    return Err(AuthError::auth_method(
                        "token_exchange",
                        "Unable to verify token status",
                    ));
                }
            }
        }
        Ok(claims)
    }

    fn extract_saml_xml(&self, token: &str) -> Result<String> {
        if token.trim().is_empty() {
            return Err(AuthError::auth_method(
                "token_exchange",
                "Empty SAML token provided",
            ));
        }

        let decoded = if token.trim_start().starts_with('<') {
            token.to_string()
        } else {
            String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(token)
                    .map_err(|e| {
                        AuthError::auth_method(
                            "token_exchange",
                            format!("Invalid base64-encoded SAML token: {}", e),
                        )
                    })?,
            )
            .map_err(|e| {
                AuthError::auth_method(
                    "token_exchange",
                    format!("Invalid UTF-8 in SAML token: {}", e),
                )
            })?
        };

        let has_saml_markers = decoded.contains("<saml:")
            || decoded.contains("<saml2:")
            || decoded.contains("<Assertion")
            || decoded.contains("<Response")
            || decoded.contains("urn:oasis:names:tc:SAML");

        if !has_saml_markers {
            return Err(AuthError::auth_method(
                "token_exchange",
                "Invalid SAML token format - missing SAML namespace markers",
            ));
        }

        Ok(decoded)
    }

    #[cfg(feature = "saml")]
    fn extract_xml_text(&self, xml: &str, local_name: &str) -> Option<String> {
        let patterns = [
            format!("<{local_name}>"),
            format!("<saml:{local_name}>"),
            format!("<saml2:{local_name}>"),
            format!("<{local_name} "),
            format!("<saml:{local_name} "),
            format!("<saml2:{local_name} "),
        ];

        for pattern in patterns {
            if let Some(start) = xml.find(&pattern) {
                let content_start = xml[start..].find('>').map(|index| start + index + 1)?;
                let end_patterns = [
                    format!("</{local_name}>"),
                    format!("</saml:{local_name}>"),
                    format!("</saml2:{local_name}>"),
                ];

                for end_pattern in end_patterns {
                    if let Some(relative_end) = xml[content_start..].find(&end_pattern) {
                        return Some(
                            xml[content_start..content_start + relative_end]
                                .trim()
                                .to_string(),
                        );
                    }
                }
            }
        }

        None
    }

    #[cfg(feature = "saml")]
    fn extract_xml_attribute(&self, xml: &str, attribute_name: &str) -> Option<String> {
        for pattern in [
            format!("{attribute_name}=\""),
            format!("{attribute_name}='"),
        ] {
            if let Some(start) = xml.find(&pattern) {
                let value_start = start + pattern.len();
                if let Some(relative_end) = xml[value_start..].find(['"', '\'']) {
                    return Some(xml[value_start..value_start + relative_end].to_string());
                }
            }
        }

        None
    }

    #[cfg(feature = "saml")]
    fn parse_saml_timestamp(&self, timestamp: &str) -> Result<i64> {
        saml_instant_seconds(timestamp).ok_or_else(|| {
            AuthError::auth_method(
                "token_exchange",
                format!("Invalid SAML timestamp: {}", timestamp),
            )
        })
    }

    #[cfg(feature = "saml")]
    fn extract_saml_timestamp(&self, xml: &str, attribute_name: &str) -> Result<Option<i64>> {
        match self.extract_xml_attribute(xml, attribute_name) {
            Some(timestamp) => self.parse_saml_timestamp(&timestamp).map(Some),
            None => Ok(None),
        }
    }

    #[cfg(feature = "saml")]
    fn validate_saml_assertion_xml(
        &self,
        xml: &str,
        token_type: &TokenType,
    ) -> Result<SecureJwtClaims> {
        // The key comes from configuration, every digest is recomputed, and only the signed
        // assertion is read from here on: the rest of `xml` is attacker-controlled text.
        let verified = verify_signed_assertion(xml, &self.saml_trust).map_err(|e| {
            AuthError::auth_method(
                "token_exchange",
                format!("SAML signature validation failed: {}", e),
            )
        })?;
        let xml = verified.assertion_xml.as_str();

        let subject = self.extract_xml_text(xml, "NameID").ok_or_else(|| {
            AuthError::auth_method("token_exchange", "SAML assertion is missing NameID")
        })?;
        let issuer = verified.issuer.clone();
        let audience = self.extract_xml_text(xml, "Audience");
        let issue_instant = self.extract_saml_timestamp(xml, "IssueInstant")?;
        let not_before = self.extract_saml_timestamp(xml, "NotBefore")?;
        let not_on_or_after = self.extract_saml_timestamp(xml, "NotOnOrAfter")?;
        let session_id = self.extract_xml_attribute(xml, "SessionIndex");

        let now = jiff::Timestamp::now().as_second();
        if let Some(value) = issue_instant {
            if value > now + 30 {
                return Err(AuthError::auth_method(
                    "token_exchange",
                    "SAML assertion issue instant is in the future",
                ));
            }
            if now - value > 300 {
                return Err(AuthError::auth_method(
                    "token_exchange",
                    "SAML assertion is too old",
                ));
            }
        }
        if let Some(value) = not_before
            && now < value
        {
            return Err(AuthError::auth_method(
                "token_exchange",
                "SAML assertion is not yet valid",
            ));
        }
        if let Some(value) = not_on_or_after
            && now >= value
        {
            return Err(AuthError::auth_method(
                "token_exchange",
                "SAML assertion has expired",
            ));
        }

        let mut scopes = Vec::new();
        if xml.contains("emailaddress") {
            scopes.push("email".to_string());
        }
        if xml.contains("identity/claims/name") || xml.contains("givenname") {
            scopes.push("profile".to_string());
        }
        if xml.contains("claims/groups") || xml.contains("role") || xml.contains("Role") {
            scopes.push("groups".to_string());
        }
        if scopes.is_empty() {
            scopes.push("saml_authenticated".to_string());
        }

        Ok(SecureJwtClaims {
            iss: issuer,
            sub: subject,
            aud: audience.unwrap_or_else(|| "target_audience".to_string()),
            exp: not_on_or_after.unwrap_or(now + 3600),
            nbf: not_before.unwrap_or(now),
            iat: issue_instant.unwrap_or(now),
            jti: format!("saml_token_{}", uuid::Uuid::new_v4()),
            scope: scopes.join(" "),
            typ: match token_type {
                TokenType::Saml2 => "urn:ietf:params:oauth:token-type:saml2",
                TokenType::Saml1 => "urn:ietf:params:oauth:token-type:saml1",
                _ => "urn:ietf:params:oauth:token-type:saml2",
            }
            .to_string(),
            sid: session_id,
            client_id: None,
            auth_ctx_hash: Some(format!("saml_ctx_{}", uuid::Uuid::new_v4())),
        })
    }

    #[cfg(not(feature = "saml"))]
    fn validate_saml_assertion_xml(
        &self,
        _xml: &str,
        _token_type: &TokenType,
    ) -> Result<SecureJwtClaims> {
        Err(AuthError::auth_method(
            "token_exchange",
            "SAML validation requires the 'saml' feature to be enabled",
        ))
    }

    /// Validate SAML token structure and basic properties
    async fn validate_saml_token(
        &self,
        token: &str,
        token_type: &TokenType,
    ) -> Result<SecureJwtClaims> {
        let xml = self.extract_saml_xml(token)?;
        let claims = self.validate_saml_assertion_xml(&xml, token_type)?;

        tracing::info!(
            "SAML token validation completed - parsed subject: {}, issuer: {}, scopes: {}",
            claims.sub,
            claims.iss,
            claims.scope
        );
        Ok(claims)
    }

    /// Parse token type from string
    fn parse_token_type(&self, token_type: &str) -> Result<TokenType> {
        match token_type {
            "urn:ietf:params:oauth:token-type:access_token" => Ok(TokenType::AccessToken),
            "urn:ietf:params:oauth:token-type:refresh_token" => Ok(TokenType::RefreshToken),
            "urn:ietf:params:oauth:token-type:id_token" => Ok(TokenType::IdToken),
            "urn:ietf:params:oauth:token-type:saml2" => Ok(TokenType::Saml2),
            "urn:ietf:params:oauth:token-type:saml1" => Ok(TokenType::Saml1),
            "urn:ietf:params:oauth:token-type:jwt" => Ok(TokenType::Jwt),
            _ => Err(AuthError::auth_method(
                "token_exchange",
                "Unknown token type",
            )),
        }
    }

    /// Determine exchange scenario based on context
    fn determine_exchange_scenario(
        &self,
        context: &TokenExchangeContext,
        _policy: &TokenExchangePolicy,
    ) -> Result<ExchangeScenario> {
        if context.actor_claims.is_some() {
            return Ok(ExchangeScenario::OnBehalfOf);
        }

        if let Some(audience) = context.audience.as_ref()
            && audience != &context.subject_claims.aud
        {
            return Ok(ExchangeScenario::AudienceRestriction);
        }

        if let Some(requested_scope) = &context.scope {
            let current_scope: Vec<&str> = context.subject_claims.scope.split(' ').collect();
            if requested_scope.len() < current_scope.len() {
                return Ok(ExchangeScenario::ScopeReduction);
            }
        }

        Ok(ExchangeScenario::ActingAs)
    }

    fn validate_exchange_scenario(
        &self,
        scenario: &ExchangeScenario,
        context: &TokenExchangeContext,
        policy: &TokenExchangePolicy,
    ) -> Result<()> {
        if !policy.allowed_scenarios.is_empty() && !policy.allowed_scenarios.contains(scenario) {
            return Err(AuthError::auth_method(
                "token_exchange",
                "Exchange scenario is not permitted by policy",
            ));
        }

        match scenario {
            ExchangeScenario::OnBehalfOf => {
                if policy.require_actor_for_delegation && context.actor_claims.is_none() {
                    return Err(AuthError::auth_method(
                        "token_exchange",
                        "Actor token required for delegation",
                    ));
                }
            }
            ExchangeScenario::AudienceRestriction => {
                if let Some(audience) = context.audience.as_ref()
                    && !policy.allowed_audiences.is_empty()
                    && !policy.allowed_audiences.contains(audience)
                {
                    return Err(AuthError::auth_method(
                        "token_exchange",
                        "Audience not allowed",
                    ));
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// Generate exchanged token
    async fn generate_exchanged_token(
        &self,
        context: &TokenExchangeContext,
        request: &TokenExchangeRequest,
        policy: &TokenExchangePolicy,
    ) -> Result<TokenExchangeResponse> {
        let now = Timestamp::now();
        let expires_in = policy.max_token_lifetime.as_secs();
        let exp = now
            .checked_add(policy.max_token_lifetime)
            .unwrap_or(Timestamp::MAX);

        // Create new claims based on exchange scenario
        let mut new_claims = context.subject_claims.clone();

        // Update expiration
        new_claims.exp = exp.as_second();
        new_claims.iat = now.as_second();
        new_claims.jti = uuid::Uuid::new_v4().to_string();

        // Update audience if specified
        if let Some(ref audience) = request.audience {
            new_claims.aud = audience.clone();
        }

        // Update scope if specified and apply mapping
        if let Some(ref requested_scope) = request.scope {
            if let Some(mapped_scopes) = policy.scope_mapping.get(requested_scope) {
                new_claims.scope = mapped_scopes.join(" ");
            } else {
                new_claims.scope = requested_scope.clone();
            }
        }

        // Add actor information for delegation
        if let Some(ref actor_claims) = context.actor_claims {
            new_claims.client_id = Some(actor_claims.sub.clone());
        }

        // Generate a proper HMAC-signed JWT from the exchange claims
        let access_token = encode(
            &Header::new(Algorithm::HS256),
            &new_claims,
            &self.jwt_validator.get_encoding_key(),
        )
        .map_err(|e| AuthError::internal(format!("Failed to sign exchanged token: {}", e)))?;

        // Determine issued token type
        let issued_token_type = request
            .requested_token_type
            .clone()
            .unwrap_or_else(|| "urn:ietf:params:oauth:token-type:access_token".to_string());

        Ok(TokenExchangeResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: Some(expires_in),
            refresh_token: None, // Could generate refresh token in some scenarios
            scope: Some(new_claims.scope),
            issued_token_type: Some(issued_token_type),
        })
    }
}

impl Default for TokenExchangePolicy {
    fn default() -> Self {
        Self {
            allowed_subject_token_types: vec![
                TokenType::AccessToken,
                TokenType::RefreshToken,
                TokenType::IdToken,
            ],
            allowed_actor_token_types: vec![TokenType::AccessToken, TokenType::IdToken],
            allowed_scenarios: vec![
                ExchangeScenario::ActingAs,
                ExchangeScenario::OnBehalfOf,
                ExchangeScenario::AudienceRestriction,
                ExchangeScenario::ScopeReduction,
            ],
            max_token_lifetime: SignedDuration::from_hours(1),
            require_actor_for_delegation: true,
            allowed_audiences: Vec::new(), // Empty means all audiences allowed
            scope_mapping: HashMap::new(),
        }
    }
}

/// Implementation of the common TokenExchangeService trait
#[async_trait]
impl TokenExchangeService for TokenExchangeManager {
    type Request = (TokenExchangeRequest, String); // Request + client_id
    type Response = TokenExchangeResponse;
    type Config = SecureJwtValidator; // Configuration is the JWT validator

    /// Exchange a token following RFC 8693 (basic implementation)
    async fn exchange_token(&self, request: Self::Request) -> Result<Self::Response> {
        let (token_request, client_id) = request;
        self.exchange_token(token_request, &client_id).await
    }

    /// Validate a token using the internal JWT validator
    async fn validate_token(&self, token: &str, token_type: &str) -> Result<TokenValidationResult> {
        // Use shared validation utilities
        let supported_types = self.supported_subject_token_types();
        ValidationUtils::validate_token_type(token_type, &supported_types)?;

        match self.parse_token_type(token_type)? {
            TokenType::Jwt | TokenType::AccessToken | TokenType::IdToken => {
                // Use the secure validate path which handles algorithm checking
                // and key selection internally — no caller-supplied key needed.
                match self.jwt_validator.validate(token) {
                    Ok(claims) => {
                        let expires_at = expiry_from_claim(claims.exp);

                        // Convert audience string to vector
                        let audience = if claims.aud.is_empty() {
                            Vec::new()
                        } else {
                            vec![claims.aud.clone()]
                        };

                        // Extract scopes from scope string
                        let scopes = if claims.scope.is_empty() {
                            Vec::new()
                        } else {
                            claims
                                .scope
                                .split_whitespace()
                                .map(|s| s.to_string())
                                .collect()
                        };

                        // Create metadata from available claims
                        let mut metadata = HashMap::new();
                        metadata.insert(
                            "sub".to_string(),
                            serde_json::Value::String(claims.sub.clone()),
                        );
                        metadata.insert(
                            "iss".to_string(),
                            serde_json::Value::String(claims.iss.clone()),
                        );
                        metadata.insert(
                            "aud".to_string(),
                            serde_json::Value::String(claims.aud.clone()),
                        );
                        metadata.insert(
                            "scope".to_string(),
                            serde_json::Value::String(claims.scope.clone()),
                        );
                        metadata.insert(
                            "typ".to_string(),
                            serde_json::Value::String(claims.typ.clone()),
                        );
                        if let Some(ref sid) = claims.sid {
                            metadata
                                .insert("sid".to_string(), serde_json::Value::String(sid.clone()));
                        }
                        if let Some(ref client_id) = claims.client_id {
                            metadata.insert(
                                "client_id".to_string(),
                                serde_json::Value::String(client_id.clone()),
                            );
                        }

                        Ok(TokenValidationResult {
                            is_valid: true,
                            subject: Some(claims.sub),
                            issuer: Some(claims.iss),
                            audience,
                            scopes,
                            expires_at,
                            metadata,
                            validation_messages: Vec::new(),
                        })
                    }
                    Err(e) => Ok(TokenValidationResult {
                        is_valid: false,
                        subject: None,
                        issuer: None,
                        audience: Vec::new(),
                        scopes: Vec::new(),
                        expires_at: None,
                        metadata: HashMap::new(),
                        validation_messages: vec![format!("JWT validation failed: {}", e)],
                    }),
                }
            }
            TokenType::Saml2 | TokenType::Saml1 => {
                match self
                    .validate_saml_token(token, &self.parse_token_type(token_type)?)
                    .await
                {
                    Ok(claims) => {
                        let expires_at = expiry_from_claim(claims.exp);
                        let audience = if claims.aud.is_empty() {
                            Vec::new()
                        } else {
                            vec![claims.aud.clone()]
                        };
                        let scopes = if claims.scope.is_empty() {
                            Vec::new()
                        } else {
                            claims
                                .scope
                                .split_whitespace()
                                .map(|scope| scope.to_string())
                                .collect()
                        };

                        let mut metadata = HashMap::new();
                        metadata.insert(
                            "sub".to_string(),
                            serde_json::Value::String(claims.sub.clone()),
                        );
                        metadata.insert(
                            "iss".to_string(),
                            serde_json::Value::String(claims.iss.clone()),
                        );
                        metadata.insert(
                            "aud".to_string(),
                            serde_json::Value::String(claims.aud.clone()),
                        );
                        metadata.insert(
                            "scope".to_string(),
                            serde_json::Value::String(claims.scope.clone()),
                        );
                        metadata.insert(
                            "typ".to_string(),
                            serde_json::Value::String(claims.typ.clone()),
                        );
                        if let Some(ref sid) = claims.sid {
                            metadata
                                .insert("sid".to_string(), serde_json::Value::String(sid.clone()));
                        }

                        Ok(TokenValidationResult {
                            is_valid: true,
                            subject: Some(claims.sub),
                            issuer: Some(claims.iss),
                            audience,
                            scopes,
                            expires_at,
                            metadata,
                            validation_messages: Vec::new(),
                        })
                    }
                    Err(error) => Ok(TokenValidationResult {
                        is_valid: false,
                        subject: None,
                        issuer: None,
                        audience: Vec::new(),
                        scopes: Vec::new(),
                        expires_at: None,
                        metadata: HashMap::new(),
                        validation_messages: vec![error.to_string()],
                    }),
                }
            }
            _ => Err(AuthError::InvalidRequest(format!(
                "Token validation not supported for type: {}",
                token_type
            ))),
        }
    }

    /// Get supported subject token types
    fn supported_subject_token_types(&self) -> Vec<String> {
        Self::SUBJECT_TOKEN_TYPES
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// Get supported requested token types
    fn supported_requested_token_types(&self) -> Vec<String> {
        Self::REQUESTED_TOKEN_TYPES
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// Get service capabilities
    fn capabilities(&self) -> TokenExchangeCapabilities {
        TokenExchangeCapabilities {
            basic_exchange: true,
            multi_party_chains: false,
            context_preservation: false,
            audit_trail: false,
            session_integration: false,
            jwt_operations: false,
            policy_control: true,
            cross_domain_exchange: false,
            max_delegation_depth: 3,
            complexity_level: ServiceComplexityLevel::Basic,
        }
    }
}

/// Seconds since the epoch for a SAML `xs:dateTime` with an offset. Times up to
/// 9999-12-31 are valid SAML but past jiff's maximum; they count as the maximum.
#[cfg(any(feature = "saml", test))]
fn saml_instant_seconds(text: &str) -> Option<i64> {
    if let Ok(instant) = text.parse::<Timestamp>() {
        return Some(instant.as_second());
    }
    let past_the_maximum = text.starts_with("9999-12-3")
        && text.ends_with('Z')
        && text
            .get(..19)
            .is_some_and(|t| t.parse::<jiff::civil::DateTime>().is_ok());
    past_the_maximum.then(|| Timestamp::MAX.as_second())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::secure_jwt::SecureJwtConfig;
    use crate::storage::AuthStorage as _;

    #[test]
    fn saml_instants_parse_including_the_no_expiry_date() {
        assert_eq!(saml_instant_seconds("1970-01-01T00:01:00Z"), Some(60));
        assert_eq!(saml_instant_seconds("1970-01-01T00:01:00.5Z"), Some(60));
        assert_eq!(saml_instant_seconds("1970-01-01T01:01:00+01:00"), Some(60));
        assert_eq!(
            saml_instant_seconds("9999-12-31T23:59:59Z"),
            Some(Timestamp::MAX.as_second())
        );
        assert_eq!(saml_instant_seconds("1970-01-01T00:01:00"), None);
        assert_eq!(saml_instant_seconds("9999-12-31T99:00:00Z"), None);
        assert_eq!(saml_instant_seconds("not a time"), None);
    }

    #[test]
    fn a_far_future_expiry_claim_is_still_an_expiry() {
        assert_eq!(expiry_from_claim(i64::MAX), Some(Timestamp::MAX));
        assert_eq!(expiry_from_claim(i64::MIN), None);
        assert_eq!(expiry_from_claim(60), Timestamp::from_second(60).ok());
    }

    fn create_test_manager() -> TokenExchangeManager {
        let jwt_config = SecureJwtConfig::default();
        let jwt_validator = SecureJwtValidator::new(jwt_config).expect("test JWT config");
        TokenExchangeManager::new(jwt_validator)
    }

    fn create_test_request() -> TokenExchangeRequest {
        TokenExchangeRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            subject_token: "dummy.jwt.token".to_string(),
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_string()),
            audience: Some("api.example.com".to_string()),
            scope: Some("read write".to_string()),
            resource: None,
        }
    }

    /// A manager sharing a revocation list, plus a signer for tokens it will accept.
    fn manager_with_store() -> (
        TokenExchangeManager,
        std::sync::Arc<crate::storage::MemoryStorage>,
        impl Fn(&str, &str) -> String,
    ) {
        let config = SecureJwtConfig::default();
        let secret = config.jwt_secret.to_string();
        let validator = SecureJwtValidator::new(config).expect("test JWT config");
        let store = std::sync::Arc::new(crate::storage::MemoryStorage::new());
        let manager = TokenExchangeManager::new(validator).with_revocation_store(store.clone());
        let sign = move |jti: &str, typ: &str| {
            let now = jiff::Timestamp::now().as_second();
            let claims = SecureJwtClaims {
                sub: "user123".to_string(),
                iss: "auth-framework".to_string(),
                aud: "api.example.com".to_string(),
                exp: now + 600,
                nbf: now - 5,
                iat: now,
                jti: jti.to_string(),
                scope: "read".to_string(),
                typ: typ.to_string(),
                sid: None,
                client_id: None,
                auth_ctx_hash: None,
            };
            encode(
                &Header::new(Algorithm::HS256),
                &claims,
                &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
            )
            .unwrap()
        };
        (manager, store, sign)
    }

    #[tokio::test]
    async fn a_revoked_token_cannot_be_exchanged() {
        let (manager, store, sign) = manager_with_store();
        let live = sign("jti-live", "access");
        assert!(manager.validate_jwt_token(&live, false).await.is_ok());

        let dead = sign("jti-dead", "access");
        store
            .store_kv("revoked_token:jti-dead", b"revoked", None)
            .await
            .unwrap();
        assert!(manager.validate_jwt_token(&dead, false).await.is_err());
        assert!(manager.validate_jwt_token(&dead, true).await.is_err());
    }

    #[tokio::test]
    async fn a_refresh_token_is_only_accepted_where_one_was_declared() {
        let (manager, _store, sign) = manager_with_store();
        let refresh = sign("jti-r", "refresh");
        assert!(manager.validate_jwt_token(&refresh, false).await.is_err());
        assert!(manager.validate_jwt_token(&refresh, true).await.is_ok());
    }

    /// Both spellings the crate mints ("refresh" for exchange/CIBA, "refresh_token" for FAPI)
    /// are refresh tokens. The validator is configured to ADMIT the second spelling so the
    /// rule itself, not an allow-list rejection, is what is being tested.
    #[tokio::test]
    async fn every_refresh_spelling_is_a_refresh_token() {
        let mut config = SecureJwtConfig::default();
        config
            .allowed_token_types
            .insert("refresh_token".to_string());
        let secret = config.jwt_secret.to_string();
        let manager = TokenExchangeManager::new(SecureJwtValidator::new(config).unwrap());
        let sign = |typ: &str| {
            let now = jiff::Timestamp::now().as_second();
            let claims = SecureJwtClaims {
                sub: "user123".to_string(),
                iss: "auth-framework".to_string(),
                aud: "api.example.com".to_string(),
                exp: now + 600,
                nbf: now - 5,
                iat: now,
                jti: format!("jti-{typ}"),
                scope: "read".to_string(),
                typ: typ.to_string(),
                sid: None,
                client_id: None,
                auth_ctx_hash: None,
            };
            encode(
                &Header::new(Algorithm::HS256),
                &claims,
                &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
            )
            .unwrap()
        };
        for typ in ["refresh", "refresh_token"] {
            let token = sign(typ);
            assert!(
                manager.validate_jwt_token(&token, false).await.is_err(),
                "{typ} must be refused where a refresh token was not declared"
            );
            assert!(
                manager.validate_jwt_token(&token, true).await.is_ok(),
                "{typ} is acceptable where a refresh token was declared"
            );
        }
        // an access token is unaffected
        assert!(
            manager
                .validate_jwt_token(&sign("access"), false)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_token_exchange_manager_creation() {
        let manager = create_test_manager();

        // Register a policy
        let policy = TokenExchangePolicy::default();
        manager
            .register_policy("test_client".to_string(), policy)
            .await;
    }

    #[test]
    fn test_token_type_parsing() {
        let manager = create_test_manager();

        assert_eq!(
            manager
                .parse_token_type("urn:ietf:params:oauth:token-type:access_token")
                .unwrap(),
            TokenType::AccessToken
        );

        assert_eq!(
            manager
                .parse_token_type("urn:ietf:params:oauth:token-type:id_token")
                .unwrap(),
            TokenType::IdToken
        );

        assert!(manager.parse_token_type("invalid_token_type").is_err());
    }

    #[test]
    fn test_exchange_scenario_determination() {
        let manager = create_test_manager();
        let policy = TokenExchangePolicy::default();

        // Test audience restriction scenario
        let context = TokenExchangeContext {
            subject_claims: SecureJwtClaims {
                sub: "user123".to_string(),
                iss: "auth.example.com".to_string(),
                aud: "api.example.com".to_string(),
                exp: jiff::Timestamp::now().as_second() + 3600,
                nbf: jiff::Timestamp::now().as_second(),
                iat: jiff::Timestamp::now().as_second(),
                jti: "token123".to_string(),
                scope: "read write".to_string(),
                typ: "access".to_string(),
                sid: None,
                client_id: None,
                auth_ctx_hash: None,
            },
            actor_claims: None,
            client_id: "test_client".to_string(),
            audience: Some("different.api.com".to_string()),
            scope: None,
            resource: None,
        };

        let scenario = manager
            .determine_exchange_scenario(&context, &policy)
            .unwrap();
        assert_eq!(scenario, ExchangeScenario::AudienceRestriction);
    }

    #[tokio::test]
    async fn test_invalid_grant_type() {
        let manager = create_test_manager();
        let policy = TokenExchangePolicy::default();
        manager
            .register_policy("test_client".to_string(), policy)
            .await;

        let mut request = create_test_request();
        request.grant_type = "invalid_grant_type".to_string();

        let result = manager.exchange_token(request, "test_client").await;
        assert!(result.is_err());
    }

    #[test]
    fn test_token_exchange_policy_builder() {
        let policy = TokenExchangePolicy::builder()
            .max_token_lifetime(SignedDuration::from_mins(30))
            .require_actor_for_delegation(false)
            .audience("api.example.com")
            .audience("internal.example.com")
            .scope_map("admin", vec!["read".into(), "write".into()])
            .build();

        assert_eq!(policy.max_token_lifetime, SignedDuration::from_mins(30));
        assert!(!policy.require_actor_for_delegation);
        assert_eq!(policy.allowed_audiences.len(), 2);
        assert_eq!(policy.scope_mapping.get("admin").unwrap().len(), 2);
        // Builder starts from default so subject types are populated
        assert!(!policy.allowed_subject_token_types.is_empty());
    }

    #[test]
    fn test_token_exchange_policy_jwt_only_preset() {
        let policy = TokenExchangePolicy::jwt_only();
        assert_eq!(policy.allowed_subject_token_types.len(), 2);
        assert!(policy.allowed_subject_token_types.contains(&TokenType::Jwt));
        assert!(
            policy
                .allowed_subject_token_types
                .contains(&TokenType::AccessToken)
        );
        assert!(policy.require_actor_for_delegation);
    }

    #[tokio::test]
    async fn test_token_exchange_policy_builder_register() {
        let manager = create_test_manager();
        let policy = TokenExchangePolicy::builder()
            .scenarios(vec![
                ExchangeScenario::OnBehalfOf,
                ExchangeScenario::AudienceRestriction,
            ])
            .max_token_lifetime(SignedDuration::from_mins(15))
            .build();
        manager
            .register_policy("test_client".to_string(), policy)
            .await;
    }
}
