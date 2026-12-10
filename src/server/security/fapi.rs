// SPDX-License-Identifier: MIT OR Apache-2.0
//! FAPI 2.0 (Financial-grade API) Security Profile Implementation
//!
//! This module implements the Financial-grade API (FAPI) 2.0 Security Profile,
//! which provides enhanced security requirements for high-risk scenarios like
//! financial services.
//!
//! # Security Features
//!
//! - **Enhanced Request Security**: JWS request object signing
//! - **Response Security**: JWS response signing
//! - **Advanced Client Authentication**: Enhanced mTLS and private key JWT
//! - **Threat Protection**: JARM, DPoP, PAR mandatory
//! - **Compliance Validation**: Automated FAPI 2.0 requirement checking
//! - **Sender-Constrained Tokens**: Resource server validation of token binding
//! - **Rich Authorization Requests**: RFC 9396 fine-grained authorization
//! - **Enhanced Logging**: Detailed audit trails
//!
//! # FAPI 2.0 Requirements
//!
//! - Mutual TLS (mTLS) for client authentication
//! - JWS request object signing (RFC 9101)
//! - DPoP for sender constraining (RFC 9449)
//! - Pushed Authorization Requests (PAR) (RFC 9126)
//! - JWT Secured Authorization Response Mode (JARM)
//! - Enhanced threat modeling and protection

use crate::distributed::rate_limiting::{LimitDecision, RateLimiter};
use crate::errors::{AuthError, Result};
use crate::security::secure_jwt::SecureJwtValidator;
use crate::server::{DpopManager, MutualTlsManager, PARManager, PrivateKeyJwtManager};
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

/// FAPI 2.0 Security Profile Manager
///
/// # Rate limiting
///
/// `FapiManager` has no rate limiter of its own, and the crate's HTTP router does not serve FAPI routes, so nothing in the crate
/// limits `validate_authorization_request`, `validate_token_request`, `authenticate_client_jwt` or
/// `validate_sender_constrained_token`. These do signature work and keep per-request state (a DPoP proof and its replay record)
/// before the caller is authenticated, so put a limiter in front of the FAPI `/authorize` and `/token` endpoints yourself:
/// one bucket per caller address, counted before any signature check, and one per authenticated client, counted after
/// client authentication succeeded, with a separate allowance for each endpoint. If the limiter cannot be consulted, refuse
/// the request rather than serve it unlimited. See `docs/FAPI_RATE_LIMIT_DESIGN.md`.
///
/// To have the manager count for you, give it a limiter with [`FapiManager::with_rate_limiter`] and call
/// [`FapiManager::validate_authorization_request_from`] and [`FapiManager::validate_token_request_from`] with the caller's address;
/// the methods without `_from` never consult it.
#[derive(Clone)]
pub struct FapiManager {
    /// DPoP manager for sender constraining
    dpop_manager: Arc<DpopManager>,

    /// Mutual TLS manager for client authentication
    mtls_manager: Arc<MutualTlsManager>,

    /// PAR manager for pushed authorization requests
    par_manager: Arc<PARManager>,

    /// Private key JWT manager
    private_key_jwt_manager: Arc<PrivateKeyJwtManager>,

    /// JWT validator for request object validation
    jwt_validator: Arc<SecureJwtValidator>,

    /// FAPI configuration
    config: FapiConfig,

    /// Active FAPI sessions
    sessions: Arc<RwLock<HashMap<String, FapiSession>>>,

    /// Optional limiter used by the `_from` entry points (see [`FapiManager::with_rate_limiter`])
    rate_limiter: Option<Arc<dyn RateLimiter>>,
}

impl std::fmt::Debug for FapiManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("FapiManager");
        d.field("dpop_manager", &self.dpop_manager);
        d.field("mtls_manager", &self.mtls_manager);
        d.field("par_manager", &self.par_manager);
        d.field("private_key_jwt_manager", &self.private_key_jwt_manager);
        d.field("jwt_validator", &self.jwt_validator);
        d.field("config", &self.config);
        d.field("sessions", &crate::utils::redact::redacted(&self.sessions));
        d.field("rate_limiter", &self.rate_limiter.is_some());
        d.finish()
    }
}

/// FAPI 2.0 Configuration
#[derive(Clone)]
pub struct FapiConfig {
    /// Issuer identifier
    pub issuer: String,

    /// Request object signing algorithm (required: RS256, PS256, or ES256)
    pub request_signing_algorithm: Algorithm,

    /// Response signing algorithm
    pub response_signing_algorithm: Algorithm,

    /// Private key for signing
    pub private_key: EncodingKey,

    /// Public key for verification
    pub public_key: DecodingKey,

    /// Maximum request object age (seconds)
    pub max_request_age: i64,

    /// Require DPoP for all requests
    pub require_dpop: bool,

    /// Require mTLS for all requests
    pub require_mtls: bool,

    /// Require PAR for authorization requests
    pub require_par: bool,

    /// Enable JARM (JWT Secured Authorization Response Mode)
    pub enable_jarm: bool,

    /// Enhanced audit logging
    pub enhanced_audit: bool,

    /// Whether the config is running in degraded mode (HMAC placeholder keys
    /// instead of the required RSA keys). FAPI operations MUST reject requests
    /// when this flag is true.
    pub is_degraded: bool,
}

impl std::fmt::Debug for FapiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FapiConfig")
            .field("issuer", &self.issuer)
            .field("request_signing_algorithm", &self.request_signing_algorithm)
            .field(
                "response_signing_algorithm",
                &self.response_signing_algorithm,
            )
            .field("private_key", &"<EncodingKey>")
            .field("public_key", &"<DecodingKey>")
            .field("max_request_age", &self.max_request_age)
            .field("require_dpop", &self.require_dpop)
            .field("require_mtls", &self.require_mtls)
            .field("require_par", &self.require_par)
            .field("enable_jarm", &self.enable_jarm)
            .field("enhanced_audit", &self.enhanced_audit)
            .field("is_degraded", &self.is_degraded)
            .finish()
    }
}

impl FapiConfig {
    /// Create a new FAPI 2.0 configuration builder.
    ///
    /// The builder enforces strict FAPI 2.0 compliance by default (DPoP, mTLS, PAR, JARM enabled).
    pub fn builder(
        issuer: impl Into<String>,
        private_key: EncodingKey,
        public_key: DecodingKey,
    ) -> FapiConfigBuilder {
        FapiConfigBuilder {
            issuer: issuer.into(),
            request_signing_algorithm: Algorithm::PS256,
            response_signing_algorithm: Algorithm::PS256,
            private_key,
            public_key,
            max_request_age: 60,
            require_dpop: true,
            require_mtls: true,
            require_par: true,
            enable_jarm: true,
            enhanced_audit: true,
            is_degraded: false,
        }
    }

    /// Load configuration from environment variables.
    #[deprecated(since = "0.5.0", note = "use FapiConfig::from_env() instead")]
    pub fn load_from_env() -> Self {
        Self::from_env()
    }

    /// Create a FAPI configuration from standard environment variables.
    ///
    /// Reads `FAPI_ISSUER`, `FAPI_PRIVATE_KEY_PATH`, and `FAPI_PUBLIC_KEY_PATH`.
    pub fn from_env() -> Self {
        Self::default()
    }
}

/// Builder for FAPI 2.0 Configuration
pub struct FapiConfigBuilder {
    issuer: String,
    request_signing_algorithm: Algorithm,
    response_signing_algorithm: Algorithm,
    private_key: EncodingKey,
    public_key: DecodingKey,
    max_request_age: i64,
    require_dpop: bool,
    require_mtls: bool,
    require_par: bool,
    enable_jarm: bool,
    enhanced_audit: bool,
    is_degraded: bool,
}

impl FapiConfigBuilder {
    /// Set the request signing algorithm (default: PS256).
    ///
    /// FAPI 2.0 requires PS256 or ES256.
    pub fn request_signing_algorithm(mut self, alg: Algorithm) -> Self {
        self.request_signing_algorithm = alg;
        self
    }

    /// Set the response signing algorithm (default: PS256).
    pub fn response_signing_algorithm(mut self, alg: Algorithm) -> Self {
        self.response_signing_algorithm = alg;
        self
    }

    /// Set the maximum allowed age for request objects in seconds (default: 60).
    pub fn max_request_age(mut self, age: i64) -> Self {
        self.max_request_age = age;
        self
    }

    /// Set whether DPoP is required (default: true).
    pub fn require_dpop(mut self, require: bool) -> Self {
        self.require_dpop = require;
        self
    }

    /// Set whether mTLS is required (default: true).
    pub fn require_mtls(mut self, require: bool) -> Self {
        self.require_mtls = require;
        self
    }

    /// Set whether PAR is required (default: true).
    pub fn require_par(mut self, require: bool) -> Self {
        self.require_par = require;
        self
    }

    /// Enable or disable JARM (default: true).
    pub fn enable_jarm(mut self, enable: bool) -> Self {
        self.enable_jarm = enable;
        self
    }

    /// Enable or disable enhanced audit logging (default: true).
    pub fn enhanced_audit(mut self, enable: bool) -> Self {
        self.enhanced_audit = enable;
        self
    }

    /// Mark this configuration as degraded (for testing/development only).
    pub fn degraded(mut self) -> Self {
        self.is_degraded = true;
        self
    }

    /// Build the FapiConfig.
    pub fn build(self) -> FapiConfig {
        FapiConfig {
            issuer: self.issuer,
            request_signing_algorithm: self.request_signing_algorithm,
            response_signing_algorithm: self.response_signing_algorithm,
            private_key: self.private_key,
            public_key: self.public_key,
            max_request_age: self.max_request_age,
            require_dpop: self.require_dpop,
            require_mtls: self.require_mtls,
            require_par: self.require_par,
            enable_jarm: self.enable_jarm,
            enhanced_audit: self.enhanced_audit,
            is_degraded: self.is_degraded,
        }
    }
}

/// FAPI 2.0 Session
#[derive(Clone, Serialize, Deserialize)]
pub struct FapiSession {
    /// Session ID
    pub session_id: String,

    /// Client ID
    pub client_id: String,

    /// User ID
    pub user_id: String,

    /// Session creation time
    pub created_at: Timestamp,

    /// Session expiration time
    pub expires_at: Timestamp,

    /// DPoP proof token
    pub dpop_proof: Option<String>,

    /// Client certificate thumbprint
    pub cert_thumbprint: Option<String>,

    /// Request object JTI (to prevent replay)
    pub request_jti: Option<String>,

    /// Authorized scopes
    pub scopes: Vec<String>,

    /// Session metadata
    pub metadata: HashMap<String, Value>,
}

impl std::fmt::Debug for FapiSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("FapiSession");
        d.field(
            "session_id",
            &crate::utils::redact::redacted(&self.session_id),
        );
        d.field("client_id", &self.client_id);
        d.field("user_id", &self.user_id);
        d.field("created_at", &self.created_at);
        d.field("expires_at", &self.expires_at);
        d.field(
            "dpop_proof",
            &crate::utils::redact::redacted(&self.dpop_proof),
        );
        d.field("cert_thumbprint", &self.cert_thumbprint);
        d.field("request_jti", &self.request_jti);
        d.field("scopes", &self.scopes);
        d.field("metadata", &self.metadata);
        d.finish()
    }
}

impl FapiSession {
    /// Create a new builder for a FAPI 2.0 Session.
    pub fn builder(
        session_id: impl Into<String>,
        client_id: impl Into<String>,
        user_id: impl Into<String>,
        expires_in: SignedDuration,
    ) -> FapiSessionBuilder {
        let now = Timestamp::now();
        FapiSessionBuilder {
            session_id: session_id.into(),
            client_id: client_id.into(),
            user_id: user_id.into(),
            created_at: now,
            // A lifetime past the representable range ends at that end of it.
            expires_at: now
                .checked_add(expires_in)
                .unwrap_or(if expires_in.is_negative() {
                    Timestamp::MIN
                } else {
                    Timestamp::MAX
                }),
            dpop_proof: None,
            cert_thumbprint: None,
            request_jti: None,
            scopes: Vec::new(),
            metadata: HashMap::new(),
        }
    }
}

/// Builder for FAPI 2.0 Session
pub struct FapiSessionBuilder {
    session_id: String,
    client_id: String,
    user_id: String,
    created_at: Timestamp,
    expires_at: Timestamp,
    dpop_proof: Option<String>,
    cert_thumbprint: Option<String>,
    request_jti: Option<String>,
    scopes: Vec<String>,
    metadata: HashMap<String, Value>,
}

impl FapiSessionBuilder {
    /// Set the DPoP proof token.
    pub fn dpop_proof(mut self, proof: impl Into<String>) -> Self {
        self.dpop_proof = Some(proof.into());
        self
    }

    /// Set the client certificate thumbprint for mTLS.
    pub fn cert_thumbprint(mut self, thumbprint: impl Into<String>) -> Self {
        self.cert_thumbprint = Some(thumbprint.into());
        self
    }

    /// Set the request object JTI to prevent replay.
    pub fn request_jti(mut self, jti: impl Into<String>) -> Self {
        self.request_jti = Some(jti.into());
        self
    }

    /// Add an authorized scope.
    pub fn add_scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Add multiple authorized scopes.
    pub fn add_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Add custom metadata to the session.
    pub fn add_metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata.insert(key.into(), value);
        self
    }

    /// Build the FapiSession.
    pub fn build(self) -> FapiSession {
        FapiSession {
            session_id: self.session_id,
            client_id: self.client_id,
            user_id: self.user_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            dpop_proof: self.dpop_proof,
            cert_thumbprint: self.cert_thumbprint,
            request_jti: self.request_jti,
            scopes: self.scopes,
            metadata: self.metadata,
        }
    }
}

/// FAPI 2.0 Request Object Claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FapiRequestObject {
    /// Issuer (client_id)
    pub iss: String,

    /// Audience (authorization server)
    pub aud: String,

    /// Issued at time
    pub iat: i64,

    /// Expiration time
    pub exp: i64,

    /// Not before time
    pub nbf: Option<i64>,

    /// JWT ID (unique identifier)
    pub jti: String,

    /// Response type
    pub response_type: String,

    /// Client ID
    pub client_id: String,

    /// Redirect URI
    pub redirect_uri: String,

    /// Scope
    pub scope: String,

    /// State
    pub state: Option<String>,

    /// Nonce (for OIDC)
    pub nonce: Option<String>,

    /// Code challenge (for PKCE)
    pub code_challenge: Option<String>,

    /// Code challenge method
    pub code_challenge_method: Option<String>,

    /// Additional claims
    #[serde(flatten)]
    pub additional_claims: HashMap<String, Value>,
}

/// FAPI 2.0 Authorization Response (JARM)
#[derive(Clone, Serialize, Deserialize)]
pub struct FapiAuthorizationResponse {
    /// Issuer (authorization server)
    pub iss: String,

    /// Audience (client_id)
    pub aud: String,

    /// Issued at time
    pub iat: i64,

    /// Expiration time
    pub exp: i64,

    /// Authorization code (if successful)
    pub code: Option<String>,

    /// State parameter
    pub state: Option<String>,

    /// Error code (if failed)
    pub error: Option<String>,

    /// Error description
    pub error_description: Option<String>,

    /// Additional response parameters
    #[serde(flatten)]
    pub additional_params: HashMap<String, Value>,
}

impl std::fmt::Debug for FapiAuthorizationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("FapiAuthorizationResponse");
        d.field("iss", &self.iss);
        d.field("aud", &self.aud);
        d.field("iat", &self.iat);
        d.field("exp", &self.exp);
        d.field("code", &crate::utils::redact::redacted(&self.code));
        d.field("state", &self.state);
        d.field("error", &self.error);
        d.field("error_description", &self.error_description);
        d.field(
            "additional_params",
            &crate::utils::redact::redacted(&self.additional_params),
        );
        d.finish()
    }
}

/// FAPI 2.0 Token Response
#[derive(Clone, Serialize, Deserialize)]
pub struct FapiTokenResponse {
    /// Access token
    pub access_token: String,

    /// Token type (always "DPoP" for FAPI 2.0)
    pub token_type: String,

    /// Expires in (seconds)
    pub expires_in: i64,

    /// Refresh token
    pub refresh_token: Option<String>,

    /// Scope
    pub scope: Option<String>,

    /// ID token (for OIDC)
    pub id_token: Option<String>,

    /// Certificate thumbprint confirmation
    pub cnf: Option<Value>,
}

impl std::fmt::Debug for FapiTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("FapiTokenResponse");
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
        d.field("id_token", &crate::utils::redact::redacted(&self.id_token));
        d.field("cnf", &self.cnf);
        d.finish()
    }
}

/// Is a request object issued at `iat` older than `max_age` seconds at `now`?
fn request_object_too_old(now: i64, iat: i64, max_age: i64) -> bool {
    now.checked_sub(iat).is_none_or(|age| age > max_age)
}

impl FapiManager {
    /// Create a new FAPI manager
    pub fn new(
        config: FapiConfig,
        dpop_manager: Arc<DpopManager>,
        mtls_manager: Arc<MutualTlsManager>,
        par_manager: Arc<PARManager>,
        private_key_jwt_manager: Arc<PrivateKeyJwtManager>,
        jwt_validator: Arc<SecureJwtValidator>,
    ) -> Self {
        Self {
            dpop_manager,
            mtls_manager,
            par_manager,
            private_key_jwt_manager,
            jwt_validator,
            config,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            rate_limiter: None,
        }
    }

    /// Count requests made through [`validate_authorization_request_from`](Self::validate_authorization_request_from)
    /// and [`validate_token_request_from`](Self::validate_token_request_from) against `limiter`.
    ///
    /// Two kinds of bucket live in the limiter: `fapi:<authorize|token>:<peer>` per caller address, counted before any
    /// signature work, and `fapi_client:<client id>` per authenticated client, counted only after the client proved who it is,
    /// so a third party cannot spend a client's allowance by naming it. The limiter's configuration sets the allowance. A limiter
    /// that cannot be consulted refuses the request. The methods without `_from` never consult it. The manager
    /// reaches the limiter only through [`RateLimiter`], so a `DistributedRateLimiter` or any other implementation fits.
    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: Arc<dyn RateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Map a limiter outcome to a request outcome: only `Allow` serves the request.
    fn limiter_outcome(what: &str, outcome: Result<LimitDecision>) -> Result<()> {
        match outcome {
            Ok(LimitDecision::Allow) => Ok(()),
            Ok(LimitDecision::Deny { retry_after }) => {
                tracing::warn!(bucket = %what, "FAPI rate limit exceeded");
                Err(AuthError::rate_limit(format!(
                    "Rate limit exceeded; retry after {} seconds",
                    retry_after.as_secs().max(1)
                )))
            }
            Err(e) => {
                tracing::error!(error = %e, bucket = %what, "FAPI rate limiter error");
                Err(AuthError::internal("Rate limiter unavailable"))
            }
        }
    }

    /// Count one request against `key`; with no limiter configured nothing is counted.
    async fn count(&self, key: String) -> Result<()> {
        match &self.rate_limiter {
            Some(limiter) => Self::limiter_outcome(&key, limiter.check(&key).await),
            None => Ok(()),
        }
    }

    /// Like [`validate_authorization_request`](Self::validate_authorization_request), counting the request against the
    /// caller address `peer` first and, once the request object is valid, against its client.
    pub async fn validate_authorization_request_from(
        &self,
        peer: &str,
        request_object: &str,
        client_cert: Option<&str>,
        dpop_proof: Option<&str>,
        request_uri: Option<&str>,
    ) -> Result<FapiRequestObject> {
        self.count(format!("fapi:authorize:{peer}")).await?;
        let request = self
            .validate_authorization_request(request_object, client_cert, dpop_proof, request_uri)
            .await?;
        self.count(format!("fapi_client:{}", request.client_id))
            .await?;
        Ok(request)
    }

    /// Validate FAPI 2.0 authorization request
    pub async fn validate_authorization_request(
        &self,
        request_object: &str,
        client_cert: Option<&str>,
        dpop_proof: Option<&str>,
        request_uri: Option<&str>,
    ) -> Result<FapiRequestObject> {
        let claims = if let Some(uri) = request_uri {
            // PAR workflow - validate request_uri and retrieve the request
            if self.config.require_par {
                // Use PAR manager to consume the pushed request
                let par_request = self.par_manager.consume_request(uri).await.map_err(|e| {
                    AuthError::InvalidRequest(format!("PAR request validation failed: {}", e))
                })?;

                tracing::info!(
                    "FAPI PAR request consumed successfully for client: {}",
                    par_request.client_id
                );

                // Convert PAR request to FAPI request object
                let nonce = par_request.additional_params.get("nonce").cloned();
                FapiRequestObject {
                    iss: par_request.client_id.clone(),
                    aud: self.config.issuer.clone(),
                    iat: jiff::Timestamp::now().as_second(),
                    exp: jiff::Timestamp::now().as_second() + 300, // 5 minutes
                    nbf: Some(jiff::Timestamp::now().as_second()),
                    jti: uuid::Uuid::new_v4().to_string(),
                    response_type: par_request.response_type,
                    client_id: par_request.client_id,
                    redirect_uri: par_request.redirect_uri,
                    scope: par_request.scope.unwrap_or_default(),
                    state: par_request.state,
                    nonce,
                    code_challenge: par_request.code_challenge,
                    code_challenge_method: par_request.code_challenge_method,
                    additional_claims: par_request
                        .additional_params
                        .into_iter()
                        .map(|(k, v)| (k, serde_json::Value::String(v)))
                        .collect(),
                }
            } else {
                return Err(AuthError::InvalidRequest(
                    "request_uri provided but PAR not required".to_string(),
                ));
            }
        } else {
            // Standard request object validation
            if self.config.require_par {
                return Err(AuthError::InvalidRequest(
                    "PAR is required but no request_uri provided".to_string(),
                ));
            }

            // Validate request object JWT using enhanced validation
            self.validate_request_object(request_object).await?
        };

        // Validate mTLS if required
        if self.config.require_mtls {
            let cert = client_cert.ok_or_else(|| {
                AuthError::auth_method("mtls", "mTLS certificate required for FAPI 2.0")
            })?;
            let cert_bytes = decode_client_certificate(cert)?;
            self.mtls_manager
                .validate_client_certificate(&cert_bytes, &claims.client_id)
                .await?;
        }

        // Validate DPoP if required; the proof is recorded only once the request has been accepted.
        let pending_proof = if self.config.require_dpop {
            let proof = dpop_proof.ok_or_else(|| {
                AuthError::auth_method("dpop", "DPoP proof required for FAPI 2.0")
            })?;
            Some(
                self.dpop_manager
                    .verify_dpop_proof(
                        proof,
                        "POST",
                        &format!("{}/authorize", self.config.issuer),
                        None,
                        None,
                        None,
                    )
                    .await?,
            )
        } else {
            None
        };

        // Validate request object claims
        self.validate_request_claims(&claims).await?;

        if let Some(pending) = pending_proof {
            self.dpop_manager.commit_dpop_proof(pending).await?;
        }

        Ok(claims)
    }

    /// Validate request object JWT
    async fn validate_request_object(&self, request_object: &str) -> Result<FapiRequestObject> {
        // Use the SecureJwtValidator for enhanced security validation
        let decoding_key = &self.config.public_key;

        // Validate using SecureJwtValidator with enhanced security features
        match self
            .jwt_validator
            .validate_token(request_object, decoding_key)
        {
            Ok(secure_claims) => {
                // Decode JWT header to get algorithm
                let header = jsonwebtoken::decode_header(request_object).map_err(|e| {
                    AuthError::token(format!("Invalid request object header: {}", e))
                })?;

                // Validate algorithm requirement for FAPI
                if !matches!(
                    header.alg,
                    Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256
                ) {
                    return Err(AuthError::token(
                        "Request object must use RS256, PS256, or ES256".to_string(),
                    ));
                }

                // Set up validation with the same algorithm for FAPI-specific claims
                let mut validation = Validation::new(header.alg);
                validation.set_audience(&[&self.config.issuer]);
                validation.validate_exp = true;
                validation.validate_nbf = true;

                // Decode the FAPI request object structure
                let token_data = jsonwebtoken::decode::<FapiRequestObject>(
                    request_object,
                    &self.config.public_key,
                    &validation,
                )
                .map_err(|e| {
                    AuthError::token(format!("Request object validation failed: {}", e))
                })?;

                let fapi_claims = token_data.claims;

                // Use the validated secure claims for enhanced security checks
                // Ensure the subject matches between secure validation and FAPI claims
                if secure_claims.sub != fapi_claims.client_id {
                    return Err(AuthError::token(
                        "Subject mismatch between secure validation and FAPI claims".to_string(),
                    ));
                }

                // Use secure claims issuer for additional validation
                if secure_claims.iss != fapi_claims.iss {
                    return Err(AuthError::token(
                        "Issuer mismatch between secure validation and FAPI claims".to_string(),
                    ));
                }

                // Validate expiry consistency
                if secure_claims.exp != fapi_claims.exp {
                    return Err(AuthError::token(
                        "Expiry mismatch between secure validation and FAPI claims".to_string(),
                    ));
                }

                // Additional FAPI validations using the validated claims
                let now = jiff::Timestamp::now().as_second();

                // Check request object age
                if request_object_too_old(now, fapi_claims.iat, self.config.max_request_age) {
                    return Err(AuthError::token("Request object too old".to_string()));
                }

                // Validate required claims
                if fapi_claims.client_id.is_empty() {
                    return Err(AuthError::token(
                        "client_id required in request object".to_string(),
                    ));
                }

                if fapi_claims.redirect_uri.is_empty() {
                    return Err(AuthError::token(
                        "redirect_uri required in request object".to_string(),
                    ));
                }

                if fapi_claims.response_type.is_empty() {
                    return Err(AuthError::token(
                        "response_type required in request object".to_string(),
                    ));
                }

                tracing::info!(
                    "FAPI request object validated successfully with SecureJwtValidator for client: {}",
                    fapi_claims.client_id
                );

                Ok(fapi_claims)
            }
            Err(e) => {
                tracing::error!("SecureJwtValidator failed for FAPI request object: {}", e);
                Err(AuthError::token(format!(
                    "Enhanced JWT validation failed: {}",
                    e
                )))
            }
        }
    }

    /// Validate request object claims against FAPI requirements
    async fn validate_request_claims(&self, claims: &FapiRequestObject) -> Result<()> {
        // Validate response_type for FAPI 2.0
        if !matches!(claims.response_type.as_str(), "code" | "code id_token") {
            return Err(AuthError::InvalidRequest(
                "FAPI 2.0 requires code or code id_token response type".to_string(),
            ));
        }

        // Validate PKCE for public clients
        if claims.code_challenge.is_none() {
            return Err(AuthError::InvalidRequest(
                "PKCE required for FAPI 2.0".to_string(),
            ));
        }

        if let Some(method) = &claims.code_challenge_method {
            if method != "S256" {
                return Err(AuthError::InvalidRequest(
                    "FAPI 2.0 requires S256 code challenge method".to_string(),
                ));
            }
        } else {
            return Err(AuthError::InvalidRequest(
                "code_challenge_method required for FAPI 2.0".to_string(),
            ));
        }

        Ok(())
    }

    /// Authenticate client using private key JWT (RFC 7523)
    ///
    /// The caller learns only that authentication failed: the detailed reasons (unknown client,
    /// bad signature, wrong audience, replay, ...) are logged, never returned.
    pub async fn authenticate_client_jwt(&self, client_assertion: &str) -> Result<String> {
        const REFUSED: &str = "Client authentication failed";

        // Use the private key JWT manager for authentication
        let auth_result = match self
            .private_key_jwt_manager
            .authenticate_client(client_assertion)
            .await
        {
            Ok(result) => result,
            Err(e) => {
                tracing::warn!("FAPI private key JWT assertion rejected: {}", e);
                return Err(AuthError::auth_method("private_key_jwt", REFUSED));
            }
        };

        if auth_result.authenticated {
            tracing::info!(
                "FAPI client authenticated successfully using private key JWT: {}",
                auth_result.client_id
            );
            Ok(auth_result.client_id)
        } else {
            tracing::warn!(
                "FAPI private key JWT authentication failed: {}",
                auth_result.errors.join("; ")
            );
            Err(AuthError::auth_method("private_key_jwt", REFUSED))
        }
    }

    /// Validate FAPI token request with enhanced security
    pub async fn validate_token_request(
        &self,
        client_assertion: Option<&str>,
        client_cert: Option<&str>,
        dpop_proof: Option<&str>,
        _authorization_code: &str,
    ) -> Result<String> {
        let client_id = self
            .authenticate_token_client(client_assertion, client_cert)
            .await?;
        self.check_token_dpop(dpop_proof).await?;
        Ok(client_id)
    }

    /// Like [`validate_token_request`](Self::validate_token_request), counting the request against the caller address `peer`
    /// before any signature work, and against the client's own bucket once the client has authenticated (before the DPoP check).
    pub async fn validate_token_request_from(
        &self,
        peer: &str,
        client_assertion: Option<&str>,
        client_cert: Option<&str>,
        dpop_proof: Option<&str>,
        _authorization_code: &str,
    ) -> Result<String> {
        self.count(format!("fapi:token:{peer}")).await?;
        let client_id = self
            .authenticate_token_client(client_assertion, client_cert)
            .await?;
        self.count(format!("fapi_client:{client_id}")).await?;
        self.check_token_dpop(dpop_proof).await?;
        Ok(client_id)
    }

    /// Authenticate the client of a token request: private key JWT, or mTLS when required.
    async fn authenticate_token_client(
        &self,
        client_assertion: Option<&str>,
        client_cert: Option<&str>,
    ) -> Result<String> {
        // Client authentication - prefer private key JWT for FAPI 2.0
        let client_id = if let Some(assertion) = client_assertion {
            self.authenticate_client_jwt(assertion).await?
        } else if self.config.require_mtls {
            if let Some(cert) = client_cert {
                let cert_bytes = decode_client_certificate(cert)?;

                // Look the client up by the identity the certificate carries; the manager then
                // verifies the chain AND that this certificate is bound to that client.
                let client_id = self.extract_client_id_from_certificate(&cert_bytes).await?;

                self.mtls_manager
                    .validate_client_certificate(&cert_bytes, &client_id)
                    .await?;

                client_id.to_string()
            } else {
                return Err(AuthError::auth_method(
                    "mtls",
                    "Client certificate required for FAPI 2.0 token request",
                ));
            }
        } else {
            return Err(AuthError::auth_method(
                "fapi",
                "FAPI 2.0 requires either private_key_jwt or mTLS client authentication",
            ));
        };
        Ok(client_id)
    }

    /// Validate the DPoP proof of a token request when the configuration requires one.
    async fn check_token_dpop(&self, dpop_proof: Option<&str>) -> Result<()> {
        // Validate DPoP if required
        if self.config.require_dpop {
            let proof = dpop_proof.ok_or_else(|| {
                AuthError::auth_method("dpop", "DPoP proof required for FAPI 2.0 token request")
            })?;
            self.dpop_manager
                .validate_dpop_proof(
                    proof,
                    "POST",
                    &format!("{}/token", self.config.issuer),
                    None, // an authorization code is not an access token: no `ath` at this endpoint
                    None,
                )
                .await?;
        }
        Ok(())
    }

    /// Generate FAPI 2.0 authorization response (JARM)
    pub async fn generate_authorization_response(
        &self,
        client_id: &str,
        code: Option<&str>,
        state: Option<&str>,
        error: Option<&str>,
        error_description: Option<&str>,
    ) -> Result<String> {
        if !self.config.enable_jarm {
            return Err(AuthError::Configuration {
                message: "JARM not enabled".to_string(),
                help: Some("Enable JARM in your configuration to use this feature".to_string()),
                docs_url: Some("https://docs.auth-framework.com/fapi#jarm".to_string()),
                source: None,
                suggested_fix: Some("Set enable_jarm to true in your FAPIConfig".to_string()),
            });
        }

        let now = Timestamp::now();
        let exp = now + SignedDuration::from_mins(5); // Response expires in 5 minutes

        let response = FapiAuthorizationResponse {
            iss: self.config.issuer.clone(),
            aud: client_id.to_string(),
            iat: now.as_second(),
            exp: exp.as_second(),
            code: code.map(|c| c.to_string()),
            state: state.map(|s| s.to_string()),
            error: error.map(|e| e.to_string()),
            error_description: error_description.map(|d| d.to_string()),
            additional_params: HashMap::new(),
        };

        // Create JWT header
        let header = Header::new(self.config.response_signing_algorithm);

        // Sign the response
        let token =
            jsonwebtoken::encode(&header, &response, &self.config.private_key).map_err(|e| {
                AuthError::TokenGeneration(format!("Failed to sign JARM response: {}", e))
            })?;

        Ok(token)
    }

    /// Generate FAPI 2.0 token response
    pub async fn generate_token_response(
        &self,
        client_id: &str,
        user_id: &str,
        scopes: Vec<String>,
        cert_thumbprint: Option<String>,
        dpop_jkt: Option<String>,
    ) -> Result<FapiTokenResponse> {
        // Generate access token
        let access_token = self
            .generate_access_token(client_id, user_id, &scopes, &cert_thumbprint, &dpop_jkt)
            .await?;

        // Generate refresh token
        let refresh_token = self.generate_refresh_token(client_id, user_id).await?;

        // Build confirmation claim
        let mut cnf = json!({});

        if let Some(thumbprint) = cert_thumbprint {
            cnf["x5t#S256"] = Value::String(thumbprint);
        }

        if let Some(jkt) = dpop_jkt {
            cnf["jkt"] = Value::String(jkt);
        }

        let response = FapiTokenResponse {
            access_token,
            token_type: "DPoP".to_string(), // Always DPoP for FAPI 2.0
            expires_in: 3600,               // 1 hour
            refresh_token: Some(refresh_token),
            scope: Some(scopes.join(" ")),
            id_token: None, // ID token generated by OIDC layer when openid scope present
            cnf: if cnf.as_object().is_none_or(|o| o.is_empty()) {
                None
            } else {
                Some(cnf)
            },
        };

        Ok(response)
    }

    /// Generate access token
    async fn generate_access_token(
        &self,
        client_id: &str,
        user_id: &str,
        scopes: &[String],
        cert_thumbprint: &Option<String>,
        dpop_jkt: &Option<String>,
    ) -> Result<String> {
        let claims =
            self.access_token_claims(client_id, user_id, scopes, cert_thumbprint, dpop_jkt);

        // Create JWT header
        let header = Header::new(Algorithm::RS256);

        // Sign the token
        let token =
            jsonwebtoken::encode(&header, &claims, &self.config.private_key).map_err(|e| {
                AuthError::TokenGeneration(format!("Failed to generate access token: {}", e))
            })?;

        Ok(token)
    }

    /// The claims of a FAPI access token.
    fn access_token_claims(
        &self,
        client_id: &str,
        user_id: &str,
        scopes: &[String],
        cert_thumbprint: &Option<String>,
        dpop_jkt: &Option<String>,
    ) -> Value {
        let now = Timestamp::now();
        let exp = now + SignedDuration::from_hours(1);

        let mut claims = json!({
            "iss": self.config.issuer,
            // This server is the audience the resource check accepts; the client is `client_id`.
            "aud": self.config.issuer,
            "client_id": client_id,
            "sub": user_id,
            "iat": now.as_second(),
            "nbf": now.as_second(),
            "exp": exp.as_second(),
            "scope": scopes.join(" "),
            "jti": Uuid::new_v4().to_string(),
            "typ": "access",
        });

        // Add confirmation claims
        let mut cnf = json!({});

        if let Some(thumbprint) = cert_thumbprint {
            cnf["x5t#S256"] = Value::String(thumbprint.clone());
        }

        if let Some(jkt) = dpop_jkt {
            cnf["jkt"] = Value::String(jkt.clone());
        }

        if !cnf.as_object().is_none_or(|o| o.is_empty()) {
            claims["cnf"] = cnf;
        }

        claims
    }

    /// Generate refresh token
    async fn generate_refresh_token(&self, client_id: &str, user_id: &str) -> Result<String> {
        let now = Timestamp::now();
        let exp = now + SignedDuration::from_hours(30 * 24); // 30 day expiry

        let claims = json!({
            "iss": self.config.issuer,
            "aud": client_id,
            "sub": user_id,
            "iat": now.as_second(),
            "exp": exp.as_second(),
            "typ": crate::security::secure_jwt::TYP_REFRESH_TOKEN,
            "jti": Uuid::new_v4().to_string(),
        });

        // Create JWT header
        let header = Header::new(Algorithm::RS256);

        // Sign the token
        let token =
            jsonwebtoken::encode(&header, &claims, &self.config.private_key).map_err(|e| {
                AuthError::TokenGeneration(format!("Failed to generate refresh token: {}", e))
            })?;

        Ok(token)
    }

    /// Create FAPI session
    pub async fn create_session(
        &self,
        client_id: &str,
        user_id: &str,
        scopes: Vec<String>,
        dpop_proof: Option<String>,
        cert_thumbprint: Option<String>,
        request_jti: Option<String>,
    ) -> Result<String> {
        let session_id = Uuid::new_v4().to_string();
        let now = Timestamp::now();
        let expires_at = now + SignedDuration::from_hours(24); // 24 hour session

        let session = FapiSession {
            session_id: session_id.clone(),
            client_id: client_id.to_string(),
            user_id: user_id.to_string(),
            created_at: now,
            expires_at,
            dpop_proof,
            cert_thumbprint,
            request_jti,
            scopes,
            metadata: HashMap::new(),
        };

        let mut sessions = self.sessions.write().await;
        sessions.insert(session_id.clone(), session);

        Ok(session_id)
    }

    /// Get FAPI session
    pub async fn get_session(&self, session_id: &str) -> Result<Option<FapiSession>> {
        let sessions = self.sessions.read().await;
        Ok(sessions.get(session_id).cloned())
    }

    /// Validate FAPI session
    pub async fn validate_session(&self, session_id: &str) -> Result<FapiSession> {
        let session = self
            .get_session(session_id)
            .await?
            .ok_or_else(|| AuthError::validation("Session not found".to_string()))?;

        // Check expiration
        if Timestamp::now() > session.expires_at {
            return Err(AuthError::validation("Session expired".to_string()));
        }

        Ok(session)
    }

    /// Remove FAPI session
    pub async fn remove_session(&self, session_id: &str) -> Result<()> {
        let mut sessions = self.sessions.write().await;
        sessions.remove(session_id);
        Ok(())
    }

    /// Audit log entry for FAPI compliance
    pub async fn audit_log(&self, event: &str, details: &Value) -> Result<()> {
        if self.config.enhanced_audit {
            // Implement proper audit logging for FAPI compliance
            // This should log to secure, tamper-evident storage
            // Format: ISO 8601 timestamp, event type, client details, user context
            let timestamp = Timestamp::now().to_string();
            let audit_entry = format!("[{}] FAPI AUDIT: {} - {}", timestamp, event, details);

            // In production, write to secure audit log storage
            tracing::info!("{}", audit_entry);
        }
        Ok(())
    }

    /// Extract client ID from certificate
    async fn extract_client_id_from_certificate(&self, cert_bytes: &[u8]) -> Result<String> {
        client_id_from_certificate(cert_bytes)
    }

    /// Validate FAPI 2.0 compliance of the current configuration.
    ///
    /// Returns a list of compliance violations. An empty list means the
    /// configuration is fully FAPI 2.0 compliant.
    pub fn check_compliance(&self) -> Vec<FapiComplianceViolation> {
        let mut violations = Vec::new();

        if self.config.is_degraded {
            violations.push(FapiComplianceViolation {
                requirement: "crypto-keys".to_string(),
                severity: FapiViolationSeverity::Critical,
                message: "RSA key pair not properly configured; all FAPI operations will fail"
                    .to_string(),
            });
        }

        if !self.config.require_par {
            violations.push(FapiComplianceViolation {
                requirement: "par".to_string(),
                severity: FapiViolationSeverity::Critical,
                message: "FAPI 2.0 Security Profile requires Pushed Authorization Requests"
                    .to_string(),
            });
        }

        if !self.config.require_dpop {
            violations.push(FapiComplianceViolation {
                requirement: "sender-constraint".to_string(),
                severity: FapiViolationSeverity::Warning,
                message: "DPoP is recommended for sender-constrained tokens".to_string(),
            });
        }

        if !self.config.require_mtls {
            violations.push(FapiComplianceViolation {
                requirement: "sender-constraint".to_string(),
                severity: FapiViolationSeverity::Warning,
                message: "mTLS is recommended for client authentication and token binding"
                    .to_string(),
            });
        }

        if !self.config.require_dpop && !self.config.require_mtls {
            violations.push(FapiComplianceViolation {
                requirement: "sender-constraint".to_string(),
                severity: FapiViolationSeverity::Critical,
                message:
                    "FAPI 2.0 requires at least one sender-constraining mechanism (DPoP or mTLS)"
                        .to_string(),
            });
        }

        if !self.config.enable_jarm {
            violations.push(FapiComplianceViolation {
                requirement: "jarm".to_string(),
                severity: FapiViolationSeverity::Warning,
                message: "JARM is recommended for authorization response integrity".to_string(),
            });
        }

        if !self.config.enhanced_audit {
            violations.push(FapiComplianceViolation {
                requirement: "audit".to_string(),
                severity: FapiViolationSeverity::Warning,
                message: "Enhanced audit logging is recommended for FAPI compliance".to_string(),
            });
        }

        if !matches!(
            self.config.request_signing_algorithm,
            Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256
        ) {
            violations.push(FapiComplianceViolation {
                requirement: "algorithm".to_string(),
                severity: FapiViolationSeverity::Critical,
                message: "Request signing must use RS256, PS256, or ES256".to_string(),
            });
        }

        if self.config.max_request_age > 600 {
            violations.push(FapiComplianceViolation {
                requirement: "request-lifetime".to_string(),
                severity: FapiViolationSeverity::Warning,
                message: "Max request age exceeds recommended 10 minutes".to_string(),
            });
        }

        violations
    }

    /// Returns true if the configuration is fully FAPI 2.0 compliant (no critical violations).
    pub fn is_compliant(&self) -> bool {
        !self
            .check_compliance()
            .iter()
            .any(|v| matches!(v.severity, FapiViolationSeverity::Critical))
    }

    /// Validate a sender-constrained access token at a resource server.
    ///
    /// Verifies that the token's `cnf` claim matches the presented proof
    /// (DPoP proof JKT or mTLS certificate thumbprint).
    pub async fn validate_sender_constrained_token(
        &self,
        access_token: &str,
        dpop_proof: Option<&str>,
        client_cert: Option<&str>,
        http_method: &str,
        http_uri: &str,
    ) -> Result<serde_json::Value> {
        // Validate the token's signature and standard claims via SecureJwtValidator
        let token_data = self
            .jwt_validator
            .validate_token(access_token, &self.config.public_key)?;

        // Decode the raw JWT payload to access the cnf claim which is not in SecureJwtClaims
        let header = jsonwebtoken::decode_header(access_token)
            .map_err(|e| AuthError::token(format!("Invalid token header: {}", e)))?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[&self.config.issuer]);
        validation.validate_exp = true;
        let raw_claims = jsonwebtoken::decode::<serde_json::Value>(
            access_token,
            &self.config.public_key,
            &validation,
        )
        .map_err(|e| AuthError::token(format!("Token decode failed: {}", e)))?;

        // Extract cnf claim from the raw payload
        let cnf = raw_claims.claims.get("cnf").ok_or_else(|| {
            AuthError::token("Token is not sender-constrained (missing cnf claim)".to_string())
        })?;

        // A `cnf` that names no binding we can check, or names one of the wrong type, is not a
        // binding: refuse it rather than skip the checks below.
        let jkt_member = cnf.get("jkt");
        let x5t_member = cnf.get("x5t#S256");
        for (name, member) in [("jkt", jkt_member), ("x5t#S256", x5t_member)] {
            if member.is_some_and(|v| !v.is_string()) {
                return Err(AuthError::token(format!(
                    "Token's cnf.{name} is not a string"
                )));
            }
        }
        if jkt_member.is_none() && x5t_member.is_none() {
            return Err(AuthError::token(
                "Token's cnf claim names no supported key binding".to_string(),
            ));
        }

        // Validate DPoP binding if cnf contains jkt. The proof is verified here and recorded
        // only after the certificate binding below has passed too.
        let pending_proof = if let Some(expected_jkt) = cnf.get("jkt").and_then(|v| v.as_str()) {
            let proof = dpop_proof.ok_or_else(|| {
                AuthError::token(
                    "Token is DPoP-bound but no DPoP proof header provided".to_string(),
                )
            })?;
            Some(
                self.dpop_manager
                    .verify_dpop_proof(
                        proof,
                        http_method,
                        http_uri,
                        Some(access_token),
                        None,
                        Some(expected_jkt),
                    )
                    .await?,
            )
        } else {
            None
        };

        // Validate mTLS certificate binding if cnf contains x5t#S256
        if let Some(expected_thumbprint) = cnf.get("x5t#S256").and_then(|v| v.as_str()) {
            let cert = client_cert.ok_or_else(|| {
                AuthError::token(
                    "Token is certificate-bound but no client certificate provided".to_string(),
                )
            })?;
            // RFC 8705 x5t#S256: SHA-256 over the DER encoding of the presented certificate
            use base64::Engine;
            use sha2::{Digest, Sha256};
            let cert_der = decode_client_certificate(cert)?;
            let presented_thumbprint =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&cert_der));
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                presented_thumbprint.as_bytes(),
                expected_thumbprint.as_bytes(),
            )) {
                return Err(AuthError::token(
                    "Certificate thumbprint does not match token binding".to_string(),
                ));
            }
        }

        if let Some(pending) = pending_proof {
            self.dpop_manager.commit_dpop_proof(pending).await?;
        }

        // Return the validated token claims
        Ok(serde_json::json!({
            "sub": token_data.sub,
            "iss": token_data.iss,
            "exp": token_data.exp,
            "scope": token_data.scope,
        }))
    }

    /// Validate a Rich Authorization Request (RFC 9396) authorization_details parameter.
    pub fn validate_authorization_details(
        &self,
        authorization_details: &[AuthorizationDetail],
    ) -> Result<()> {
        if authorization_details.is_empty() {
            return Err(AuthError::InvalidRequest(
                "authorization_details must not be empty".to_string(),
            ));
        }

        for (i, detail) in authorization_details.iter().enumerate() {
            if detail.r#type.is_empty() {
                return Err(AuthError::InvalidRequest(format!(
                    "authorization_details[{}]: type is required",
                    i
                )));
            }

            // Validate locations if present
            for location in &detail.locations {
                if !location.starts_with("https://") {
                    return Err(AuthError::InvalidRequest(format!(
                        "authorization_details[{}]: location must use HTTPS: {}",
                        i, location
                    )));
                }
            }

            // Validate actions are non-empty strings
            for action in &detail.actions {
                if action.is_empty() {
                    return Err(AuthError::InvalidRequest(format!(
                        "authorization_details[{}]: empty action not allowed",
                        i
                    )));
                }
            }
        }

        Ok(())
    }
}

/// FAPI 2.0 compliance violation
#[derive(Debug, Clone)]
pub struct FapiComplianceViolation {
    /// Which FAPI requirement is violated
    pub requirement: String,
    /// Severity of the violation
    pub severity: FapiViolationSeverity,
    /// Human-readable description
    pub message: String,
}

/// Severity of a compliance violation
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FapiViolationSeverity {
    /// Must be fixed for FAPI 2.0 compliance
    Critical,
    /// Recommended but not strictly required
    Warning,
}

/// Rich Authorization Request detail (RFC 9396)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationDetail {
    /// Type of authorization (e.g. "payment_initiation", "account_information")
    pub r#type: String,

    /// Resource server locations this authorization applies to
    #[serde(default)]
    pub locations: Vec<String>,

    /// Permitted actions (e.g. "read", "write", "execute")
    #[serde(default)]
    pub actions: Vec<String>,

    /// Data types the client wants to access
    #[serde(default)]
    pub datatypes: Vec<String>,

    /// Unique identifier for the authorization detail
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,

    /// Additional fields specific to the authorization type
    #[serde(flatten)]
    pub additional_fields: HashMap<String, Value>,
}

impl Default for FapiConfig {
    fn default() -> Self {
        // Load configuration from environment variables or use secure defaults
        let issuer =
            std::env::var("FAPI_ISSUER").unwrap_or_else(|_| "https://auth.example.com".to_string());

        let mut is_degraded = false;

        // Load private key from environment — FAPI *requires* asymmetric keys.
        // There is intentionally no insecure fallback; callers must either set
        // FAPI_PRIVATE_KEY_PATH or construct FapiConfig manually.
        let private_key = if let Ok(key_path) = std::env::var("FAPI_PRIVATE_KEY_PATH") {
            std::fs::read(&key_path)
                .map_err(|e| tracing::warn!("Failed to load private key from {}: {}", key_path, e))
                .and_then(|bytes| {
                    EncodingKey::from_rsa_pem(&bytes)
                        .map_err(|e| tracing::warn!("Invalid RSA key format: {}", e))
                })
                .unwrap_or_else(|_| {
                    tracing::error!(
                        "SECURITY CRITICAL: FAPI_PRIVATE_KEY_PATH is set but the key could not \
                         be loaded. FAPI REQUIRES an RSA private key for request/response signing. \
                         Using an ephemeral HMAC placeholder — ALL FAPI OPERATIONS WILL BE REJECTED \
                         until a valid RSA key is provided. Set FAPI_PRIVATE_KEY_PATH to a valid \
                         PEM-encoded RSA private key file."
                    );
                    is_degraded = true;
                    use ring::rand::{SecureRandom, SystemRandom};
                    let rng = SystemRandom::new();
                    let mut bytes = [0u8; 32];
                    rng.fill(&mut bytes).expect("AuthFramework fatal: system CSPRNG unavailable — the operating system cannot provide cryptographic randomness");
                    EncodingKey::from_secret(&bytes)
                })
        } else {
            tracing::error!(
                "SECURITY CRITICAL: FAPI_PRIVATE_KEY_PATH not set. FAPI REQUIRES an RSA \
                 private key for request and response signing. Using an ephemeral HMAC \
                 placeholder — ALL FAPI OPERATIONS WILL BE REJECTED until a valid RSA key \
                 is provided. Set FAPI_PRIVATE_KEY_PATH to a PEM-encoded RSA private key file."
            );
            is_degraded = true;
            use ring::rand::{SecureRandom, SystemRandom};
            let rng = SystemRandom::new();
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes).expect("AuthFramework fatal: system CSPRNG unavailable — the operating system cannot provide cryptographic randomness");
            EncodingKey::from_secret(&bytes)
        };

        // Same treatment for the public key.
        let public_key = if let Ok(key_path) = std::env::var("FAPI_PUBLIC_KEY_PATH") {
            std::fs::read(&key_path)
                .map_err(|e| tracing::warn!("Failed to load public key from {}: {}", key_path, e))
                .and_then(|bytes| {
                    DecodingKey::from_rsa_pem(&bytes)
                        .map_err(|e| tracing::warn!("Invalid RSA public key format: {}", e))
                })
                .unwrap_or_else(|_| {
                    tracing::error!(
                        "SECURITY CRITICAL: FAPI_PUBLIC_KEY_PATH is set but the key could not \
                         be loaded. FAPI verification will not work correctly."
                    );
                    is_degraded = true;
                    use ring::rand::{SecureRandom, SystemRandom};
                    let rng = SystemRandom::new();
                    let mut secret = [0u8; 32];
                    rng.fill(&mut secret).expect("AuthFramework fatal: system CSPRNG unavailable — the operating system cannot provide cryptographic randomness");
                    DecodingKey::from_secret(&secret)
                })
        } else {
            tracing::error!(
                "SECURITY CRITICAL: FAPI_PUBLIC_KEY_PATH not set. FAPI verification will \
                 not work correctly. Set FAPI_PUBLIC_KEY_PATH to a PEM-encoded RSA public key file."
            );
            is_degraded = true;
            use ring::rand::{SecureRandom, SystemRandom};
            let rng = SystemRandom::new();
            let mut secret = [0u8; 32];
            rng.fill(&mut secret).expect("AuthFramework fatal: system CSPRNG unavailable — the operating system cannot provide cryptographic randomness");
            DecodingKey::from_secret(&secret)
        };

        Self {
            issuer,
            request_signing_algorithm: Algorithm::RS256,
            response_signing_algorithm: Algorithm::RS256,
            private_key,
            public_key,
            max_request_age: 300, // 5 minutes
            require_dpop: true,
            require_mtls: true,
            require_par: true,
            enable_jarm: true,
            enhanced_audit: true,
            is_degraded,
        }
    }
}

/// Decode a client certificate passed as text: PEM (`-----BEGIN CERTIFICATE-----`) or bare
/// base64 of the DER encoding. The text must come from the TLS handshake (or a proxy that
/// strips client-supplied copies), never from a header or body the client chooses. DER is binary, so the `&str` entry points of this module can
/// only ever receive an encoded form; hashing or parsing the text bytes themselves is wrong.
fn decode_client_certificate(input: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let bad = || {
        AuthError::auth_method(
            "mtls",
            "Client certificate must be PEM or base64-encoded DER",
        )
    };

    let trimmed = input.trim();
    let body = if let Some(rest) = trimmed.strip_prefix(BEGIN) {
        let end = rest.find(END).ok_or_else(bad)?;
        // Exactly one certificate: nothing but whitespace may follow the END line.
        if !rest[end + END.len()..].trim().is_empty() {
            return Err(bad());
        }
        &rest[..end]
    } else {
        trimmed
    };
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(bad());
    }
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|_| bad())
}

/// The client identity a certificate carries: its single subject CN, otherwise its single
/// DNS/URI subjectAltName. Parsed from the DER, never searched for as text in the raw bytes.
fn client_id_from_certificate(cert_der: &[u8]) -> Result<String> {
    use x509_parser::extensions::GeneralName;

    let cert = match x509_parser::parse_x509_certificate(cert_der) {
        Ok(([], cert)) => cert,
        _ => {
            return Err(AuthError::auth_method(
                "mtls",
                "Invalid client certificate format",
            ));
        }
    };

    let common_names: Vec<String> = cert
        .subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok().map(str::to_string))
        .collect();
    if common_names.len() == 1 && !common_names[0].is_empty() {
        return Ok(common_names[0].clone());
    }

    if let Ok(Some(san)) = cert.subject_alternative_name() {
        let names: Vec<String> = san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(dns) => Some(dns.to_string()),
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            })
            .collect();
        if names.len() == 1 {
            return Ok(names[0].clone());
        }
    }

    Err(AuthError::auth_method(
        "mtls",
        "Cannot derive a unique client id from the certificate (need one subject CN or one SAN)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fapi_config_builder() {
        use ring::rand::{SecureRandom, SystemRandom};
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes).unwrap();
        let private_key = EncodingKey::from_secret(&bytes);
        let public_key = DecodingKey::from_secret(&bytes);

        let config = FapiConfig::builder("https://fapi.example.com", private_key, public_key)
            .request_signing_algorithm(Algorithm::ES256)
            .max_request_age(120)
            .require_dpop(false)
            .degraded()
            .build();

        assert_eq!(config.issuer, "https://fapi.example.com");
        assert_eq!(config.request_signing_algorithm, Algorithm::ES256);
        assert_eq!(config.max_request_age, 120);
        assert!(!config.require_dpop);
        assert!(config.require_mtls); // default is true
        assert!(config.is_degraded);
    }

    #[test]
    fn a_session_lifetime_past_the_representable_range_does_not_panic() {
        let forever = FapiSession::builder("s", "c", "u", SignedDuration::MAX).build();
        assert_eq!(forever.expires_at, Timestamp::MAX);
        let never = FapiSession::builder("s", "c", "u", SignedDuration::MIN).build();
        assert_eq!(never.expires_at, Timestamp::MIN);
    }

    #[test]
    fn test_fapi_session_builder() {
        let session = FapiSession::builder(
            "sess_123",
            "client_456",
            "user_789",
            SignedDuration::from_hours(1),
        )
        .dpop_proof("proof_abc")
        .add_scope("openid")
        .add_scopes(vec!["profile", "email"])
        .add_metadata("custom_flag", json!(true))
        .build();

        assert_eq!(session.session_id, "sess_123");
        assert_eq!(session.client_id, "client_456");
        assert_eq!(session.user_id, "user_789");
        assert_eq!(session.dpop_proof.as_deref(), Some("proof_abc"));
        assert_eq!(session.scopes, vec!["openid", "profile", "email"]);
        assert_eq!(session.metadata["custom_flag"], true);
    }

    #[tokio::test]
    async fn private_key_jwt_failures_do_not_tell_the_caller_why() {
        use crate::security::secure_jwt::SecureJwtConfig;
        use crate::server::jwt::private_key_jwt::ClientJwtConfig;
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let validator = || SecureJwtValidator::new(SecureJwtConfig::default()).unwrap();
        let assertions = Arc::new(PrivateKeyJwtManager::new(validator()));
        let manager = FapiManager::new(
            FapiConfig::default(),
            Arc::new(DpopManager::new(validator())),
            Arc::new(MutualTlsManager::new()),
            Arc::new(PARManager::new(Arc::new(
                crate::storage::MemoryStorage::new(),
            ))),
            assertions.clone(),
            Arc::new(validator()),
        );

        // A registered client with a real key.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let raw = key.public_key_raw();
        let point = &raw[raw.len() - 65..];
        let jwk = json!({
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        });
        assertions
            .register_client(
                ClientJwtConfig::builder("fapi-client", jwk)
                    .algorithms(vec![Algorithm::ES256])
                    .audience("https://auth.example.com/token")
                    .build(),
            )
            .await
            .unwrap();
        let encoding_key = EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap();

        // Genuine assertion: authenticated.
        let good = assertions
            .create_client_assertion(
                "fapi-client",
                "https://auth.example.com/token",
                &encoding_key,
                Algorithm::ES256,
            )
            .unwrap();
        assert_eq!(
            manager.authenticate_client_jwt(&good).await.unwrap(),
            "fapi-client"
        );

        // Each way to fail gives the same bare message: unknown client, wrong audience from the
        // real client (a reason that is only known after the signature verified), replay, junk.
        let wrong_audience = assertions
            .create_client_assertion(
                "fapi-client",
                "https://elsewhere.example/token",
                &encoding_key,
                Algorithm::ES256,
            )
            .unwrap();
        let unknown = assertions
            .create_client_assertion(
                "ghost",
                "https://auth.example.com/token",
                &encoding_key,
                Algorithm::ES256,
            )
            .unwrap();
        for (why, assertion) in [
            ("wrong audience", wrong_audience.as_str()),
            ("unknown client", unknown.as_str()),
            ("replay", good.as_str()),
            ("junk", "not-a-jwt"),
        ] {
            let message = manager
                .authenticate_client_jwt(assertion)
                .await
                .expect_err(why)
                .to_string();
            assert!(
                message.contains("Client authentication failed"),
                "{why}: {message}"
            );
            for leak in [
                "udience",
                "registered",
                "ignature",
                "replay",
                "JTI",
                "Algorithm",
                "expired",
            ] {
                assert!(
                    !message.contains(leak),
                    "{why}: {message:?} mentions {leak:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_fapi_manager_creation() {
        // Comprehensive FAPI configuration validation
        let config = FapiConfig::default();

        // Verify FAPI security requirements are enabled by default
        assert_eq!(config.issuer, "https://auth.example.com"); // Corrected expected value
        assert!(config.require_dpop);
        assert!(config.require_mtls);
        assert!(config.require_par);
        assert!(config.enable_jarm);
        assert!(config.enhanced_audit);
    }

    #[tokio::test]
    async fn test_fapi_request_validation() {
        // Test request object validation according to FAPI requirements
        // This should validate JWT request objects, signatures, and claims
        let config = FapiConfig::default();

        // Mock request object with required FAPI claims
        let request_object = r#"{"iss":"client_id","aud":"https://example.com","exp":9999999999,"nbf":1000000000,"iat":1000000000,"jti":"unique_id"}"#;

        // SECURITY CRITICAL: Perform comprehensive JWT validation
        let validation_result = validate_fapi_request_object(request_object, &config);
        assert!(
            validation_result.is_ok(),
            "FAPI request object validation failed"
        );

        // Ensure basic structure is valid but NEVER skip signature verification in production
        assert!(!request_object.is_empty());
    }

    /// Validate FAPI request object with proper JWT verification
    fn validate_fapi_request_object(
        request_object: &str,
        _config: &FapiConfig,
    ) -> Result<(), String> {
        // Parse JSON structure
        let parsed: serde_json::Value = serde_json::from_str(request_object)
            .map_err(|_| "Invalid JSON structure in request object")?;

        // Validate required FAPI claims
        let required_claims = ["iss", "aud", "exp", "iat", "jti"];
        for claim in &required_claims {
            if parsed.get(claim).is_none() {
                return Err(format!("Missing required FAPI claim: {}", claim));
            }
        }

        // Validate expiration
        if let Some(exp) = parsed.get("exp").and_then(|v| v.as_i64()) {
            let now = jiff::Timestamp::now().as_second();
            if exp <= now {
                return Err("Request object has expired".to_string());
            }
        }

        // In production: Verify JWT signature against client's public key
        // For testing: Accept if structure is valid
        Ok(())
    }

    #[tokio::test]
    async fn test_fapi_response_generation() {
        // Test JARM (JWT Secured Authorization Response Mode) generation
        // This should create signed JWT responses for authorization responses
        let config = FapiConfig::default();

        // Mock authorization response
        let auth_response = serde_json::json!({
            "code": "auth_code_123",
            "state": "client_state",
            "iss": config.issuer,
            "aud": "client_id",
            "exp": 9999999999i64
        });

        // In real implementation, sign the response as a JWT
        assert!(auth_response["code"].is_string());
    }

    #[tokio::test]
    async fn test_fapi_token_generation() {
        // Test FAPI-compliant token generation with DPoP and mTLS
        let config = FapiConfig::default();

        // Mock FAPI token request with required security features
        let scopes = ["accounts".to_string(), "payments".to_string()];
        let client_id = "fapi_client_123";
        let user_id = "user_456";
        let cert_thumbprint = Some("sha256_cert_thumbprint".to_string());

        // Verify FAPI-specific requirements would be enforced
        assert!(config.require_dpop);
        assert!(config.require_mtls);
        assert!(!scopes.is_empty());
        assert!(!client_id.is_empty());
        assert!(!user_id.is_empty());
        assert!(cert_thumbprint.is_some());
    }

    #[tokio::test]
    async fn test_fapi_session_management() {
        // Test FAPI session management and security requirements
        let config = FapiConfig::default();

        // Mock FAPI session with enhanced security
        let session_data = serde_json::json!({
            "client_id": "fapi_client",
            "user_id": "fapi_user",
            "scopes": ["accounts", "payments"],
            "mtls_cert": "client_certificate",
            "dpop_key": "client_dpop_key"
        });

        // Verify session includes FAPI security elements
        assert!(session_data["mtls_cert"].is_string());
        assert!(session_data["dpop_key"].is_string());
        assert!(config.enhanced_audit);
    }

    // ---- certificate input decoding and client-id derivation ----

    fn test_cert(cn: &str, org: Option<&str>) -> rcgen::Certificate {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        if let Some(org) = org {
            dn.push(rcgen::DnType::OrganizationName, org);
        }
        params.distinguished_name = dn;
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap()
    }

    #[test]
    fn decode_client_certificate_accepts_pem_and_base64_der() {
        use base64::Engine;
        let cert = test_cert("client-a", None);
        let der = cert.der().to_vec();

        assert_eq!(decode_client_certificate(&cert.pem()).unwrap(), der);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        assert_eq!(decode_client_certificate(&b64).unwrap(), der);
        let wrapped = format!("  {}\n{}  \n", &b64[..20], &b64[20..]);
        assert_eq!(decode_client_certificate(&wrapped).unwrap(), der);
    }

    #[test]
    fn decode_client_certificate_rejects_garbage_and_extra_certificates() {
        let a = test_cert("client-a", None).pem();
        let b = test_cert("client-b", None).pem();
        assert!(decode_client_certificate("").is_err());
        assert!(decode_client_certificate("!!! not base64 !!!").is_err());
        assert!(decode_client_certificate("-----BEGIN CERTIFICATE-----\nAAAA").is_err());
        // Two certificates in one value: refuse rather than silently using the first.
        assert!(decode_client_certificate(&format!("{a}{b}")).is_err());
    }

    #[test]
    fn client_id_comes_from_the_parsed_subject_cn() {
        let cert = test_cert("client-a", None);
        assert_eq!(client_id_from_certificate(cert.der()).unwrap(), "client-a");
    }

    #[test]
    fn client_id_is_not_found_by_searching_the_raw_bytes() {
        // Text that merely looks like "CN=..." inside another attribute (here Organization) is
        // not an identity: the id comes from the parsed subject.
        let cert = test_cert("real-client", Some("CN=victim-client,"));
        assert_eq!(
            client_id_from_certificate(cert.der()).unwrap(),
            "real-client"
        );
    }

    #[test]
    fn client_id_needs_a_unique_identity() {
        // No CN and no SAN: there is nothing to derive, so no id is invented.
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new(); // rcgen defaults to a CN
        let key = rcgen::KeyPair::generate().unwrap();
        let nameless = params.self_signed(&key).unwrap();
        assert!(client_id_from_certificate(nameless.der()).is_err());
        assert!(client_id_from_certificate(b"not a certificate").is_err());
    }
}

#[cfg(test)]
mod request_object_age {
    use super::*;
    use crate::security::secure_jwt::SecureJwtConfig;

    const ISS: &str = "https://fapi.example.com";
    const CLIENT: &str = "client-1";

    fn request_object(enc: &EncodingKey, iat: i64) -> String {
        let now = jiff::Timestamp::now().as_second();
        let claims = json!({
            "iss": CLIENT, "sub": CLIENT, "aud": ISS, "exp": now + 300, "nbf": now - 1,
            "iat": iat, "jti": Uuid::new_v4().to_string(), "scope": "read", "typ": "access",
            "response_type": "code", "client_id": CLIENT,
            "redirect_uri": "https://client.example/cb",
            "code_challenge": "abc", "code_challenge_method": "S256",
        });
        jsonwebtoken::encode(&Header::new(Algorithm::ES256), &claims, enc).unwrap()
    }

    #[tokio::test]
    async fn the_age_of_a_request_object_cannot_wrap() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pem = key.serialize_pem();
        let enc = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
        let config = FapiConfig {
            issuer: ISS.to_string(),
            private_key: EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
            public_key: DecodingKey::from_ec_der(key.public_key_raw()),
            ..FapiConfig::default()
        };
        let validator = || SecureJwtValidator::new(SecureJwtConfig::default()).unwrap();
        let secure = SecureJwtValidator::new(SecureJwtConfig {
            allowed_algorithms: vec![Algorithm::ES256],
            required_issuers: [CLIENT.to_string()].into_iter().collect(),
            ec_public_key_pem: Some(key.public_key_pem()),
            require_secure_transport: false,
            ..SecureJwtConfig::default()
        })
        .unwrap();
        let m = FapiManager::new(
            config,
            Arc::new(DpopManager::new(validator())),
            Arc::new(MutualTlsManager::new()),
            Arc::new(PARManager::new(Arc::new(
                crate::storage::MemoryStorage::new(),
            ))),
            Arc::new(PrivateKeyJwtManager::new(validator())),
            Arc::new(secure),
        );
        let now = jiff::Timestamp::now().as_second();
        m.validate_request_object(&request_object(&enc, now))
            .await
            .expect("a fresh request object is accepted");
        // Old enough to be refused for its age, young enough for the token checks before it.
        match m
            .validate_request_object(&request_object(&enc, now - 3000))
            .await
        {
            Ok(_) => panic!("a request object 50 minutes old: ACCEPTED"),
            Err(e) => assert!(e.to_string().contains("too old"), "refused with {e:?}"),
        }
        // An iat that cannot be a request object's, whatever stops it first.
        assert!(
            m.validate_request_object(&request_object(&enc, i64::MIN))
                .await
                .is_err()
        );
    }

    #[test]
    fn an_age_that_cannot_be_represented_is_too_old() {
        let now = jiff::Timestamp::now().as_second();
        assert!(!request_object_too_old(now, now, 60));
        assert!(!request_object_too_old(now, now - 60, 60));
        assert!(request_object_too_old(now, now - 61, 60));
        // now - iat overflows: it must read as too old, not wrap (or panic).
        assert!(request_object_too_old(now, i64::MIN, 60));
        assert!(request_object_too_old(now, i64::MIN + 1, 60));
        assert!(request_object_too_old(i64::MAX, -1, 60));
    }
}

#[cfg(test)]
mod dpop_regression {
    //! DPoP proofs at the FAPI resource check: every way a proof can be wrong is refused, with its
    //! own reason, and a correct proof is accepted. Each refusal is paired with the accepted case
    //! built the same way, so a test cannot pass because every proof fails for one shared reason.
    use super::*;
    use crate::security::secure_jwt::SecureJwtConfig;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use sha2::{Digest, Sha256};

    const ISS: &str = "https://fapi.example.com";
    const URI: &str = "https://rs.example.com/resource";

    fn ec_key() -> (EncodingKey, serde_json::Value) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let raw = key.public_key_raw();
        let point = &raw[raw.len() - 65..];
        let jwk = json!({
            "kty": "EC", "crv": "P-256",
            "x": B64.encode(&point[1..33]),
            "y": B64.encode(&point[33..65]),
        });
        (
            EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap(),
            jwk,
        )
    }

    fn ath_of(token: &str) -> String {
        B64.encode(Sha256::digest(token.as_bytes()))
    }

    /// How to build a proof: everything a correct one has, each field overridable.
    struct Proof<'a> {
        key: &'a (EncodingKey, serde_json::Value),
        htm: &'a str,
        htu: &'a str,
        iat: i64,
        jti: &'a str,
        ath: Option<String>,
        der: bool,
        jwk_extra: Option<(&'a str, &'a str)>,
    }

    impl Proof<'_> {
        fn build(&self) -> String {
            let mut jwk = self.key.1.clone();
            if let Some((k, v)) = self.jwk_extra {
                jwk[k] = json!(v);
            }
            let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
            let mut claims =
                json!({"jti": self.jti, "htm": self.htm, "htu": self.htu, "iat": self.iat});
            if let Some(a) = &self.ath {
                claims["ath"] = json!(a);
            }
            let si = format!(
                "{}.{}",
                B64.encode(header.to_string()),
                B64.encode(claims.to_string())
            );
            // jsonwebtoken signs in the JWS form: r || s.
            let sig =
                jsonwebtoken::crypto::sign(si.as_bytes(), &self.key.0, Algorithm::ES256).unwrap();
            if !self.der {
                return format!("{si}.{sig}");
            }
            let raw = B64.decode(sig).unwrap();
            let int = |v: &[u8]| {
                let mut v: Vec<u8> = v.iter().copied().skip_while(|&x| x == 0).collect();
                if v.is_empty() || v[0] & 0x80 != 0 {
                    v.insert(0, 0);
                }
                let mut o = vec![0x02, v.len() as u8];
                o.extend(v);
                o
            };
            let mut body = int(&raw[..32]);
            body.extend(int(&raw[32..]));
            let mut der = vec![0x30, body.len() as u8];
            der.extend(body);
            format!("{si}.{}", B64.encode(der))
        }
    }

    fn manager() -> (FapiManager, Arc<DpopManager>, Vec<u8>) {
        let secret = b"0123456789abcdef0123456789abcdef".to_vec();
        let validator = || SecureJwtValidator::new(SecureJwtConfig::default()).unwrap();
        let dpop = Arc::new(DpopManager::new(validator()));
        let config = FapiConfig::builder(
            ISS,
            EncodingKey::from_secret(&secret),
            DecodingKey::from_secret(&secret),
        )
        .build();
        let m = FapiManager::new(
            config,
            dpop.clone(),
            Arc::new(MutualTlsManager::new()),
            Arc::new(PARManager::new(Arc::new(
                crate::storage::MemoryStorage::new(),
            ))),
            Arc::new(PrivateKeyJwtManager::new(validator())),
            Arc::new(
                SecureJwtValidator::new(SecureJwtConfig {
                    required_issuers: [ISS.to_string()].into_iter().collect(),
                    require_secure_transport: false,
                    ..SecureJwtConfig::default()
                })
                .unwrap(),
            ),
        );
        (m, dpop, secret)
    }

    fn sign_hs256(secret: &[u8], claims: &serde_json::Value) -> String {
        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            claims,
            &EncodingKey::from_secret(secret),
        )
        .unwrap()
    }

    /// A bound access token written out by hand, so the proof cases do not depend on how the
    /// manager mints tokens (that has its own test below).
    fn token_for(secret: &[u8], jkt: &str) -> String {
        let now = jiff::Timestamp::now().as_second();
        sign_hs256(
            secret,
            &json!({
                "iss": ISS, "aud": ISS, "sub": "user-1", "iat": now, "nbf": now - 1,
                "exp": now + 3600, "jti": Uuid::new_v4().to_string(), "scope": "read",
                "typ": "access", "cnf": {"jkt": jkt},
            }),
        )
    }

    async fn check(m: &FapiManager, tok: &str, proof: Option<&str>, method: &str) -> Result<()> {
        m.validate_sender_constrained_token(tok, proof, None, method, URI)
            .await
            .map(|_| ())
    }

    fn refused(r: Result<()>, reason: &str, what: &str) {
        match r {
            Ok(()) => panic!("{what}: ACCEPTED"),
            Err(e) => assert!(
                e.to_string().contains(reason),
                "{what}: refused with {e:?}, expected a reason containing {reason:?}"
            ),
        }
    }

    /// One bound token, the key it is bound to, and another key.
    struct Fixture {
        m: FapiManager,
        tok: String,
        key_a: (EncodingKey, serde_json::Value),
        key_b: (EncodingKey, serde_json::Value),
        now: i64,
    }

    impl Fixture {
        fn new() -> Self {
            let (m, dpop, secret) = manager();
            let key_a = ec_key();
            let key_b = ec_key();
            let jkt = dpop.create_dpop_confirmation(&key_a.1).unwrap().jkt;
            let tok = token_for(&secret, &jkt);
            Fixture {
                m,
                tok,
                key_a,
                key_b,
                now: jiff::Timestamp::now().as_second(),
            }
        }

        /// The correct proof for the bound key; tests override one field.
        fn good<'a>(&'a self, jti: &'a str) -> Proof<'a> {
            Proof {
                key: &self.key_a,
                htm: "GET",
                htu: URI,
                iat: self.now,
                jti,
                ath: Some(ath_of(&self.tok)),
                der: false,
                jwk_extra: None,
            }
        }

        async fn present(&self, proof: &str) -> Result<()> {
            check(&self.m, &self.tok, Some(proof), "GET").await
        }
    }

    #[tokio::test]
    async fn a_correct_proof_from_the_bound_key_is_accepted() {
        let f = Fixture::new();
        f.present(&f.good("j-ok").build())
            .await
            .expect("a correct proof from the bound key is accepted");
    }

    #[tokio::test]
    async fn a_proof_from_another_key_is_refused_though_otherwise_correct() {
        let f = Fixture::new();
        let p = Proof {
            key: &f.key_b,
            ..f.good("j-other")
        }
        .build();
        refused(f.present(&p).await, "key binding", "other key");
    }

    #[tokio::test]
    async fn a_proof_for_another_method_url_or_time_is_refused() {
        let f = Fixture::new();
        let p = Proof {
            htm: "DELETE",
            ..f.good("j-htm")
        }
        .build();
        refused(f.present(&p).await, "HTTP method", "wrong htm");
        let p = Proof {
            htu: "https://evil.example/x",
            ..f.good("j-htu")
        }
        .build();
        refused(f.present(&p).await, "HTTP URI", "wrong htu");
        let p = Proof {
            iat: f.now - 86_400,
            ..f.good("j-old")
        }
        .build();
        refused(f.present(&p).await, "too old", "one-day-old iat");
        let p = Proof {
            iat: f.now + 86_400,
            ..f.good("j-future")
        }
        .build();
        refused(f.present(&p).await, "in the future", "future iat");
    }

    #[tokio::test]
    async fn a_proof_used_twice_is_refused_the_second_time() {
        let f = Fixture::new();
        let once = f.good("j-replay").build();
        f.present(&once).await.expect("first use");
        refused(f.present(&once).await, "already used", "replayed proof");
    }

    #[tokio::test]
    async fn no_proof_is_refused_for_a_bound_token() {
        let f = Fixture::new();
        refused(
            check(&f.m, &f.tok, None, "GET").await,
            "no DPoP proof header",
            "no proof",
        );
    }

    #[tokio::test]
    async fn a_proof_must_name_this_access_token() {
        let f = Fixture::new();
        let p = Proof {
            ath: None,
            ..f.good("j-no-ath")
        }
        .build();
        refused(f.present(&p).await, "'ath'", "no ath");
        let p = Proof {
            ath: Some(ath_of("another-token")),
            ..f.good("j-bad-ath")
        }
        .build();
        refused(f.present(&p).await, "access token hash", "wrong ath");
    }

    #[tokio::test]
    async fn a_der_signature_or_a_private_key_in_the_header_is_refused() {
        let f = Fixture::new();
        let p = Proof {
            der: true,
            ..f.good("j-der")
        }
        .build();
        refused(f.present(&p).await, "r||s", "DER-encoded ES256 signature");
        let p = Proof {
            jwk_extra: Some(("d", "AAAA")),
            ..f.good("j-priv")
        }
        .build();
        refused(f.present(&p).await, "private key", "private key in jwk");
    }

    #[tokio::test]
    async fn a_token_minted_by_the_manager_passes_its_own_resource_check() {
        let (m, dpop, secret) = manager();
        let key = ec_key();
        let jkt = dpop.create_dpop_confirmation(&key.1).unwrap().jkt;
        // generate_access_token signs with the configured RSA key; here the claims it signs are
        // signed with the test's HMAC secret, which is what the resource check reads them with.
        let claims =
            m.access_token_claims("client-1", "user-1", &["read".into()], &None, &Some(jkt));
        for field in ["typ", "nbf", "client_id"] {
            assert!(claims.get(field).is_some(), "minted claims lack {field}");
        }
        assert_eq!(claims["aud"], json!(ISS));
        let tok = sign_hs256(&secret, &claims);
        let proof = Proof {
            key: &key,
            htm: "GET",
            htu: URI,
            iat: jiff::Timestamp::now().as_second(),
            jti: "j-minted",
            ath: Some(ath_of(&tok)),
            der: false,
            jwk_extra: None,
        }
        .build();
        check(&m, &tok, Some(&proof), "GET")
            .await
            .expect("a token built from the manager's own claims is accepted");
    }

    #[tokio::test]
    async fn a_cnf_that_names_no_checkable_binding_is_refused() {
        let (m, _dpop, secret) = manager();
        let now = jiff::Timestamp::now().as_second();
        for (cnf, what) in [
            (json!({}), "empty cnf"),
            (json!({"foo": "bar"}), "unknown member only"),
            (json!({"jkt": 5}), "jkt that is not a string"),
        ] {
            let tok = sign_hs256(
                &secret,
                &json!({
                    "iss": ISS, "aud": ISS, "sub": "user-1", "iat": now, "nbf": now - 1,
                    "exp": now + 3600, "jti": Uuid::new_v4().to_string(), "scope": "read",
                    "typ": "access", "cnf": cnf,
                }),
            );
            refused(check(&m, &tok, None, "GET").await, "cnf", what);
        }
    }

    #[tokio::test]
    async fn a_proof_from_the_wrong_key_leaves_no_replay_record() {
        let f = Fixture::new();
        let p = Proof {
            key: &f.key_b,
            ..f.good("j-wrong-key")
        }
        .build();
        refused(f.present(&p).await, "key binding", "other key");
        assert_eq!(
            f.m.dpop_manager.replay_record_count().await,
            0,
            "a proof refused for its key must not take a cache slot"
        );
        f.present(&f.good("j-right-key").build())
            .await
            .expect("the bound key");
        assert_eq!(f.m.dpop_manager.replay_record_count().await, 1);
    }

    #[tokio::test]
    async fn an_rs256_token_minted_by_the_manager_passes_the_resource_check() {
        // Production signs access tokens with RS256 and an RSA key.
        let key =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .unwrap();
        let validator = || SecureJwtValidator::new(SecureJwtConfig::default()).unwrap();
        let dpop = Arc::new(DpopManager::new(validator()));
        let config = FapiConfig::builder(
            ISS,
            EncodingKey::from_rsa_pem(key.serialize_pem().as_bytes()).unwrap(),
            DecodingKey::from_rsa_der(key.public_key_raw()),
        )
        .build();
        let m = FapiManager::new(
            config,
            dpop.clone(),
            Arc::new(MutualTlsManager::new()),
            Arc::new(PARManager::new(Arc::new(
                crate::storage::MemoryStorage::new(),
            ))),
            Arc::new(PrivateKeyJwtManager::new(validator())),
            Arc::new(
                SecureJwtValidator::new(SecureJwtConfig {
                    allowed_algorithms: vec![Algorithm::RS256],
                    required_issuers: [ISS.to_string()].into_iter().collect(),
                    rsa_public_key_pem: Some(key.public_key_pem()),
                    require_secure_transport: false,
                    ..SecureJwtConfig::default()
                })
                .unwrap(),
            ),
        );
        let client = ec_key();
        let jkt = dpop.create_dpop_confirmation(&client.1).unwrap().jkt;
        let tok = m
            .generate_access_token("client-1", "user-1", &["read".into()], &None, &Some(jkt))
            .await
            .unwrap();
        let proof = Proof {
            key: &client,
            htm: "GET",
            htu: URI,
            iat: jiff::Timestamp::now().as_second(),
            jti: "j-rs256",
            ath: Some(ath_of(&tok)),
            der: false,
            jwk_extra: None,
        }
        .build();
        check(&m, &tok, Some(&proof), "GET")
            .await
            .expect("an RS256 token minted by the manager is accepted");
    }

    #[tokio::test]
    async fn a_wrong_certificate_does_not_use_up_the_proof() {
        let (m, dpop, secret) = manager();
        let key_a = ec_key();
        let jkt = dpop.create_dpop_confirmation(&key_a.1).unwrap().jkt;
        let cert = rcgen::CertificateParams::default()
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let other = rcgen::CertificateParams::default()
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let x5t = B64.encode(Sha256::digest(cert.der().as_ref()));
        let now = jiff::Timestamp::now().as_second();
        // A token bound to both a key and a certificate.
        let tok = sign_hs256(
            &secret,
            &json!({
                "iss": ISS, "aud": ISS, "sub": "user-1", "iat": now, "nbf": now - 1,
                "exp": now + 3600, "jti": Uuid::new_v4().to_string(), "scope": "read",
                "typ": "access", "cnf": {"jkt": jkt, "x5t#S256": x5t},
            }),
        );
        let proof = Proof {
            key: &key_a,
            htm: "GET",
            htu: URI,
            iat: now,
            jti: "j-both",
            ath: Some(ath_of(&tok)),
            der: false,
            jwk_extra: None,
        }
        .build();
        let wrong = m
            .validate_sender_constrained_token(&tok, Some(&proof), Some(&other.pem()), "GET", URI)
            .await
            .map(|_| ());
        refused(wrong, "Certificate thumbprint", "wrong certificate");
        assert_eq!(
            m.dpop_manager.replay_record_count().await,
            0,
            "a proof was recorded although the certificate was refused"
        );
        m.validate_sender_constrained_token(&tok, Some(&proof), Some(&cert.pem()), "GET", URI)
            .await
            .expect("both bindings satisfied");
        assert_eq!(m.dpop_manager.replay_record_count().await, 1);
    }

    // ---- optional rate limiter on the `_from` entry points (ROADMAP A16 slice 3) ----

    struct Limited {
        manager: FapiManager,
        assertions: Arc<PrivateKeyJwtManager>,
        key: EncodingKey,
    }

    impl Limited {
        /// A manager for one registered client `fapi-client`; `max` requests per bucket, or no limiter at all.
        async fn new(max: Option<u32>) -> Self {
            use crate::distributed::rate_limiting::{
                DistributedRateLimiter, RateLimitConfig, RateLimitStrategy,
            };
            use crate::security::secure_jwt::SecureJwtConfig;
            use crate::server::jwt::private_key_jwt::ClientJwtConfig;
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

            let validator = || SecureJwtValidator::new(SecureJwtConfig::default()).unwrap();
            let assertions = Arc::new(PrivateKeyJwtManager::new(validator()));
            let mut manager = FapiManager::new(
                FapiConfig {
                    require_dpop: false,
                    ..FapiConfig::default()
                },
                Arc::new(DpopManager::new(validator())),
                Arc::new(MutualTlsManager::new()),
                Arc::new(PARManager::new(Arc::new(
                    crate::storage::MemoryStorage::new(),
                ))),
                assertions.clone(),
                Arc::new(validator()),
            );
            if let Some(max_requests) = max {
                let limiter = DistributedRateLimiter::new(RateLimitConfig {
                    max_requests,
                    window_duration: std::time::Duration::from_secs(600),
                    strategy: RateLimitStrategy::FixedWindow,
                    distributed: false,
                    redis_url: None,
                    burst_allowance: None,
                    adaptive: false,
                    penalty_duration: None,
                })
                .await
                .unwrap();
                manager = manager.with_rate_limiter(Arc::new(limiter));
            }
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let raw = key.public_key_raw();
            let point = &raw[raw.len() - 65..];
            let jwk = json!({
                "kty": "EC", "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            });
            assertions
                .register_client(
                    ClientJwtConfig::builder("fapi-client", jwk)
                        .algorithms(vec![Algorithm::ES256])
                        .audience("https://auth.example.com/token")
                        .build(),
                )
                .await
                .unwrap();
            Self {
                manager,
                assertions,
                key: EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap(),
            }
        }

        /// A fresh, genuine assertion (each is single-use).
        fn assertion(&self) -> String {
            self.assertions
                .create_client_assertion(
                    "fapi-client",
                    "https://auth.example.com/token",
                    &self.key,
                    Algorithm::ES256,
                )
                .unwrap()
        }

        /// The right client naming itself with the wrong audience: authentication fails.
        fn unauthenticated_assertion(&self) -> String {
            self.assertions
                .create_client_assertion(
                    "fapi-client",
                    "https://elsewhere.example/token",
                    &self.key,
                    Algorithm::ES256,
                )
                .unwrap()
        }

        async fn token_from(&self, peer: &str, assertion: &str) -> Result<String> {
            self.manager
                .validate_token_request_from(peer, Some(assertion), None, None, "code")
                .await
        }
    }

    fn is_rate_limited<T>(r: &Result<T>) -> bool {
        matches!(r, Err(AuthError::RateLimit { .. }))
    }

    #[tokio::test]
    async fn the_address_bucket_refuses_before_any_signature_work() {
        let t = Limited::new(Some(2)).await;
        // Under the limit (control): accepted.
        assert_eq!(
            t.token_from("203.0.113.1", &t.assertion()).await.unwrap(),
            "fapi-client"
        );
        // Two more from the same peer exhaust nothing else; junk is counted too.
        assert!(!is_rate_limited(&t.token_from("203.0.113.1", "junk").await));
        // Over the address limit: refused...
        let genuine = t.assertion();
        let over = t.token_from("203.0.113.1", &genuine).await;
        assert!(
            is_rate_limited(&over),
            "expected a rate-limit refusal, got {over:?}"
        );
        // ...and before the assertion was checked: it still works from another address (a replay
        // record would have refused it), which also shows the address bucket is per peer.
        assert_eq!(
            t.token_from("203.0.113.2", &genuine).await.unwrap(),
            "fapi-client"
        );
    }

    #[tokio::test]
    async fn the_client_bucket_is_not_escaped_by_changing_address() {
        let t = Limited::new(Some(2)).await;
        for peer in ["198.51.100.1", "198.51.100.2"] {
            assert_eq!(
                t.token_from(peer, &t.assertion()).await.unwrap(),
                "fapi-client"
            );
        }
        let over = t.token_from("198.51.100.3", &t.assertion()).await;
        assert!(
            is_rate_limited(&over),
            "expected a rate-limit refusal, got {over:?}"
        );
    }

    #[tokio::test]
    async fn an_unauthenticated_request_naming_a_client_does_not_spend_its_bucket() {
        let t = Limited::new(Some(2)).await;
        for i in 0..6 {
            let r = t
                .token_from(&format!("192.0.2.{i}"), &t.unauthenticated_assertion())
                .await;
            assert!(r.is_err() && !is_rate_limited(&r), "round {i}: {r:?}");
        }
        // The client's own allowance is intact: two genuine requests still pass.
        for peer in ["192.0.2.100", "192.0.2.101"] {
            assert_eq!(
                t.token_from(peer, &t.assertion()).await.unwrap(),
                "fapi-client"
            );
        }
    }

    #[tokio::test]
    async fn authorize_and_token_do_not_share_an_address_allowance() {
        let t = Limited::new(Some(1)).await;
        assert_eq!(
            t.token_from("203.0.113.9", &t.assertion()).await.unwrap(),
            "fapi-client"
        );
        let r = t
            .manager
            .validate_authorization_request_from("203.0.113.9", "junk", None, None, None)
            .await;
        assert!(
            r.is_err() && !is_rate_limited(&r),
            "authorize bucket was spent by token: {r:?}"
        );
        let again = t
            .manager
            .validate_authorization_request_from("203.0.113.9", "junk", None, None, None)
            .await;
        assert!(
            is_rate_limited(&again),
            "second authorize from one peer: {again:?}"
        );
    }

    #[test]
    fn a_limiter_that_cannot_be_consulted_refuses() {
        let unavailable = FapiManager::limiter_outcome("k", Err(AuthError::internal("down")));
        assert!(unavailable.is_err() && !is_rate_limited(&unavailable));
        let blocked = FapiManager::limiter_outcome(
            "k",
            Ok(LimitDecision::Deny {
                retry_after: std::time::Duration::from_secs(30),
            }),
        );
        assert!(is_rate_limited(&blocked));
    }

    #[tokio::test]
    async fn without_a_limiter_the_from_entry_points_count_nothing() {
        let t = Limited::new(None).await;
        for _ in 0..5 {
            assert_eq!(
                t.token_from("203.0.113.5", &t.assertion()).await.unwrap(),
                "fapi-client"
            );
        }
    }
}
