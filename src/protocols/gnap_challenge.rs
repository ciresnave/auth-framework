// SPDX-License-Identifier: MIT OR Apache-2.0
//! RS-first discovery of the authorization server (RFC 9635 section 9.1).
//!
//! A resource server answers a call that has no usable access token with
//! [`GnapChallenge::response`]; a client instance reads the header with [`GnapChallenge::parse`] and
//! MUST call [`GnapChallenge::check_referrer`] before using it. A compromised RS can point a client
//! at another AS (section 11.37), so a client that can be told its AS in advance should prefer that.
//!
//! The `access` reference is carried as an opaque string. The authorization server accepts a string
//! access reference in a grant request and returns it unchanged (section 8.1).

use crate::errors::{AuthError, Result};
use crate::protocols::gnap_http::GnapHttpResponse;

/// A `WWW-Authenticate: GNAP` challenge. Every parameter is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GnapChallenge {
    as_uri: Option<String>,
    access: Option<String>,
    referrer: Option<String>,
}

/// One value, written unquoted: visible ASCII without the characters that delimit a challenge.
fn token(name: &str, value: &str) -> Result<String> {
    let delimits = |c: char| matches!(c, ';' | ',' | '"' | '\\');
    if value.is_empty() || !value.chars().all(|c| c.is_ascii_graphic() && !delimits(c)) {
        return Err(AuthError::validation(format!(
            "GNAP challenge {name} is empty or holds a character that cannot be sent in it"
        )));
    }
    Ok(value.to_string())
}

fn https_uri(name: &str, value: &str) -> Result<String> {
    let value = token(name, value)?;
    match url::Url::parse(&value) {
        Ok(u) if u.scheme() == "https" && u.fragment().is_none() => Ok(value),
        _ => Err(AuthError::validation(format!(
            "GNAP challenge {name} must be an https URI without a fragment"
        ))),
    }
}

impl GnapChallenge {
    /// A bare `GNAP` challenge: it says only that GNAP is needed.
    pub fn new() -> Self {
        Self::default()
    }

    /// The grant endpoint of the AS to ask.
    pub fn with_as_uri(mut self, uri: &str) -> Result<Self> {
        self.as_uri = Some(https_uri("as_uri", uri)?);
        Ok(self)
    }

    /// An access reference the client passes unchanged in its grant request.
    pub fn with_access(mut self, reference: &str) -> Result<Self> {
        self.access = Some(token("access", reference)?);
        Ok(self)
    }

    /// The URI of this resource server, which the client sends as `Referer`.
    pub fn with_referrer(mut self, uri: &str) -> Result<Self> {
        self.referrer = Some(https_uri("referrer", uri)?);
        Ok(self)
    }

    /// The `as_uri` parameter.
    pub fn as_uri(&self) -> Option<&str> {
        self.as_uri.as_deref()
    }

    /// The `access` parameter.
    pub fn access(&self) -> Option<&str> {
        self.access.as_deref()
    }

    /// The `referrer` parameter.
    pub fn referrer(&self) -> Option<&str> {
        self.referrer.as_deref()
    }

    /// The `WWW-Authenticate` header value.
    pub fn header_value(&self) -> String {
        let params: Vec<String> = [
            ("as_uri", &self.as_uri),
            ("access", &self.access),
            ("referrer", &self.referrer),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.as_ref().map(|v| format!("{name}={v}")))
        .collect();
        if params.is_empty() {
            "GNAP".to_string()
        } else {
            format!("GNAP {}", params.join(";"))
        }
    }

    /// The `401` a resource server sends.
    pub fn response(&self) -> GnapHttpResponse {
        GnapHttpResponse::empty(
            401,
            vec![("WWW-Authenticate".to_string(), self.header_value())],
        )
    }

    /// Read one `WWW-Authenticate` header value. Unknown parameters are ignored; another scheme, a
    /// repeated or valueless parameter, or a value the builders refuse is an error.
    pub fn parse(header_value: &str) -> Result<Self> {
        let value = header_value.trim();
        let (scheme, params) = value.split_once(' ').unwrap_or((value, ""));
        if !scheme.eq_ignore_ascii_case("GNAP") {
            return Err(AuthError::validation("not a GNAP challenge"));
        }
        let mut challenge = Self::new();
        for param in params.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, v) = param
                .split_once('=')
                .ok_or_else(|| AuthError::validation("GNAP challenge parameter without a value"))?;
            let repeated = match name {
                "as_uri" => challenge.as_uri.is_some(),
                "access" => challenge.access.is_some(),
                "referrer" => challenge.referrer.is_some(),
                _ => continue,
            };
            if repeated {
                return Err(AuthError::validation("GNAP challenge parameter repeated"));
            }
            challenge = match name {
                "as_uri" => challenge.with_as_uri(v)?,
                "access" => challenge.with_access(v)?,
                _ => challenge.with_referrer(v)?,
            };
        }
        Ok(challenge)
    }

    /// The client instance's check: a `referrer`, when sent, must equal the URI of the resource
    /// server it called, by simple string comparison (RFC 3986 section 6.2.1).
    pub fn check_referrer(&self, rs_uri: &str) -> Result<()> {
        match &self.referrer {
            Some(referrer) if referrer != rs_uri => Err(AuthError::validation(
                "GNAP challenge referrer is not the resource server that was called",
            )),
            _ => Ok(()),
        }
    }
}
