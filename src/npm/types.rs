use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// NPM certificate `expires_on` values are naive `"YYYY-MM-DD HH:MM:SS"` (UTC).
const NPM_TIMESTAMP: &str = "%Y-%m-%d %H:%M:%S";

#[derive(Deserialize, Debug, Clone, Copy)]
pub struct NpmVersion {
    pub major: u64,
    pub minor: u64,
    pub revision: u64,
}

impl NpmVersion {
    /// Certificate meta is `additionalProperties: false` since 2.13 and the
    /// Let's Encrypt account email comes from the API user.
    pub fn modern_certificate_meta(&self) -> bool {
        (self.major, self.minor) >= (2, 13)
    }
}

impl std::fmt::Display for NpmVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.revision)
    }
}

/// Which proxy manager answers on the configured url.
#[derive(Debug, Clone)]
pub enum Server {
    Npm(NpmVersion),
    /// NPMplus (github.com/ZoeyVid/NPMplus). Only builds up to mid 2026
    /// expose their version string without logging in.
    NpmPlus(Option<String>),
}

impl Server {
    /// Identifies the server from its unauthenticated `GET /api/` health
    /// response: NPM reports a `{major, minor, revision}` version, NPMplus a
    /// version string (older builds) and its login options.
    pub fn from_health(body: &serde_json::Value) -> Option<Self> {
        if body["version"].is_object() {
            return serde_json::from_value(body["version"].clone())
                .ok()
                .map(Self::Npm);
        }
        if body["version"].is_string() || body.get("oidc").is_some() {
            return Some(Self::NpmPlus(body["version"].as_str().map(str::to_string)));
        }
        None
    }

    pub fn is_npmplus(&self) -> bool {
        matches!(self, Self::NpmPlus(_))
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Npm(version) => write!(f, "Nginx Proxy Manager {version}"),
            Self::NpmPlus(Some(version)) => write!(f, "NPMplus {version}"),
            Self::NpmPlus(None) => f.write_str("NPMplus"),
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct NpmUser {
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct NpmProxyHost {
    pub id: i64,
    #[serde(default)]
    pub domain_names: Vec<String>,
    #[serde(default)]
    pub forward_scheme: String,
    #[serde(default)]
    pub forward_host: String,
    #[serde(default)]
    pub forward_port: i32,
    #[serde(default)]
    pub certificate_id: i64,
    #[serde(default)]
    pub ssl_forced: bool,
    #[serde(default)]
    pub caching_enabled: bool,
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default)]
    pub allow_websocket_upgrade: bool,
    #[serde(default)]
    pub http2_support: bool,
    #[serde(default)]
    pub hsts_enabled: bool,
    #[serde(default)]
    pub hsts_subdomains: bool,
    #[serde(default)]
    pub advanced_config: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub meta: serde_json::Value,
    /// NPMplus keeps the nginx status in top-level columns instead of `meta`.
    #[serde(default)]
    pub npmplus_nginx_online: Option<bool>,
    #[serde(default)]
    pub npmplus_nginx_err: Option<String>,
}

fn default_true() -> bool {
    true
}

impl NpmProxyHost {
    /// `Some(reason)` when NPM reports the generated nginx config as broken.
    pub fn nginx_error(&self) -> Option<String> {
        let online = self
            .npmplus_nginx_online
            .or_else(|| self.meta["nginx_online"].as_bool());
        if online != Some(false) {
            return None;
        }
        Some(
            self.npmplus_nginx_err
                .as_deref()
                .or_else(|| self.meta["nginx_err"].as_str())
                .filter(|err| !err.is_empty())
                .unwrap_or("nginx rejected the generated configuration")
                .to_string(),
        )
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct NpmCertificate {
    pub id: i64,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub nice_name: String,
    #[serde(default)]
    pub domain_names: Vec<String>,
    #[serde(default)]
    pub expires_on: Option<String>,
}

impl NpmCertificate {
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        let raw = self.expires_on.as_deref()?.trim();
        if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
            return Some(dt.with_timezone(&Utc));
        }
        for format in ["%Y-%m-%d %H:%M:%S%.f", NPM_TIMESTAMP] {
            if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(raw, format) {
                return Some(dt.and_utc());
            }
        }
        None
    }

    pub fn is_letsencrypt(&self) -> bool {
        self.provider == "letsencrypt"
    }
}

/// Host fields NPMplus does not accept (newer builds) or ignores (older
/// builds): websockets and HTTP/2 are always on, the rest is gone.
const NPMPLUS_UNSUPPORTED: &[&str] = &[
    "caching_enabled",
    "block_exploits",
    "allow_websocket_upgrade",
    "http2_support",
    "access_list_id",
];

/// The complete desired state of an NPM proxy host. Used both as the
/// create/update payload and as the reference for drift detection.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct HostPayload {
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: i32,
    pub certificate_id: i64,
    pub ssl_forced: bool,
    pub caching_enabled: bool,
    pub block_exploits: bool,
    pub allow_websocket_upgrade: bool,
    pub http2_support: bool,
    pub hsts_enabled: bool,
    pub hsts_subdomains: bool,
    pub access_list_id: i64,
    pub advanced_config: String,
    /// Desired enable state, toggled via NPM's dedicated `/enable` and
    /// `/disable` endpoints rather than the create/update JSON body.
    #[serde(skip_serializing)]
    pub enabled: bool,
}

impl HostPayload {
    /// The create/update request body for `server`.
    pub fn body(&self, server: &Server) -> Result<serde_json::Value, serde_json::Error> {
        let mut body = serde_json::to_value(self)?;
        if server.is_npmplus()
            && let Some(fields) = body.as_object_mut()
        {
            fields.retain(|name, _| !NPMPLUS_UNSUPPORTED.contains(&name.as_str()));
        }
        Ok(body)
    }

    /// Names of the fields where `host` differs from this desired state.
    pub fn drift(&self, host: &NpmProxyHost, server: &Server) -> Vec<&'static str> {
        let mut fields = Vec::new();
        let mut check = |name: &'static str, differs: bool| {
            if differs {
                fields.push(name);
            }
        };

        check("domain_names", host.domain_names != self.domain_names);
        check("forward_scheme", host.forward_scheme != self.forward_scheme);
        check("forward_host", host.forward_host != self.forward_host);
        check("forward_port", host.forward_port != self.forward_port);
        check("certificate_id", host.certificate_id != self.certificate_id);
        check("ssl_forced", host.ssl_forced != self.ssl_forced);
        check("caching_enabled", host.caching_enabled != self.caching_enabled);
        check("block_exploits", host.block_exploits != self.block_exploits);
        check(
            "allow_websocket_upgrade",
            host.allow_websocket_upgrade != self.allow_websocket_upgrade,
        );
        check("http2_support", host.http2_support != self.http2_support);
        check("hsts_enabled", host.hsts_enabled != self.hsts_enabled);
        check("hsts_subdomains", host.hsts_subdomains != self.hsts_subdomains);
        check(
            "advanced_config",
            host.advanced_config.trim() != self.advanced_config.trim(),
        );
        check("enabled", host.enabled != self.enabled);

        if server.is_npmplus() {
            fields.retain(|name| !NPMPLUS_UNSUPPORTED.contains(name));
        }
        fields
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> HostPayload {
        HostPayload {
            domain_names: vec!["a.example.com".into()],
            forward_scheme: "http".into(),
            forward_host: "10.0.0.1".into(),
            forward_port: 8080,
            certificate_id: 3,
            ssl_forced: true,
            caching_enabled: false,
            block_exploits: true,
            allow_websocket_upgrade: true,
            http2_support: true,
            hsts_enabled: false,
            hsts_subdomains: false,
            access_list_id: 0,
            advanced_config: "# marker".into(),
            enabled: true,
        }
    }

    fn host_from(payload: &HostPayload) -> NpmProxyHost {
        serde_json::from_value(serde_json::json!({
            "id": 1,
            "domain_names": payload.domain_names,
            "forward_scheme": payload.forward_scheme,
            "forward_host": payload.forward_host,
            "forward_port": payload.forward_port,
            "certificate_id": payload.certificate_id,
            "ssl_forced": payload.ssl_forced,
            "caching_enabled": payload.caching_enabled,
            "block_exploits": payload.block_exploits,
            "allow_websocket_upgrade": payload.allow_websocket_upgrade,
            "http2_support": payload.http2_support,
            "hsts_enabled": payload.hsts_enabled,
            "hsts_subdomains": payload.hsts_subdomains,
            "advanced_config": format!("{}\n", payload.advanced_config),
            "enabled": payload.enabled,
            "meta": {"nginx_online": true, "nginx_err": null},
        }))
        .unwrap()
    }

    fn npm() -> Server {
        Server::Npm(NpmVersion {
            major: 2,
            minor: 15,
            revision: 1,
        })
    }

    #[test]
    fn identical_host_has_no_drift() {
        let payload = payload();
        assert!(payload.drift(&host_from(&payload), &npm()).is_empty());
    }

    #[test]
    fn disabled_host_matches_disabled_desired_and_detects_mismatch() {
        let mut desired = payload();
        desired.enabled = false;

        // `enabled` is toggled via `/enable` & `/disable` endpoints, never serialized in body.
        assert!(desired.body(&npm()).unwrap().get("enabled").is_none());
        assert!(desired.body(&Server::NpmPlus(None)).unwrap().get("enabled").is_none());

        let disabled_host = host_from(&desired);
        assert!(!disabled_host.enabled);
        assert!(desired.drift(&disabled_host, &npm()).is_empty());
        assert!(desired.drift(&disabled_host, &Server::NpmPlus(None)).is_empty());

        // If NPM host was manually re-enabled, drift catches it so sync/reconcile disables it.
        let mut manually_enabled = disabled_host;
        manually_enabled.enabled = true;
        assert_eq!(desired.drift(&manually_enabled, &npm()), vec!["enabled"]);
        assert_eq!(
            desired.drift(&manually_enabled, &Server::NpmPlus(None)),
            vec!["enabled"]
        );
    }

    #[test]
    fn drift_lists_changed_fields() {
        let payload = payload();
        let mut host = host_from(&payload);
        host.forward_port = 9000;
        host.hsts_enabled = true;
        host.enabled = false;
        assert_eq!(
            payload.drift(&host, &npm()),
            vec!["forward_port", "hsts_enabled", "enabled"]
        );
    }

    #[test]
    fn npmplus_ignores_fields_it_does_not_manage() {
        let payload = payload();
        // newer NPMplus omits the fields, older builds force their own values
        let mut host: NpmProxyHost = serde_json::from_value(serde_json::json!({
            "id": 1,
            "domain_names": payload.domain_names,
            "forward_scheme": payload.forward_scheme,
            "forward_host": payload.forward_host,
            "forward_port": payload.forward_port,
            "certificate_id": payload.certificate_id,
            "ssl_forced": payload.ssl_forced,
            "hsts_enabled": payload.hsts_enabled,
            "hsts_subdomains": payload.hsts_subdomains,
            "advanced_config": payload.advanced_config,
            "enabled": true,
        }))
        .unwrap();
        let plus = Server::NpmPlus(None);
        assert!(payload.drift(&host, &plus).is_empty());
        assert!(!payload.drift(&host, &npm()).is_empty());

        host.ssl_forced = false;
        assert_eq!(payload.drift(&host, &plus), vec!["ssl_forced"]);

        let body = payload.body(&plus).unwrap();
        for field in NPMPLUS_UNSUPPORTED {
            assert!(body.get(*field).is_none(), "{field} sent to npmplus");
        }
        assert_eq!(body["certificate_id"], 3);
        assert_eq!(payload.body(&npm()).unwrap()["access_list_id"], 0);
    }

    #[test]
    fn server_from_health() {
        let npm = Server::from_health(&serde_json::json!({
            "status": "OK", "setup": true, "version": {"major": 2, "minor": 15, "revision": 1}
        }));
        assert_eq!(npm.unwrap().to_string(), "Nginx Proxy Manager 2.15.1");

        let older_plus = Server::from_health(&serde_json::json!({
            "status": "OK", "setup": true, "version": "2026-07-24-r1", "password": true, "oidc": false
        }));
        assert_eq!(older_plus.unwrap().to_string(), "NPMplus 2026-07-24-r1");

        let plus = Server::from_health(&serde_json::json!({
            "status": "OK", "setup": true, "password": true, "oidc": false
        }));
        assert!(plus.unwrap().is_npmplus());

        assert!(Server::from_health(&serde_json::json!({"status": "OK"})).is_none());
    }

    #[test]
    fn nginx_error_reads_meta() {
        let mut host = host_from(&payload());
        assert!(host.nginx_error().is_none());
        host.meta = serde_json::json!({"nginx_online": false, "nginx_err": "bad directive"});
        assert_eq!(host.nginx_error().as_deref(), Some("bad directive"));
    }

    #[test]
    fn nginx_error_reads_npmplus_columns() {
        let mut host = host_from(&payload());
        host.meta = serde_json::Value::Null;
        host.npmplus_nginx_online = Some(true);
        assert!(host.nginx_error().is_none());
        host.npmplus_nginx_online = Some(false);
        host.npmplus_nginx_err = Some("unknown directive".into());
        assert_eq!(host.nginx_error().as_deref(), Some("unknown directive"));
    }

    #[test]
    fn expires_at_parses_sqlite_and_iso8601_formats() {
        let cert: NpmCertificate = serde_json::from_value(serde_json::json!({
            "id": 1, "provider": "letsencrypt", "expires_on": "2026-12-21 18:54:09"
        }))
        .unwrap();
        assert_eq!(
            cert.expires_at().unwrap().to_rfc3339(),
            "2026-12-21T18:54:09+00:00"
        );

        let iso = NpmCertificate {
            expires_on: Some("2026-12-21T18:54:09.000Z".into()),
            ..cert.clone()
        };
        assert_eq!(
            iso.expires_at().unwrap().to_rfc3339(),
            "2026-12-21T18:54:09+00:00"
        );

        let iso_offset = NpmCertificate {
            expires_on: Some("2026-12-21T20:54:09+02:00".into()),
            ..cert.clone()
        };
        assert_eq!(
            iso_offset.expires_at().unwrap().to_rfc3339(),
            "2026-12-21T18:54:09+00:00"
        );

        let fractional = NpmCertificate {
            expires_on: Some("2026-12-21 18:54:09.123".into()),
            ..cert.clone()
        };
        assert_eq!(
            fractional.expires_at().unwrap().format("%Y-%m-%d %H:%M:%S").to_string(),
            "2026-12-21 18:54:09"
        );

        let bad = NpmCertificate {
            expires_on: Some("nonsense".into()),
            ..cert
        };
        assert!(bad.expires_at().is_none());
    }
}
