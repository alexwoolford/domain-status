//! DNS resolver initialization.
//!
//! This module provides functions to initialize the DNS resolver with proper
//! timeout configuration.

use std::sync::Arc;
use std::time::Duration;

use crate::error_handling::InitializationError;
use hickory_resolver::TokioResolver;

/// Initializes the DNS resolver for hostname lookups.
///
/// Creates a DNS resolver using the local system resolver configuration with
/// domain-status-specific timeout settings layered on top.
///
/// The resolver supports both forward lookups (hostname → IP) and reverse lookups
/// (IP → hostname) using PTR records.
///
/// Timeouts are configured to prevent hanging on slow or unresponsive DNS servers.
/// The system search list and domain suffix are cleared, so a lookup uses the
/// name as written on every OS.
///
/// # Returns
///
/// A configured `TokioResolver` wrapped in `Arc` for sharing across tasks,
/// or an error if initialization fails.
///
/// # Errors
///
/// Returns `InitializationError::DnsResolverError` if both system and fallback
/// configurations fail (though fallback should rarely fail).
///
/// # Examples
///
/// ```ignore
/// // crate-private; example kept for maintainers
/// use domain_status::initialization::init_resolver;
///
/// let resolver = init_resolver().expect("resolver should initialize");
/// let _shared = resolver.clone();
/// ```
pub fn init_resolver() -> Result<Arc<TokioResolver>, InitializationError> {
    use hickory_resolver::net::runtime::TokioRuntimeProvider;

    let (config, _) = hickory_resolver::system_conf::read_system_conf().map_err(|e| {
        InitializationError::DnsResolverError(format!("Failed to read system DNS config: {e}"))
    })?;
    let config = exact_name_resolver_config(config);
    let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(scan_resolver_opts())
        .build()
        .map_err(|e| {
            InitializationError::DnsResolverError(format!("Failed to build resolver: {e}"))
        })?;

    Ok(Arc::new(resolver))
}

/// Drop the system search list and domain suffix. Name servers stay as configured.
///
/// Hickory appends both `search` and `domain` to a name that is not already
/// fully qualified. `ndots` only chooses which of those names is tried first.
fn exact_name_resolver_config(
    mut config: hickory_resolver::config::ResolverConfig,
) -> hickory_resolver::config::ResolverConfig {
    config.domain = None;
    config.search.clear();
    config
}

fn scan_resolver_opts() -> hickory_resolver::config::ResolverOpts {
    let mut opts = hickory_resolver::config::ResolverOpts::default();
    opts.timeout = Duration::from_secs(crate::config::DNS_TIMEOUT_SECS);
    opts.attempts = 1;
    opts.ndots = 0;
    opts
}

/// Shared DNS resolver for unit tests (same options as [`init_resolver`]).
///
/// Prefer this over locally constructed `TokioResolver` builders so timeout,
/// attempts, and the cleared search list stay consistent with production init.
#[cfg(test)]
pub(crate) fn test_resolver() -> Arc<TokioResolver> {
    init_resolver().expect("test resolver")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init_resolver_success() {
        let result = init_resolver();
        assert!(result.is_ok());
        let resolver = result.unwrap();
        assert_eq!(Arc::strong_count(&resolver), 1);
    }

    #[test]
    fn test_init_resolver_returns_arc() {
        let resolver1 = init_resolver().unwrap();
        let resolver2 = Arc::clone(&resolver1);
        assert_eq!(Arc::strong_count(&resolver1), 2);
        assert!(Arc::ptr_eq(&resolver1, &resolver2));
    }

    #[test]
    fn test_init_resolver_multiple_calls() {
        let resolver1 = init_resolver().unwrap();
        let resolver2 = init_resolver().unwrap();
        // Different instances should be created
        assert!(!Arc::ptr_eq(&resolver1, &resolver2));
    }

    #[test]
    fn test_resolver_helper_matches_init() {
        let resolver = test_resolver();
        assert_eq!(Arc::strong_count(&resolver), 1);
    }

    #[test]
    fn exact_name_config_clears_search_and_keeps_name_servers() {
        use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
        use hickory_resolver::proto::rr::Name;

        let name_server = NameServerConfig::new(
            "8.8.8.8".parse().expect("address"),
            true,
            vec![ConnectionConfig::udp()],
        );
        let config = ResolverConfig::from_parts(
            Some(Name::from_ascii("office.example.").expect("domain")),
            vec![Name::from_ascii("office.example.").expect("search")],
            vec![name_server.clone()],
        );
        let server_count = config.name_servers.len();
        let config = exact_name_resolver_config(config);

        assert!(config.domain.is_none());
        assert!(config.search.is_empty());
        assert_eq!(config.name_servers.len(), server_count);
        assert_eq!(config.name_servers[0].ip, name_server.ip);
    }

    #[test]
    fn scan_resolver_opts_fail_fast_on_the_written_name() {
        let opts = scan_resolver_opts();
        assert_eq!(opts.attempts, 1);
        assert_eq!(opts.ndots, 0);
        assert_eq!(
            opts.timeout,
            Duration::from_secs(crate::config::DNS_TIMEOUT_SECS)
        );
    }
}
