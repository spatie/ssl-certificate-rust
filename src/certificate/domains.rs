use std::net::IpAddr;

use crate::Url;

use super::SslCertificate;

impl SslCertificate {
    /// Returns unique alternative names followed by the subject common name.
    #[must_use]
    pub fn domains(&self) -> Vec<String> {
        let mut domains = Vec::new();
        for domain in self.domain_names() {
            if !domains.iter().any(|entry| entry == domain) {
                domains.push(domain.to_owned());
            }
        }
        domains
    }

    fn domain_names(&self) -> impl Iterator<Item = &str> {
        self.additional_domains
            .iter()
            .map(String::as_str)
            .chain([self.domain()])
            .filter(|domain| !domain.is_empty())
    }

    /// Checks URL or IP coverage, including single-label wildcard domains.
    ///
    /// This is a metadata query, not TLS name verification. It includes the
    /// common name even when SANs exist; the TLS downloader follows WebPKI rules.
    /// IP addresses require a literal address match, never a DNS wildcard.
    /// Malformed URLs return false.
    #[must_use]
    pub fn applies_to_url(&self, input: &str) -> bool {
        let host = match input.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => match Url::new(input) {
                Ok(url) => url.host_name().to_owned(),
                Err(_) => return false,
            },
        };
        let host_ip = host.parse::<IpAddr>().ok();
        self.domain_names().any(|domain| {
            let domain = domain.to_ascii_lowercase();
            let domain = domain.strip_prefix("ip address:").unwrap_or(&domain);
            if let Ok(ip) = domain.parse::<IpAddr>() {
                return host_ip == Some(ip);
            }
            if host_ip.is_some() || domain.contains(':') || domain.contains('@') {
                return false;
            }
            if host == domain {
                return true;
            }
            domain.strip_prefix("*.").is_some_and(|suffix| {
                host.strip_suffix(suffix).is_some_and(|prefix| {
                    prefix.ends_with('.')
                        && prefix.len() > 1
                        && !prefix[..prefix.len() - 1].contains('.')
                })
            })
        })
    }

    /// Checks literal domain membership, also accepting subdomains of an entry.
    ///
    /// Unlike [`Self::applies_to_url`], this preserves case and treats `*` literally.
    #[must_use]
    pub fn contains_domain(&self, domain: &str) -> bool {
        self.domain_names().any(|entry| {
            domain == entry
                || domain
                    .strip_suffix(entry)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }
}
