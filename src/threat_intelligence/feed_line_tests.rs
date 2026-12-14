// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FeedConfig, FeedFormat, FeedType, ThreatFeedManager, ThreatIntelConfig};
use std::net::IpAddr;

/// A manager with one enabled `MaliciousIPs` feed whose downloaded file is `contents`.
fn manager(dir: &std::path::Path, contents: &str) -> ThreatFeedManager {
    std::fs::write(dir.join("feed.txt"), contents).unwrap();
    let mut config = ThreatIntelConfig::disabled();
    config.feeds_directory = dir.to_path_buf();
    config.feeds.insert(
        "feed".to_string(),
        FeedConfig {
            enabled: true,
            feed_type: FeedType::MaliciousIPs,
            url: String::new(),
            api_key: None,
            headers: Default::default(),
            filename: "feed.txt".to_string(),
            format: FeedFormat::PlainText,
            custom_interval_seconds: None,
        },
    );
    ThreatFeedManager::new(config).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn entries_with_trailing_comments_match() {
    let dir = tempfile::tempdir().unwrap();
    let m = manager(
        dir.path(),
        "; Spamhaus DROP List\r\n\
         1.10.16.0/20 ; SBL256894\r\n\
         192.0.2.7 # single address\r\n\
         2001:db8::/32 ; SBL000001\r\n\
         198.51.100.9;no space\r\n",
    );
    for listed in ["1.10.16.5", "192.0.2.7", "2001:db8::1", "198.51.100.9"] {
        assert!(m.is_malicious_ip(&ip(listed)), "{listed}");
    }
    for unlisted in ["1.10.32.1", "192.0.2.8", "2001:db9::1"] {
        assert!(!m.is_malicious_ip(&ip(unlisted)), "{unlisted}");
    }
}

#[test]
fn commented_out_entries_do_not_match() {
    let dir = tempfile::tempdir().unwrap();
    let m = manager(dir.path(), "; 192.0.2.7\n  # 192.0.2.8\n\n");
    assert!(!m.is_malicious_ip(&ip("192.0.2.7")));
    assert!(!m.is_malicious_ip(&ip("192.0.2.8")));
}

#[test]
fn aggressive_leaves_the_opt_in_feed_off() {
    let config = ThreatIntelConfig::aggressive();
    assert!(!config.feeds["netapi_attackers"].enabled);
    assert!(config.feeds.iter().any(|(_, f)| f.enabled));
}
