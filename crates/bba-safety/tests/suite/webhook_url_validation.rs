use bba_safety::{WebhookUrlValidationError, validate_wake_url, validate_webhook_url};

#[test]
fn accepts_valid_public_https_webhook_urls_and_normalizes_host_and_path() {
    let v1 = validate_webhook_url("https://Hooks.Example.COM/bba/inbox?token=abc")
        .expect("valid https webhook URL must pass");
    assert_eq!(v1.host, "hooks.example.com");
    assert_eq!(v1.path_and_query, "/bba/inbox?token=abc");
    assert_eq!(v1.url, "https://Hooks.Example.COM/bba/inbox?token=abc");

    let v2 = validate_webhook_url("https://hooks.example.com:443/cb")
        .expect("explicit :443 port must pass");
    assert_eq!(v2.host, "hooks.example.com");
    assert_eq!(v2.path_and_query, "/cb");

    let v3 = validate_webhook_url("https://hooks.example.com").expect("root path URL must pass");
    assert_eq!(v3.host, "hooks.example.com");
    assert_eq!(v3.path_and_query, "/");
}

#[test]
fn rejects_non_https_ports_literals_internal_hosts_and_url_tricks() {
    let rejected = [
        "",
        "http://hooks.example.com/cb",
        "ftp://hooks.example.com/cb",
        "javascript:alert(1)",
        "https:///hooks.example.com/cb",
        "https://hooks.example.com:8443/cb",
        "https://hooks.example.com:80/cb",
        "https://hooks.example.com:/cb",
        "https://hooks.example.com:0443/cb",
        "https://user:pass@hooks.example.com/cb",
        "https://@hooks.example.com/cb",
        "https://hooks.example.com\\@evil.com/cb",
        "https://hooks.example.com/cb#frag",
        "https://hooks.example.com/cb with space",
        "https://hooks.example.com/cb\n",
        "https://hooks.example.com/cb\u{200b}",
        "https://127.0.0.1/cb",
        "https://10.0.0.1/cb",
        "https://169.254.169.254/latest/meta-data",
        "https://192.168.1.1/cb",
        "https://2130706433/cb",
        "https://0177.0.0.1/cb",
        "https://0x7f000001/cb",
        "https://127.1/cb",
        "https://[::1]/cb",
        "https://[::ffff:127.0.0.1]/cb",
        "https://[fd00:ec2::254]/cb",
        "https://localhost/cb",
        "https://localhost./cb",
        "https://sub.localhost/cb",
        "https://printer.local/cb",
        "https://metadata.google.internal/cb",
        "https://api.localdomain/cb",
        "https://router.home.arpa/cb",
        "https://redis/cb",
        "https://example.com./cb",
        // Multi-byte UTF-8 straddling byte index 8 must return InvalidUrl (never panic on slice!).
        "aaaaaaaé/cb",
        "https:/é.example.com/cb",
        "🦀🦀🦀/cb",
        "https://.example.com/cb",
        "https://bad..example.com/cb",
        "https://-bad.example.com/cb",
        "https://bad-.example.com/cb",
        "https://foo.123/cb",
        "https://hooks.example.com/cb?bba_challenge=spoofed",
        "https://hooks.example.com/cb<script>",
        "https://hooks.example.com/cb>out",
        "https://hooks.example.com/cb\"quote",
        "https://hooks.example.com/cb{brace}",
        "https://hooks.example.com/cb|pipe",
        "https://hooks.example.com/cb^caret",
        "https://hooks.example.com/cb`tick",
        "https://hooks.example.com/cb?a={brace}&b=|pipe",
    ];
    for url in rejected {
        assert!(
            validate_webhook_url(url).is_err(),
            "expected webhook URL `{url}` to be rejected"
        );
    }
}

#[test]
fn enforces_raw_and_post_nfkc_webhook_url_length_caps() {
    let over_clean = format!("https://hooks.example.com/{}", "a".repeat(250));
    assert!(matches!(
        validate_webhook_url(&over_clean),
        Err(WebhookUrlValidationError::TooLong { .. })
    ));

    let over_raw = format!("https://hooks.example.com/{}", "a".repeat(1025));
    assert!(matches!(
        validate_webhook_url(&over_raw),
        Err(WebhookUrlValidationError::TooLongRaw { .. })
    ));

    // U+FDFA expands 18 bytes in UTF-8 under NFKC; 20 copies exceed 256 B post-NFKC while raw < 1024 B.
    let nfkc_bomb = format!("https://hooks.example.com/{}", "\u{FDFA}".repeat(20));
    assert!(nfkc_bomb.len() < 1024);
    assert!(validate_webhook_url(&nfkc_bomb).is_err());
}

#[test]
fn a_wake_address_may_be_longer_than_a_webhook_and_keeps_its_other_rules() {
    let of_length = |len: usize| {
        let start = "https://hooks.example.com/";
        format!("{start}{}", "a".repeat(len - start.len()))
    };
    let longest = of_length(512);
    let accepted = validate_wake_url(&longest).expect("512 bytes are allowed");
    assert_eq!(accepted.host, "hooks.example.com");
    assert!(matches!(
        validate_webhook_url(&longest),
        Err(WebhookUrlValidationError::TooLong { max: 256, .. })
    ));
    assert!(matches!(
        validate_wake_url(&of_length(513)),
        Err(WebhookUrlValidationError::TooLong { max: 512, .. })
    ));
    assert!(validate_wake_url("http://hooks.example.com/start").is_err());
    assert!(validate_wake_url("https://127.0.0.1/start").is_err());
}
