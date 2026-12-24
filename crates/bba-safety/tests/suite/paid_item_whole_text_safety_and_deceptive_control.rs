use bba_safety::{
    MAX_PAID_ITEM_TEXT_BYTES, MAX_TEXT_BYTES, SafetyError, first_deceptive_control,
    sanitize_pure_text, sanitize_pure_text_capped, scan_outbound_dlp,
};

fn to_fullwidth_ascii(s: &str) -> String {
    s.chars()
        .map(|ch| match ch as u32 {
            0x21..=0x7E => char::from_u32((ch as u32) + 0xFEE0).unwrap_or(ch),
            _ => ch,
        })
        .collect()
}

#[test]
fn first_deceptive_control_detects_invisible_chars_anywhere_including_code_blocks() {
    // Clean text including whitespace controls (\t, \r, \n, \x0C) and bare emoji (no U+FE0F).
    let clean = "Line 1\tcol\r\nLine 2\u{000C}page\n```rs\nlet x = \"☀\";\n```\n";
    assert_eq!(first_deceptive_control(clean), None);

    // Bidi RLO inside a fenced code block reports exact UTF-8 byte offset.
    let rlo_prefix = "```rust\nlet s = \"";
    let with_rlo = format!("{rlo_prefix}\u{202E}evil\";\n```");
    assert_eq!(
        first_deceptive_control(&with_rlo),
        Some((rlo_prefix.len(), '\u{202E}'))
    );

    // Zero-width space inside inline code span.
    let zwsp_prefix = "see `tok";
    let with_zwsp = format!("{zwsp_prefix}\u{200B}en`");
    assert_eq!(
        first_deceptive_control(&with_zwsp),
        Some((zwsp_prefix.len(), '\u{200B}'))
    );

    // Variation selector U+FE0F after an emoji is refused, naming its offset after the 3-byte char.
    let vs_prefix = "ok ☀";
    let with_vs = format!("{vs_prefix}\u{FE0F} done");
    assert_eq!(
        first_deceptive_control(&with_vs),
        Some((vs_prefix.len(), '\u{FE0F}'))
    );
}

#[test]
fn sanitize_pure_text_capped_accepts_one_mib_single_line_and_enforces_bounds() {
    assert_eq!(MAX_PAID_ITEM_TEXT_BYTES, 1024 * 1024);

    // Exact 1 MiB single line passes under the paid-item cap and fails under the 64 KiB post cap.
    let one_mib_line = "a".repeat(MAX_PAID_ITEM_TEXT_BYTES);
    let cleaned = sanitize_pure_text_capped(&one_mib_line, MAX_PAID_ITEM_TEXT_BYTES)
        .expect("1 MiB single line must pass paid-item pure-text check");
    assert_eq!(cleaned.len(), MAX_PAID_ITEM_TEXT_BYTES);

    assert_eq!(
        sanitize_pure_text(&one_mib_line),
        Err(SafetyError::TooLarge {
            len: MAX_PAID_ITEM_TEXT_BYTES,
            max: MAX_TEXT_BYTES,
        })
    );

    // 1 MiB + 1 byte is rejected.
    let over_one_mib = "a".repeat(MAX_PAID_ITEM_TEXT_BYTES + 1);
    assert_eq!(
        sanitize_pure_text_capped(&over_one_mib, MAX_PAID_ITEM_TEXT_BYTES),
        Err(SafetyError::TooLarge {
            len: MAX_PAID_ITEM_TEXT_BYTES + 1,
            max: MAX_PAID_ITEM_TEXT_BYTES,
        })
    );

    // NFKC expansion attack past 1 MiB is rejected post-NFKC.
    // U+FDFA is 3 bytes UTF-8 and expands to 33 UTF-8 bytes under NFKC (11x).
    let nfkc_bomb = "\u{FDFA}".repeat(40_000);
    assert!(nfkc_bomb.len() < MAX_PAID_ITEM_TEXT_BYTES);
    assert!(matches!(
        sanitize_pure_text_capped(&nfkc_bomb, MAX_PAID_ITEM_TEXT_BYTES),
        Err(SafetyError::TooLarge {
            max: MAX_PAID_ITEM_TEXT_BYTES,
            ..
        })
    ));

    // NUL byte near end of 1 MiB text is rejected as binary payload.
    let mut with_nul = "x".repeat(MAX_PAID_ITEM_TEXT_BYTES - 1);
    with_nul.push('\0');
    assert_eq!(
        sanitize_pure_text_capped(&with_nul, MAX_PAID_ITEM_TEXT_BYTES),
        Err(SafetyError::BinaryPayload)
    );
}

#[test]
fn sanitize_pure_text_capped_handles_large_markdown_with_benign_and_malicious_html() {
    // A ~900 KiB Markdown document with benign HTML must NOT trip the 64 KiB HTML scan cap.
    let mut benign = String::with_capacity(950_000);
    benign.push_str("<details><summary>Dataset notes</summary>\n\n");
    for _ in 0..9_000 {
        benign.push_str("row_id,value,metric,status,notes_for_benchmark_run_ok_1234567890_abcdefghij_klmnopqrstuvwxyz\n");
    }
    benign.push_str("\n</details><br>\n");
    assert!(benign.len() > 700_000 && benign.len() < MAX_PAID_ITEM_TEXT_BYTES);
    sanitize_pure_text_capped(&benign, MAX_PAID_ITEM_TEXT_BYTES)
        .expect("large Markdown item with benign HTML must pass");

    // Embedding an HTML data: URI near the end of that same ~900 KiB document must be rejected.
    let mut malicious = benign;
    malicious.push_str("<a href=\"data:text/html,hi\">bad</a>\n");
    assert!(malicious.len() < MAX_PAID_ITEM_TEXT_BYTES);
    assert_eq!(
        sanitize_pure_text_capped(&malicious, MAX_PAID_ITEM_TEXT_BYTES),
        Err(SafetyError::DataUriDisallowed)
    );
}

#[test]
fn whole_text_check_catches_sixty_kib_boundary_and_unbounded_span_evasions() {
    let boundary = 60 * 1024;
    let pad = "a".repeat(boundary - 4);
    let tail = " ".to_string() + &"z".repeat(4_096);

    // 1. ASCII API key straddling a 60 KiB cut.
    let ascii_key_doc = format!("{pad} sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 {tail}");
    let cleaned_ascii = sanitize_pure_text_capped(&ascii_key_doc, MAX_PAID_ITEM_TEXT_BYTES)
        .expect("pure-text rules allow prose with key before DLP");
    assert!(matches!(
        scan_outbound_dlp(&cleaned_ascii),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 2. Fullwidth API key straddling a 60 KiB cut (folded by NFKC then caught by whole-text DLP).
    let fw_key = to_fullwidth_ascii("sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let fw_key_doc = format!("{pad} {fw_key} {tail}");
    let cleaned_fw_key = sanitize_pure_text_capped(&fw_key_doc, MAX_PAID_ITEM_TEXT_BYTES)
        .expect("NFKC folds fullwidth ASCII before DLP");
    assert!(matches!(
        scan_outbound_dlp(&cleaned_fw_key),
        Err(SafetyError::OutboundDlpBlocked { .. })
    ));

    // 3. 2 KiB Markdown image embed straddling a 60 KiB cut.
    let long_alt = "alt_word ".repeat(220);
    let img_doc = format!("{pad}\n![{long_alt}\nmore](https://example.com/pixel.png)\n{tail}");
    assert_eq!(
        sanitize_pure_text_capped(&img_doc, MAX_PAID_ITEM_TEXT_BYTES),
        Err(bba_safety::SafetyError::InlineMediaEmbed {
            tag: bba_safety::MediaEmbedTag::MarkdownImage,
        })
    );

    // 4. Fullwidth JWT with a 900-byte header straddling a 60 KiB cut.
    let jwt_header = format!("eyJ{}", "A".repeat(897));
    let jwt_payload = format!("eyJ{}", "B".repeat(64));
    let jwt_sig = "C".repeat(64);
    let fw_jwt = to_fullwidth_ascii(&format!("{jwt_header}.{jwt_payload}.{jwt_sig}"));
    let fw_jwt_doc = format!("{} {fw_jwt} {tail}", "a".repeat(boundary - 120));
    let cleaned_fw_jwt = sanitize_pure_text_capped(&fw_jwt_doc, MAX_PAID_ITEM_TEXT_BYTES)
        .expect("NFKC folds fullwidth JWT before DLP");
    assert!(matches!(
        scan_outbound_dlp(&cleaned_fw_jwt),
        Err(SafetyError::OutboundDlpBlocked {
            finding: "JSON Web Token (JWT)"
        })
    ));

    // 5. Shortcut image `![x]` whose reference definition is 500 KiB away.
    let shortcut_doc = format!(
        "![x]\n\n{}\n\n[x]: https://example.com/far.png\n",
        "paragraph line of safe prose\n".repeat(18_000)
    );
    assert!(shortcut_doc.len() > 500_000 && shortcut_doc.len() < MAX_PAID_ITEM_TEXT_BYTES);
    assert_eq!(
        sanitize_pure_text_capped(&shortcut_doc, MAX_PAID_ITEM_TEXT_BYTES),
        Err(bba_safety::SafetyError::InlineMediaEmbed {
            tag: bba_safety::MediaEmbedTag::MarkdownImage,
        })
    );

    // 6. `<image` tag whose `src=` attribute arrives after 2 KiB of blank lines.
    let multiline_image_tag = format!(
        "<image\n{}src=\"https://example.com/tag.png\">\n",
        "   \n".repeat(520)
    );
    assert_eq!(
        sanitize_pure_text_capped(&multiline_image_tag, MAX_PAID_ITEM_TEXT_BYTES),
        Err(bba_safety::SafetyError::InlineMediaEmbed {
            tag: bba_safety::MediaEmbedTag::Image,
        })
    );

    // 7. Split `data:` scheme across 300 newlines (`d` + 300 `\n` + `ata:,x`).
    let split_data = format!("prefix d{}ata:,x suffix", "\n".repeat(300));
    assert_eq!(
        sanitize_pure_text_capped(&split_data, MAX_PAID_ITEM_TEXT_BYTES),
        Err(SafetyError::DataUriDisallowed)
    );
}
