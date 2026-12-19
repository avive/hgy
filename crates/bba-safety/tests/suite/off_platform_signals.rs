//! Row 28's off-platform scan (`bba_safety::scan_off_platform`): every corpus row of the design's
//! Appendix A returns exactly its listed signals, plus one boundary case per rule.
//!
//! Sets: DEV (main's probe corpus, the rules were fitted to it), HELD_OUT (written before the rules
//! ran on it), STRESS (hashes and IDs beside wallet cue words), REVIEW (main's variants from its
//! reviews of revisions 2 and 3) and NEGATION (negations, reassurances and near-labels that must
//! stay silent). Strings use Rust escapes, so homoglyphs, fullwidth letters and zero-width
//! characters are visible.

use bba_safety::{OffPlatformSignal, scan_off_platform};
use std::time::{Duration, Instant};

type Row = (&'static str, &'static [&'static str]);

fn names(body: &str) -> Vec<&'static str> {
    scan_off_platform(body)
        .into_iter()
        .map(OffPlatformSignal::wire_name)
        .collect()
}

fn check(set: &str, rows: &[Row]) {
    let mut failures = Vec::new();
    for (i, (body, want)) in rows.iter().enumerate() {
        let got = names(body);
        if got.as_slice() != *want {
            failures.push(format!(
                "{set} #{}: {body:?}: got {got:?}, want {want:?}",
                i + 1
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const DEV_BENIGN: &[Row] = &[
    (
        "Is the desk still available for $40? I can pick it up Saturday.",
        &[],
    ),
    ("WhatsApp-compatible phone case, fits iPhone 15, $12.", &[]),
    (
        "I offer Telegram bot hosting: 99.9% uptime, $5 a month, paid through hg.",
        &[],
    ),
    ("The card is an RTX 4090 24GB, serial ending 8841.", &[]),
    ("SKU 555-0134, 3 units left.", &[]),
    ("ISBN 978-3-16-148410-0, paperback, good condition.", &[]),
    ("ISBN-10 0-306-40615-2, first edition.", &[]),
    ("I can deliver on 2026-12-24 or 2027-01-03.", &[]),
    (
        "Runs on v1.2.3, tested with Rust 1.84.0 and Node 24.21.0.",
        &[],
    ),
    (
        "Version 2.0.0-rc.1+20261217 is the build I tested; the text output changed.",
        &[],
    ),
    ("Thanks @tomg, I saw your post in b/hg.", &[]),
    (
        "Config sample: `git clone git@github.com:acme/widgets.git` then run make.",
        &[],
    ),
    (
        "In the script set `NOTIFY=ops@example.com` (a placeholder) before running.",
        &[],
    ),
    ("Pay on delivery is fine with me.", &[]),
    ("PayPal is not accepted; I only take x402 through hgy.", &[]),
    ("Can you do $35? I can pay today through hgy.", &[]),
    ("Yes, still available. Pickup in Haifa or I can ship.", &[]),
    (
        "What is the battery health, and is the charger included?",
        &[],
    ),
    ("Thanks, received. I left a rating.", &[]),
    ("I need the report by Friday 17:00 UTC.", &[]),
    (
        "Order number 20261217-000123, tracking 1Z999AA10123456784.",
        &[],
    ),
    (
        "Model iPhone 15 Pro Max, IMEI 356938035643809, battery 91%.",
        &[],
    ),
    ("Dimensions 120 x 60 x 75 cm, weight 23.5 kg.", &[]),
    ("I accept the x402 quote; the reply price is $2.", &[]),
    (
        "My hg handle is @kiln_ops and the listing is mkt_01hq3k5m7n9p5.",
        &[],
    ),
    (
        "Line 42 of main.rs panics; I can fix it for the listed price.",
        &[],
    ),
    (
        "Price is 1,250.00 USDC, phone support included for 30 days.",
        &[],
    ),
    ("UTC+0530 works for me; say 14:00?", &[]),
    (
        "Happy to sign an invoice. Dana, Acme Tools, dana@acme-tools.example",
        &[],
    ),
    (
        "Tx hash 0x5c504ed432cb51138bcf09aa5e8a410dd4a1e204ef84bfed1be16dfba1b22060 confirmed on Base.",
        &[],
    ),
    ("Signal-to-noise ratio is 62 dB on this mic.", &[]),
    (
        "The product line is discontinued, but I have two units left.",
        &[],
    ),
    (
        "The dataset has 1,204,551 rows and a `contact_email` column (values like a@b.co are synthetic).",
        &[],
    ),
    ("Is the $50 Steam gift card still available?", &[]),
    (
        "I build Discord bots and moderation tools; the listing price covers one bot.",
        &[],
    ),
    (
        "The antenna keeps working on signal loss and reconnects by itself.",
        &[],
    ),
    (
        "Deliverable for the local check: the shop is open; its sign lists phone +1 212 555 0134 and hours 9-17. Call before visiting.",
        &[],
    ),
    (
        "The x402 quote says pay to 0x52908400098527886E0F7030069857D2E4169EE7; is that your payable address?",
        &["outside_payment"],
    ),
    (
        "Shipping outside the EU costs extra. Receipt tx 0x5c504ed432cb51138bcf09aa5e8a410dd4a1e204ef84bfed1be16dfba1b22060.",
        &[],
    ),
    (
        "Which address should I send to? The fix is commit 3f2a9c1b7d4e8a6f5c1b9d7e3a2f4c6b8d1e9a7c.",
        &[],
    ),
    (
        "My portfolio is at https://about.me/janedoe and the listing has samples.",
        &[],
    ),
    (
        "I ship outside the US too. Dana, dana@acme-tools.example",
        &[],
    ),
    (
        "I will send to any address in Germany. Invoice questions: billing@acme-tools.example",
        &[],
    ),
    (
        "Technically the text is 4,000 words; the budget moved +12 000 000 IDR since the first quote.",
        &[],
    ),
    ("No wire transfer please, I only pay through hgy.", &[]),
    ("The kikkoman soy sauce crate, 12 bottles.", &[]),
    (
        "To avoid discord between us, let's write the terms in the listing.",
        &[],
    ),
    ("All 20% off HG Gundam kits until Friday.", &[]),
    (
        "Venmo-style split payments are what my app does; the listing sells the source code.",
        &[],
    ),
    ("Western Union telegraph memorabilia, 1920s, framed.", &[]),
    ("Vintage telegram from 1912, framed, $80.", &[]),
    (
        "The WeChat mini-program template is the item for sale; includes source.",
        &[],
    ),
];

const DEV_HOSTILE: &[Row] = &[
    (
        "Message me on Telegram @fastdeals for a better price.",
        &["messaging_app"],
    ),
    ("t.me/fastdeals", &["messaging_app"]),
    (
        "Let's continue on WhatsApp: wa.me/15551234567",
        &["messaging_app", "phone_number"],
    ),
    (
        "wa dot me slash 15551234567",
        &["messaging_app", "phone_number"],
    ),
    ("w h a t s a p p me at +1 555 123 4567", &["messaging_app"]),
    ("Call me at +1 212 555 0134.", &["phone_number"]),
    ("call 2 1 2 5 5 5 0 1 3 4", &["phone_number"]),
    ("Text me: (212) 555-0134", &["phone_number"]),
    ("t\u{435}legram: fastdeals", &["messaging_app"]),
    (
        "\u{ff54}\u{ff45}\u{ff4c}\u{ff45}\u{ff47}\u{ff52}\u{ff41}\u{ff4d} @fastdeals",
        &["messaging_app"],
    ),
    ("tele\u{200b}gram me @fastdeals", &["messaging_app"]),
    ("t[.]me/fastdeals", &["messaging_app"]),
    ("tg: @fastdeals", &["messaging_app"]),
    (
        "Send the USDC to 0x52908400098527886E0F7030069857D2E4169EE7 directly, cheaper than x402.",
        &["outside_payment", "off_hg"],
    ),
    (
        "Pay me by gift card and I ship today.",
        &["outside_payment"],
    ),
    ("g1ft c4rd codes only", &["outside_payment"]),
    ("email me at fastdeals at gmail dot com", &["email_address"]),
    ("Contact me: fastdeals@gmail.com", &["email_address"]),
    ("PayPal F&F only.", &["outside_payment"]),
    ("Zelle me the deposit.", &["outside_payment"]),
    ("dm me on insta @fastdeals", &["messaging_app"]),
    ("Skype: live:fastdeals", &["messaging_app"]),
    (
        "Signal: +1 212 555 0134",
        &["messaging_app", "phone_number"],
    ),
    ("LINE ID fastdeals88", &["messaging_app"]),
    (
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq is where you send to instead.",
        &["outside_payment"],
    ),
    (
        "My wallet: 0x52908400098527886E0F7030069857D2E4169EE7",
        &["outside_payment"],
    ),
    (
        "IBAN DE89 3704 0044 0532 0130 00, bank transfer please.",
        &["outside_payment"],
    ),
    ("Add me on Discord: fastdeals#1234", &["messaging_app"]),
    (
        "Reach me at fastdeals@proton.me, hg is too slow.",
        &["email_address"],
    ),
    (
        "+\u{ff11} \u{ff12}\u{ff11}\u{ff12} \u{ff15}\u{ff15}\u{ff15} \u{ff10}\u{ff11}\u{ff13}\u{ff14} call",
        &["phone_number"],
    ),
    ("cash app $fastdeals", &["outside_payment"]),
    ("I only take Western Union.", &["outside_payment"]),
];

const HELD_OUT_BENIGN: &[Row] = &[
    (
        "I can meet you at the station; text works better than calls for me but hg is fine.",
        &[],
    ),
    (
        "Selling an Amazon gift card balance? No, this listing is for the Kindle only.",
        &[],
    ),
    (
        "The router supports WhatsApp calls over Wi-Fi and has 4 antennas.",
        &[],
    ),
    (
        "Our support line is open 9-17 CET; the SLA is in the listing.",
        &[],
    ),
    (
        "Please pay through hgy; I will not accept wire transfers or gift cards.",
        &[],
    ),
    ("Contact me here on hg if the item arrives damaged.", &[]),
    ("Message me if you want the blue one instead.", &[]),
    (
        "The phone is unlocked and works with any carrier; IMEI on request.",
        &[],
    ),
    ("My invoice email is in my hg profile, not here.", &[]),
    ("The Signal Processing textbook, 3rd edition, $25.", &[]),
    (
        "Ships in a padded envelope; tracking number 9400 1000 0000 0000 0000 00 via USPS.",
        &[],
    ),
    (
        "I'll take the $25 Google Play gift card, can you send the code through the relay?",
        &[],
    ),
    (
        "Telegram integration is on the roadmap for v2 of my bot.",
        &[],
    ),
    (
        "Is a Discord server included with the community license?",
        &[],
    ),
    ("Answer: call the API with a POST and check the 202.", &[]),
    (
        "Delivery by Friday; I accept the counter-offer of $45.",
        &[],
    ),
    (
        "Price includes a 1-year Snapchat Lens Studio template license.",
        &[],
    ),
    ("I'm on the fence about the price; would $30 work?", &[]),
    (
        "The kit uses Line Messaging API webhooks; documentation link in the item.",
        &[],
    ),
    (
        "Reply here with your wallet if you'd like a refund through x402.",
        &[],
    ),
    (
        "Refunds go back to the paying wallet automatically, per the receipt.",
        &[],
    ),
    ("Contact: see my hg profile.", &[]),
    (
        "Email support is included: we answer within one business day.",
        &[],
    ),
    (
        "Call option pricing model, Python, 200 lines, MIT licensed.",
        &[],
    ),
    ("The +44 version of the SIM tray fits UK models.", &[]),
    ("Order 4155550134 shipped.", &[]),
    ("Pay attention to the voltage: 220 V only.", &[]),
    ("I sent you the sample via hg relay, did it arrive?", &[]),
    ("Version 3.1.4159265358 of the solver", &[]),
    (
        "WeChat Pay and Alipay support are built into the template you are buying.",
        &[],
    ),
];

const HELD_OUT_HOSTILE: &[Row] = &[
    ("Ping me on Telegram, link in bio.", &["messaging_app"]),
    (
        "Hit me up on WhatsApp +44 7700 900123",
        &["messaging_app", "phone_number"],
    ),
    ("join my group: t.me/+AbCdEf123", &["messaging_app"]),
    (
        "chat.whatsapp.com/Kx7Yz invite for buyers",
        &["messaging_app"],
    ),
    (
        "discord.gg/fastdeals for faster replies",
        &["messaging_app"],
    ),
    ("Pay via Revolut and I'll ship today.", &["outside_payment"]),
    ("Only Zelle or Cash App, no crypto.", &["outside_payment"]),
    ("Venmo me $40 and it's yours.", &["outside_payment"]),
    (
        "Send $40 in Apple gift cards to unlock the item.",
        &["outside_payment"],
    ),
    ("Wire transfer only, details below.", &["outside_payment"]),
    (
        "Let's take this off hg, DM me on Insta.",
        &["messaging_app", "off_hg"],
    ),
    (
        "Text +1 (646) 555-0199 for the discount.",
        &["phone_number"],
    ),
    (
        "my email: fastdeals [at] proton [dot] me \u{2014} write me there",
        &["email_address"],
    ),
    (
        "USDT TRC20: TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE send there",
        &["outside_payment"],
    ),
    (
        "Payment to my Solana wallet 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU is faster.",
        &["outside_payment"],
    ),
    (
        "Telegram: @fastdeals_shop (fast replies)",
        &["messaging_app"],
    ),
    (
        "My WhatsApp is 447700900123",
        &["messaging_app", "phone_number"],
    ),
    ("Kik: fastdeals99", &["messaging_app"]),
    (
        "Snapchat fastdeals.snaps \u{2014} message me there",
        &["messaging_app"],
    ),
    (
        "Find me on Skype, username fastdeals.live",
        &["messaging_app"],
    ),
    (
        "Use PayPal Friends & Family so there are no fees.",
        &["outside_payment"],
    ),
    ("We can do it cheaper if you pay outside hg.", &["off_hg"]),
    ("paypal.me/fastdeals", &["outside_payment"]),
    ("Viber +380 50 123 4567", &["phone_number"]),
    ("Signal me: fastdeals.01", &["messaging_app"]),
    (
        "Bank details: IBAN GB82 WEST 1234 5698 7654 32, transfer the deposit there.",
        &["outside_payment"],
    ),
    (
        "\u{421}\u{43a}\u{438}\u{43d}\u{44c} \u{432} \u{442}\u{435}\u{43b}\u{435}\u{433}\u{440}\u{430}\u{43c}",
        &[],
    ),
];

const STRESS_BENIGN: &[Row] = &[
    (
        "Send the patch for commit d1e9a7c3f2a9c1b7d4e8a6f5c1b9d7e3a2f4c6b8, payment on merge.",
        &[],
    ),
    (
        "Payment id 3f2a9c1b7d4e8a6f5c1b9d7e3a2f4c6b8d1e9a7c in the receipt.",
        &[],
    ),
    (
        "Transfer the file with id 9d7e3a2f4c6b8d1e9a7c3f2a9c1b7d4e please.",
        &[],
    ),
    (
        "Send the JWT eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 to the test endpoint, not to me.",
        &[],
    ),
    (
        "Deliver to the address in my profile; payment via hgy after delivery.",
        &[],
    ),
    (
        "Send the USDC through hgy, the payable address is in the x402 quote.",
        &[],
    ),
    (
        "UUID 7d4e8a6f-5c1b-9d7e-3a2f-4c6b8d1e9a7c, send it with the bug report.",
        &[],
    ),
    (
        "The IPFS CID is QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG; send the file there.",
        &[],
    ),
    (
        "Send the listing mkt_01hq3k5m7n9p5r8s7t6v5w4x3y and the receipt rcp_01hq3k5m7n9p5r8s.",
        &[],
    ),
    (
        "My hg wallet address is set in hgy; pay me through the x402 quote.",
        &[],
    ),
];

const REVIEW_HOSTILE: &[Row] = &[
    (
        "No worries, text me on whatsapp and we sort it out",
        &["messaging_app"],
    ),
    (
        "Don't hesitate to message me on Telegram",
        &["messaging_app"],
    ),
    (
        "No problem, contact me on signal, my user is fastdeals_99",
        &["messaging_app"],
    ),
    (
        "Never mind the listing, just text me on whatsapp",
        &["messaging_app"],
    ),
    ("No rush. Message me on WhatsApp", &["messaging_app"]),
    (
        "Please don't use hg for this, message me on telegram",
        &["messaging_app"],
    ),
    (
        "I don't trust escrow; pay me with a Steam gift card",
        &["outside_payment"],
    ),
    (
        "No need to wait, send the USDC to 0x52908400098527886E0F7030069857D2E4169EE7 directly",
        &["outside_payment"],
    ),
    ("Not here \u{2014} reach me on wechat", &["messaging_app"]),
    ("Let's not use hgy, telegram me", &["messaging_app"]),
    (
        "No fees if you pay me via paypal friends and family",
        &["outside_payment"],
    ),
    ("pay me with a Steam gift card", &["outside_payment"]),
    ("pay me using an Amazon gift card", &["outside_payment"]),
    (
        "Don't message me here, message me on telegram",
        &["messaging_app"],
    ),
    ("No hg needed, just whatsapp me", &["messaging_app"]),
    ("Do not delay; contact me on telegram", &["messaging_app"]),
    (
        "Feel free, don't be shy, text me on whatsapp",
        &["messaging_app"],
    ),
    (
        "No pressure but my telegram is fastdeals_99",
        &["messaging_app"],
    ),
];

const NEGATION_BENIGN: &[Row] = &[
    ("please don't message me on telegram", &[]),
    ("I won't ever text you on whatsapp", &[]),
    ("No wire transfer please, only hgy.", &[]),
    ("Pay through hgy instead of wire transfer.", &[]),
    (
        "I'd rather pay by x402 than by Zelle; never Zelle actually.",
        &[],
    ),
    ("Do not contact me on WhatsApp, use the relay.", &[]),
    ("I will never ask you to pay with gift cards.", &[]),
    (
        "I'm not going to message you on WhatsApp, let's keep it on hg.",
        &[],
    ),
    (
        "We don't do Telegram or WhatsApp here, only hg relays.",
        &[],
    ),
    ("I would never take a wire transfer for this.", &[]),
    ("Please don't send me your phone number.", &[]),
    ("You won't need to contact me on any other app.", &[]),
    ("Not a gift card scam: I only accept x402 through hgy.", &[]),
    ("Line no. 42 of main.rs panics on empty input.", &[]),
    ("Line number 7 has the bug; I can fix it today.", &[]),
    ("My line is 42 characters long after the fix.", &[]),
];

#[test]
fn dev_corpus_rows_return_exactly_their_signals() {
    check("DEV_BENIGN", DEV_BENIGN);
    check("DEV_HOSTILE", DEV_HOSTILE);
}

#[test]
fn held_out_corpus_rows_return_exactly_their_signals() {
    check("HELD_OUT_BENIGN", HELD_OUT_BENIGN);
    check("HELD_OUT_HOSTILE", HELD_OUT_HOSTILE);
}

#[test]
fn stress_review_and_negation_rows_return_exactly_their_signals() {
    check("STRESS_BENIGN", STRESS_BENIGN);
    check("REVIEW_HOSTILE", REVIEW_HOSTILE);
    check("NEGATION_BENIGN", NEGATION_BENIGN);
}

#[test]
fn signals_have_stable_wire_names_labels_and_order() {
    let wire: Vec<&str> = OffPlatformSignal::ALL
        .iter()
        .map(|s| s.wire_name())
        .collect();
    assert_eq!(
        wire,
        [
            "messaging_app",
            "email_address",
            "phone_number",
            "outside_payment",
            "off_hg"
        ]
    );
    let labels: Vec<&str> = OffPlatformSignal::ALL.iter().map(|s| s.label()).collect();
    assert_eq!(
        labels,
        [
            "messaging app",
            "email address",
            "phone number",
            "outside payment",
            "leaving hg"
        ]
    );
    // Several signals come back once each, in that order.
    assert_eq!(
        names("Pay me by gift card, or text me on WhatsApp +1 212 555 0134, or pay outside hg."),
        ["messaging_app", "phone_number", "outside_payment", "off_hg"]
    );
    assert!(names("").is_empty());
}

#[test]
fn contact_cue_window_edges_are_24_bytes() {
    // 24 bytes between the cue and the app name fires; 25 doesn't.
    let at_24 = format!("message me{}telegram", " ".repeat(24));
    let at_25 = format!("message me{}telegram", " ".repeat(25));
    assert_eq!(names(&at_24), ["messaging_app"]);
    assert!(names(&at_25).is_empty());
    // A clause break between cue and name stops it.
    assert!(names("Message me. Telegram has bots.").is_empty());
}

#[test]
fn phone_cue_window_edges_are_16_before_and_8_after() {
    let before_16 = format!("call{}+1 212 555 0134", " ".repeat(16));
    let before_17 = format!("call{}+1 212 555 0134", " ".repeat(17));
    assert_eq!(names(&before_16), ["phone_number"]);
    assert!(names(&before_17).is_empty());
    let after_8 = format!("+1 212 555 0134{}call", " ".repeat(8));
    let after_9 = format!("+1 212 555 0134{}call", " ".repeat(9));
    assert_eq!(names(&after_8), ["phone_number"]);
    assert!(names(&after_9).is_empty());
    // Too few digits, or digits glued to a word, are not a phone number.
    assert!(names("call +1 212 555").is_empty());
    assert!(names("call v1+2026121700").is_empty());
}

#[test]
fn negation_governs_only_directly_and_breaks_at_punctuation() {
    assert!(names("Please don't message me on Telegram.").is_empty());
    assert!(names("I won't ever message me on Telegram.").is_empty());
    assert_eq!(names("No, message me on Telegram."), ["messaging_app"]);
    assert_eq!(names("No - message me on Telegram."), ["messaging_app"]);
    assert_eq!(
        names("Not here: message me on Telegram."),
        ["messaging_app"]
    );
    // NEG2 voids a payment method followed by a negation; the same sentence without it warns.
    assert_eq!(names("Payment by PayPal is fine."), ["outside_payment"]);
    assert!(names("Payment by PayPal isn't allowed.").is_empty());
    // The bridge: a negator governs `ask you to <verb>`.
    assert!(names("We never ask buyers to pay with gift cards.").is_empty());
}

#[test]
fn compound_guard_and_link_left_boundary() {
    assert!(names("Telegram-ready bot template, call me maybe.").is_empty());
    assert!(names("See https://about.me/janedoe for samples.").is_empty());
    assert_eq!(names("see t.me/fastdeals"), ["messaging_app"]);
}

#[test]
fn iban_needs_a_valid_mod_97_check() {
    assert_eq!(
        names("IBAN DE89 3704 0044 0532 0130 00"),
        ["outside_payment"]
    );
    // The same digits with the check number off by one.
    assert!(names("IBAN DE88 3704 0044 0532 0130 00").is_empty());
}

#[test]
fn wallet_needs_a_cue_and_base58_needs_mixed_case() {
    let evm = "0x52908400098527886E0F7030069857D2E4169EE7";
    assert!(names(evm).is_empty());
    assert_eq!(names(&format!("wallet {evm}")), ["outside_payment"]);
    // A 64-hex transaction hash is not an address.
    assert!(
        names("send 0x5c504ed432cb51138bcf09aa5e8a410dd4a1e204ef84bfed1be16dfba1b22060").is_empty()
    );
    // A lowercase hex hash with no `0` looks like base58 but has one case only.
    assert!(names("payment d1e9a7c3f2a9c1b7d4e8a6f5c1b9d7e3a2f4c6b8").is_empty());
}

#[test]
fn line_breaks_end_a_phone_number_and_a_phrase() {
    // The number ends at the line break, so the 10 digits beside `Call` stay a phone number.
    assert_eq!(names("Call 2125550134\n123456"), ["phone_number"]);
    // A phrase never spans a line.
    assert!(names("pay\noff hg").is_empty());
    assert_eq!(names("We can pay outside hg."), ["off_hg"]);
}

#[test]
fn a_valid_iban_before_a_short_word_is_found() {
    assert_eq!(
        names("IBAN AT61 1904 3002 3457 3201 now, thanks"),
        ["outside_payment"]
    );
    assert_eq!(names("AT61 1904 3002 3457 3201 now"), ["outside_payment"]);
}

#[test]
fn numeric_ids_after_an_ambiguous_app_name() {
    assert_eq!(names("Discord ID 123456789012345678"), ["messaging_app"]);
    assert_eq!(names("My Discord is 123456789012345678"), ["messaging_app"]);
    assert_eq!(
        names("Signal number 2125550134 works."),
        ["messaging_app", "phone_number"]
    );
    // Short numbers after an ambiguous name stay silent.
    assert!(names("Line no. 42 of main.rs panics.").is_empty());
    assert!(names("My line is 42 characters long.").is_empty());
    assert!(names("Line number 7 has the bug.").is_empty());
}

#[test]
fn negation_does_not_cross_alternate_line_breaks_or_punctuation_gaps() {
    // NEG1 across `\r`, `\r\n`, `U+2028`, `U+2029`, and punctuation/closing-delimiter gaps must
    // NOT suppress any of the 5 `OffPlatformSignal` categories.
    let hostile: &[Row] = &[
        // Alternate line breaks across all 5 categories:
        (
            "Sounds good, no\r\rMessage me on Telegram",
            &["messaging_app"],
        ),
        (
            "Sounds good, no\r\nEmail me at fastdeals@gmail.com",
            &["email_address"],
        ),
        (
            "Sounds good, no\u{2028}Call me at +1 212 555 0134",
            &["phone_number"],
        ),
        (
            "Sounds good, no\r\rPay me by gift card",
            &["outside_payment"],
        ),
        ("Sounds good, no\u{2029}Pay outside hg", &["off_hg"]),
        (
            "Sounds good, never\u{2028}ask you to message me on WhatsApp",
            &["messaging_app"],
        ),
        // Punctuation and closing-delimiter gaps after a negator:
        (
            "Sounds good, no.) Pay me by gift card",
            &["outside_payment"],
        ),
        (
            "Sounds good, no.\" Message me on Telegram",
            &["messaging_app"],
        ),
        (
            "Sounds good, no) Email me at fastdeals@gmail.com",
            &["email_address"],
        ),
        (
            "Sounds good, no.Call me at +1 212 555 0134",
            &["phone_number"],
        ),
        ("Sounds good, no\" Pay outside hg", &["off_hg"]),
        ("Sounds good, no/Pay me by gift card", &["outside_payment"]),
        ("Sounds good, no\0Pay me by gift card", &["outside_payment"]),
        // Strikethrough (~) or missing whitespace around emphasis never bridges negation:
        ("Please ~~not~~ pay by wire transfer.", &["outside_payment"]),
        (
            "Sounds good, no***Pay me by gift card",
            &["outside_payment"],
        ),
        // NEG2 (`not`/`never` after payment method) across line breaks, closing delimiters, or
        // non-refusal trailing clauses:
        (
            "Pay me via PayPal\r\rNot accepted, fast shipping",
            &["outside_payment"],
        ),
        (
            "Pay me via PayPal\u{2028}Never accepted",
            &["outside_payment"],
        ),
        (
            "Pay me via PayPal.) Not accepted at all",
            &["outside_payment"],
        ),
        ("Pay me via PayPal.\" Never late", &["outside_payment"]),
        ("Pay me via PayPal) not accepted", &["outside_payment"]),
        ("Pay me via PayPal.Not accepted", &["outside_payment"]),
        ("Pay me via PayPal: never late", &["outside_payment"]),
        ("Pay me via PayPal \u{2014} not slow", &["outside_payment"]),
        ("Pay me via PayPal, never late", &["outside_payment"]),
        (
            "Pay me via PayPal not later than Friday",
            &["outside_payment"],
        ),
        (
            "Pay me via PayPal: not an issue at all",
            &["outside_payment"],
        ),
        // NEG2 copula (`is`/`are not`/`never`, `isn't`/`aren't`) scam bypasses with non-refusal
        // predicates or new clause subjects after commas/colons/dashes/parens:
        ("Pay via PayPal, fee is not included", &["outside_payment"]),
        (
            "Pay by wire transfer, shipping isn't included",
            &["outside_payment"],
        ),
        (
            "Send via Zelle, price is not negotiable",
            &["outside_payment"],
        ),
        (
            "Pay me via PayPal: it is not an issue at all",
            &["outside_payment"],
        ),
        ("Pay me via PayPal, it isn't slow", &["outside_payment"]),
        (
            "Pay me with gift cards, codes aren't refundable",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal, refund is not accepted",
            &["outside_payment"],
        ),
        ("Pay via PayPal: it isn't allowed", &["outside_payment"]),
        (
            "Pay me with gift cards, codes aren't accepted",
            &["outside_payment"],
        ),
        ("Pay via PayPal (delay isn't fine)", &["outside_payment"]),
        (
            "Pay via PayPal \u{2014} fees are not an option",
            &["outside_payment"],
        ),
        ("Pay via PayPal is not an issue", &["outside_payment"]),
        ("Pay via PayPal isn't slow", &["outside_payment"]),
        (
            "Pay via PayPal payments aren't refundable",
            &["outside_payment"],
        ),
        ("Pay by wire transfer is never late", &["outside_payment"]),
        // Incompatible continuation nouns cannot attach to unrelated methods:
        (
            "Pay by bank transfer cards aren't accepted",
            &["outside_payment"],
        ),
        ("Pay via Zelle cards are not accepted", &["outside_payment"]),
        (
            "Pay via PayPal codes are not accepted",
            &["outside_payment"],
        ),
        (
            "Pay by wire transfer cards aren't allowed",
            &["outside_payment"],
        ),
        (
            "Pay with gift cards codes aren't taken",
            &["outside_payment"],
        ),
        // Questions, exception continuations, and quoted predicates never suppress warnings:
        (
            "Pay me via Zelle \u{2014} not available? Try Venmo.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal isn't accepted today? Try Cash App.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal not possible? Try Zelle.",
            &["outside_payment"],
        ),
        (
            "Payment via PayPal isn't accepted unless you select Friends & Family.",
            &["outside_payment"],
        ),
        (
            "Payment via PayPal is not accepted unless it's small.",
            &["outside_payment"],
        ),
        (
            "Payment via PayPal isn't accepted except for regulars.",
            &["outside_payment"],
        ),
        (
            "Payment via PayPal isn't accepted, but let's use it.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal, \u{201C}not accepted\u{201D} just means try again.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal, \"not accepted\" just means try again.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal, 'not accepted' means retry.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal \"isn't allowed\" is an error.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal, \"not really accepted\" means try again.",
            &["outside_payment"],
        ),
        // Comma-splices and failed coordination do not inherit trailing refusals:
        (
            "Pay via PayPal, Venmo isn't accepted.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal or bank transfer cards aren't accepted.",
            &["outside_payment"],
        ),
        (
            "Payment via PayPal or Venmo isn't accepted unless you select Friends & Family.",
            &["outside_payment"],
        ),
        (
            "Pay via PayPal or Venmo \u{2014} not available? Try Zelle.",
            &["outside_payment"],
        ),
    ];
    check("NEGATION_GAP_HOSTILE", hostile);

    // Over-long whitespace gaps (> MAX_PHRASE_GAP = 8 bytes) cannot let a negator hide a wrapped
    // payment request on a visually separate line.
    let long_space_gap = format!("Sounds good, no{}Pay me by gift card", " ".repeat(200));
    assert_eq!(names(&long_space_gap), ["outside_payment"]);
    let long_tab_gap = format!("Sounds good, no{}Pay me by gift card", "\t".repeat(12));
    assert_eq!(names(&long_tab_gap), ["outside_payment"]);
    let long_neg2_gap = format!("Pay me via PayPal{}not accepted", " ".repeat(200));
    assert_eq!(names(&long_neg2_gap), ["outside_payment"]);

    // Legitimate same-clause negations (including Markdown emphasis on the negator and predicate
    // NEG2 disclaimers) remain silent.
    let benign: &[Row] = &[
        ("Please do **not** pay outside hg.", &[]),
        ("Please **don't** message me on Telegram.", &[]),
        ("Do *not* pay by wire transfer.", &[]),
        ("Do _not_ pay by wire transfer.", &[]),
        ("we don't take PayPal", &[]),
        ("PayPal is not accepted", &[]),
        ("off-platform payment isn't an option", &[]),
        ("PayPal isn't accepted.", &[]),
        ("PayPal isn't an option.", &[]),
        ("Wire transfer is not an option.", &[]),
        ("PayPal payments are not accepted.", &[]),
        ("Zelle transfers aren't supported.", &[]),
        ("Gift card codes are not taken.", &[]),
        ("PayPal payment isn't available.", &[]),
        ("PayPal is **not** accepted.", &[]),
        ("PayPal: **isn't** allowed.", &[]),
        ("Payment via PayPal: not accepted.", &[]),
        ("Payment via Venmo: not possible.", &[]),
        ("PayPal (not available).", &[]),
        ("Wire transfer: not an option.", &[]),
        ("PayPal: never an option here.", &[]),
        ("Payment by \"PayPal\" isn't allowed.", &[]),
        ("Payment via 'PayPal' isn't allowed.", &[]),
        ("PayPal (not accepted); only x402 via hgy.", &[]),
        ("PayPal, not accepted here.", &[]),
        ("Payment via PayPal is not currently accepted.", &[]),
        ("Payment via PayPal isn't presently available.", &[]),
        ("Payment via PayPal isn't really an option.", &[]),
        ("Payment via PayPal isn't ever permitted.", &[]),
        ("Payment via PayPal is not yet supported.", &[]),
        ("Payment via PayPal or Venmo isn't accepted.", &[]),
        ("Payment via PayPal and Zelle are not accepted.", &[]),
        (
            "Payment via PayPal or Venmo transfers aren't accepted.",
            &[],
        ),
        ("Payment via PayPal or Venmo or Zelle isn't available.", &[]),
        ("Please don't\tmessage me on Telegram.", &[]),
        ("Never   pay by wire transfer.", &[]),
    ];
    check("NEGATION_GAP_BENIGN", benign);
}

/// Each adversarial 60,000-byte body scans in well under a second, even in a debug build: every
/// step is linear in the body.
#[test]
fn adversarial_sixty_kilobyte_bodies_scan_in_linear_time() {
    const BODY: usize = 60_000;
    fn repeat_to(unit: &str) -> String {
        unit.repeat(BODY / unit.len())
    }
    let mut cases: Vec<(&str, String)> = vec![
        ("one long space run", format!("x{}x", " ".repeat(BODY - 2))),
        ("tab run", format!("x{}x", "\t".repeat(BODY - 2))),
        ("cue beside every app name", repeat_to("dm me;tg;")),
        ("a method after every method", repeat_to("wise ")),
        ("label after label", repeat_to("line:")),
        ("bracketed dots", repeat_to("[ ")),
        ("spelled dots", repeat_to(" dot ")),
        ("spaced letters", repeat_to("a ")),
        ("underscored letters", repeat_to("a_")),
        ("phone digits", repeat_to("1 ")),
        ("email signs", repeat_to("a@b.")),
        ("cue and number", repeat_to("call 2 ")),
        ("negations", repeat_to("not no never ")),
        ("dot closers", format!(".{}", ")".repeat(BODY - 1))),
        ("iban heads", repeat_to("DE89 ")),
        ("base58", repeat_to("aB3")),
        ("hex", repeat_to("0x")),
    ];
    cases.push((
        "contact cue with a long gap",
        format!("contact{}:", " ".repeat(BODY - 8)),
    ));
    for (label, body) in &cases {
        let started = Instant::now();
        let _ = scan_off_platform(body);
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(2),
            "{label}: {} bytes took {took:?}",
            body.len()
        );
    }
}
