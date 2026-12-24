//! Regression suite covering Markdown media-embed parser evasions, HTML-entity obfuscated
//! `data:` URIs, Unicode steganographic/control stripping, non-media false-positive guards,
//! and expanded outbound credential DLP patterns.

use bba_safety::{
    MediaEmbedTag, SafetyError, sanitize_pure_text, sanitize_pure_text_for_read, scan_outbound_dlp,
};

#[test]
fn rejects_markdown_and_html_media_embed_evasions_without_false_positives() {
    // Escaped closing bracket inside image alt text (`![\]](...)`)
    assert_eq!(
        sanitize_pure_text(r"Check ![\]](https://example.invalid/pic.png)"),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::MarkdownImage,
        })
    );
    // Code span containing `]` inside image alt text (`![`]`](...)`)
    assert_eq!(
        sanitize_pure_text("Check ![`]`](https://example.invalid/pic.png)"),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::MarkdownImage,
        })
    );
    // Unicode case-folding reference-style image (`ß` / `ẞ` -> `SS`)
    assert_eq!(
        sanitize_pure_text("![\u{1E9E}]\n\n[SS]: https://example.invalid/pic.png"),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::MarkdownImage,
        })
    );
    // HTML media embeds with quoted `>` attribute bypasses, backslash inside HTML blocks,
    // unquoted `<` / stray quotes in HTML5 attributes, and SVG `<image>` (`xlink:href`)
    assert_eq!(
        sanitize_pure_text(r#"<image alt=">" src="https://example.invalid/a.png">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Image,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<div>\<img src="https://example.invalid/p.png"></div>"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Img,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<image alt=a<b src="https://example.invalid/p.png">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Image,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<image alt=a"b src="https://example.invalid/p.png">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Image,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<image alt="x"xlink:href="https://example.invalid/p.png">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Image,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<image ==">" src="https://example.invalid/p.png">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Image,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<object data="https://example.invalid/a.swf"></object>"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Object,
        })
    );
    assert_eq!(
        sanitize_pure_text(r#"<embed src="https://example.invalid/a.svg">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Embed,
        })
    );

    // Numeric HTML-entity obfuscated `data:` URIs (decimal, hex, zero-padded, semicolon-less,
    // entity-encoded scheme letters, entity-encoded delimiters, entity-encoded whitespace,
    // deceptive-control entities, fullwidth-colon entities, and WHATWG tab/newline inside HTML attrs)
    for blocked in [
        "link data&#58;text/html,<script>alert(1)</script>",
        "link data&#x3A;image/png;base64,AAAA",
        "link data&#00058;text/html,<script>alert(1)</script>",
        "link data&#x00003A;image/png;base64,AAAA",
        "link data&#58text/html,<script>alert(1)</script>",
        "link data&#x3atext/html,<script>alert(1)</script>",
        "link &#100;ata:text/html,<script>alert(1)</script>",
        "link &#x64;&#x61;&#x74;&#x61;&#58;text/html,<h1>x</h1>",
        "link data:&#44;payload",
        "link data:&#x2c;payload",
        "link data:&comma;payload",
        "link data:&#59;base64,SGVsbG8=",
        "link data:&semi;base64,SGVsbG8=",
        "link data:text&#47;html,<script>alert(1)</script>",
        "link data:text&sol;html,<script>alert(1)</script>",
        "link da&#9;ta:text/html,<h1>x</h1>",
        "link data:&#10;text/html,<h1>x</h1>",
        "link data:&tab;,payload",
        "link data:&NewLine;;base64,AAAA",
        "link da&#8203;ta:text/html,<h1>x</h1>",
        "link data&#xFF1A;text/html,<h1>x</h1>",
        r#"<a href="data: text/html,<h1>x</h1>">click</a>"#,
        r#"<a href="data: text/html ;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">click</a>"#,
        r#"<a href="data: ,payload">click</a>"#,
        r#"<a href="data: ;base64,AAAA">click</a>"#,
        r#"<a download="x.exe" href="data:x;base64,TVqQ">click</a>"#,
        "[x](data:application;base64,TVqQ)",
        "[x](<data: text/html ;base64,AAAA>)",
        r#"<a href="da	ta:text/html,<h1>x</h1>">click</a>"#,
        "<a href=\"data:\ntext/html,<h1>x</h1>\">click</a>",
        "<a href='data:text/\r\nhtml,<h1>x</h1>'>click</a>",
        r#"<a title=">" href="da	ta:text&#47;html,x">click</a>"#,
        "<div>\n<a ==\" >\" href=\"da\nta:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">click</a>\n</div>",
        "<div>\n<a\nhref=\"data: text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">click</a>\n</div>",
        "<p>\n<a download=\"x.exe\"\nhref=\"data:x;base64,TVqQ\">click</a>",
        "<!--> <a href=\"data: text/html;base64,AAAA\">click</a>",
        "<!---> <a href=\"data: text/html;base64,AAAA\">click</a>",
        "See <!-- x --!> <a href=\"data: text/html;base64,AAAA\">x</a> -->",
        r#"<style>body{background:url("data: image/png;base64,iVBORw0KGgo=")}</style>"#,
        r#"<style><x y="</style><a href="data: text/html;base64,AAAA">x</a>"#,
        r#"<a href="&#12;data:&#12;text/html;base64,AAAA">click</a>"#,
        r#"<link rel="preload" as="image" imagesrcset="data: text/html ;base64,AAAA 1x">"#,
        "Use `<x y=\"` then <a href=\"da\nta:text/html;base64,AAAA\">click</a>",
        "<!-- <x y=\" --> <a href=\"data:\ntext/html;base64,AAAA\">click</a>",
        "<? <x y=\"> <a href=\"data:\ntext/html;base64,AAAA\">click</a>",
        r#"<meta http-equiv="refresh" content="0;url=data: text/html ;base64,AAAA">"#,
        r#"<meta http-equiv="refresh" content="0; url = 'data: text/html;base64,AAAA'">"#,
        r#"[click](data\&#58;text/html,x)"#,
        // Close tags with attributes and raw-text close tags containing quoted `>`
        r#"</p x="<b title='"><a href="data: text/html;base64,AAAA">x</a>'>"#,
        r#"<style>body{}</style x=">"><a href="data: text/html;base64,AAAA">x</a>"#,
        r#"<style>body{}</style x="<b title='"><a href="data: text/html;base64,AAAA">x</a>'>"#,
        // Cross-block state continuity and inline `<style>`/`<script>` bodies
        "<div>\n<b title=\"x\n\n\"><a href=\"data: text/html;base64,AAAA\">x</a>",
        "<div>\n<b title=\"unclosed\n\n<a href='data: text/html;base64,AAAA'>x</a>",
        r#"Hi <style>body{background:url("data: text/html;base64,AAAA")}</style>"#,
        r#"Hi <script>location="data: text/html;base64,AAAA"</script>"#,
        // `<noembed>` and dual-mode `<noscript>` (scripting enabled and disabled)
        r#"<noembed><b title="</noembed><a href="data: text/html;base64,AAAA">x</a>">"#,
        r#"<noscript><b title="</noscript><a href="data: text/html;base64,AAAA">x</a>">"#,
        r#"<noscript><a href="data: text/html;base64,AAAA">x</a></noscript>"#,
        // Foreign `<math>` content breakout (direct and across Markdown blocks, plus integration point)
        r#"<math><style><a href="data: text/html;base64,AAAA">x</a></style></math>"#,
        r#"<math><title><a href="data: text/html;base64,AAAA">x</a></title></math>"#,
        "<math>\n\n<style><a href=\"data: text/html;base64,AAAA\">x</a></style></math>",
        r#"<math><mtext><style><b title="</style><a href="data: text/html;base64,AAAA">x</a></mtext></math>"#,
        // CSS escapes in `style=` attributes and `<style>` blocks (including HTML entity + CSS double encoding)
        r#"<div style="background:url(\64 ata:image/svg+xml;base64,AAAA)">x</div>"#,
        r#"<style>body{background:url(\64 ata:image/svg+xml;base64,AAAA)}</style>"#,
        r#"<div style="background:url(&#x5c;64 ata:image/svg+xml;base64,AAAA)">x</div>"#,
        r#"<div style="background:\75\72\6c(\000064ata\3a image/png;base64,AAAA)">x</div>"#,
        // JS escapes and HTML strings inside `<script>`
        r#"<script>location="\x64ata: text/html;base64,AAAA";</script>"#,
        r#"<script>location=`\u{64}ata: text/html;base64,AAAA`;</script>"#,
        r#"<script>el.innerHTML='<a href="data: text/html;base64,AAAA">x</a>';</script>"#,
        // Legacy `background` URL attribute on table/body elements
        r#"<td background="data: text/html;base64,AAAA">x</td>"#,
        r#"<table background="data: image/png;base64,AAAA"><tr><td>x</td></tr></table>"#,
        r#"<body background="data: ,x">x</body>"#,
        // Foreign-content self-closing edge (`<math/x>`), stray end tags (`<math></svg>`),
        // nested foreign raw-text tags, and quoted close tags inside foreign `<style>` / `<noscript>`
        r#"<div><math/x><style><p><a href="data: text/html,x">y</a></style></math></div>"#,
        r#"<div><math></svg><style><p><a href="data: text/html,x">y</a></style></math></div>"#,
        r#"<div><math><style><title><p><a href="data: text/html,x">y</a></title></style></math></div>"#,
        r#"<div><math><style><p title="</style><b title='"><a href="data: text/html,x">y</a><i title='x'></i></style></math></div>"#,
        r#"<noscript><p title="</noscript><b title='"><a href="data: text/html,x">y</a><i title='x'></i></noscript>"#,
        // CommonMark renderer quote-escaping (`cmark`/`markdown-it`) and `pulldown-cmark`
        // unescaped `"` inside code spans, plus GFM table code-span splits
        "<div title=\"\n\nx\"\n\n<i class='\"><a href=\"data: text/html,x\">y</a><i class='>",
        "<div title=\"\n\n`\" x='`\n\n<p a='><a href=\"data: text/html,x\">y</a>",
        "| `x | <a href=\"data: text/html,x\">y</a> | ` |\n| --- | --- | --- |",
        // CSS backslash escapes outside strings (`\/*`, `\'`), newline-terminated CSS strings,
        // and CSS custom-property `image-set(var(--a) 1x)` data URIs
        r#"<div style="a:\/*;background-image:url(data:image\/png;base64,iVBORw0KGgo=);b:*/">"#,
        r#"<div style="a:\' 'b/*' ;background-image:url(data:image\/png;base64,iVBORw0KGgo=);c:'*/'">"#,
        "<div style='a:\"x\n;b:\"/*\";background-image:url(data:image\\/png;base64,iVBORw0KGgo=);c:\"*/\"'>",
        r#"<div style="--a:'data:image\/png;base64,iVBORw0KGgo=';background-image:image-set(var(--a) 1x)">"#,
        // WHATWG declarative `<meta http-equiv="refresh">` without literal `url=` (including `.5` delay)
        r#"<meta http-equiv="refresh" content="0;data: text/html,x">"#,
        r#"<meta http-equiv="refresh" content="0 'data:x,hi'">"#,
        r#"<meta http-equiv="refresh" content=".5;data: text/html,x">"#,
        r#"<meta content=".5;data: text/html,x" http-equiv="refresh">"#,
        r#"<meta http-equiv="&#114;efresh" content=".5;data: text/html,x">"#,
        // Foreign `<math>` / `<svg>` combined with raw-text / `<noscript>` tags (HTML5 §13.2.6.5
        // integration points, breakout tags, and mixed MathML/HTML raw-text parsing differentials)
        r#"<div><noscript><p title="</noscript><math><title><p><a href="data: text/html,x">click</a></title></math><i title="">x</i></noscript></div>"#,
        r#"<div><math><mtext><textarea><x title="</textarea></mtext><title><p><a href="data: text/html,x">click</a></title></math>">"#,
        r#"<div><math><p><xmp><x title="</xmp><math><title><p><a href="data: text/html,x">click</a></title></math>">"#,
        r#"<div><math><mi><title><x title="</title></mi><xmp><p><a href="data: text/html,x">click</a></xmp></math>">"#,
        r#"<div><math><annotation-xml encoding="text/html"><title><x title="</title></annotation-xml><title><p><a href="data: text/html,x">click</a></title></math>">"#,
        r#"<div><noscript><p title="</noscript><math><textarea><p><a href="data: text/html,x">click</a></textarea></math><i title="">x</i></noscript></div>"#,
        r#"<div><math><mtext><textarea><x title="</textarea></mtext><title><p><a href="data:text,hello">click</a></title></math>">"#,
        r#"<div><math><mtext><textarea><x title="</textarea></mtext><title><p><form action="data: text/html,x"><button>go</button></form></title></math>">"#,
        r#"<div><math><mtext><textarea><x title="</textarea></mtext><title><p><meta http-equiv="refresh" content="0;data: text/html,x"></title></math>">"#,
        r#"<div><math><mtext><textarea><x title="</textarea></mtext><title><p><span style="background:url(data: image/png;base64,AAAA)">x</span></title></math>">"#,
        r#"<div><math><mtext><textarea><x title="</textarea></mtext><title><p><a href="data:text/html,x">click</a></title></math>">"#,
        // GFM footnote definitions (referenced and unreferenced) and unused CommonMark ref defs
        "see[^1]\n\n[^1]: <a href=\"data: text/html,x\"> \"click me\"",
        "[^1]: <a href=\"data: text/html,x\"> \"click me\"",
        "[unused]: <a href=\"data: text/html,x\">",
    ] {
        assert_eq!(
            sanitize_pure_text(blocked),
            Err(SafetyError::DataUriDisallowed),
            "must block obfuscated data URI: {blocked:?}"
        );
    }

    // Benign API prose, multi-line prose, code-span quotes, definition lists, emoji shortcodes,
    // non-URL HTML attributes, and spaced ratios after `data:` MUST NOT false-positive!
    for benign in [
        "Response data: application/json; charset=utf-8",
        "Accepted data: text/csv, application/json",
        r#"<abbr title="Response data: application/json; charset=utf-8">JSON</abbr>"#,
        "Raw data\n: values the agent collected",
        "Data\t: 42",
        "more data\n:rocket:",
        "Set `<input value=\"` to the output data:\ntext/plain, then `\">`",
        "See the data:\n1. item one\n2. item two",
        "Output data:\nfoo/bar summary without comma",
        "See data: read/write benchmark results",
        "Metadata: see data: 42 rows in benchmark.",
        "fn map<K, V>(x: K) -> V { todo }\ndata:\nfoo/bar",
        "Use &amp; and &#x1F680; in prose without data URIs.",
        // Benign HTML metadata and script/style comments must never false-positive.
        r#"<meta content="Response data: 42">"#,
        r#"<meta name="description" content="Response data: 42, application/json; charset=utf-8">"#,
        r#"<meta name="d" content="2 data: none">"#,
        r#"<script>// Response data: none</script>"#,
        r#"<script>console.log("data: none, ok")</script>"#,
        "<script>// Response data: none; x = 1\nconst y = \"Response data: 42\";</script>",
        r#"<script>/* Response data: text/csv, 42 */ const ok = "hello\é";</script>"#,
        r#"<style>/* Response data: none; */ body::after { content: "Response data: 42"; }</style>"#,
        r#"<style>p::after{content:"see url(data:x)"}</style>"#,
        r#"<span style="content:'data: text/plain'">x</span>"#,
        r#"<noscript>Please enable JavaScript. Response data: 42</noscript>"#,
        r#"<math><mi>x</mi><mo>+</mo><mn>1</mn></math>"#,
        r#"<math><title>Formula &amp; Notes</title><mi>x</mi></math>"#,
        r#"<math><style>.a{color:blue}</style><mi>x</mi></math>"#,
        r#"Code example: `<math><title>demo</title></math>`"#,
    ] {
        assert!(
            sanitize_pure_text(benign).is_ok(),
            "benign prose must not false-positive as data URI: {benign:?}"
        );
    }

    // Worst-case 64 KiB of entity/tag/raw-text noise stays strictly linear-time O(N).
    let entity_noise = "&#00000;".repeat(bba_safety::MAX_TEXT_BYTES / 8);
    let t0 = std::time::Instant::now();
    assert!(sanitize_pure_text(&entity_noise).is_ok());
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(500),
        "entity decoding must stay linear O(N)"
    );
    let noscript_noise = "<noscript>".repeat(bba_safety::MAX_TEXT_BYTES / 10);
    let t1 = std::time::Instant::now();
    assert!(sanitize_pure_text(&noscript_noise).is_ok());
    assert!(
        t1.elapsed() < std::time::Duration::from_millis(500),
        "unclosed raw-text/noscript scanning must stay linear O(N)"
    );
    // Repeated unclosed `<style>` inside foreign `<math>` (with no `data:` scheme) MUST stay
    // strictly O(N) (never quadratic) and accept cleanly.
    let mut math_style_noise = String::from("<div><math>");
    while math_style_noise.len() + "<style>".len() <= bba_safety::MAX_TEXT_BYTES {
        math_style_noise.push_str("<style>");
    }
    let t2 = std::time::Instant::now();
    assert!(sanitize_pure_text(&math_style_noise).is_ok());
    assert!(
        t2.elapsed() < std::time::Duration::from_millis(500),
        "repeated unclosed foreign <math><style> scanning must stay linear O(N)"
    );
    // Repeated unterminated `url(` in CSS (`<style>` and `style=` attr, with prose quotes + inline
    // fragment triggering multiple render passes) MUST stay strictly O(N) (never quadratic).
    let mut url_noise_style = String::from("Quote \"x\" <p><style>");
    while url_noise_style.len() + "url(".len() + 16 <= bba_safety::MAX_TEXT_BYTES {
        url_noise_style.push_str("url(");
    }
    url_noise_style.push_str("</style></p>");
    let t3 = std::time::Instant::now();
    assert!(sanitize_pure_text(&url_noise_style).is_ok());
    assert!(
        t3.elapsed() < std::time::Duration::from_millis(500),
        "repeated unterminated CSS url( scanning must stay linear O(N), took {:?}",
        t3.elapsed()
    );
    let mut url_noise_attr = String::from("Quote \"x\" <div style=\"");
    while url_noise_attr.len() + "url(".len() + 10 <= bba_safety::MAX_TEXT_BYTES {
        url_noise_attr.push_str("url(");
    }
    url_noise_attr.push_str("\">x</div>");
    let t4 = std::time::Instant::now();
    assert!(sanitize_pure_text(&url_noise_attr).is_ok());
    assert!(
        t4.elapsed() < std::time::Duration::from_millis(500),
        "repeated unterminated style= url( scanning must stay linear O(N), took {:?}",
        t4.elapsed()
    );
    // Benign 64 KiB wide GFM table with short rows + inline `<b>` MUST NOT blow up into 2.4 MB
    // of padded empty `<td></td>` cells or trip the fail-closed rendered-HTML size cap!
    let mut wide_table = String::from("<b>Table</b>\n\n|");
    for col in 0..100 {
        wide_table.push_str(&format!("c{col}|"));
    }
    wide_table.push_str("\n|");
    for _ in 0..100 {
        wide_table.push_str("-|");
    }
    wide_table.push('\n');
    while wide_table.len() + "|a|\n".len() <= bba_safety::MAX_TEXT_BYTES {
        wide_table.push_str("|a|\n");
    }
    let t5 = std::time::Instant::now();
    assert!(
        sanitize_pure_text(&wide_table).is_ok(),
        "benign wide padded GFM table must not false-positive"
    );
    assert!(
        t5.elapsed() < std::time::Duration::from_millis(500),
        "wide GFM table scanning must stay fast, took {:?}",
        t5.elapsed()
    );
    // Heavy `&lt;` expansion pushing rendered HTML past 128 KiB MUST NOT fail open!
    let mut heavy_lt_payload =
        String::from(r#"x <style>*{background:url(data:image\/png;base64,iVBORw0KGgo=)}</style>"#);
    heavy_lt_payload.push_str("\n\n");
    heavy_lt_payload.push_str(&"<".repeat(40_000));
    assert_eq!(
        sanitize_pure_text(&heavy_lt_payload),
        Err(SafetyError::DataUriDisallowed),
        "rendered HTML expansion from 40k `<` chars must never bypass data URI scanning"
    );
    // Foreign `<math><style>` with embedded `<img>` media tag is still caught.
    assert_eq!(
        sanitize_pure_text(
            r#"<math><style><img src="data:image/svg+xml;base64,AAAA"></style></math>"#
        ),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Img,
        })
    );

    // Ordinary non-media HTML form input followed by a regular link MUST NOT false-positive!
    assert!(sanitize_pure_text(
        r#"Doc snippet: <input type="text" name="q"> and <a href="https://example.org">docs</a>"#
    )
    .is_ok());
    // Ordinary Rust type expressions containing `Image`/`Source`/`Input` MUST NOT false-positive!
    assert!(sanitize_pure_text("fn decode<Image, Source>(i: Input<Source>) -> Image").is_ok());
    // Read mode accepts bare generic forms (`List<Object>`, `<Picture>`, `<Video>`, `<Audio>`, `<Embed>`),
    // while attribute-bearing tags (`<object data=...>`, `<embed src=...>`) remain refused on read too.
    assert_eq!(
        sanitize_pure_text_for_read("Use List<Object>, Box<Audio>, <Video>, <Picture>, <Embed>")
            .as_deref(),
        Ok("Use List<Object>, Box<Audio>, <Video>, <Picture>, <Embed>")
    );
    assert_eq!(
        sanitize_pure_text_for_read(r#"<object data="https://example.invalid/a.swf"></object>"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Object,
        })
    );
    assert_eq!(
        sanitize_pure_text_for_read(r#"<embed src="https://example.invalid/a.svg">"#),
        Err(SafetyError::InlineMediaEmbed {
            tag: MediaEmbedTag::Embed,
        })
    );
}

#[test]
fn strips_c1_controls_variation_selectors_and_hangul_fillers() {
    let payload = concat!(
        "Clean",
        "\u{0085}",  // C1 Next Line
        "\u{009B}",  // C1 CSI
        "\u{FE0E}",  // Variation Selector-15
        "\u{FE0F}",  // Variation Selector-16
        "\u{E0100}", // Variation Selector Supplement
        "\u{115F}",  // Hangul Choseong Filler
        "\u{3164}",  // Hangul Filler
        "Text"
    );
    let sanitized =
        sanitize_pure_text(payload).expect("invisible Unicode must be stripped cleanly");
    assert_eq!(sanitized, "CleanText");
}

#[test]
fn outbound_dlp_blocks_expanded_provider_tokens_jwts_and_bba_sessions() {
    let blocked_samples = [
        concat!("token ", "sk-proj-", "abcdefghijklmnopqrstuvwxyz123456"),
        concat!("oauth ", "gho_", "1234567890abcdefghijklmnopqrstuvwxyz"),
        concat!("hugging face ", "hf_", "abcdefghijklmnopqrstuvwxyz12345678"),
        concat!("gitlab ", "glpat-", "1234567890abcdefghij"),
        concat!(
            "jwt ",
            "eyJ",
            "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ),
        "session bba_sess_0123456789abcdef0123456789abcdef",
    ];
    for sample in blocked_samples {
        assert!(
            scan_outbound_dlp(sample).is_err(),
            "outbound DLP must block secret sample: {sample}"
        );
    }

    assert!(
        scan_outbound_dlp("Normal engineering discussion with SHA-384 metrics and RFC 9420.")
            .is_ok()
    );
}
