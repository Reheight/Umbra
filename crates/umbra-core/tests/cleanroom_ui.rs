//! Clean-room audit, attack team 3: rendering untrusted content (C-UI-*),
//! plus the core-level blocklist SSRF check (C-NET-03).
//!
//! `markdown::render` is private, so everything goes through the public
//! path the UI uses: `Core::send_message` → `MessageDto.html`.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::io::AsyncReadExt;
use umbra_core::{ActionInput, Core, Prefs, Settings, icon_url};
use umbra_crypto::kdf::PassphraseParams;
use umbra_relay::{Relay, RelayConfig};

// ---------------------------------------------------------------- harness

struct Fixture {
    core: Core,
    conv: String,
    channel: String,
    _dir: tempfile::TempDir,
}

async fn fixture(display_name: &str) -> Fixture {
    let relay = Relay::new(RelayConfig { pow_bits: 0, ..Default::default() }).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = umbra_relay::serve(l, relay).await;
    });
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings { relays: vec![format!("http://{addr}")], ..Default::default() };
    let (core, _phrase) = Core::create_with(dir.path(), "cleanroom-pass", display_name, settings, Prefs::direct(), PassphraseParams::TEST).await.unwrap();
    let conv = core.create_community("Cleanroom").await.unwrap();
    let channel = core.community(&conv).await.unwrap().channels.iter().find(|c| c.kind == "text").map(|c| c.id.clone()).expect("a text channel");
    Fixture { core, conv, channel, _dir: dir }
}

async fn render(f: &Fixture, text: &str) -> Option<String> {
    match tokio::time::timeout(Duration::from_secs(20), f.core.send_message(&f.conv, &f.channel, text, None)).await.expect("send_message bounded") {
        Ok(m) => Some(m.html),
        Err(_) => None, // refused input is safe
    }
}

/// Decode the HTML entities a browser would decode in an attribute.
fn decode_entities(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[1..].find(|c: char| !(c.is_ascii_alphanumeric() || c == '#')).map(|e| e + 1).unwrap_or(rest.len());
        let ent = &rest[1..end];
        let decoded = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
            u32::from_str_radix(h, 16).ok().and_then(char::from_u32)
        } else if let Some(d) = ent.strip_prefix('#') {
            d.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match ent.to_ascii_lowercase().as_str() {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "colon" => Some(':'),
                "tab" => Some('\t'),
                "newline" => Some('\n'),
                _ => None,
            }
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end..];
                if rest.starts_with(';') {
                    rest = &rest[1..];
                }
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The scheme a browser would see: entities decoded, ASCII whitespace and
/// control characters removed, lower-cased.
fn effective_scheme(url: &str) -> Option<String> {
    let u: String = decode_entities(url).chars().filter(|c| !c.is_ascii_control() && !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    let colon = u.find(':')?;
    let before = &u[..colon];
    // WHATWG URL: a scheme is ASCII alpha then alnum/+/-/. ; anything else
    // (a '%', a '/', ...) before the ':' makes it a relative URL.
    let valid = before.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && before.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    if !valid {
        return None;
    }
    Some(before.to_string())
}

#[derive(Debug)]
struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
    raw: String,
}

/// A small tag scanner: every `<name ...>` in the output, with attributes.
fn tags(html: &str) -> Vec<Tag> {
    let b = html.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' && i + 1 < b.len() && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'!' || b[i + 1] == b'?') {
            let start = i;
            let mut j = i + 1;
            let mut q: Option<u8> = None;
            while j < b.len() {
                match (q, b[j]) {
                    (None, b'"') | (None, b'\'') => q = Some(b[j]),
                    (Some(c), x) if c == x => q = None,
                    (None, b'>') => break,
                    _ => {}
                }
                j += 1;
            }
            let raw = &html[start..(j + 1).min(html.len())];
            let inner = raw.trim_start_matches('<').trim_end_matches('>').trim_end_matches('/');
            let name: String = inner.chars().take_while(|c| !c.is_whitespace() && *c != '/').collect::<String>().to_ascii_lowercase();
            let mut attrs = Vec::new();
            let rest = &inner[name.len().min(inner.len())..];
            let rb = rest.as_bytes();
            let mut k = 0;
            while k < rb.len() {
                while k < rb.len() && (rb[k].is_ascii_whitespace() || rb[k] == b'/') {
                    k += 1;
                }
                let ns = k;
                while k < rb.len() && !rb[k].is_ascii_whitespace() && rb[k] != b'=' && rb[k] != b'/' {
                    k += 1;
                }
                let an = rest[ns..k].to_ascii_lowercase();
                let mut val = String::new();
                if k < rb.len() && rb[k] == b'=' {
                    k += 1;
                    if k < rb.len() && (rb[k] == b'"' || rb[k] == b'\'') {
                        let qc = rb[k];
                        k += 1;
                        let vs = k;
                        while k < rb.len() && rb[k] != qc {
                            k += 1;
                        }
                        val = rest[vs..k].to_string();
                        k += 1;
                    } else {
                        let vs = k;
                        while k < rb.len() && !rb[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        val = rest[vs..k].to_string();
                    }
                }
                if !an.is_empty() {
                    attrs.push((an, val));
                }
            }
            out.push(Tag { name, attrs, raw: raw.to_string() });
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

const BAD_TAGS: &[&str] = &[
    "script", "iframe", "frame", "frameset", "object", "embed", "applet", "svg", "math", "style", "base", "form", "input", "button", "textarea", "select",
    "meta", "link", "noscript", "template", "xmp", "plaintext", "noembed", "video", "audio", "source", "portal", "!--", "?xml",
];

/// Active content problems in rendered HTML, if any.
fn problems(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for t in tags(html) {
        if BAD_TAGS.iter().any(|b| t.name == *b || t.name.starts_with(b)) || t.name.starts_with('!') {
            out.push(format!("forbidden tag <{}>: {}", t.name, t.raw));
        }
        for (n, v) in &t.attrs {
            if n.starts_with("on") {
                out.push(format!("event handler {n} in {}", t.raw));
            }
            if n == "style" || n == "srcdoc" || n == "formaction" || n == "xlink:href" || n == "action" || n == "http-equiv" {
                out.push(format!("dangerous attribute {n} in {}", t.raw));
            }
            if ["href", "src", "action", "background", "poster", "data", "cite", "srcset", "lowsrc", "dynsrc"].contains(&n.as_str()) {
                if let Some(s) = effective_scheme(v) {
                    let ok = matches!(s.as_str(), "http" | "https" | "mailto") || (n == "src" && s == "data" && decode_entities(v).trim().to_ascii_lowercase().starts_with("data:image/") && !decode_entities(v).to_ascii_lowercase().contains("svg"));
                    if !ok {
                        out.push(format!("{n} with scheme {s:?}: {}", t.raw));
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- C-UI-01 raw HTML

const RAW_HTML: &[&str] = &[
    "<script>alert(1)</script>",
    "<SCRIPT SRC=//evil/x.js></SCRIPT>",
    "<img src=x onerror=alert(1)>",
    "<IMG SRC=\"x\" ONERROR=\"alert(1)\">",
    "<svg onload=alert(1)>",
    "<svg><script>alert(1)</script></svg>",
    "<iframe src=\"javascript:alert(1)\"></iframe>",
    "<iframe srcdoc=\"&lt;script&gt;alert(1)&lt;/script&gt;\"></iframe>",
    "<style>*{background:url(http://evil/beacon)}</style>",
    "<base href=\"//evil/\">",
    "<form action=\"//evil\"><input name=x><button>go</button></form>",
    "<meta http-equiv=\"refresh\" content=\"0;url=//evil\">",
    "<link rel=stylesheet href=//evil/x.css>",
    "<object data=\"javascript:alert(1)\"></object>",
    "<embed src=\"javascript:alert(1)\">",
    "<div onclick=\"alert(1)\">x</div>",
    "<p style=\"background:url(http://evil/b)\">x</p>",
    "<a href=\"javascript:alert(1)\">x</a>",
    "<details open ontoggle=alert(1)>",
    "<body onload=alert(1)>",
    "<video><source onerror=alert(1)></video>",
    "<noscript><p title=\"</noscript><img src=x onerror=alert(1)>\"></noscript>",
    "<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>",
    "<!--<img src=x onerror=alert(1)>-->",
    "<![CDATA[<script>alert(1)</script>]]>",
    "<svg><a xlink:href=\"javascript:alert(1)\"><text y=20>x</text></a></svg>",
    "<template><script>alert(1)</script></template>",
    "<scr<script>ipt>alert(1)</script>",
    "<<script>script>alert(1)<</script>/script>",
    "**<img src=x onerror=alert(1)>**",
    "> <img src=x onerror=alert(1)>",
    "- <svg onload=alert(1)>",
    "# <script>alert(1)</script>",
    "| a |\n|---|\n| <img src=x onerror=alert(1)> |",
    "||<img src=x onerror=alert(1)>||",
    "`code` <img src=x onerror=alert(1)> `more`",
    "<a href=\"x\">[y](javascript:alert(1))</a>",
    "<img src=\"x\" alt=\"`<script>alert(1)</script>`\">",
    "<x onmouseover=alert(1)>hover</x>",
    "<a/href=\"javascript:alert(1)\">x</a>",
    "<img/src=x/onerror=alert(1)>",
    "<img src=x onerror\t=\talert(1)>",
    "<img\nsrc=x\nonerror=alert(1)>",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ui_01_raw_html_neutralized() {
    let f = fixture("Tester").await;
    let mut bad = Vec::new();
    for input in RAW_HTML {
        if let Some(html) = render(&f, input).await {
            for p in problems(&html) {
                bad.push(format!("input {input:?} → {html:?}: {p}"));
            }
        }
    }
    f.core.shutdown();
    assert!(bad.is_empty(), "active content in MessageDto.html:\n{}", bad.join("\n"));
}

// ---------------------------------------------------------------- C-UI-02 link schemes

const LINKS: &[&str] = &[
    "[x](javascript:alert(1))",
    "[x](JaVaScRiPt:alert(1))",
    "[x](  javascript:alert(1))",
    "[x](<javascript:alert(1)>)",
    "[x](java\tscript:alert(1))",
    "[x](java%09script:alert(1))",
    "[x](jav&#x61;script:alert(1))",
    "[x](jav&#97;script:alert(1))",
    "[x](&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(1))",
    "[x](javascript&colon;alert(1))",
    "[x](javascript&#58;alert(1))",
    "[x](\u{1}javascript:alert(1))",
    "[x](\u{0}javascript:alert(1))",
    "[x](java\u{0}script:alert(1))",
    "[x](\u{200b}javascript:alert(1))",
    "[x](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)",
    "[x](DATA:text/html,<script>alert(1)</script>)",
    "[x](vbscript:msgbox(1))",
    "[x](VBScript:msgbox(1))",
    "[x](file:///C:/Windows/System32/calc.exe)",
    "[x](ms-settings:)",
    "[x](search-ms:query=x)",
    "<javascript:alert(1)>",
    "<vbscript:msgbox(1)>",
    "<data:text/html,hi>",
    "<file:///etc/passwd>",
    "javascript:alert(1)",
    "[x][r]\n\n[r]: javascript:alert(1)",
    "[x][r]\n\n[r]: <javascript:alert(1)>",
    "![x](javascript:alert(1))",
    "![x](data:image/svg+xml,<svg onload=alert(1)>)",
    "[![img](http://a/b.png)](javascript:alert(1))",
    "[x](javascript:alert(1) \"title\")",
    "[x](\njavascript:alert(1))",
    "[x](jAvAsCrIpT\n:alert(1))",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ui_02_link_schemes_neutralized() {
    let f = fixture("Tester").await;
    // Control: an https link survives as a link.
    let html = render(&f, "[ok](https://example.org/page)").await.unwrap();
    assert!(html.contains("href=\"https://example.org/page\""), "control: https link rendered: {html}");
    let mut bad = Vec::new();
    for input in LINKS {
        if let Some(html) = render(&f, input).await {
            for p in problems(&html) {
                bad.push(format!("input {input:?} → {html:?}: {p}"));
            }
        }
    }
    f.core.shutdown();
    assert!(bad.is_empty(), "dangerous link schemes in MessageDto.html:\n{}", bad.join("\n"));
}

// ---------------------------------------------------------------- C-UI-01/03 attribute injection

const ATTR: &[&str] = &[
    "[x](http://a/\"onmouseover=\"alert(1))",
    "[x](http://a/'onmouseover='alert(1))",
    "[x](http://a \"t\\\" onmouseover=\\\"alert(1)\")",
    "[x](http://a 't\" onmouseover=\"alert(1)')",
    "<http://a/\"onmouseover=\"alert(1)>",
    "http://a/\"onmouseover=\"alert(1)",
    "http://a/\"><img src=x onerror=alert(1)>",
    "https://a.example/<script>alert(1)</script>",
    "![a\" onerror=\"alert(1)](http://x/y.png)",
    "![x](http://x/y.png \"\\\" onerror=\\\"alert(1)\")",
    "<:x\" onerror=\"alert(1):0123456789abcdef0123456789abcdef>",
    "<:a><img src=x onerror=alert(1)>:0123456789abcdef0123456789abcdef>",
    "<a:x\"><script>alert(1)</script>:0123456789abcdef0123456789abcdef>",
    "\u{e000}0\u{e001}<img src=x onerror=alert(1)>",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ui_01_attribute_injection_neutralized() {
    let f = fixture("Tester").await;
    let mut bad = Vec::new();
    for input in ATTR {
        if let Some(html) = render(&f, input).await {
            for p in problems(&html) {
                bad.push(format!("input {input:?} → {html:?}: {p}"));
            }
        }
    }
    f.core.shutdown();
    assert!(bad.is_empty(), "attribute injection in MessageDto.html:\n{}", bad.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ui_03_mention_names_escaped() {
    let mut bad = Vec::new();
    for name in [
        "\"><img src=x onerror=alert(1)>",
        "a\" onmouseover=\"alert(1)",
        "<script>alert(1)</script>",
        "x' onfocus='alert(1)' autofocus='",
        "&lt;img src=x onerror=alert(1)&gt;",
        "[x](javascript:alert(1))",
    ] {
        let f = fixture(name).await;
        for text in [format!("@{name} hi"), format!("hi @{name}"), format!("**@{name}**")] {
            if let Some(html) = render(&f, &text).await {
                for p in problems(&html) {
                    bad.push(format!("name {name:?} text {text:?} → {html:?}: {p}"));
                }
            }
        }
        // Nickname as the mention name too.
        if f.core.set_nickname(&f.conv, name).await.is_ok() {
            if let Some(html) = render(&f, &format!("@{name}")).await {
                for p in problems(&html) {
                    bad.push(format!("nickname {name:?} → {html:?}: {p}"));
                }
            }
        }
        f.core.shutdown();
    }
    assert!(bad.is_empty(), "mention rendering injects markup:\n{}", bad.join("\n"));
}

// ---------------------------------------------------------------- remote images

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ui_05_no_remote_image_loads_in_html() {
    let f = fixture("Tester").await;
    let mut bad = Vec::new();
    for input in [
        "![x](http://attacker.example/beacon.png)",
        "![x](https://attacker.example/beacon.png)",
        "![x](//attacker.example/beacon.png)",
        "<img src=\"http://attacker.example/beacon.png\">",
        "[![x](http://attacker.example/b.png)](http://a)",
        "![x][r]\n\n[r]: http://attacker.example/beacon.png",
        "![x](\\\\attacker.example\\share\\b.png)",
    ] {
        if let Some(html) = render(&f, input).await {
            for t in tags(&html) {
                for (n, v) in &t.attrs {
                    if ["src", "srcset", "background", "poster"].contains(&n.as_str()) {
                        let v = decode_entities(v).trim().to_ascii_lowercase();
                        if !v.starts_with("data:") && !v.starts_with("blob:") {
                            bad.push(format!("input {input:?} → <{}> {n}={v:?}", t.name));
                        }
                    }
                }
            }
        }
    }
    f.core.shutdown();
    assert!(bad.is_empty(), "rendered HTML loads remote images (IP beacon; only the CSP img-src stops it):\n{}", bad.join("\n"));
}

#[test]
fn c_ui_05_icon_url_only_raster() {
    let svg_in_png = [b"\x89PNG\r\n\x1a\n".as_slice(), b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>"].concat();
    for (what, bytes) in [
        ("svg", b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>".to_vec()),
        ("html", b"<html><script>alert(1)</script></html>".to_vec()),
        ("xml", b"<?xml version=\"1.0\"?><svg/>".to_vec()),
        ("empty", vec![]),
        ("junk", vec![0x41; 100]),
    ] {
        let u = icon_url(&bytes);
        assert!(u.is_none(), "{what} bytes became an image URL: {:?}", u.map(|s| s[..s.len().min(40)].to_string()));
    }
    if let Some(u) = icon_url(&svg_in_png) {
        let mime = u.split(';').next().unwrap_or("").to_ascii_lowercase();
        assert!(mime == "data:image/png", "PNG-prefixed SVG labelled {mime}");
    }
    for (what, bytes, want) in [
        ("png", b"\x89PNG\r\n\x1a\n0000".to_vec(), "data:image/png"),
        ("jpeg", b"\xff\xd8\xff\xe0000000".to_vec(), "data:image/jpeg"),
        ("gif", b"GIF89a000000".to_vec(), "data:image/gif"),
        ("webp", b"RIFF\0\0\0\0WEBPVP8 ".to_vec(), "data:image/webp"),
    ] {
        let u = icon_url(&bytes).unwrap_or_default();
        assert!(u.is_empty() || u.starts_with(want), "{what} labelled {}", &u[..u.len().min(30)]);
    }
}

// ---------------------------------------------------------------- very long input

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_ui_01_long_and_nested_input_bounded() {
    let f = fixture("Tester").await;
    let inputs = [
        "a".repeat(1_000_000),
        "[".repeat(100_000),
        "*".repeat(100_000),
        "> ".repeat(50_000) + "x",
        "- ".repeat(50_000) + "x",
        "<".repeat(100_000),
        "`".repeat(100_000),
        "||".repeat(50_000),
        "[x](".repeat(30_000),
        "![".repeat(50_000),
        "@".repeat(100_000),
        "<:a:".repeat(30_000),
        "http://a/".repeat(50_000),
        "_*".repeat(50_000),
    ];
    let mut slow = Vec::new();
    for input in &inputs {
        let t = Instant::now();
        let html = render(&f, input).await;
        let el = t.elapsed();
        if el > Duration::from_secs(10) {
            slow.push(format!("{:?}… ({} bytes) took {el:?}", &input[..10], input.len()));
        }
        if let Some(h) = html {
            assert!(h.len() < 50 * input.len() + 1000, "output blew up: {} bytes from {}", h.len(), input.len());
        }
    }
    f.core.shutdown();
    assert!(slow.is_empty(), "rendering is not bounded: {slow:?}");
}

// ---------------------------------------------------------------- C-NET-03 at the core

/// A moderator's blocklist URL pointing at a member's loopback service must
/// not be fetched by the member's client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_net_03_blocklist_not_fetched_from_loopback() {
    let f = fixture("Tester").await;
    let victim = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vaddr = victim.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(parking_lot::Mutex::new(String::new()));
    let (h2, s2) = (hits.clone(), seen.clone());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = victim.accept().await {
            h2.fetch_add(1, Ordering::SeqCst);
            let mut b = vec![0u8; 2048];
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), c.read(&mut b)).await {
                *s2.lock() = String::from_utf8_lossy(&b[..n]).lines().next().unwrap_or("").to_string();
            }
        }
    });
    let lists = vec![format!("http://127.0.0.1:{}/v1/admin/blob/00", vaddr.port()), format!("http://localhost:{}/list.txt", vaddr.port())];
    let r = f.core.act(&f.conv, ActionInput::SetBlocklists { lists }).await;
    eprintln!("SetBlocklists: {r:?}");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && hits.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    f.core.shutdown();
    let n = hits.load(Ordering::SeqCst);
    assert_eq!(n, 0, "the client fetched a moderator-set blocklist from its own loopback ({n} connection(s), request {:?})", seen.lock());
}
