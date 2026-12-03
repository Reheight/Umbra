//! Markdown → sanitized HTML. Rendering happens in Rust (not the webview) so
//! that untrusted message text never reaches the DOM unsanitized.

use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, TagEnd, html};

/// A name that can be mentioned with `@name`. `me` marks names that address
/// the local user (their own name, or `everyone` from someone allowed to).
pub struct Mention {
    pub name: String,
    pub me: bool,
}

/// A custom emoji written in a message as `<:name:id>` (`<a:name:id>` when
/// animated), `id` being 32 hex digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmojiToken {
    pub name: String,
    pub id: String,
    pub animated: bool,
    /// The token as written.
    pub raw: String,
}

/// Placeholders for emoji tokens while markdown is parsed: private-use
/// characters, removed from the input first so they cannot be forged.
const PH_OPEN: char = '\u{E000}';
const PH_CLOSE: char = '\u{E001}';

/// The emoji tokens in `text`, in order.
pub fn emoji_tokens(text: &str) -> Vec<EmojiToken> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find('<') {
        let at = i + off;
        i = at + 1;
        if let Some(t) = token_at(&text[at..]) {
            i = at + t.raw.len();
            out.push(t);
        }
    }
    out
}

fn token_at(s: &str) -> Option<EmojiToken> {
    let (animated, rest) = if let Some(r) = s.strip_prefix("<a:") { (true, r) } else { (false, s.strip_prefix("<:")?) };
    let colon = rest.find(':')?;
    let name = &rest[..colon];
    if !umbra_ledger::valid_emoji_name(name) {
        return None;
    }
    let id = rest.get(colon + 1..colon + 33)?;
    if !id.bytes().all(|b| b.is_ascii_hexdigit()) || rest.as_bytes().get(colon + 33) != Some(&b'>') {
        return None;
    }
    let len = s.len() - rest.len() + colon + 34;
    Some(EmojiToken { name: name.to_owned(), id: id.to_ascii_lowercase(), animated, raw: s[..len].to_owned() })
}

/// A reaction's key: a custom emoji token as is, anything else cut to 16
/// characters.
pub fn reaction_key(s: &str) -> String {
    match token_at(s) {
        Some(t) if t.raw.len() == s.len() => t.raw,
        _ => s.chars().take(16).collect(),
    }
}

/// Swap emoji tokens for placeholders (`PH_OPEN index PH_CLOSE`).
fn hide_tokens(text: &str) -> (String, Vec<EmojiToken>) {
    let text: String = text.chars().filter(|c| *c != PH_OPEN && *c != PH_CLOSE).collect();
    let toks = emoji_tokens(&text);
    let mut out = text.clone();
    for (i, t) in toks.iter().enumerate() {
        out = out.replacen(&t.raw, &format!("{PH_OPEN}{i}{PH_CLOSE}"), 1);
    }
    (out, toks)
}

/// Put the tokens back as written (inside code).
fn show_tokens(s: &str, toks: &[EmojiToken]) -> String {
    let mut out = s.to_owned();
    for (i, t) in toks.iter().enumerate() {
        out = out.replace(&format!("{PH_OPEN}{i}{PH_CLOSE}"), &t.raw);
    }
    out
}

pub fn render(text: &str) -> String {
    render_with(text, &[]).0
}

/// Render, highlighting `@name` for the given names. Returns the HTML and
/// whether any mention addressed the local user.
pub fn render_with(text: &str, mentions: &[Mention]) -> (String, bool) {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_TASKLISTS);
    // Longest first, so "@Ann Lee" wins over "@Ann".
    let mut names: Vec<&Mention> = mentions.iter().filter(|m| !m.name.is_empty()).collect();
    names.sort_by_key(|m| std::cmp::Reverse(m.name.chars().count()));
    let mut hit_me = false;
    let mut in_code = false;
    let mut in_link = false;
    // `||hidden||` spoilers, only when the message has a matching pair.
    let mut sp = Spoiler { enabled: text.matches("||").count() >= 2, open: false };
    let (hidden, toks) = hide_tokens(text);
    // A message of nothing but custom emojis shows them large.
    let jumbo = !toks.is_empty() && toks.len() <= 27 && {
        let mut rest = hidden.clone();
        for i in 0..toks.len() {
            rest = rest.replacen(&format!("{PH_OPEN}{i}{PH_CLOSE}"), "", 1);
        }
        rest.trim().is_empty()
    };
    let emo = Emo { toks: &toks, jumbo };
    let mut events = Vec::new();
    for ev in Parser::new_ext(&hidden, opts) {
        match ev {
            // Treat raw HTML in messages as text.
            Event::Html(s) | Event::InlineHtml(s) => events.push(Event::Text(CowStr::from(show_tokens(&s, &toks)))),
            Event::Code(s) => events.push(Event::Code(CowStr::from(show_tokens(&s, &toks)))),
            Event::Text(s) if in_code => events.push(Event::Text(CowStr::from(show_tokens(&s, &toks)))),
            Event::Start(Tag::CodeBlock(k)) => {
                in_code = true;
                events.push(Event::Start(Tag::CodeBlock(k)));
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code = false;
                events.push(Event::End(TagEnd::CodeBlock));
            }
            Event::Start(Tag::Link { link_type, dest_url, title, id }) => {
                in_link = true;
                events.push(Event::Start(Tag::Link { link_type, dest_url, title, id }));
            }
            Event::End(TagEnd::Link) => {
                in_link = false;
                events.push(Event::End(TagEnd::Link));
            }
            Event::Text(s) => push_text(&s, &names, &emo, in_link, &mut sp, &mut events, &mut hit_me),
            // A spoiler never runs past the end of its block.
            Event::End(end @ (TagEnd::Paragraph | TagEnd::Heading(_) | TagEnd::Item | TagEnd::TableCell | TagEnd::BlockQuote(_))) => {
                if sp.open {
                    events.push(Event::InlineHtml(CowStr::from("</span>")));
                    sp.open = false;
                }
                events.push(Event::End(end));
            }
            e => events.push(e),
        }
    }
    let mut out = String::with_capacity(text.len() * 2);
    html::push_html(&mut out, events.into_iter());
    let clean = ammonia::Builder::default()
        .url_schemes(["https", "http", "mailto", "umbra"].into())
        .link_rel(Some("noopener noreferrer nofollow"))
        .set_tag_attribute_value("a", "target", "_blank")
        .rm_tags(["img"])
        .add_allowed_classes("span", ["mention", "me", "spoiler", "cemoji", "jumbo"])
        .add_tag_attributes("span", ["data-e", "title"])
        .clean(&out)
        .to_string();
    (clean, hit_me)
}

/// If `rest` starts with `name` (ignoring case) followed by a word boundary,
/// return how many bytes of `rest` the name covers.
fn match_name(rest: &str, name: &str) -> Option<usize> {
    let mut it = rest.char_indices();
    let mut end = 0;
    for nc in name.chars() {
        let (i, rc) = it.next()?;
        if !rc.to_lowercase().eq(nc.to_lowercase()) {
            return None;
        }
        end = i + rc.len_utf8();
    }
    match rest[end..].chars().next() {
        Some(c) if c.is_alphanumeric() || c == '_' => None,
        _ => Some(end),
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

struct Spoiler {
    enabled: bool,
    open: bool,
}

const URL_STARTS: [&str; 3] = ["https://", "http://", "umbra://"];

/// The length of a bare URL at the start of `s`, without trailing punctuation.
fn url_len(s: &str) -> usize {
    let end = s.find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '|' | PH_OPEN)).unwrap_or(s.len());
    let mut u = &s[..end];
    while let Some(c) = u.chars().last() {
        if matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')' | '\'' | ']') {
            u = &u[..u.len() - c.len_utf8()];
        } else {
            break;
        }
    }
    u.len()
}

struct Emo<'t> {
    toks: &'t [EmojiToken],
    jumbo: bool,
}

/// Text outside code: spoiler markers, bare links, custom emojis and mentions.
#[allow(clippy::too_many_arguments)]
fn push_text<'a>(s: &str, names: &[&Mention], emo: &Emo, in_link: bool, sp: &mut Spoiler, events: &mut Vec<Event<'a>>, hit_me: &mut bool) {
    let words = |t: &str, events: &mut Vec<Event<'a>>, hit_me: &mut bool| {
        if t.is_empty() {
            return;
        }
        if !names.is_empty() && t.contains('@') {
            split_mentions(t, names, events, hit_me)
        } else {
            events.push(Event::Text(CowStr::from(t.to_owned())))
        }
    };
    let plain = |t: &str, events: &mut Vec<Event<'a>>, hit_me: &mut bool| {
        let mut rest = t;
        while let Some(a) = rest.find(PH_OPEN) {
            words(&rest[..a], events, hit_me);
            let after = &rest[a + PH_OPEN.len_utf8()..];
            let Some(b) = after.find(PH_CLOSE) else { break };
            if let Some(tok) = after[..b].parse::<usize>().ok().and_then(|i| emo.toks.get(i)) {
                let class = if emo.jumbo { "cemoji jumbo" } else { "cemoji" };
                let name = escape(&tok.name);
                events.push(Event::InlineHtml(CowStr::from(format!(
                    "<span class=\"{class}\" data-e=\"{}\" title=\":{name}:\">:{name}:</span>",
                    tok.id
                ))));
            }
            rest = &after[b + PH_CLOSE.len_utf8()..];
        }
        words(rest, events, hit_me);
    };
    let mut rest = s;
    loop {
        let spoiler = if sp.enabled { rest.find("||") } else { None };
        let link = if in_link {
            None
        } else {
            URL_STARTS
                .iter()
                .filter_map(|p| {
                    let i = rest.find(p)?;
                    let boundary = rest[..i].chars().next_back().is_none_or(|c| !c.is_alphanumeric());
                    (boundary && url_len(&rest[i..]) > p.len()).then_some(i)
                })
                .min()
        };
        match (spoiler, link) {
            (Some(a), l) if l.is_none_or(|l| a < l) => {
                plain(&rest[..a], events, hit_me);
                events.push(Event::InlineHtml(CowStr::from(if sp.open { "</span>" } else { "<span class=\"spoiler\">" })));
                sp.open = !sp.open;
                rest = &rest[a + 2..];
            }
            (_, Some(l)) => {
                plain(&rest[..l], events, hit_me);
                let n = url_len(&rest[l..]);
                let url = escape(&rest[l..l + n]);
                events.push(Event::InlineHtml(CowStr::from(format!("<a href=\"{url}\">{url}</a>"))));
                rest = &rest[l + n..];
            }
            _ => {
                plain(rest, events, hit_me);
                return;
            }
        }
    }
}

fn split_mentions<'a>(s: &str, names: &[&Mention], events: &mut Vec<Event<'a>>, hit_me: &mut bool) {
    let mut plain_from = 0;
    let mut i = 0;
    while let Some(off) = s[i..].find('@') {
        let at = i + off;
        i = at + 1;
        let boundary = s[..at].chars().next_back().is_none_or(|c| !c.is_alphanumeric());
        if !boundary {
            continue;
        }
        let Some((m, len)) = names.iter().find_map(|m| match_name(&s[at + 1..], &m.name).map(|l| (m, l))) else {
            continue;
        };
        if at > plain_from {
            events.push(Event::Text(CowStr::from(s[plain_from..at].to_owned())));
        }
        let shown = &s[at..at + 1 + len];
        let class = if m.me { "mention me" } else { "mention" };
        events.push(Event::InlineHtml(CowStr::from(format!("<span class=\"{class}\">{}</span>", escape(shown)))));
        *hit_me |= m.me;
        i = at + 1 + len;
        plain_from = i;
    }
    if plain_from < s.len() {
        events.push(Event::Text(CowStr::from(s[plain_from..].to_owned())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes() {
        let h = render("**hi** <script>alert(1)</script> [x](javascript:alert(1)) ![i](http://t/x.png)");
        assert!(h.contains("<strong>hi</strong>"));
        assert!(!h.contains("<script"));
        assert!(!h.contains("javascript:"));
        assert!(!h.contains("<img"));
    }

    fn names() -> Vec<Mention> {
        vec![
            Mention { name: "Ann".into(), me: false },
            Mention { name: "Ann Lee".into(), me: true },
            Mention { name: "<b>x".into(), me: false },
        ]
    }

    #[test]
    fn mentions_are_highlighted_and_flagged() {
        let (h, me) = render_with("hey @ann lee, and @Ann too", &names());
        assert!(h.contains("<span class=\"mention me\">@ann lee</span>"), "{h}");
        assert!(h.contains("<span class=\"mention\">@Ann</span> too"), "{h}");
        assert!(me);
        let (_, me) = render_with("hey @Ann", &names());
        assert!(!me);
    }

    #[test]
    fn mentions_need_word_boundaries_and_skip_code() {
        let (h, me) = render_with("mail@ann lee.example @annabel `@ann lee`\n\n```\n@ann lee\n```", &names());
        assert!(!h.contains("mention"), "{h}");
        assert!(!me);
    }

    #[test]
    fn spoilers_and_bare_links() {
        let h = render("look ||the end|| and https://example.com/a?b=1. or umbra://msg/ab/cd/ef");
        assert!(h.contains("<span class=\"spoiler\">the end</span>"), "{h}");
        assert!(h.contains("<a href=\"https://example.com/a?b=1\""), "{h}");
        assert!(h.contains("href=\"umbra://msg/ab/cd/ef\""), "{h}");
        // A lone marker is just text; code is left alone.
        assert!(render("a || b").contains("a || b"));
        assert!(!render("`||x||` https://x.y").contains("spoiler"));
        // An unclosed spoiler stops at the end of its paragraph.
        let h = render("||a\n\nb||");
        assert!(h.contains("<p><span class=\"spoiler\">a</span></p>"), "{h}");
        // Links inside explicit links are not doubled; javascript: stays out.
        let h = render("[site](https://example.com) javascript://x");
        assert_eq!(h.matches("<a ").count(), 1, "{h}");
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn custom_emojis_render_outside_code() {
        let h = render(&format!("nice <:party_cat:{ID}> and <a:spin:{}> `<:party_cat:{ID}>`", ID.to_uppercase()));
        assert!(h.contains(&format!("<span class=\"cemoji\" data-e=\"{ID}\" title=\":party_cat:\">:party_cat:</span>")), "{h}");
        assert!(h.contains(&format!("data-e=\"{ID}\" title=\":spin:\"")), "{h}");
        assert!(h.contains(&format!("<code>&lt;:party_cat:{ID}&gt;</code>")), "{h}");
        assert!(!h.contains("jumbo"), "{h}");
        let h = render(&format!("```\n<:party_cat:{ID}>\n```"));
        assert!(!h.contains("cemoji"), "{h}");
        assert!(h.contains(&format!("&lt;:party_cat:{ID}&gt;")), "{h}");
    }

    #[test]
    fn emoji_only_messages_are_jumbo() {
        let h = render(&format!(" <:a1:{ID}><:b2:{ID}> "));
        assert_eq!(h.matches("cemoji jumbo").count(), 2, "{h}");
    }

    #[test]
    fn malformed_or_forged_emojis_stay_text() {
        for t in ["<:x:0123456789abcdef0123456789abcdef>", "<:ok:0123>", "<:ok:0123456789abcdef0123456789abcdeg>", "<:bad-name:0123456789abcdef0123456789abcdef>"] {
            assert!(!render(t).contains("cemoji"), "{t}");
        }
        // Typed spans and placeholder characters can't make one.
        let h = render(&format!("<span class=\"cemoji\" data-e=\"{ID}\" onclick=\"x()\">a</span> \u{E000}0\u{E001}"));
        assert!(!h.contains("<span"), "{h}");
        let h = render(&format!("<:ok\u{E000}:{ID}>"));
        assert!(h.contains("cemoji"), "{h}");
        assert_eq!(reaction_key(&format!("<:ok:{ID}>")).len(), 38);
        assert_eq!(reaction_key("abcdefghijklmnopqrstuvwxyz"), "abcdefghijklmnop");
    }

    #[test]
    fn mention_markup_cannot_inject_html() {
        let (h, _) = render_with("@<b>x <span class=\"mention me\" onclick=\"x()\">fake</span>", &names());
        assert!(!h.contains("<b>"), "{h}");
        // Typed markup is shown as text; it never becomes a real mention span.
        assert!(!h.contains("<span"), "{h}");
        assert_eq!(escape("<b>\"&"), "&lt;b&gt;&quot;&amp;");
    }
}
