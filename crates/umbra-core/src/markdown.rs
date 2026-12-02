//! Markdown → sanitized HTML. Rendering happens in Rust (not the webview) so
//! that untrusted message text never reaches the DOM unsanitized.

use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, TagEnd, html};

/// A name that can be mentioned with `@name`. `me` marks names that address
/// the local user (their own name, or `everyone` from someone allowed to).
pub struct Mention {
    pub name: String,
    pub me: bool,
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
    let mut events = Vec::new();
    for ev in Parser::new_ext(text, opts) {
        match ev {
            // Treat raw HTML in messages as text.
            Event::Html(s) | Event::InlineHtml(s) => events.push(Event::Text(s)),
            Event::Start(Tag::CodeBlock(k)) => {
                in_code = true;
                events.push(Event::Start(Tag::CodeBlock(k)));
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code = false;
                events.push(Event::End(TagEnd::CodeBlock));
            }
            Event::Text(s) if !in_code && !names.is_empty() && s.contains('@') => {
                split_mentions(&s, &names, &mut events, &mut hit_me)
            }
            e => events.push(e),
        }
    }
    let mut out = String::with_capacity(text.len() * 2);
    html::push_html(&mut out, events.into_iter());
    let clean = ammonia::Builder::default()
        .url_schemes(["https", "http", "mailto"].into())
        .link_rel(Some("noopener noreferrer nofollow"))
        .set_tag_attribute_value("a", "target", "_blank")
        .rm_tags(["img"])
        .add_allowed_classes("span", ["mention", "me"])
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
    fn mention_markup_cannot_inject_html() {
        let (h, _) = render_with("@<b>x <span class=\"mention me\" onclick=\"x()\">fake</span>", &names());
        assert!(!h.contains("<b>"), "{h}");
        // Typed markup is shown as text; it never becomes a real mention span.
        assert!(!h.contains("<span"), "{h}");
        assert_eq!(escape("<b>\"&"), "&lt;b&gt;&quot;&amp;");
    }
}
