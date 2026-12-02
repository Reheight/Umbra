//! Markdown → sanitized HTML. Rendering happens in Rust (not the webview) so
//! that untrusted message text never reaches the DOM unsanitized.

use pulldown_cmark::{Options, Parser, html};

pub fn render(text: &str) -> String {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_TASKLISTS);
    let parser = Parser::new_ext(text, opts).map(|ev| match ev {
        // Treat raw HTML in messages as text.
        pulldown_cmark::Event::Html(s) | pulldown_cmark::Event::InlineHtml(s) => pulldown_cmark::Event::Text(s),
        e => e,
    });
    let mut out = String::with_capacity(text.len() * 2);
    html::push_html(&mut out, parser);
    ammonia::Builder::default()
        .url_schemes(["https", "http", "mailto"].into())
        .link_rel(Some("noopener noreferrer nofollow"))
        .set_tag_attribute_value("a", "target", "_blank")
        .rm_tags(["img"])
        .clean(&out)
        .to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sanitizes() {
        let h = super::render("**hi** <script>alert(1)</script> [x](javascript:alert(1)) ![i](http://t/x.png)");
        assert!(h.contains("<strong>hi</strong>"));
        assert!(!h.contains("<script"));
        assert!(!h.contains("javascript:"));
        assert!(!h.contains("<img"));
    }
}
