//! Native Rust DOM extraction for readable plain text and Markdown.
//!
//! Runs directly against [`DomTree`] outside any untrusted page V8 realm so
//! page scripts cannot interfere with extracted content via prototype overrides
//! (e.g. `Node.prototype.childNodes`, `Element.prototype.getAttribute`, or
//! `String.prototype`), and uses iterative traversal with intrusive sibling
//! links so deeply nested documents never overflow the call stack.

use std::borrow::Cow;

use html5ever::LocalName;
use precomputed_hash::PrecomputedHash;

use crate::tree::{Attribute, DomTree, DomTreeInner, NodeData, NodeId};

/// Defense-in-depth node visit cap mirroring `DomTree::descendants`.
const MAX_NODES: usize = 5_000_000;

/// Output representation for [`extract`] and [`extract_document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Markdown,
}

/// Controls which HTML landmarks are included during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionPolicy {
    /// Omit site chrome (`nav`, `header`, `footer`, `aside`) in addition to
    /// non-content elements (`script`, `style`, `noscript`, `link`, `meta`,
    /// `template`).
    ReadableContent,
    /// Preserve semantic layout landmarks (`nav`, `header`, `footer`, `aside`)
    /// while still omitting non-content elements (`script`, `style`,
    /// `noscript`, `link`, `meta`, `template`).
    FullDocument,
}

/// Extract content from `root` in `dom` without executing page JavaScript.
pub fn extract(
    dom: &DomTree,
    root: NodeId,
    format: OutputFormat,
    policy: ExtractionPolicy,
) -> String {
    let inner = dom.borrow_inner();
    match format {
        OutputFormat::Text => extract_text_inner(&inner, root, policy),
        OutputFormat::Markdown => extract_markdown_inner(&inner, root, policy),
    }
}

/// Find the document's `<body>` (falling back to `<html>` or document root)
/// via a direct O(1) `document -> html -> body` child walk, falling back to
/// a full scan only if a synthetic tree nests `<body>` or `<html>` deeper.
fn find_document_extract_root(dom: &DomTree, inner: &DomTreeInner) -> NodeId {
    let doc = inner.document;
    let mut html_id: Option<NodeId> = None;
    let mut direct_body: Option<NodeId> = None;

    if let Some(doc_node) = inner.nodes.get(doc.index()).and_then(Option::as_ref) {
        let mut cursor = doc_node.first_child;
        let mut remaining = inner.nodes.len();
        while let Some(child_id) = cursor {
            if remaining == 0 {
                break;
            }
            remaining -= 1;
            let Some(child) = inner.nodes.get(child_id.index()).and_then(Option::as_ref) else {
                break;
            };
            if let NodeData::Element { name, .. } = &child.data {
                if name.local == local_name!("html")
                    || name.local.as_ref().eq_ignore_ascii_case("html")
                {
                    if html_id.is_none() {
                        html_id = Some(child_id);
                    }
                    let mut inner_cur = child.first_child;
                    let mut inner_rem = inner.nodes.len();
                    while let Some(gc_id) = inner_cur {
                        if inner_rem == 0 {
                            break;
                        }
                        inner_rem -= 1;
                        let Some(gc) = inner.nodes.get(gc_id.index()).and_then(Option::as_ref)
                        else {
                            break;
                        };
                        if let NodeData::Element { name: gc_name, .. } = &gc.data {
                            if gc_name.local == local_name!("body")
                                || gc_name.local.as_ref().eq_ignore_ascii_case("body")
                            {
                                return gc_id;
                            }
                        }
                        inner_cur = gc.next_sibling;
                    }
                } else if direct_body.is_none()
                    && (name.local == local_name!("body")
                        || name.local.as_ref().eq_ignore_ascii_case("body"))
                {
                    direct_body = Some(child_id);
                }
            }
            cursor = child.next_sibling;
        }
    }

    if let Some(body) = direct_body {
        return body;
    }
    if inner
        .element_name_hashes
        .contains(&local_name!("body").precomputed_hash())
    {
        if let Ok(Some(body)) = dom.query_selector("body") {
            return body;
        }
    }
    if let Some(html) = html_id {
        return html;
    }
    if inner
        .element_name_hashes
        .contains(&local_name!("html").precomputed_hash())
    {
        if let Ok(Some(html)) = dom.query_selector("html") {
            return html;
        }
    }
    doc
}

/// Extract content from the document's `<body>` (falling back to `<html>`
/// or the document root) without executing page JavaScript.
pub fn extract_document(
    dom: &DomTree,
    format: OutputFormat,
    policy: ExtractionPolicy,
) -> String {
    let inner = dom.borrow_inner();
    let root = find_document_extract_root(dom, &inner);
    match format {
        OutputFormat::Text => extract_text_inner(&inner, root, policy),
        OutputFormat::Markdown => extract_markdown_inner(&inner, root, policy),
    }
}

#[inline]
fn push_nl_capped(out: &mut String) {
    let b = out.as_bytes();
    if b.len() >= 2 && b[b.len() - 1] == b'\n' && b[b.len() - 2] == b'\n' {
        return;
    }
    out.push('\n');
}

#[inline]
fn push_str_nl_capped(out: &mut String, s: &str) {
    if let Some(rest) = s.strip_prefix('\n') {
        let b = out.as_bytes();
        if b.len() >= 2 && b[b.len() - 1] == b'\n' && b[b.len() - 2] == b'\n' {
            out.push_str(rest);
            return;
        }
        if rest.starts_with('\n') && b.last() == Some(&b'\n') {
            out.push_str(rest);
            return;
        }
    }
    out.push_str(s);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextTagKind {
    SkipAlways,
    SkipReadable,
    Block,
    Inline,
}

#[inline]
fn classify_text_tag_str(tag: &str) -> TextTagKind {
    match tag {
        "script" | "style" | "noscript" | "link" | "meta" | "template" => TextTagKind::SkipAlways,
        "nav" | "header" | "footer" | "aside" => TextTagKind::SkipReadable,
        "div" | "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "li" | "tr" | "br" | "hr"
        | "blockquote" | "pre" | "section" | "article" | "main" | "figure" | "figcaption"
        | "table" | "thead" | "tbody" | "tfoot" | "dl" | "dt" | "dd" | "ul" | "ol" => {
            TextTagKind::Block
        }
        _ => TextTagKind::Inline,
    }
}

#[inline]
fn classify_text_tag(local: &LocalName) -> TextTagKind {
    match *local {
        local_name!("script")
        | local_name!("style")
        | local_name!("noscript")
        | local_name!("link")
        | local_name!("meta")
        | local_name!("template") => TextTagKind::SkipAlways,
        local_name!("nav")
        | local_name!("header")
        | local_name!("footer")
        | local_name!("aside") => TextTagKind::SkipReadable,
        local_name!("div")
        | local_name!("p")
        | local_name!("h1")
        | local_name!("h2")
        | local_name!("h3")
        | local_name!("h4")
        | local_name!("h5")
        | local_name!("h6")
        | local_name!("li")
        | local_name!("tr")
        | local_name!("br")
        | local_name!("hr")
        | local_name!("blockquote")
        | local_name!("pre")
        | local_name!("section")
        | local_name!("article")
        | local_name!("main")
        | local_name!("figure")
        | local_name!("figcaption")
        | local_name!("table")
        | local_name!("thead")
        | local_name!("tbody")
        | local_name!("tfoot")
        | local_name!("dl")
        | local_name!("dt")
        | local_name!("dd")
        | local_name!("ul")
        | local_name!("ol") => TextTagKind::Block,
        local_name!("span")
        | local_name!("a")
        | local_name!("button")
        | local_name!("label")
        | local_name!("input")
        | local_name!("select")
        | local_name!("option")
        | local_name!("form")
        | local_name!("strong")
        | local_name!("em")
        | local_name!("b")
        | local_name!("i")
        | local_name!("code")
        | local_name!("td")
        | local_name!("th")
        | local_name!("img")
        | local_name!("body")
        | local_name!("html") => TextTagKind::Inline,
        _ => {
            let s = local.as_ref();
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                classify_text_tag_str(&s.to_ascii_lowercase())
            } else {
                TextTagKind::Inline
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MdTagKind {
    SkipAlways,
    SkipReadable,
    Heading(&'static str),
    Paragraph,
    Br,
    Hr,
    Strong,
    Em,
    Code,
    Pre,
    Blockquote,
    Link,
    Img,
    ListOrTable,
    Li,
    Tr,
    DivContainer,
    PlainContainer,
    PlainInline,
}

#[inline]
fn classify_md_tag_str(tag: &str) -> MdTagKind {
    match tag {
        "script" | "style" | "noscript" | "link" | "meta" | "template" => MdTagKind::SkipAlways,
        "nav" | "header" | "footer" | "aside" => MdTagKind::SkipReadable,
        "h1" => MdTagKind::Heading("\n# "),
        "h2" => MdTagKind::Heading("\n## "),
        "h3" => MdTagKind::Heading("\n### "),
        "h4" => MdTagKind::Heading("\n#### "),
        "h5" => MdTagKind::Heading("\n##### "),
        "h6" => MdTagKind::Heading("\n###### "),
        "p" => MdTagKind::Paragraph,
        "br" => MdTagKind::Br,
        "hr" => MdTagKind::Hr,
        "strong" | "b" => MdTagKind::Strong,
        "em" | "i" => MdTagKind::Em,
        "code" => MdTagKind::Code,
        "pre" => MdTagKind::Pre,
        "blockquote" => MdTagKind::Blockquote,
        "a" => MdTagKind::Link,
        "img" => MdTagKind::Img,
        "ul" | "ol" | "table" => MdTagKind::ListOrTable,
        "li" => MdTagKind::Li,
        "tr" => MdTagKind::Tr,
        "div" | "section" | "article" | "main" => MdTagKind::DivContainer,
        "body" | "html" | "thead" | "tbody" | "tfoot" | "dl" | "figure" => {
            MdTagKind::PlainContainer
        }
        _ => MdTagKind::PlainInline,
    }
}

#[inline]
fn classify_md_tag(local: &LocalName) -> MdTagKind {
    match *local {
        local_name!("div")
        | local_name!("section")
        | local_name!("article")
        | local_name!("main") => MdTagKind::DivContainer,
        local_name!("span")
        | local_name!("button")
        | local_name!("label")
        | local_name!("input")
        | local_name!("select")
        | local_name!("option")
        | local_name!("form")
        | local_name!("td")
        | local_name!("th") => MdTagKind::PlainInline,
        local_name!("p") => MdTagKind::Paragraph,
        local_name!("a") => MdTagKind::Link,
        local_name!("li") => MdTagKind::Li,
        local_name!("ul") | local_name!("ol") | local_name!("table") => MdTagKind::ListOrTable,
        local_name!("h1") => MdTagKind::Heading("\n# "),
        local_name!("h2") => MdTagKind::Heading("\n## "),
        local_name!("h3") => MdTagKind::Heading("\n### "),
        local_name!("h4") => MdTagKind::Heading("\n#### "),
        local_name!("h5") => MdTagKind::Heading("\n##### "),
        local_name!("h6") => MdTagKind::Heading("\n###### "),
        local_name!("nav")
        | local_name!("header")
        | local_name!("footer")
        | local_name!("aside") => MdTagKind::SkipReadable,
        local_name!("script")
        | local_name!("style")
        | local_name!("noscript")
        | local_name!("link")
        | local_name!("meta")
        | local_name!("template") => MdTagKind::SkipAlways,
        local_name!("strong") | local_name!("b") => MdTagKind::Strong,
        local_name!("em") | local_name!("i") => MdTagKind::Em,
        local_name!("code") => MdTagKind::Code,
        local_name!("pre") => MdTagKind::Pre,
        local_name!("blockquote") => MdTagKind::Blockquote,
        local_name!("br") => MdTagKind::Br,
        local_name!("hr") => MdTagKind::Hr,
        local_name!("img") => MdTagKind::Img,
        local_name!("tr") => MdTagKind::Tr,
        local_name!("body")
        | local_name!("html")
        | local_name!("thead")
        | local_name!("tbody")
        | local_name!("tfoot")
        | local_name!("dl")
        | local_name!("figure") => MdTagKind::PlainContainer,
        _ => {
            let s = local.as_ref();
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                classify_md_tag_str(&s.to_ascii_lowercase())
            } else {
                MdTagKind::PlainInline
            }
        }
    }
}

#[inline]
fn is_html_ws_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0C' | b'\r' | b' ')
}

#[inline]
fn trim_html_ws(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && bytes[start] <= b' ' && is_html_ws_byte(bytes[start]) {
        start += 1;
    }
    while end > start && bytes[end - 1] <= b' ' && is_html_ws_byte(bytes[end - 1]) {
        end -= 1;
    }
    &s[start..end]
}

#[inline]
fn append_readable_text_segment(result: &mut String, pending_space: &mut bool, contents: &str) {
    let bytes = contents.as_bytes();
    if bytes.is_empty() {
        return;
    }
    let trimmed = trim_html_ws(contents);
    if trimmed.is_empty() {
        // Every byte was HTML whitespace since bytes is non-empty and trimmed is empty.
        *pending_space = true;
        return;
    }

    let begins_with_space = bytes[0] <= b' ' && is_html_ws_byte(bytes[0]);
    if (*pending_space || begins_with_space) && !result.is_empty() {
        let last = result.as_bytes()[result.len() - 1];
        let ends_ws = if last < 0x80 {
            last.is_ascii_whitespace()
        } else {
            result.chars().next_back().is_some_and(char::is_whitespace)
        };
        if !ends_ws {
            result.push(' ');
        }
    }
    result.push_str(trimmed);
    let last_in = bytes[bytes.len() - 1];
    *pending_space = last_in <= b' ' && is_html_ws_byte(last_in);
}

#[inline]
fn push_children_reverse_inner<T>(
    inner: &DomTreeInner,
    parent_id: NodeId,
    stack: &mut Vec<T>,
    mut wrap: impl FnMut(NodeId) -> T,
) {
    let mut cursor = inner
        .nodes
        .get(parent_id.index())
        .and_then(Option::as_ref)
        .and_then(|node| node.last_child);
    while let Some(child_id) = cursor {
        stack.push(wrap(child_id));
        cursor = inner
            .nodes
            .get(child_id.index())
            .and_then(Option::as_ref)
            .and_then(|node| node.prev_sibling);
    }
}

#[inline]
fn trim_tail_in_place(out: &mut String, start: usize) {
    let slice = &out[start..];
    let trimmed = slice.trim();
    if trimmed.len() == slice.len() {
        return;
    }
    let lead = trimmed.as_ptr() as usize - slice.as_ptr() as usize;
    let trimmed_len = trimmed.len();
    out.truncate(start + lead + trimmed_len);
    if lead > 0 {
        out.drain(start..start + lead);
    }
}

fn extract_text_inner(inner: &DomTreeInner, root: NodeId, policy: ExtractionPolicy) -> String {
    enum Work {
        Visit(NodeId),
        Newline,
    }

    let readable = matches!(policy, ExtractionPolicy::ReadableContent);
    let mut result = String::with_capacity((inner.nodes.len() * 4).clamp(256, 65_536));
    let mut pending_space = false;
    let mut stack: Vec<Work> = Vec::with_capacity(64);
    stack.push(Work::Visit(root));
    let mut visited = 0usize;

    while let Some(work) = stack.pop() {
        let id = match work {
            Work::Newline => {
                result.push('\n');
                pending_space = false;
                continue;
            }
            Work::Visit(id) => id,
        };

        visited += 1;
        if visited > MAX_NODES {
            break;
        }

        let Some(node) = inner.nodes.get(id.index()).and_then(Option::as_ref) else {
            continue;
        };

        match &node.data {
            NodeData::Text { contents } => {
                append_readable_text_segment(&mut result, &mut pending_space, contents);
            }
            NodeData::Element { name, .. } => {
                let kind = classify_text_tag(&name.local);
                let is_block = match kind {
                    TextTagKind::SkipAlways => continue,
                    TextTagKind::SkipReadable => {
                        if readable {
                            continue;
                        }
                        true
                    }
                    TextTagKind::Block => true,
                    TextTagKind::Inline => false,
                };
                if is_block {
                    result.push('\n');
                    pending_space = false;
                    // Fast path: single text child inside a block element (e.g. <p>text</p>, <h2>text</h2>).
                    if let Some(first_id) = node.first_child {
                        if Some(first_id) == node.last_child {
                            if let Some(child) =
                                inner.nodes.get(first_id.index()).and_then(Option::as_ref)
                            {
                                if let NodeData::Text { contents } = &child.data {
                                    visited += 1;
                                    if visited > MAX_NODES {
                                        break;
                                    }
                                    append_readable_text_segment(
                                        &mut result,
                                        &mut pending_space,
                                        contents,
                                    );
                                    result.push('\n');
                                    pending_space = false;
                                    continue;
                                }
                            }
                        }
                        stack.push(Work::Newline);
                        push_children_reverse_inner(inner, id, &mut stack, Work::Visit);
                    } else {
                        result.push('\n');
                    }
                } else if let Some(first_id) = node.first_child {
                    // Fast path: single text child inside an inline element (e.g. <span>text</span>).
                    if Some(first_id) == node.last_child {
                        if let Some(child) =
                            inner.nodes.get(first_id.index()).and_then(Option::as_ref)
                        {
                            if let NodeData::Text { contents } = &child.data {
                                visited += 1;
                                if visited > MAX_NODES {
                                    break;
                                }
                                append_readable_text_segment(
                                    &mut result,
                                    &mut pending_space,
                                    contents,
                                );
                                continue;
                            }
                        }
                    }
                    push_children_reverse_inner(inner, id, &mut stack, Work::Visit);
                }
            }
            NodeData::Document => {
                push_children_reverse_inner(inner, id, &mut stack, Work::Visit);
            }
            NodeData::Doctype { .. }
            | NodeData::Comment { .. }
            | NodeData::ProcessingInstruction { .. } => {}
        }
    }

    trim_tail_in_place(&mut result, 0);
    result
}

#[inline]
fn get_attr_local<'a>(attrs: &'a [Attribute], atom: &LocalName, name: &str) -> &'a str {
    for attr in attrs {
        if attr.name.prefix.is_none()
            && (attr.name.local == *atom || attr.name.local.as_ref().eq_ignore_ascii_case(name))
        {
            return attr.value.as_str();
        }
    }
    ""
}

fn collapse_triple_newlines_in_place(out: &mut String) {
    if !out.contains("\n\n\n") {
        return;
    }
    let mut run = 0usize;
    out.retain(|ch| {
        if ch == '\n' {
            run += 1;
            run <= 2
        } else {
            run = 0;
            true
        }
    });
}

fn collapse_triple_newlines(input: &str) -> Cow<'_, str> {
    if !input.contains("\n\n\n") {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut run = 0usize;
    for ch in input.chars() {
        if ch == '\n' {
            run += 1;
            if run <= 2 {
                out.push('\n');
            }
        } else {
            run = 0;
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

#[inline]
fn node_is_tag_inner(inner: &DomTreeInner, id: NodeId, atom: &LocalName, expected: &str) -> bool {
    inner
        .nodes
        .get(id.index())
        .and_then(Option::as_ref)
        .is_some_and(|node| match &node.data {
            NodeData::Element { name, .. } => {
                name.local == *atom || name.local.as_ref().eq_ignore_ascii_case(expected)
            }
            _ => false,
        })
}

#[inline]
fn is_container_newline_ws(contents: &str) -> bool {
    let mut has_nl = false;
    for &b in contents.as_bytes() {
        if b == b'\n' {
            has_nl = true;
        } else if !is_html_ws_byte(b) {
            return false;
        }
    }
    has_nl
}

enum MdExit {
    None,
    Suffix(&'static str),
    TrimAndSuffix { start: usize, suffix: &'static str },
    Link { start: usize, node_id: NodeId },
    Blockquote { start: usize },
    TableRow,
}

struct MdFrame {
    node_id: NodeId,
    next_child: Option<NodeId>,
    is_container: bool,
    is_tr: bool,
    tr_cells: usize,
    exit: MdExit,
    /// When this frame is a direct element child of a `<tr>`, records the
    /// starting offset in `out` so the cell output is trimmed in-place on exit.
    tr_cell_start: Option<usize>,
}

/// Emit enter prefix into `out` and return either `Some((exit, is_container, is_tr))`
/// to descend into children, or `None` if this element is leaf-formatted (`br`/`hr`/`img`).
#[inline]
fn enter_markdown_kind(
    out: &mut String,
    node_id: NodeId,
    kind: MdTagKind,
    attrs: &[Attribute],
    parent_is_ol: bool,
) -> Option<(MdExit, bool, bool)> {
    match kind {
        MdTagKind::Heading(prefix) => {
            push_str_nl_capped(out, prefix);
            Some((
                MdExit::TrimAndSuffix {
                    start: out.len(),
                    suffix: "\n\n",
                },
                false,
                false,
            ))
        }
        MdTagKind::Paragraph => {
            push_nl_capped(out);
            Some((
                MdExit::TrimAndSuffix {
                    start: out.len(),
                    suffix: "\n\n",
                },
                false,
                false,
            ))
        }
        MdTagKind::Br => {
            push_nl_capped(out);
            None
        }
        MdTagKind::Hr => {
            push_str_nl_capped(out, "\n---\n\n");
            None
        }
        MdTagKind::Strong => {
            out.push_str("**");
            Some((MdExit::Suffix("**"), false, false))
        }
        MdTagKind::Em => {
            out.push('*');
            Some((MdExit::Suffix("*"), false, false))
        }
        MdTagKind::Code => {
            out.push('`');
            Some((MdExit::Suffix("`"), false, false))
        }
        MdTagKind::Pre => {
            push_str_nl_capped(out, "\n```\n");
            Some((MdExit::Suffix("\n```\n\n"), false, false))
        }
        MdTagKind::Blockquote => Some((MdExit::Blockquote { start: out.len() }, false, false)),
        MdTagKind::Link => Some((
            MdExit::Link {
                start: out.len(),
                node_id,
            },
            false,
            false,
        )),
        MdTagKind::Img => {
            let src = get_attr_local(attrs, &local_name!("src"), "src");
            let alt = get_attr_local(attrs, &local_name!("alt"), "alt");
            out.push_str("![");
            out.push_str(alt);
            out.push_str("](");
            out.push_str(src);
            out.push(')');
            None
        }
        MdTagKind::ListOrTable => {
            push_nl_capped(out);
            Some((MdExit::Suffix("\n"), true, false))
        }
        MdTagKind::Li => {
            out.push_str(if parent_is_ol { "1. " } else { "- " });
            Some((
                MdExit::TrimAndSuffix {
                    start: out.len(),
                    suffix: "\n",
                },
                false,
                false,
            ))
        }
        MdTagKind::Tr => {
            out.push_str("| ");
            Some((MdExit::TableRow, false, true))
        }
        MdTagKind::DivContainer | MdTagKind::SkipReadable => {
            push_nl_capped(out);
            Some((MdExit::None, true, false))
        }
        MdTagKind::PlainContainer => Some((MdExit::None, true, false)),
        MdTagKind::PlainInline | MdTagKind::SkipAlways => Some((MdExit::None, false, false)),
    }
}

#[inline]
fn finish_markdown_frame(inner: &DomTreeInner, out: &mut String, frame: MdFrame) {
    match frame.exit {
        MdExit::None => {}
        MdExit::Suffix(s) => push_str_nl_capped(out, s),
        MdExit::TrimAndSuffix { start, suffix } => {
            trim_tail_in_place(out, start);
            push_str_nl_capped(out, suffix);
        }
        MdExit::Link { start, node_id } => {
            if let Some(NodeData::Element { attrs, .. }) = inner
                .nodes
                .get(node_id.index())
                .and_then(Option::as_ref)
                .map(|n| &n.data)
            {
                let href = get_attr_local(attrs, &local_name!("href"), "href");
                if !href.is_empty() && !out[start..].trim().is_empty() {
                    trim_tail_in_place(out, start);
                    out.insert(start, '[');
                    out.push_str("](");
                    out.push_str(href);
                    out.push(')');
                }
            }
        }
        MdExit::Blockquote { start } => {
            let raw = out.split_off(start);
            let collapsed = collapse_triple_newlines(&raw);
            let quoted = collapsed.trim().replace('\n', "\n> ");
            push_str_nl_capped(out, "\n> ");
            out.push_str(&quoted);
            push_str_nl_capped(out, "\n\n");
        }
        MdExit::TableRow => {
            out.push_str(" |\n");
        }
    }
    if let Some(cell_start) = frame.tr_cell_start {
        trim_tail_in_place(out, cell_start);
    }
}

fn extract_markdown_inner(inner: &DomTreeInner, root: NodeId, policy: ExtractionPolicy) -> String {
    let Some(root_node) = inner.nodes.get(root.index()).and_then(Option::as_ref) else {
        return String::new();
    };

    let readable = matches!(policy, ExtractionPolicy::ReadableContent);
    let mut out = String::with_capacity((inner.nodes.len() * 4).clamp(256, 65_536));

    let initial_frame = match &root_node.data {
        NodeData::Text { contents } => {
            return collapse_triple_newlines(contents).trim().to_string();
        }
        NodeData::Element { name, attrs, .. } => {
            let kind = classify_md_tag(&name.local);
            if kind == MdTagKind::SkipAlways || (readable && kind == MdTagKind::SkipReadable) {
                return String::new();
            }
            let parent_is_ol = kind == MdTagKind::Li
                && root_node
                    .parent
                    .is_some_and(|pid| node_is_tag_inner(inner, pid, &local_name!("ol"), "ol"));
            let Some((exit, is_container, is_tr)) =
                enter_markdown_kind(&mut out, root, kind, attrs, parent_is_ol)
            else {
                collapse_triple_newlines_in_place(&mut out);
                trim_tail_in_place(&mut out, 0);
                return out;
            };
            MdFrame {
                node_id: root,
                next_child: root_node.first_child,
                is_container,
                is_tr,
                tr_cells: 0,
                exit,
                tr_cell_start: None,
            }
        }
        NodeData::Document => MdFrame {
            node_id: root,
            next_child: root_node.first_child,
            is_container: true,
            is_tr: false,
            tr_cells: 0,
            exit: MdExit::None,
            tr_cell_start: None,
        },
        NodeData::Doctype { .. }
        | NodeData::Comment { .. }
        | NodeData::ProcessingInstruction { .. } => return String::new(),
    };

    let mut stack = Vec::with_capacity(64);
    stack.push(initial_frame);
    let mut visited = 1usize;

    while let Some(frame) = stack.last_mut() {
        if let Some(child_id) = frame.next_child {
            let Some(child_node) = inner.nodes.get(child_id.index()).and_then(Option::as_ref)
            else {
                frame.next_child = None;
                continue;
            };
            frame.next_child = child_node.next_sibling;

            visited += 1;
            if visited > MAX_NODES {
                break;
            }

            match &child_node.data {
                NodeData::Text { contents } => {
                    if !frame.is_tr {
                        if frame.is_container && is_container_newline_ws(contents) {
                            push_nl_capped(&mut out);
                        } else {
                            out.push_str(contents);
                        }
                    }
                }
                NodeData::Element { name, attrs, .. } => {
                    let kind = classify_md_tag(&name.local);
                    if kind == MdTagKind::SkipAlways
                        || (readable && kind == MdTagKind::SkipReadable)
                    {
                        continue;
                    }
                    let tr_cell_start = if frame.is_tr {
                        if frame.tr_cells > 0 {
                            out.push_str(" | ");
                        }
                        frame.tr_cells += 1;
                        Some(out.len())
                    } else {
                        None
                    };
                    // Fast path: common leaf elements with a single text child
                    // (e.g. <span>text</span>, <p>text</p>, <h2>text</h2>).
                    if tr_cell_start.is_none() {
                        match kind {
                            MdTagKind::PlainInline => match child_node.first_child {
                                None => continue,
                                Some(gc_id) if Some(gc_id) == child_node.last_child => {
                                    if let Some(gc) =
                                        inner.nodes.get(gc_id.index()).and_then(Option::as_ref)
                                    {
                                        if let NodeData::Text { contents } = &gc.data {
                                            visited += 1;
                                            if visited > MAX_NODES {
                                                break;
                                            }
                                            out.push_str(contents);
                                            continue;
                                        }
                                    }
                                }
                                _ => {}
                            },
                            MdTagKind::Paragraph => {
                                if let Some(gc_id) = child_node.first_child {
                                    if Some(gc_id) == child_node.last_child {
                                        if let Some(gc) = inner
                                            .nodes
                                            .get(gc_id.index())
                                            .and_then(Option::as_ref)
                                        {
                                            if let NodeData::Text { contents } = &gc.data {
                                                visited += 1;
                                                if visited > MAX_NODES {
                                                    break;
                                                }
                                                push_nl_capped(&mut out);
                                                out.push_str(contents.trim());
                                                push_str_nl_capped(&mut out, "\n\n");
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            MdTagKind::Heading(prefix) => {
                                if let Some(gc_id) = child_node.first_child {
                                    if Some(gc_id) == child_node.last_child {
                                        if let Some(gc) = inner
                                            .nodes
                                            .get(gc_id.index())
                                            .and_then(Option::as_ref)
                                        {
                                            if let NodeData::Text { contents } = &gc.data {
                                                visited += 1;
                                                if visited > MAX_NODES {
                                                    break;
                                                }
                                                push_str_nl_capped(&mut out, prefix);
                                                out.push_str(contents.trim());
                                                push_str_nl_capped(&mut out, "\n\n");
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    let parent_is_ol = kind == MdTagKind::Li
                        && node_is_tag_inner(inner, frame.node_id, &local_name!("ol"), "ol");
                    let Some((exit, is_container, is_tr)) =
                        enter_markdown_kind(&mut out, child_id, kind, attrs, parent_is_ol)
                    else {
                        if let Some(cell_start) = tr_cell_start {
                            trim_tail_in_place(&mut out, cell_start);
                        }
                        continue;
                    };
                    let first_child = child_node.first_child;
                    stack.push(MdFrame {
                        node_id: child_id,
                        next_child: first_child,
                        is_container,
                        is_tr,
                        tr_cells: 0,
                        exit,
                        tr_cell_start,
                    });
                }
                NodeData::Document => {
                    let first_child = child_node.first_child;
                    stack.push(MdFrame {
                        node_id: child_id,
                        next_child: first_child,
                        is_container: true,
                        is_tr: false,
                        tr_cells: 0,
                        exit: MdExit::None,
                        tr_cell_start: None,
                    });
                }
                NodeData::Doctype { .. }
                | NodeData::Comment { .. }
                | NodeData::ProcessingInstruction { .. } => {}
            }
            continue;
        }

        let Some(finished) = stack.pop() else {
            break;
        };
        finish_markdown_frame(inner, &mut out, finished);
    }

    // Only reached if MAX_NODES tripped mid-walk: unwind remaining frames cleanly.
    while let Some(finished) = stack.pop() {
        finish_markdown_frame(inner, &mut out, finished);
    }
    collapse_triple_newlines_in_place(&mut out);
    trim_tail_in_place(&mut out, 0);
    out
}

#[cfg(test)]
mod tests {
    use html5ever::{LocalName, QualName, ns};

    use super::*;
    use crate::parse_html;

    fn body_id(dom: &DomTree) -> NodeId {
        dom.query_selector("body")
            .ok()
            .flatten()
            .expect("body must exist")
    }

    fn make_text(dom: &DomTree, text: &str) -> NodeId {
        dom.new_node(NodeData::Text {
            contents: text.to_string(),
        })
    }

    fn make_comment(dom: &DomTree, text: &str) -> NodeId {
        dom.new_node(NodeData::Comment {
            contents: text.to_string(),
        })
    }

    fn make_element(dom: &DomTree, tag: &str) -> NodeId {
        dom.new_node(NodeData::Element {
            name: QualName::new(None, ns!(html), LocalName::from(tag)),
            attrs: vec![],
            template_contents: None,
            mathml_annotation_xml_integration_point: false,
        })
    }

    #[test]
    fn text_readable_policy_strips_chrome_and_non_content() {
        let dom = parse_html(
            r#"<html><body>
                <header>SITE HEADER</header>
                <nav>NAV LINKS</nav>
                <aside>SIDEBAR</aside>
                <main><p>Article body.</p></main>
                <script>alert(1)</script>
                <style>body{color:red}</style>
                <noscript>Enable JS</noscript>
                <template><p>Hidden template</p></template>
                <footer>FOOTER</footer>
            </body></html>"#,
        );
        let text = extract_document(&dom, OutputFormat::Text, ExtractionPolicy::ReadableContent);
        assert_eq!(text, "Article body.");

        let full = extract_document(&dom, OutputFormat::Text, ExtractionPolicy::FullDocument);
        for landmark in ["SITE HEADER", "NAV LINKS", "SIDEBAR", "Article body.", "FOOTER"] {
            assert!(full.contains(landmark), "missing landmark '{landmark}': {full}");
        }
        for omitted in ["alert(1)", "color:red", "Enable JS", "Hidden template"] {
            assert!(!full.contains(omitted), "non-content '{omitted}' leaked: {full}");
        }
    }

    #[test]
    fn text_preserves_whitespace_between_inline_spans() {
        let dom = parse_html(
            "<html><body>\
             <h1><span>H</span><span>e</span><span>l</span><span>l</span><span>o</span> \
             <span>w</span><span>o</span><span>r</span><span>l</span><span>d</span><span>.</span></h1>\
             <p><span>Hello</span><span>,</span> <span>world</span><span>!</span></p>\
             </body></html>",
        );
        assert_eq!(
            extract_document(&dom, OutputFormat::Text, ExtractionPolicy::ReadableContent),
            "Hello world.\n\nHello, world!"
        );
    }

    #[test]
    fn markdown_readable_policy_strips_chrome_and_non_content() {
        let dom = parse_html(
            r#"<html><body>
                <header><a href="/">Brand</a></header>
                <nav><a href="/menu">Menu</a></nav>
                <aside><p>Related</p></aside>
                <main><h1>Entrees</h1><p>Grilled salmon with <strong>herbs</strong>.</p></main>
                <script>window.evil = true</script>
                <style>.x { display: none; }</style>
                <noscript>No JS</noscript>
                <footer>Copyright 2026</footer>
            </body></html>"#,
        );
        let readable =
            extract_document(&dom, OutputFormat::Markdown, ExtractionPolicy::ReadableContent);
        assert_eq!(readable, "# Entrees\n\nGrilled salmon with **herbs**.");

        let full = extract_document(&dom, OutputFormat::Markdown, ExtractionPolicy::FullDocument);
        assert!(full.contains("[Brand](/)"), "full document keeps header: {full}");
        assert!(full.contains("[Menu](/menu)"), "full document keeps nav: {full}");
        assert!(full.contains("Related"), "full document keeps aside: {full}");
        assert!(full.contains("Copyright 2026"), "full document keeps footer: {full}");
        assert!(!full.contains("window.evil"));
        assert!(!full.contains("display: none"));
        assert!(!full.contains("No JS"));
    }

    #[test]
    fn markdown_formats_headings_inline_links_lists_quotes_code_and_tables() {
        let dom = parse_html(
            r#"<html><body>
                <h1>Title</h1>
                <h2>Sub</h2>
                <p>Hello <strong>world</strong> <a href="https://x.test/">link</a> <em>em</em> <code>x()</code></p>
                <blockquote>Line 1
Line 2</blockquote>
                <pre>fn main() {}</pre>
                <ul><li>A</li><li>B</li></ul>
                <ol><li>X</li><li>Y</li></ol>
                <table><tr><th>A</th><th>B</th></tr><tr><td>one <strong>bold</strong></td><td><a href="/two">two</a></td></tr></table>
                <p>tail</p>
            </body></html>"#,
        );
        let md = extract_document(&dom, OutputFormat::Markdown, ExtractionPolicy::ReadableContent);
        assert!(md.contains("# Title\n\n## Sub"), "{md}");
        assert!(md.contains("Hello **world** [link](https://x.test/) *em* `x()`"), "{md}");
        assert!(md.contains("> Line 1\n> Line 2"), "{md}");
        assert!(md.contains("```\nfn main() {}\n```"), "{md}");
        assert!(md.contains("- A\n- B"), "{md}");
        assert!(md.contains("1. X\n1. Y"), "{md}");
        assert!(
            md.contains("| A | B |\n| one **bold** | [two](/two) |\n\ntail"),
            "{md}"
        );
    }

    #[test]
    fn markdown_row_ignores_non_element_children() {
        let dom = parse_html("<html><body><table><tr></tr></table></body></html>");
        let row = dom.query_selector("tr").unwrap().unwrap();
        let text = make_text(&dom, "ignored");
        let comment = make_comment(&dom, "ignored");
        let td = make_element(&dom, "td");
        let td_text = make_text(&dom, "A");
        dom.append_child(td, td_text);
        let span = make_element(&dom, "span");
        let span_text = make_text(&dom, "B");
        dom.append_child(span, span_text);
        dom.append_child(row, text);
        dom.append_child(row, comment);
        dom.append_child(row, td);
        dom.append_child(row, span);

        assert_eq!(
            extract(&dom, body_id(&dom), OutputFormat::Markdown, ExtractionPolicy::FullDocument),
            "| A | B |"
        );
    }

    #[test]
    fn markdown_handles_deep_dom_and_deep_tables_iteratively() {
        let dom = parse_html("<html><body></body></html>");
        let body = body_id(&dom);
        let mut current = make_text(&dom, "deep leaf");
        for _ in 0..12_000 {
            let span = make_element(&dom, "span");
            dom.append_child(span, current);
            current = span;
        }
        dom.append_child(body, current);
        assert_eq!(
            extract(&dom, body, OutputFormat::Markdown, ExtractionPolicy::FullDocument),
            "deep leaf"
        );

        let dom = parse_html("<html><body></body></html>");
        let body = body_id(&dom);
        let mut current = make_text(&dom, "leaf");
        for _ in 0..180 {
            let table = make_element(&dom, "table");
            let tr = make_element(&dom, "tr");
            let td = make_element(&dom, "td");
            dom.append_child(td, current);
            dom.append_child(tr, td);
            dom.append_child(table, tr);
            current = table;
        }
        dom.append_child(body, current);
        let expected = format!("{}leaf{}", "| ".repeat(180), " |".repeat(180));
        assert_eq!(
            extract(&dom, body, OutputFormat::Markdown, ExtractionPolicy::FullDocument),
            expected
        );
    }

    #[test]
    fn extract_document_handles_missing_body_and_uppercase_synthetic_tags() {
        let dom = DomTree::new();
        let html = make_element(&dom, "HTML");
        let body = make_element(&dom, "BODY");
        let h2 = make_element(&dom, "H2");
        let p = make_element(&dom, "P");
        let script = make_element(&dom, "SCRIPT");
        let nav = make_element(&dom, "NAV");
        dom.append_child(h2, make_text(&dom, "  Heading  "));
        dom.append_child(p, make_text(&dom, "Paragraph text"));
        dom.append_child(script, make_text(&dom, "secret()"));
        dom.append_child(nav, make_text(&dom, "Skip Nav"));
        dom.append_child(body, nav);
        dom.append_child(body, h2);
        dom.append_child(body, p);
        dom.append_child(body, script);
        dom.append_child(html, body);
        dom.append_child(dom.document(), html);

        assert_eq!(
            extract_document(&dom, OutputFormat::Markdown, ExtractionPolicy::ReadableContent),
            "## Heading\n\nParagraph text"
        );
        assert_eq!(
            extract_document(&dom, OutputFormat::Text, ExtractionPolicy::ReadableContent),
            "Heading\n\nParagraph text"
        );

        // Fragment without <html> or <body> falls back cleanly to document root.
        let frag = DomTree::new();
        let div = make_element(&frag, "div");
        dom.append_child(div, make_text(&dom, "unused"));
        let p2 = make_element(&frag, "p");
        frag.append_child(p2, make_text(&frag, "Fragment body"));
        frag.append_child(frag.document(), p2);
        assert_eq!(
            extract_document(&frag, OutputFormat::Text, ExtractionPolicy::ReadableContent),
            "Fragment body"
        );
    }
}
