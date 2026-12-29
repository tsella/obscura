//! Native Rust agent hooks on [`crate::Page`] eliminating CDP JSON/WebSocket overhead.
//!
//! Provides native interactive DOM reference extraction (with cached pure-layout
//! bounding boxes), trusted `PointerEvent` + `MouseEvent` dispatch with `elementFromPoint`
//! hit-testing, framework-compatible input/select mutation, event-driven network + DOM
//! quiescence barriers, and in-memory cookie/storage hydration & export.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use obscura_dom::tree::Attribute;
use obscura_dom::{DomTree, NodeData, NodeId};
use obscura_net::{CookieInfo, ResponseCapturePolicy};
use serde::{Deserialize, Serialize};

use crate::Page;

/// Cached pure-layout snapshot owned by [`Page`], keyed by document timeline
/// origin, backing node-buffer address, node count, mutation generation,
/// stylesheet generation, and viewport dimensions so repeated
/// `collect_dom_refs` calls on an unchanged DOM pay zero relayout cost.
#[cfg(feature = "layout")]
pub(crate) struct CachedAgentLayout {
    key: (Instant, usize, usize, u64, u64, u32, u32),
    layout: obscura_render::DomLayout,
}

/// Viewport-relative CSS pixel bounding box for a DOM element.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DomBoundingBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Interactive DOM element descriptor extracted natively from [`DomTree`] + layout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomRefInfo {
    pub node_id: u64,
    pub frame_index: u32,
    pub tag: String,
    pub role: String,
    pub accessible_name: String,
    pub input_type: Option<String>,
    pub is_password: bool,
    /// Plaintext value for non-secret controls only (`None` whenever `is_password` is true).
    pub value: Option<String>,
    pub placeholder: Option<String>,
    pub aria_label: Option<String>,
    pub test_id: Option<String>,
    pub href: Option<String>,
    pub disabled: bool,
    pub bbox: Option<DomBoundingBox>,
}

/// Trusted pointer event phase dispatched natively on a [`Page`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerEventKind {
    /// Dispatches trusted `pointermove` + `mousemove` (plus hover enter/leave transitions).
    Move,
    /// Dispatches trusted `pointerdown` + `mousedown` (and focuses focusable targets).
    Down,
    /// Dispatches trusted `pointerup` + `mouseup`.
    Up,
    /// Dispatches trusted `click` (plus checkbox/radio/link/form-submit activation).
    Click,
}

/// Input parameters for [`Page::dispatch_pointer_event`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PointerEventInput {
    pub kind: PointerEventKind,
    pub x: f64,
    pub y: f64,
    pub button: u16,
    pub buttons: u16,
    pub click_count: u32,
}

impl PointerEventInput {
    pub fn move_to(x: f64, y: f64) -> Self {
        Self {
            kind: PointerEventKind::Move,
            x,
            y,
            button: 0,
            buttons: 0,
            click_count: 0,
        }
    }

    pub fn down(x: f64, y: f64) -> Self {
        Self {
            kind: PointerEventKind::Down,
            x,
            y,
            button: 0,
            buttons: 1,
            click_count: 1,
        }
    }

    pub fn up(x: f64, y: f64) -> Self {
        Self {
            kind: PointerEventKind::Up,
            x,
            y,
            button: 0,
            buttons: 0,
            click_count: 1,
        }
    }

    pub fn click(x: f64, y: f64) -> Self {
        Self {
            kind: PointerEventKind::Click,
            x,
            y,
            button: 0,
            buttons: 0,
            click_count: 1,
        }
    }
}

/// Policy governing interception of `Content-Disposition: attachment` downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadPolicy {
    /// Maximum permitted download body size in bytes (enforced during streaming read).
    pub max_bytes: usize,
    /// When `true`, `Content-Disposition: attachment` responses are captured without
    /// replacing the active document DOM or retiring render resources.
    pub intercept_attachment: bool,
}

/// An intercepted `Content-Disposition: attachment` response captured in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedDownload {
    pub url: String,
    pub suggested_filename: Option<String>,
    pub content_type: Option<String>,
    pub bytes: Vec<u8>,
}

/// File descriptor passed to [`Page::set_input_files_in_frame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFileSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub mime_type: String,
    #[serde(rename = "b64")]
    pub content_base64: String,
}

/// Outcome of [`Page::dispatch_pointer_event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerDispatchResult {
    /// Native DOM node id resolved by `document.elementFromPoint(x, y)` (if any).
    pub hit_node_id: Option<u64>,
    /// True if trusted event dispatch executed on a resolved target element.
    pub dispatched: bool,
}

#[inline]
fn attr_value_raw<'a>(attrs: &'a [Attribute], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.name.local.as_ref().eq_ignore_ascii_case(name))
        .map(|a| a.value.as_ref())
}

#[inline]
fn has_attr_raw(attrs: &[Attribute], name: &str) -> bool {
    attrs
        .iter()
        .any(|a| a.name.local.as_ref().eq_ignore_ascii_case(name))
}

#[inline]
fn is_password_control_raw(tag: &str, attrs: &[Attribute]) -> bool {
    if !tag.eq_ignore_ascii_case("input") {
        return false;
    }
    if let Some(ty) = attr_value_raw(attrs, "type") {
        if ty.trim().eq_ignore_ascii_case("password") {
            return true;
        }
    }
    if let Some(ac) = attr_value_raw(attrs, "autocomplete") {
        if ac.len() >= 8 {
            let lower = ac.to_ascii_lowercase();
            if lower.contains("password") || lower.contains("one-time-code") {
                return true;
            }
        }
    }
    false
}

#[inline]
fn implicit_role_raw(tag: &str, attrs: &[Attribute]) -> &'static str {
    if tag.eq_ignore_ascii_case("button") || tag.eq_ignore_ascii_case("summary") {
        return "button";
    }
    if tag.eq_ignore_ascii_case("a") && has_attr_raw(attrs, "href") {
        return "link";
    }
    if tag.eq_ignore_ascii_case("select") {
        return "combobox";
    }
    if tag.eq_ignore_ascii_case("textarea") {
        return "textbox";
    }
    if tag.eq_ignore_ascii_case("input") {
        let ty = attr_value_raw(attrs, "type").unwrap_or("text").trim();
        if ty.eq_ignore_ascii_case("button")
            || ty.eq_ignore_ascii_case("submit")
            || ty.eq_ignore_ascii_case("reset")
            || ty.eq_ignore_ascii_case("image")
        {
            return "button";
        }
        if ty.eq_ignore_ascii_case("checkbox") {
            return "checkbox";
        }
        if ty.eq_ignore_ascii_case("radio") {
            return "radio";
        }
        if ty.eq_ignore_ascii_case("search") {
            return "searchbox";
        }
        if ty.eq_ignore_ascii_case("number") {
            return "spinbutton";
        }
        if ty.eq_ignore_ascii_case("range") {
            return "slider";
        }
        if ty.eq_ignore_ascii_case("hidden") {
            return "none";
        }
        return "textbox";
    }
    "generic"
}

#[inline]
fn is_interactive_role(role: &str) -> bool {
    let r = role.trim();
    r.eq_ignore_ascii_case("button")
        || r.eq_ignore_ascii_case("link")
        || r.eq_ignore_ascii_case("textbox")
        || r.eq_ignore_ascii_case("checkbox")
        || r.eq_ignore_ascii_case("radio")
        || r.eq_ignore_ascii_case("combobox")
        || r.eq_ignore_ascii_case("listbox")
        || r.eq_ignore_ascii_case("option")
        || r.eq_ignore_ascii_case("menuitem")
        || r.eq_ignore_ascii_case("tab")
        || r.eq_ignore_ascii_case("switch")
        || r.eq_ignore_ascii_case("searchbox")
        || r.eq_ignore_ascii_case("spinbutton")
}

/// Zero-allocation fast interactive-element predicate operating directly on
/// `html5ever` `LocalName` and `&[Attribute]`.
#[inline]
fn is_interactive_element_raw(tag: &str, attrs: &[Attribute]) -> bool {
    if tag.eq_ignore_ascii_case("button")
        || tag.eq_ignore_ascii_case("select")
        || tag.eq_ignore_ascii_case("textarea")
        || tag.eq_ignore_ascii_case("summary")
    {
        return true;
    }
    if tag.eq_ignore_ascii_case("a") && has_attr_raw(attrs, "href") {
        return true;
    }
    if tag.eq_ignore_ascii_case("input") {
        return !attr_value_raw(attrs, "type")
            .is_some_and(|ty| ty.trim().eq_ignore_ascii_case("hidden"));
    }
    // Single pass over attributes for non-native interactive controls (avoids 3 linear scans).
    for attr in attrs {
        let local = attr.name.local.as_ref();
        if local.eq_ignore_ascii_case("role") && is_interactive_role(attr.value.as_ref()) {
            return true;
        }
        if local.eq_ignore_ascii_case("contenteditable") {
            let v = attr.value.trim();
            if v.is_empty()
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("plaintext-only")
            {
                return true;
            }
        }
        if local.eq_ignore_ascii_case("tabindex")
            && attr.value.trim().parse::<i32>().is_ok_and(|n| n >= 0)
        {
            return true;
        }
    }
    false
}

#[inline]
fn push_children_rev(dom: &DomTree, mut child: Option<NodeId>, stack: &mut Vec<NodeId>) {
    while let Some(c) = child {
        stack.push(c);
        child = dom.with_node(c, |n| n.prev_sibling).flatten();
    }
}

fn collect_subtree_text(dom: &DomTree, id: NodeId, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut char_count = 0usize;
    let mut stack = Vec::with_capacity(8);
    stack.push(id);
    while let Some(cur) = stack.pop() {
        if char_count >= max_chars {
            break;
        }
        let Some(node) = dom.borrow_node(cur) else {
            continue;
        };
        let last_child = match &node.data {
            NodeData::Text { contents } => {
                let trimmed = contents.trim();
                if !trimmed.is_empty() {
                    if !out.is_empty() {
                        if char_count + 1 >= max_chars {
                            break;
                        }
                        out.push(' ');
                        char_count += 1;
                    }
                    let remaining = max_chars - char_count;
                    if trimmed.len() <= remaining {
                        // Fast ASCII/short path: byte length is an upper bound on char count.
                        out.push_str(trimmed);
                        char_count += trimmed.chars().count();
                    } else {
                        for ch in trimmed.chars().take(remaining) {
                            out.push(ch);
                            char_count += 1;
                        }
                    }
                }
                None
            }
            NodeData::Element { name, .. } => {
                let t = name.local.as_ref();
                if t.eq_ignore_ascii_case("script")
                    || t.eq_ignore_ascii_case("style")
                    || t.eq_ignore_ascii_case("noscript")
                    || t.eq_ignore_ascii_case("template")
                {
                    None
                } else {
                    node.last_child
                }
            }
            _ => node.last_child,
        };
        drop(node);
        if let Some(sr) = dom.shadow_root(cur) {
            stack.push(sr);
        }
        push_children_rev(dom, last_child, &mut stack);
    }
    out
}

fn tree_has_shadow_dom(dom: &DomTree) -> bool {
    let mut stack: Vec<NodeId> = Vec::with_capacity(32);
    stack.push(dom.document());
    while let Some(id) = stack.pop() {
        if dom.shadow_root(id).is_some() {
            return true;
        }
        let last_child = dom.with_node(id, |n| n.last_child).flatten();
        push_children_rev(dom, last_child, &mut stack);
    }
    false
}

#[inline]
fn is_container_tag_raw(tag: &str) -> bool {
    tag.eq_ignore_ascii_case("html")
        || tag.eq_ignore_ascii_case("body")
        || tag.eq_ignore_ascii_case("main")
        || tag.eq_ignore_ascii_case("header")
        || tag.eq_ignore_ascii_case("footer")
        || tag.eq_ignore_ascii_case("nav")
        || tag.eq_ignore_ascii_case("aside")
        || tag.eq_ignore_ascii_case("section")
        || tag.eq_ignore_ascii_case("form")
        || tag.eq_ignore_ascii_case("ul")
        || tag.eq_ignore_ascii_case("ol")
        || tag.eq_ignore_ascii_case("table")
        || tag.eq_ignore_ascii_case("tbody")
        || tag.eq_ignore_ascii_case("thead")
        || tag.eq_ignore_ascii_case("tfoot")
        || tag.eq_ignore_ascii_case("tr")
        || tag.eq_ignore_ascii_case("dialog")
}

fn has_emitted_ancestor(
    dom: &DomTree,
    id: NodeId,
    emitted: &std::collections::HashSet<NodeId>,
) -> bool {
    let mut cur = dom.with_node(id, |n| n.parent).flatten();
    let mut hops = 0usize;
    while let Some(node) = cur {
        if hops > 128 {
            break;
        }
        hops += 1;
        if emitted.contains(&node) {
            return true;
        }
        if let Some(info) = dom.shadow_root_info(node) {
            cur = Some(info.host);
            continue;
        }
        cur = dom.with_node(node, |n| n.parent).flatten();
    }
    false
}

fn has_interactive_descendant(dom: &DomTree, id: NodeId) -> bool {
    let mut stack = Vec::with_capacity(16);
    if let Some(last) = dom.with_node(id, |n| n.last_child).flatten() {
        push_children_rev(dom, Some(last), &mut stack);
    }
    if let Some(sr) = dom.shadow_root(id) {
        stack.push(sr);
    }
    let mut visited = 0usize;
    while let Some(cur) = stack.pop() {
        visited += 1;
        if visited > 128 {
            return true;
        }
        let Some(node) = dom.borrow_node(cur) else {
            continue;
        };
        let last_child = match &node.data {
            NodeData::Element { name, attrs, .. } => {
                let tag = name.local.as_ref();
                if tag.eq_ignore_ascii_case("script")
                    || tag.eq_ignore_ascii_case("style")
                    || tag.eq_ignore_ascii_case("noscript")
                    || tag.eq_ignore_ascii_case("template")
                    || has_attr_raw(attrs, "hidden")
                    || has_attr_raw(attrs, "inert")
                {
                    None
                } else if is_interactive_element_raw(tag, attrs) {
                    return true;
                } else {
                    node.last_child
                }
            }
            _ => node.last_child,
        };
        drop(node);
        if let Some(sr) = dom.shadow_root(cur) {
            stack.push(sr);
        }
        push_children_rev(dom, last_child, &mut stack);
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn collect_dom_refs_from_tree(
    dom: &DomTree,
    frame_index: u32,
    max_refs: usize,
    #[cfg(feature = "layout")] layout_ref: &obscura_render::DomLayout,
    #[cfg(feature = "layout")] scroll_offset: (f32, f32),
    #[cfg(feature = "layout")] viewport: (f32, f32),
    results: &mut Vec<DomRefInfo>,
) {
    let mut label_map: HashMap<String, String> = HashMap::new();
    let mut pending_labels: Vec<(usize, String)> = Vec::new();
    let mut emitted_nodes: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
    let mut stack: Vec<NodeId> = Vec::with_capacity(64);
    stack.push(dom.document());

    while let Some(id) = stack.pop() {
        if results.len() >= max_refs && pending_labels.is_empty() {
            break;
        }
        let Some(node) = dom.borrow_node(id) else {
            continue;
        };
        let last_child = node.last_child;
        if let NodeData::Element { name, attrs, .. } = &node.data {
            let tag_raw = name.local.as_ref();
            if tag_raw.eq_ignore_ascii_case("script")
                || tag_raw.eq_ignore_ascii_case("style")
                || tag_raw.eq_ignore_ascii_case("noscript")
                || tag_raw.eq_ignore_ascii_case("template")
                || has_attr_raw(attrs, "hidden")
                || has_attr_raw(attrs, "inert")
                || attr_value_raw(attrs, "aria-hidden")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
            {
                continue;
            }
            if tag_raw.eq_ignore_ascii_case("label") {
                if let Some(for_id) = attr_value_raw(attrs, "for") {
                    if !for_id.is_empty() && !label_map.contains_key(for_id) {
                        let text = collect_subtree_text(dom, id, 128);
                        if !text.is_empty() {
                            label_map.insert(for_id.to_string(), text);
                        }
                    }
                }
            }
            let native_interactive = is_interactive_element_raw(tag_raw, attrs);
            let fallback_clickable = if !native_interactive
                && results.len() < max_refs
                && !is_container_tag_raw(tag_raw)
            {
                let has_trigger = has_attr_raw(attrs, "onclick")
                    || tag_raw.eq_ignore_ascii_case("a")
                    || {
                        #[cfg(feature = "layout")]
                        {
                            layout_ref.is_cursor_pointer(id)
                        }
                        #[cfg(not(feature = "layout"))]
                        {
                            false
                        }
                    };
                has_trigger
                    && !has_emitted_ancestor(dom, id, &emitted_nodes)
                    && !has_interactive_descendant(dom, id)
            } else {
                false
            };

            if results.len() < max_refs && (native_interactive || fallback_clickable) {
                #[cfg(feature = "layout")]
                let bbox = layout_ref.effective_rect(dom, id).and_then(|r| {
                    let fixed = layout_ref.is_viewport_fixed(dom, id);
                    let x = if fixed { r.x } else { r.x - scroll_offset.0 };
                    let y = if fixed { r.y } else { r.y - scroll_offset.1 };
                    let b = DomBoundingBox {
                        x: f64::from(x),
                        y: f64::from(y),
                        width: f64::from(r.width),
                        height: f64::from(r.height),
                    };
                    // Permanently off-viewport `position: fixed` elements (e.g.
                    // closed slide-out side drawers) cannot be scrolled into
                    // view and must not be exposed as visible click targets.
                    if fixed
                        && (b.x + b.width <= 0.0
                            || b.x >= f64::from(viewport.0)
                            || b.y + b.height <= 0.0
                            || b.y >= f64::from(viewport.1))
                    {
                        None
                    } else {
                        Some(b)
                    }
                });
                #[cfg(not(feature = "layout"))]
                let bbox = None;

                if fallback_clickable {
                    #[cfg(feature = "layout")]
                    let compact_ok = bbox.as_ref().is_some_and(|b| {
                        let vp_area = (f64::from(viewport.0) * f64::from(viewport.1)).max(1.0);
                        b.width <= 640.0
                            && b.height <= 320.0
                            && (b.width * b.height) < (vp_area * 0.50)
                    });
                    #[cfg(not(feature = "layout"))]
                    let compact_ok = true;
                    if !compact_ok {
                        drop(node);
                        if let Some(sr) = dom.shadow_root(id) {
                            stack.push(sr);
                        }
                        push_children_rev(dom, last_child, &mut stack);
                        continue;
                    }
                }

                let tag = if tag_raw.bytes().any(|b| b.is_ascii_uppercase()) {
                    tag_raw.to_ascii_lowercase()
                } else {
                    tag_raw.to_string()
                };
                let role = attr_value_raw(attrs, "role")
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .map(|r| r.to_ascii_lowercase())
                    .unwrap_or_else(|| {
                        if fallback_clickable {
                            if tag == "a" {
                                "link".to_string()
                            } else {
                                "button".to_string()
                            }
                        } else {
                            implicit_role_raw(tag_raw, attrs).to_string()
                        }
                    });
                let aria_label = attr_value_raw(attrs, "aria-label")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let placeholder = attr_value_raw(attrs, "placeholder")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let title_attr = attr_value_raw(attrs, "title")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let element_id = attr_value_raw(attrs, "id");
                let label_text = element_id.and_then(|eid| label_map.get(eid).cloned());

                let needs_forward_label =
                    aria_label.is_none() && label_text.is_none() && element_id.is_some();

                let text = if aria_label.is_none() && label_text.is_none() {
                    collect_subtree_text(dom, id, if fallback_clickable { 161 } else { 128 })
                } else {
                    String::new()
                };
                let accessible_name = aria_label
                    .clone()
                    .or(label_text)
                    .or_else(|| (!text.is_empty()).then_some(text))
                    .or_else(|| placeholder.clone())
                    .or(title_attr)
                    .unwrap_or_default();

                if fallback_clickable {
                    let name_len = accessible_name.chars().count();
                    if name_len == 0 || name_len > 160 {
                        drop(node);
                        if let Some(sr) = dom.shadow_root(id) {
                            stack.push(sr);
                        }
                        push_children_rev(dom, last_child, &mut stack);
                        continue;
                    }
                }

                let is_password = is_password_control_raw(tag_raw, attrs);
                let input_type = if tag == "input" {
                    Some(
                        attr_value_raw(attrs, "type")
                            .unwrap_or("text")
                            .to_ascii_lowercase(),
                    )
                } else {
                    None
                };
                let value = if is_password {
                    None
                } else {
                    attr_value_raw(attrs, "value").map(str::to_string)
                };
                let test_id = attr_value_raw(attrs, "data-testid")
                    .or_else(|| attr_value_raw(attrs, "data-test-id"))
                    .map(str::to_string);
                let href = if tag == "a" {
                    attr_value_raw(attrs, "href").map(str::to_string)
                } else {
                    None
                };
                let disabled = has_attr_raw(attrs, "disabled")
                    || attr_value_raw(attrs, "aria-disabled")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

                let idx = results.len();
                if needs_forward_label {
                    if let Some(eid) = element_id {
                        pending_labels.push((idx, eid.to_string()));
                    }
                }

                emitted_nodes.insert(id);
                results.push(DomRefInfo {
                    node_id: id.index() as u64,
                    frame_index,
                    tag,
                    role,
                    accessible_name,
                    input_type,
                    is_password,
                    value,
                    placeholder,
                    aria_label,
                    test_id,
                    href,
                    disabled,
                    bbox,
                });
            }
        }
        drop(node);
        // Traverse Shadow DOM roots attached to custom elements / Web Components.
        if let Some(sr) = dom.shadow_root(id) {
            stack.push(sr);
        }
        push_children_rev(dom, last_child, &mut stack);
    }

    // Resolve any <label for="id"> that appeared after its target control in DOM order.
    for (idx, eid) in pending_labels {
        if let Some(label_text) = label_map.get(&eid) {
            results[idx].accessible_name = label_text.clone();
        }
    }
}

impl Page {
    /// Configures the [`ResponseCapturePolicy`] applied before invoking
    /// `on_response` callbacks registered on this page.
    pub fn set_response_capture_policy(&self, policy: Option<ResponseCapturePolicy>) {
        self.callbacks_ref().set_response_capture_policy(policy);
    }

    /// Returns the total number of active document frames (top-level + child iframes).
    pub fn frame_count(&self) -> usize {
        1 + self.frames.len()
    }

    /// Returns `true` if the top-level document or any attached child iframe
    /// contains at least one Shadow DOM root.
    pub fn has_shadow_dom(&self) -> bool {
        if self.with_dom(tree_has_shadow_dom).unwrap_or(false) {
            return true;
        }
        self.frames
            .iter()
            .any(|frame| frame.with_dom(tree_has_shadow_dom).unwrap_or(false))
    }

    /// Borrows the [`DomTree`] for frame index `frame_index` (`0` = top-level
    /// document, `1..=self.frames.len()` = attached child iframes).
    pub fn with_frame_dom<R>(
        &self,
        frame_index: usize,
        f: impl FnOnce(&DomTree) -> R,
    ) -> Option<R> {
        if frame_index == 0 {
            self.with_dom(f)
        } else {
            self.frames.get(frame_index - 1)?.with_dom(f)
        }
    }

    /// Collects up to `max_refs` interactive DOM elements natively from the
    /// Rust [`DomTree`] (including Shadow DOM roots and attached child iframes)
    /// with cached pure-layout bounding boxes (zero CDP).
    ///
    /// Performs a single pre-order DFS pass with zero heap allocations on
    /// non-interactive elements, and reuses the cached [`obscura_render::DomLayout`]
    /// whenever the DOM mutation generation, stylesheet generation, and viewport
    /// are unchanged.
    pub fn collect_dom_refs(&self, max_refs: usize) -> Vec<DomRefInfo> {
        if max_refs == 0 {
            return Vec::new();
        }
        let viewport = self.layout_viewport();
        #[cfg(feature = "layout")]
        let timeline_origin = self.document_timeline_origin;

        let mut results: Vec<DomRefInfo> = Vec::with_capacity(max_refs.min(64));

        #[cfg(feature = "layout")]
        let main_scroll = self
            .js
            .as_ref()
            .map_or((0.0, 0.0), |js| js.scroll_offset());

        let mut run_main = |dom: &DomTree| {
            #[cfg(feature = "layout")]
            let mut cached_guard = self.cached_agent_layout.borrow_mut();
            #[cfg(feature = "layout")]
            let layout_ref: &obscura_render::DomLayout = {
                let dom_ptr = dom as *const DomTree as usize;
                let key = (
                    timeline_origin,
                    dom_ptr,
                    dom.len(),
                    dom.mutation_generation(),
                    dom.external_stylesheet_generation(),
                    viewport.0.to_bits(),
                    viewport.1.to_bits(),
                );
                let needs_rebuild = match cached_guard.as_ref() {
                    Some(entry) => entry.key != key,
                    None => true,
                };
                if needs_rebuild {
                    let layout = obscura_render::layout_dom(dom, viewport);
                    *cached_guard = Some(CachedAgentLayout { key, layout });
                }
                &cached_guard.as_ref().expect("just populated").layout
            };
            #[cfg(not(feature = "layout"))]
            let _ = viewport;

            collect_dom_refs_from_tree(
                dom,
                0,
                max_refs,
                #[cfg(feature = "layout")]
                layout_ref,
                #[cfg(feature = "layout")]
                main_scroll,
                #[cfg(feature = "layout")]
                viewport,
                &mut results,
            );
        };

        if let Some(js) = &self.js {
            let _ = js.with_dom(run_main);
        } else if let Some(dom) = &self.dom {
            run_main(dom);
        }

        // Traverse attached child iframe documents up to the remaining `max_refs` budget.
        for (idx, frame) in self.frames.iter().enumerate() {
            if results.len() >= max_refs {
                break;
            }
            let frame_index = (idx + 1) as u32;
            let _ = frame.with_dom(|frame_dom| {
                #[cfg(feature = "layout")]
                let frame_layout = obscura_render::layout_dom(frame_dom, viewport);
                collect_dom_refs_from_tree(
                    frame_dom,
                    frame_index,
                    max_refs,
                    #[cfg(feature = "layout")]
                    &frame_layout,
                    #[cfg(feature = "layout")]
                    (0.0, 0.0),
                    #[cfg(feature = "layout")]
                    viewport,
                    &mut results,
                );
            });
        }

        results
    }

    /// Returns the live viewport-relative effective bounding box for `node_id`
    /// in the top-level document, accounting for the current scroll offset and
    /// falling back to visible descendant rects for `0x0` inline/`display:contents`
    /// wrappers.
    pub fn node_viewport_rect(&self, node_id: u64) -> Option<DomBoundingBox> {
        #[cfg(feature = "layout")]
        {
            let nid_u32 = u32::try_from(node_id).ok()?;
            let id = NodeId::new(nid_u32);
            #[cfg(feature = "render")]
            if let Some(js) = &self.js {
                return js.node_viewport_rect(id).map(|(x, y, width, height)| DomBoundingBox {
                    x: f64::from(x),
                    y: f64::from(y),
                    width: f64::from(width),
                    height: f64::from(height),
                });
            }
            let viewport = self.layout_viewport();
            let timeline_origin = self.document_timeline_origin;
            let scroll = self
                .js
                .as_ref()
                .map_or((0.0, 0.0), |js| js.scroll_offset());
            let mut result: Option<DomBoundingBox> = None;
            let mut query = |dom: &DomTree| {
                let mut cached_guard = self.cached_agent_layout.borrow_mut();
                let dom_ptr = dom as *const DomTree as usize;
                let key = (
                    timeline_origin,
                    dom_ptr,
                    dom.len(),
                    dom.mutation_generation(),
                    dom.external_stylesheet_generation(),
                    viewport.0.to_bits(),
                    viewport.1.to_bits(),
                );
                let needs_rebuild = match cached_guard.as_ref() {
                    Some(entry) => entry.key != key,
                    None => true,
                };
                if needs_rebuild {
                    let layout = obscura_render::layout_dom(dom, viewport);
                    *cached_guard = Some(CachedAgentLayout { key, layout });
                }
                let layout_ref = &cached_guard.as_ref().expect("just populated").layout;
                result = layout_ref.effective_rect(dom, id).map(|r| {
                    let fixed = layout_ref.is_viewport_fixed(dom, id);
                    let x = if fixed { r.x } else { r.x - scroll.0 };
                    let y = if fixed { r.y } else { r.y - scroll.1 };
                    DomBoundingBox {
                        x: f64::from(x),
                        y: f64::from(y),
                        width: f64::from(r.width),
                        height: f64::from(r.height),
                    }
                });
            };
            if let Some(js) = &self.js {
                let _ = js.with_dom(&mut query);
            } else if let Some(dom) = &self.dom {
                query(dom);
            }
            result
        }
        #[cfg(not(feature = "layout"))]
        {
            let _ = node_id;
            None
        }
    }

    /// Scrolls `node_id` in the top-level document into the center of the
    /// viewport (when needed) and returns its fresh viewport-relative bounding box.
    pub fn scroll_node_into_view_and_rect(&mut self, node_id: u64) -> Option<DomBoundingBox> {
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el) return false;
                if (typeof el.scrollIntoView === 'function') {{
                    try {{ el.scrollIntoView({{ behavior: 'instant', block: 'center', inline: 'center' }}); }} catch (_) {{}}
                }}
                return true;
            }})()"#
        );
        let _ = self.evaluate(&script);
        let rect = self.node_viewport_rect(node_id)?;
        // If JS `scrollIntoView` could not scroll an inline/zero-box wrapper
        // whose descendants are still outside the viewport, fall back to a
        // direct `window.scrollBy` centering the effective descendant rect.
        let (vw, vh) = self.layout_viewport();
        let vw = f64::from(vw);
        let vh = f64::from(vh);
        let outside = rect.x + rect.width <= 0.0
            || rect.x >= vw
            || rect.y + rect.height <= 0.0
            || rect.y >= vh;
        if outside {
            let dx = rect.x + 0.5 * rect.width - 0.5 * vw;
            let dy = rect.y + 0.5 * rect.height - 0.5 * vh;
            if dx.is_finite() && dy.is_finite() {
                let fallback = format!("window.scrollBy({dx:.3}, {dy:.3});");
                let _ = self.evaluate(&fallback);
                return self.node_viewport_rect(node_id);
            }
        }
        Some(rect)
    }

    /// Dispatches a trusted `PointerEvent` + `MouseEvent` (and click activation
    /// when `kind == PointerEventKind::Click`) at viewport `(x, y)` using
    /// `document.elementFromPoint(x, y)` hit-testing.
    pub fn dispatch_pointer_event(&mut self, event: PointerEventInput) -> PointerDispatchResult {
        if !event.x.is_finite() || !event.y.is_finite() {
            return PointerDispatchResult {
                hit_node_id: None,
                dispatched: false,
            };
        }
        let kind_str = match event.kind {
            PointerEventKind::Move => "move",
            PointerEventKind::Down => "down",
            PointerEventKind::Up => "up",
            PointerEventKind::Click => "click",
        };
        let x = event.x;
        let y = event.y;
        let button = event.button;
        let buttons = event.buttons;
        let click_count = event.click_count.max(1);

        let script = format!(
            r#"(function() {{
                var x = {x}, y = {y};
                var target = (typeof globalThis.__obscura_inputElementFromPoint === 'function')
                    ? globalThis.__obscura_inputElementFromPoint(x, y)
                    : (typeof document.elementFromPoint === 'function'
                        ? document.elementFromPoint(x, y)
                        : null);
                if (!target) {{
                    return JSON.stringify({{ hit_node_id: null, dispatched: false }});
                }}
                var hitId = (typeof target._nid === 'number') ? target._nid : null;
                var kind = "{kind_str}";
                function pEvt(node, type, bubbles, pressure, related) {{
                    var e = new PointerEvent(type, {{
                        bubbles: bubbles, cancelable: bubbles, composed: true,
                        view: globalThis, clientX: x, clientY: y,
                        button: {button}, buttons: {buttons}, detail: 0,
                        pointerId: 1, pointerType: 'mouse', isPrimary: true,
                        pressure: pressure, relatedTarget: related || null
                    }});
                    return globalThis.__obscura_dispatchDomEvent(node, globalThis.__obscura_markTrusted(e));
                }}
                function mEvt(node, type, bubbles, detail, related) {{
                    var e = new MouseEvent(type, {{
                        bubbles: bubbles, cancelable: bubbles, composed: true,
                        view: globalThis, clientX: x, clientY: y,
                        button: {button}, buttons: {buttons}, detail: detail,
                        relatedTarget: related || null
                    }});
                    return globalThis.__obscura_dispatchDomEvent(node, globalThis.__obscura_markTrusted(e));
                }}
                if (kind === 'move') {{
                    var prev = globalThis.__obscura_lastPointerTarget || null;
                    if (prev && prev !== target) {{
                        pEvt(prev, 'pointerout', true, 0, target);
                        pEvt(prev, 'pointerleave', false, 0, target);
                        mEvt(prev, 'mouseout', true, 0, target);
                        mEvt(prev, 'mouseleave', false, 0, target);
                    }}
                    if (prev !== target) {{
                        pEvt(target, 'pointerover', true, 0, prev);
                        pEvt(target, 'pointerenter', false, 0, prev);
                        mEvt(target, 'mouseover', true, 0, prev);
                        mEvt(target, 'mouseenter', false, 0, prev);
                        globalThis.__obscura_lastPointerTarget = target;
                    }}
                    pEvt(target, 'pointermove', true, {buttons} ? 0.5 : 0, null);
                    mEvt(target, 'mousemove', true, 0, null);
                }} else if (kind === 'down') {{
                    pEvt(target, 'pointerdown', true, 0.5, null);
                    mEvt(target, 'mousedown', true, {click_count}, null);
                    try {{
                        if (typeof target.focus === 'function') target.focus();
                    }} catch (_) {{}}
                }} else if (kind === 'up') {{
                    pEvt(target, 'pointerup', true, 0, null);
                    mEvt(target, 'mouseup', true, {click_count}, null);
                }} else if (kind === 'click') {{
                    var disabled = (typeof globalThis.__obscura_isDisabled === 'function')
                        && globalThis.__obscura_isDisabled(target);
                    if (!disabled) {{
                        var tag = (target.tagName || '').toUpperCase();
                        var ty = ((target.getAttribute && target.getAttribute('type')) || '').toLowerCase();
                        var checkable = tag === 'INPUT' && (ty === 'checkbox' || ty === 'radio');
                        var oldChecked = checkable && typeof globalThis.__obscura_inputChecked === 'function'
                            ? globalThis.__obscura_inputChecked(target) : false;
                        if (checkable && typeof globalThis.__obscura_setInputChecked === 'function') {{
                            globalThis.__obscura_setInputChecked(target, ty === 'radio' ? true : !oldChecked);
                        }}
                        var ok = mEvt(target, 'click', true, {click_count}, null);
                        if (!ok && checkable && typeof globalThis.__obscura_setInputChecked === 'function') {{
                            globalThis.__obscura_setInputChecked(target, oldChecked);
                        }} else if (ok) {{
                            if (checkable) {{
                                try {{
                                    globalThis.__obscura_dispatchDomEvent(target, globalThis.__obscura_markTrusted(new Event('input', {{ bubbles: true }})));
                                    globalThis.__obscura_dispatchDomEvent(target, globalThis.__obscura_markTrusted(new Event('change', {{ bubbles: true }})));
                                }} catch (_) {{}}
                            }}
                            function closestComposed(node, sel) {{
                                var cur = node;
                                for (var i = 0; cur && i < 128; i++) {{
                                    if (cur.nodeType === 1 && typeof cur.matches === 'function') {{
                                        try {{ if (cur.matches(sel)) return cur; }} catch (_) {{}}
                                    }}
                                    if (cur.parentElement) cur = cur.parentElement;
                                    else if (cur.parentNode && cur.parentNode.nodeType === 1) cur = cur.parentNode;
                                    else if (typeof cur.getRootNode === 'function') {{
                                        var root = cur.getRootNode();
                                        cur = (root && root.host && root.host !== cur) ? root.host : null;
                                    }} else {{
                                        cur = null;
                                    }}
                                }}
                                return null;
                            }}
                            var link = closestComposed(target, 'a[href]');
                            var submitBtn = tag === 'BUTTON' ? target : closestComposed(target, 'button');
                            var submitType = submitBtn ? ((submitBtn.getAttribute('type') || '').toLowerCase()) : '';
                            var isInputSubmit = tag === 'INPUT' && ty === 'submit';
                            if (link) {{
                                var href = link.getAttribute('href');
                                if (href && !href.startsWith('javascript:')) {{
                                    var linkTarget = ((link.getAttribute && link.getAttribute('target')) || '').trim().toLowerCase();
                                    if (href.startsWith('#')) {{
                                        try {{
                                            location.hash = href;
                                        }} catch (_) {{
                                            try {{ history.pushState(null, '', href); }} catch (__) {{}}
                                        }}
                                        var fragId = href.slice(1);
                                        if (fragId) {{
                                            try {{
                                                var fragRoot = (typeof target.getRootNode === 'function') ? target.getRootNode() : document;
                                                var fragEl = (fragRoot && typeof fragRoot.getElementById === 'function' && fragRoot.getElementById(fragId))
                                                    || document.getElementById(fragId);
                                                if (fragEl && typeof fragEl.scrollIntoView === 'function') fragEl.scrollIntoView();
                                            }} catch (_) {{}}
                                        }}
                                    }} else if (linkTarget === '_blank' && typeof globalThis.open === 'function') {{
                                        try {{ globalThis.open(link.href || href, '_blank'); }} catch (_) {{ location.assign(href); }}
                                    }} else {{
                                        location.assign(href);
                                    }}
                                }}
                            }} else if ((submitBtn && submitType !== 'button' && submitType !== 'reset') || isInputSubmit) {{
                                var ctrl = submitBtn || target;
                                var form = ctrl.form || closestComposed(ctrl, 'form');
                                if (form) {{
                                    try {{
                                        if (typeof form.requestSubmit === 'function') form.requestSubmit(ctrl);
                                        else if (typeof form.submit === 'function') form.submit();
                                    }} catch (_) {{}}
                                }}
                            }} else if (tag !== 'INPUT' && tag !== 'SELECT' && tag !== 'TEXTAREA') {{
                                var lbl = closestComposed(target, 'label');
                                if (lbl) {{
                                    var forId = lbl.getAttribute ? lbl.getAttribute('for') : null;
                                    var lblRoot = (typeof lbl.getRootNode === 'function') ? lbl.getRootNode() : document;
                                    var associated = lbl.control || (forId
                                        ? ((lblRoot && typeof lblRoot.getElementById === 'function' && lblRoot.getElementById(forId)) || document.getElementById(forId))
                                        : (lbl.querySelector ? lbl.querySelector('input,select,textarea,button') : null));
                                    var assocDisabled = associated && typeof globalThis.__obscura_isDisabled === 'function'
                                        && globalThis.__obscura_isDisabled(associated);
                                    if (associated && associated !== target && !assocDisabled) {{
                                        try {{ if (typeof associated.focus === 'function') associated.focus(); }} catch (_) {{}}
                                        var atag = (associated.tagName || '').toUpperCase();
                                        var aty = ((associated.getAttribute && associated.getAttribute('type')) || '').toLowerCase();
                                        var aCheckable = atag === 'INPUT' && (aty === 'checkbox' || aty === 'radio');
                                        if (aCheckable && typeof globalThis.__obscura_setInputChecked === 'function' && typeof globalThis.__obscura_inputChecked === 'function') {{
                                            var prevChk = globalThis.__obscura_inputChecked(associated);
                                            globalThis.__obscura_setInputChecked(associated, aty === 'radio' ? true : !prevChk);
                                        }}
                                        var aOk = mEvt(associated, 'click', true, 1, null);
                                        if (aOk && aCheckable) {{
                                            try {{
                                                globalThis.__obscura_dispatchDomEvent(associated, globalThis.__obscura_markTrusted(new Event('input', {{ bubbles: true }})));
                                                globalThis.__obscura_dispatchDomEvent(associated, globalThis.__obscura_markTrusted(new Event('change', {{ bubbles: true }})));
                                            }} catch (_) {{}}
                                        }}
                                    }}
                                }}
                            }}
                        }}
                    }}
                }}
                return JSON.stringify({{ hit_node_id: hitId, dispatched: true }});
            }})()"#
        );

        let val = self.evaluate(&script);
        let Some(json_str) = val.as_str() else {
            return PointerDispatchResult {
                hit_node_id: None,
                dispatched: false,
            };
        };
        serde_json::from_str::<PointerDispatchResult>(json_str).unwrap_or(PointerDispatchResult {
            hit_node_id: None,
            dispatched: false,
        })
    }

    /// Sets an `<input>` or `<textarea>` value using the native prototype value
    /// setter (React/Vue controlled-input compatible) and dispatches trusted
    /// `input`, `change`, and `blur` events. Never logs `value`.
    pub fn set_input_value_with_events(
        &mut self,
        node_id: u64,
        value: &str,
        clear_first: bool,
    ) -> Result<(), String> {
        let value_json =
            serde_json::to_string(value).map_err(|_| "failed to encode input value".to_string())?;
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el || el.nodeType !== 1) {{
                    return "ERR:node not found";
                }}
                var tag = (el.tagName || '').toUpperCase();
                if (tag !== 'INPUT' && tag !== 'TEXTAREA' && !el.isContentEditable) {{
                    return "ERR:element is not a text input control";
                }}
                try {{ if (typeof el.focus === 'function') el.focus(); }} catch (_) {{}}
                var incoming = {value_json};
                var nextValue = {clear_first} ? incoming : ((el.value || '') + incoming);
                var prevValue = (typeof el.value === 'string') ? el.value : '';
                if (tag === 'INPUT' || tag === 'TEXTAREA') {{
                    var proto = tag === 'TEXTAREA'
                        ? (globalThis.HTMLTextAreaElement && globalThis.HTMLTextAreaElement.prototype)
                        : (globalThis.HTMLInputElement && globalThis.HTMLInputElement.prototype);
                    var desc = proto ? Object.getOwnPropertyDescriptor(proto, 'value') : null;
                    if (desc && typeof desc.set === 'function') {{
                        desc.set.call(el, nextValue);
                    }} else {{
                        el.value = nextValue;
                    }}
                    if (el._valueTracker && typeof el._valueTracker.setValue === 'function') {{
                        try {{ el._valueTracker.setValue(prevValue); }} catch (_) {{}}
                    }}
                }} else {{
                    el.textContent = nextValue;
                }}
                var inputEvt = globalThis.__obscura_markTrusted(
                    new Event('input', {{ bubbles: true, composed: true }})
                );
                globalThis.__obscura_dispatchDomEvent(el, inputEvt);
                var changeEvt = globalThis.__obscura_markTrusted(
                    new Event('change', {{ bubbles: true }})
                );
                globalThis.__obscura_dispatchDomEvent(el, changeEvt);
                try {{
                    var blurEvt = globalThis.__obscura_markTrusted(
                        new FocusEvent('blur', {{ bubbles: false }})
                    );
                    globalThis.__obscura_dispatchDomEvent(el, blurEvt);
                }} catch (_) {{}}
                return "OK";
            }})()"#
        );

        let result = self.evaluate(&script);
        match result.as_str() {
            Some("OK") => Ok(()),
            Some(err) if err.starts_with("ERR:") => Err(err[4..].to_string()),
            _ => Err("failed to set input value on target element".to_string()),
        }
    }

    /// Selects an `<option>` inside a `<select>` element by exact/case-insensitive
    /// `value` or trimmed label text, dispatching trusted `input` + `change` events.
    pub fn select_option(
        &mut self,
        node_id: u64,
        value_or_label: &str,
    ) -> Result<String, String> {
        let target_json = serde_json::to_string(value_or_label)
            .map_err(|_| "failed to encode option selector".to_string())?;
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el || (el.tagName || '').toUpperCase() !== 'SELECT') {{
                    return JSON.stringify({{ ok: false, error: "target is not a <select> element" }});
                }}
                var want = {target_json};
                var wantLower = want.trim().toLowerCase();
                var opts = el.querySelectorAll ? Array.from(el.querySelectorAll('option')) : [];
                var matched = opts.find(function(o) {{ return o.value === want; }})
                    || opts.find(function(o) {{ return (o.textContent || '').trim() === want.trim(); }})
                    || opts.find(function(o) {{ return (o.value || '').trim().toLowerCase() === wantLower; }})
                    || opts.find(function(o) {{ return (o.textContent || '').trim().toLowerCase() === wantLower; }});
                if (!matched) {{
                    return JSON.stringify({{ ok: false, error: "matching <option> not found" }});
                }}
                for (var i = 0; i < opts.length; i++) {{
                    opts[i].selected = (opts[i] === matched);
                }}
                el.value = matched.value;
                globalThis.__obscura_dispatchDomEvent(el, globalThis.__obscura_markTrusted(new Event('input', {{ bubbles: true, composed: true }})));
                globalThis.__obscura_dispatchDomEvent(el, globalThis.__obscura_markTrusted(new Event('change', {{ bubbles: true }})));
                return JSON.stringify({{ ok: true, value: String(matched.value || '') }});
            }})()"#
        );

        let val = self.evaluate(&script);
        let parsed: serde_json::Value = val
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .ok_or_else(|| "select_option evaluation failed".to_string())?;
        if parsed.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(parsed
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string())
        } else {
            Err(parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("select_option failed")
                .to_string())
        }
    }

    /// Evaluates a JavaScript expression inside frame `frame_index` (`0` = top-level,
    /// `1..=self.frames.len()` = child iframe).
    pub fn evaluate_in_frame_index(
        &mut self,
        frame_index: u32,
        expression: &str,
    ) -> Result<serde_json::Value, String> {
        if frame_index == 0 {
            return Ok(self.evaluate(expression));
        }
        let idx = (frame_index - 1) as usize;
        let Some(frame) = self.frames.get(idx) else {
            return Err("frame_not_found".to_string());
        };
        let Some(js) = self.js.as_mut() else {
            return Err("js_runtime_unavailable".to_string());
        };
        frame.evaluate(js, expression)
    }

    /// Dispatches a trusted `click` activation directly on `node_id` inside
    /// child iframe `frame_index` (`>= 1`).
    pub fn click_node_in_frame(&mut self, frame_index: u32, node_id: u64) -> Result<(), String> {
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el) return "ERR:not_found";
                try {{ if (typeof el.focus === 'function') el.focus(); }} catch (_) {{}}
                var evt = globalThis.__obscura_markTrusted(
                    new MouseEvent('click', {{ bubbles: true, cancelable: true, composed: true }})
                );
                globalThis.__obscura_dispatchDomEvent(el, evt);
                return "OK";
            }})()"#
        );
        let val = self.evaluate_in_frame_index(frame_index, &script)?;
        match val.as_str() {
            Some("OK") => Ok(()),
            Some(err) if err.starts_with("ERR:") => Err(err[4..].to_string()),
            _ => Err("click_in_frame_failed".to_string()),
        }
    }

    /// Sets an input/textarea value inside frame `frame_index` (`0` = top-level,
    /// `>= 1` = child iframe) with framework-compatible native setter + trusted events.
    pub fn set_input_value_in_frame(
        &mut self,
        frame_index: u32,
        node_id: u64,
        value: &str,
        clear_first: bool,
    ) -> Result<(), String> {
        if frame_index == 0 {
            return self.set_input_value_with_events(node_id, value, clear_first);
        }
        let value_json = serde_json::to_string(value)
            .map_err(|_| "failed to encode input value".to_string())?;
        let clear_js = if clear_first { "true" } else { "false" };
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el) return "ERR:element not found";
                var tag = (el.tagName || '').toUpperCase();
                var prevValue = (typeof el.value === 'string') ? el.value : '';
                var nextValue = {clear_js} ? {value_json} : (prevValue + {value_json});
                try {{ if (typeof el.focus === 'function') el.focus(); }} catch (_) {{}}
                if (tag === 'INPUT' || tag === 'TEXTAREA') {{
                    var proto = tag === 'TEXTAREA'
                        ? (globalThis.HTMLTextAreaElement && globalThis.HTMLTextAreaElement.prototype)
                        : (globalThis.HTMLInputElement && globalThis.HTMLInputElement.prototype);
                    var desc = proto ? Object.getOwnPropertyDescriptor(proto, 'value') : null;
                    if (desc && typeof desc.set === 'function') desc.set.call(el, nextValue);
                    else el.value = nextValue;
                }} else {{
                    el.textContent = nextValue;
                }}
                globalThis.__obscura_dispatchDomEvent(el, globalThis.__obscura_markTrusted(new Event('input', {{ bubbles: true, composed: true }})));
                globalThis.__obscura_dispatchDomEvent(el, globalThis.__obscura_markTrusted(new Event('change', {{ bubbles: true }})));
                return "OK";
            }})()"#
        );
        let val = self.evaluate_in_frame_index(frame_index, &script)?;
        match val.as_str() {
            Some("OK") => Ok(()),
            Some(err) if err.starts_with("ERR:") => Err(err[4..].to_string()),
            _ => Err("set_input_value_in_frame_failed".to_string()),
        }
    }

    /// Selects an `<option>` inside `<select>` in frame `frame_index` (`0` = top-level,
    /// `>= 1` = child iframe).
    pub fn select_option_in_frame(
        &mut self,
        frame_index: u32,
        node_id: u64,
        value_or_label: &str,
    ) -> Result<String, String> {
        if frame_index == 0 {
            return self.select_option(node_id, value_or_label);
        }
        let target_json = serde_json::to_string(value_or_label)
            .map_err(|_| "failed to encode option selector".to_string())?;
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el || (el.tagName || '').toUpperCase() !== 'SELECT') {{
                    return JSON.stringify({{ ok: false, error: "target is not a <select> element" }});
                }}
                var want = {target_json};
                var wantLower = want.trim().toLowerCase();
                var opts = el.querySelectorAll ? Array.from(el.querySelectorAll('option')) : [];
                var matched = opts.find(function(o) {{ return o.value === want; }})
                    || opts.find(function(o) {{ return (o.textContent || '').trim() === want.trim(); }})
                    || opts.find(function(o) {{ return (o.value || '').trim().toLowerCase() === wantLower; }})
                    || opts.find(function(o) {{ return (o.textContent || '').trim().toLowerCase() === wantLower; }});
                if (!matched) {{
                    return JSON.stringify({{ ok: false, error: "matching <option> not found" }});
                }}
                for (var i = 0; i < opts.length; i++) {{ opts[i].selected = (opts[i] === matched); }}
                el.value = matched.value;
                globalThis.__obscura_dispatchDomEvent(el, globalThis.__obscura_markTrusted(new Event('input', {{ bubbles: true, composed: true }})));
                globalThis.__obscura_dispatchDomEvent(el, globalThis.__obscura_markTrusted(new Event('change', {{ bubbles: true }})));
                return JSON.stringify({{ ok: true, value: String(matched.value || '') }});
            }})()"#
        );
        let val = self.evaluate_in_frame_index(frame_index, &script)?;
        let parsed: serde_json::Value = val
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .ok_or_else(|| "select_option_in_frame evaluation failed".to_string())?;
        if parsed.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(parsed
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string())
        } else {
            Err(parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("select_option_in_frame failed")
                .to_string())
        }
    }

    /// Returns the number of currently in-flight network requests for this page.
    pub fn in_flight_requests(&self) -> usize {
        let js_in_flight = self.js.as_ref().map_or(0, |js| js.in_flight_count());
        let client_in_flight = self.http_client.in_flight.load(Ordering::Relaxed) as usize;
        js_in_flight.saturating_add(client_in_flight)
    }

    /// Combine the JS runtime's event-loop activity counter with the live
    /// child-frame count so `wait_for_quiescence` detects frame attachments or
    /// detachments without oscillating when `self.frames.len() > 0`.
    #[inline]
    fn combine_quiescence_activity(js_generation: u64, frame_count: usize) -> u64 {
        js_generation ^ (frame_count as u64).rotate_left(32)
    }

    #[inline]
    fn quiescence_activity_token(&self) -> u64 {
        Self::combine_quiescence_activity(
            self.js.as_ref().map_or(0, |js| js.activity_generation()),
            self.frames.len(),
        )
    }

    /// Event-driven readiness barrier: waits until `in_flight_requests() == 0`
    /// and DOM/JS `activity_generation` stays unchanged for `quiet_window_ms`,
    /// bounded by `deadline_ms`. Returns `true` if quiescence was reached.
    ///
    /// Races event-loop activity wakes directly against the exact remaining quiet
    /// window rather than sleeping fixed polling intervals.
    pub async fn wait_for_quiescence(&mut self, quiet_window_ms: u64, deadline_ms: u64) -> bool {
        let start = Instant::now();
        let deadline = Duration::from_millis(deadline_ms.max(1));
        let quiet_window = Duration::from_millis(quiet_window_ms);

        // Drain any immediately-pending microtasks / fast local fetches first so
        // the quiet timer begins immediately once initial hydration finishes.
        // Cap the initial drain by `quiet_window_ms` (<= 25 ms) so short quiet
        // windows do not stall behind unrelated long timers before starting the
        // quiet clock.
        let before_activity = self.quiescence_activity_token();
        let had_in_flight = self.in_flight_requests() > 0;
        if let Some(js) = &mut self.js {
            let drain_ms = deadline_ms
                .min(quiet_window_ms.max(1))
                .clamp(1, 25);
            js.pump_event_loop_bounded(drain_ms).await;
        }

        let mut last_activity = self.quiescence_activity_token();
        let mut quiet_since: Option<Instant> = if self.in_flight_requests() == 0 {
            if !had_in_flight && last_activity == before_activity {
                Some(start)
            } else {
                Some(Instant::now())
            }
        } else {
            None
        };

        loop {
            let elapsed = start.elapsed();
            if elapsed >= deadline {
                return false;
            }
            let remaining_deadline = deadline.saturating_sub(elapsed);

            let in_flight = self.in_flight_requests();
            let cur_activity = self.quiescence_activity_token();

            if in_flight == 0 && cur_activity == last_activity {
                let since = *quiet_since.get_or_insert_with(Instant::now);
                let quiet_elapsed = since.elapsed();
                if quiet_elapsed >= quiet_window {
                    return true;
                }
                let wait_dur = quiet_window
                    .saturating_sub(quiet_elapsed)
                    .min(remaining_deadline);
                if let Some(js) = &mut self.js {
                    tokio::select! {
                        _ = js.wait_for_event_loop_activity() => {
                            // Activity woke the loop; drain synchronously bounded microtasks.
                            let rem_ms = deadline.saturating_sub(start.elapsed()).as_millis().clamp(1, 25) as u64;
                            js.pump_event_loop_bounded(rem_ms).await;
                            let next_act = Self::combine_quiescence_activity(
                                js.activity_generation(),
                                self.frames.len(),
                            );
                            if next_act != last_activity || self.in_flight_requests() > 0 {
                                last_activity = next_act;
                                quiet_since = None;
                            }
                        }
                        _ = tokio::time::sleep(wait_dur) => {
                            let next_act = self.quiescence_activity_token();
                            if self.in_flight_requests() == 0 && next_act == last_activity {
                                return true;
                            }
                            last_activity = next_act;
                            quiet_since = None;
                        }
                    }
                } else {
                    tokio::time::sleep(wait_dur).await;
                    if self.in_flight_requests() == 0 {
                        return true;
                    }
                    quiet_since = None;
                }
            } else {
                last_activity = cur_activity;
                quiet_since = None;
                if let Some(js) = &mut self.js {
                    let step_ms = remaining_deadline.as_millis().clamp(1, 20) as u64;
                    js.pump_event_loop_bounded(step_ms).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(2).min(remaining_deadline)).await;
                }
            }
        }
    }

    /// Hydrates cookies into this page's in-memory [`obscura_net::CookieJar`]
    /// from a JSON array of [`CookieInfo`] (zero plaintext disk sharing).
    pub fn hydrate_cookies_json(&self, cookies_json: &str) -> Result<usize, String> {
        let cookies: Vec<CookieInfo> = serde_json::from_str(cookies_json)
            .map_err(|e| format!("invalid cookies JSON: {e}"))?;
        let count = cookies.len();
        self.context.cookie_jar.set_cookies_from_cdp(cookies);
        Ok(count)
    }

    /// Exports all cookies from this page's in-memory [`obscura_net::CookieJar`]
    /// as a JSON array of [`CookieInfo`] (zero plaintext disk writes).
    pub fn export_cookies_json(&self) -> Result<String, String> {
        let cookies = self.context.cookie_jar.get_all_cookies();
        serde_json::to_string(&cookies).map_err(|e| format!("failed to serialize cookies: {e}"))
    }

    /// Hydrates `localStorage` entries per origin into this context's in-memory
    /// store from a JSON map `{ "<origin>": [["key", "value"], ...] }`.
    pub fn hydrate_local_storage_json(&self, storage_json: &str) -> Result<usize, String> {
        let map: HashMap<String, Vec<(String, String)>> = serde_json::from_str(storage_json)
            .map_err(|e| format!("invalid localStorage JSON: {e}"))?;
        let mut loaded = 0usize;
        for (origin, items) in map {
            let len = items.len();
            if self.context.local_storage.load(&origin, items) {
                loaded = loaded.saturating_add(len);
            }
        }
        Ok(loaded)
    }

    /// Exports all in-memory `localStorage` entries as a JSON map keyed by origin.
    pub fn export_local_storage_json(&self) -> Result<String, String> {
        let entries: HashMap<String, Vec<(String, String)>> =
            self.context.local_storage.entries().into_iter().collect();
        serde_json::to_string(&entries)
            .map_err(|e| format!("failed to serialize localStorage: {e}"))
    }

    /// Marks whether this page was opened with a live `window.opener` link.
    pub fn set_opener_linked(&mut self, linked: bool) {
        self.opener_linked = linked;
        if let Some(js) = &self.js {
            js.set_has_opener(linked);
        }
    }

    /// Drains any pending `window.open(...)` requests queued by page script.
    pub fn take_pending_popups(&self) -> Vec<obscura_js::ops::PendingPopupRequest> {
        self.js
            .as_ref()
            .map(|js| js.take_pending_popups())
            .unwrap_or_default()
    }

    /// Drains any pending cross-window `postMessage` calls (`target_popup_id == 0`
    /// targets `window.opener`; `target_popup_id > 0` targets a child popup).
    pub fn take_pending_window_messages(&self) -> Vec<obscura_js::ops::PendingWindowMessage> {
        self.js
            .as_ref()
            .map(|js| js.take_pending_window_messages())
            .unwrap_or_default()
    }

    /// Returns `true` if page script invoked `window.close()`.
    pub fn is_close_requested(&self) -> bool {
        self.js
            .as_ref()
            .is_some_and(|js| js.is_close_requested())
    }

    /// Marks the child `WindowProxy` handle for `popup_id` as closed in this page's realm.
    pub fn mark_popup_closed(&mut self, popup_id: u32) {
        let script = format!(
            "if (typeof globalThis.__obscura_markPopupClosed === 'function') globalThis.__obscura_markPopupClosed({popup_id});"
        );
        let _ = self.evaluate(&script);
    }

    /// Computes this page's live RFC 6454 canonical origin string (`"scheme://host[:port]"`
    /// or `"null"` for opaque origins such as `about:blank`).
    pub fn canonical_origin(&self) -> String {
        url::Url::parse(&self.url_string())
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https") && u.origin().is_tuple())
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_else(|| "null".to_string())
    }

    /// Delivers a cross-window `MessageEvent` to this page after strictly verifying
    /// `target_origin` against this page's live RFC 6454 origin tuple.
    ///
    /// - When `target_origin == "*"`, delivery is permitted to any recipient origin.
    /// - Otherwise, both `target_origin` and this page's live URL must parse to
    ///   non-opaque `http`/`https` tuple origins and match identically.
    pub fn deliver_post_message(
        &mut self,
        sender_origin: &str,
        data_json: &str,
        target_origin: &str,
        from_popup_id: u32,
    ) -> bool {
        if !rfc6454_target_origin_matches(&self.url_string(), target_origin) {
            return false;
        }
        let Ok(origin_js) = serde_json::to_string(sender_origin) else {
            return false;
        };
        let Ok(data_js) = serde_json::to_string(data_json) else {
            return false;
        };
        let script = format!(
            "typeof globalThis.__obscura_deliverWindowMessage === 'function' && globalThis.__obscura_deliverWindowMessage({origin_js}, {data_js}, {from_popup_id})"
        );
        self.evaluate(&script).as_bool().unwrap_or(false)
    }

    /// Configures `Content-Disposition: attachment` download interception policy.
    pub fn set_download_policy(&mut self, policy: Option<DownloadPolicy>) {
        self.download_policy = policy;
    }

    /// Drains all intercepted downloads captured on this page.
    pub fn take_captured_downloads(&mut self) -> Vec<CapturedDownload> {
        std::mem::take(&mut self.captured_downloads)
    }

    /// Attaches one or more [`InputFileSpec`] entries to an `<input type="file">`
    /// element (`node_id`) inside `frame_index` (`0` = top-level, `>= 1` = child
    /// iframe) and dispatches trusted `input` + `change` events.
    pub fn set_input_files_in_frame(
        &mut self,
        frame_index: u32,
        node_id: u64,
        files: &[InputFileSpec],
    ) -> Result<(), String> {
        let specs_json = serde_json::to_string(files)
            .map_err(|_| "failed to encode input file specs".to_string())?;
        let script = format!(
            r#"(function() {{
                var el = (typeof globalThis.__obscura_wrapNode === 'function')
                    ? globalThis.__obscura_wrapNode({node_id})
                    : null;
                if (!el) return "ERR:element not found";
                if (typeof globalThis.__obscura_setInputFiles !== 'function') return "ERR:setInputFiles unavailable";
                var ok = globalThis.__obscura_setInputFiles(el, {specs_json}, false);
                return ok ? "OK" : "ERR:target is not a file input";
            }})()"#
        );
        let val = self.evaluate_in_frame_index(frame_index, &script)?;
        match val.as_str() {
            Some("OK") => Ok(()),
            Some(err) if err.starts_with("ERR:") => Err(err[4..].to_string()),
            _ => Err("set_input_files_in_frame_failed".to_string()),
        }
    }
}

/// Strict RFC 6454 `targetOrigin` check against a recipient page's live URL.
pub(crate) fn rfc6454_target_origin_matches(recipient_url: &str, target_origin: &str) -> bool {
    if target_origin == "*" {
        return true;
    }
    let Ok(recip) = url::Url::parse(recipient_url) else {
        return false;
    };
    if !matches!(recip.scheme(), "http" | "https") || !recip.origin().is_tuple() {
        return false;
    }
    let Ok(target) = url::Url::parse(target_origin) else {
        return false;
    };
    if !matches!(target.scheme(), "http" | "https") || !target.origin().is_tuple() {
        return false;
    }
    recip.origin() == target.origin()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{BrowserContext, Page};

    #[test]
    fn cookie_and_storage_json_round_trip_in_memory() {
        let ctx = Arc::new(BrowserContext::with_proxy_options(
            "agent-hooks-test".to_string(),
            None,
            false,
            false,
            true,
        ));
        let page = Page::new("p1".to_string(), ctx.clone());

        let cookies_in = r#"[{"name":"sid","value":"tok123","domain":"example.com","path":"/","secure":true,"httpOnly":true,"sameSite":"Lax"}]"#;
        assert_eq!(page.hydrate_cookies_json(cookies_in).unwrap(), 1);
        let cookies_out = page.export_cookies_json().unwrap();
        assert!(cookies_out.contains("sid"));
        assert!(cookies_out.contains("tok123"));

        let storage_in = r#"{"https://example.com":[["theme","dark"],["lang","en"]]}"#;
        assert_eq!(page.hydrate_local_storage_json(storage_in).unwrap(), 2);
        let storage_out = page.export_local_storage_json().unwrap();
        assert!(storage_out.contains("theme"));
        assert!(storage_out.contains("dark"));
    }

    #[test]
    fn collect_dom_refs_masks_password_value_and_extracts_metadata() {
        let ctx = Arc::new(BrowserContext::new("dom-refs-test".to_string()));
        let mut page = Page::new("p2".to_string(), ctx);
        let html = r#"<html><body style="margin:0">
            <label for="email">Work Email</label>
            <input id="email" type="email" value="a@b.com" placeholder="you@example.com" />
            <input id="pw" type="password" value="SuperSecret123!" aria-label="Password" />
            <button data-testid="submit-btn" style="display:block;width:120px;height:40px">Sign In</button>
            <input id="after-lbl" type="text" />
            <label for="after-lbl">Trailing Label</label>
        </body></html>"#;
        page.dom = Some(obscura_dom::parse_html(html));

        let refs = page.collect_dom_refs(32);
        assert_eq!(refs.len(), 4);

        let email = refs.iter().find(|r| r.accessible_name == "Work Email").unwrap();
        assert!(!email.is_password);
        assert_eq!(email.value.as_deref(), Some("a@b.com"));

        let trailing = refs.iter().find(|r| r.accessible_name == "Trailing Label").unwrap();
        assert_eq!(trailing.tag, "input");

        let pw = refs.iter().find(|r| r.is_password).unwrap();
        assert_eq!(pw.value, None, "password value must never be exposed in DomRefInfo");
        assert_eq!(pw.aria_label.as_deref(), Some("Password"));

        let btn = refs.iter().find(|r| r.test_id.as_deref() == Some("submit-btn")).unwrap();
        assert_eq!(btn.role, "button");
        assert_eq!(btn.accessible_name, "Sign In");
        #[cfg(feature = "layout")]
        {
            let bbox = btn.bbox.expect("layout feature must populate bounding box");
            assert!((bbox.width - 120.0).abs() < 1.0, "bbox={bbox:?}");
            assert!((bbox.height - 40.0).abs() < 1.0, "bbox={bbox:?}");
        }
    }

    #[cfg(feature = "layout")]
    #[test]
    fn collect_dom_refs_caches_layout_and_invalidates_on_dom_mutation() {
        let ctx = Arc::new(BrowserContext::new("dom-refs-cache-test".to_string()));
        let mut page = Page::new("p-cache".to_string(), ctx);
        let html = r#"<html><body style="margin:0">
            <button id="b" style="display:block;width:100px;height:30px">Go</button>
        </body></html>"#;
        page.dom = Some(obscura_dom::parse_html(html));

        let first = page.collect_dom_refs(16);
        assert_eq!(first.len(), 1);
        let first_bbox = first[0].bbox.expect("initial layout bbox");
        assert!((first_bbox.width - 100.0).abs() < 1.0);
        let key_after_first = page
            .cached_agent_layout
            .borrow()
            .as_ref()
            .expect("layout should be cached")
            .key;

        // Second call on unchanged DOM hits the exact same cache key.
        let second = page.collect_dom_refs(16);
        assert_eq!(second, first);
        assert_eq!(
            page.cached_agent_layout.borrow().as_ref().unwrap().key,
            key_after_first
        );

        // Mutating the DOM bumps mutation_generation and rebuilds cached layout.
        {
            let dom = page.dom.as_mut().unwrap();
            let btn_id = dom.query_selector("#b").unwrap().unwrap();
            dom.with_node_mut(btn_id, |node| {
                node.set_attribute("style", "display:block;width:240px;height:55px".to_string());
            });
        }
        let third = page.collect_dom_refs(16);
        let third_bbox = third[0].bbox.expect("updated layout bbox");
        assert!((third_bbox.width - 240.0).abs() < 1.0, "bbox={third_bbox:?}");
        assert!((third_bbox.height - 55.0).abs() < 1.0, "bbox={third_bbox:?}");
        assert_ne!(
            page.cached_agent_layout.borrow().as_ref().unwrap().key,
            key_after_first
        );
    }

    #[tokio::test]
    async fn wait_for_quiescence_settles_promptly_on_idle_page() {
        let ctx = Arc::new(BrowserContext::new("quiescence-test".to_string()));
        let mut page = Page::new("p-quiet".to_string(), ctx);
        page.dom = Some(obscura_dom::parse_html("<html><body><p>Ready</p></body></html>"));

        let t0 = std::time::Instant::now();
        let settled = page.wait_for_quiescence(15, 500).await;
        let elapsed = t0.elapsed();
        assert!(settled, "idle page must settle cleanly");
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "expected prompt settle near 15ms quiet window, got {elapsed:?}"
        );
    }

    #[test]
    fn rfc6454_target_origin_enforces_exact_tuple_equality_and_rejects_opaque() {
        assert!(super::rfc6454_target_origin_matches("https://app.example/login", "*"));
        assert!(super::rfc6454_target_origin_matches("about:blank", "*"));
        assert!(super::rfc6454_target_origin_matches(
            "https://app.example/login?next=1",
            "https://app.example"
        ));
        assert!(super::rfc6454_target_origin_matches(
            "https://app.example:443/login",
            "https://app.example"
        ));
        assert!(!super::rfc6454_target_origin_matches(
            "https://app.example/login",
            "https://app.example.evil.example"
        ));
        assert!(!super::rfc6454_target_origin_matches(
            "https://app.example/login",
            "http://app.example"
        ));
        assert!(!super::rfc6454_target_origin_matches(
            "https://app.example/login",
            "https://app.example:8443"
        ));
        assert!(!super::rfc6454_target_origin_matches("about:blank", "null"));
        assert!(!super::rfc6454_target_origin_matches("about:blank", "https://app.example"));
    }

    #[test]
    fn content_disposition_parser_prefers_rfc5987_and_rejects_inline() {
        assert_eq!(
            obscura_net::parse_content_disposition_attachment(
                r#"attachment; filename="../../evil.txt"; filename*=UTF-8''receipt%202026.pdf"#
            ),
            Some(Some("receipt 2026.pdf".to_string()))
        );
        assert_eq!(
            obscura_net::parse_content_disposition_attachment(r#"attachment; filename="report.csv""#),
            Some(Some("report.csv".to_string()))
        );
        assert_eq!(
            obscura_net::parse_content_disposition_attachment("attachment"),
            Some(None)
        );
        assert_eq!(
            obscura_net::parse_content_disposition_attachment(r#"inline; filename="view.pdf""#),
            None
        );
    }

    async fn spawn_test_html(html: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{}/", addr.port()), handle)
    }

    #[tokio::test]
    async fn response_body_limits_zero_disables_buffering_and_frees_memory() {
        let html = "<!doctype html><html><body><p>ok</p></body></html>";
        let (url, handle) = spawn_test_html(html).await;
        let ctx = Arc::new(BrowserContext::with_storage_and_network(
            "resp-limit-test".to_string(),
            None,
            false,
            None,
            None,
            true,
        ));
        let mut page = Page::new("resp-limit-page".to_string(), ctx);
        page.set_response_body_limits(0, 0);
        page.navigate(&url).await.expect("navigate");
        handle.abort();

        assert!(
            !page.network_events.is_empty(),
            "network_events metadata should still be recorded"
        );
        let req_id = page.network_events[0].request_id.clone();
        assert!(
            page.get_response_body(&req_id).is_none(),
            "raw response body must not be buffered when limit is (0, 0)"
        );
    }

    #[cfg(feature = "layout")]
    #[test]
    fn collect_dom_refs_hides_inert_aria_hidden_opacity_zero_and_pointer_events_none() {
        let html = r#"<!doctype html><html><head><style>
            button, a { display: inline-block; width: 120px; height: 40px; }
            .pe-none { pointer-events: none; }
            .op-zero { opacity: 0; }
        </style></head><body>
            <nav aria-hidden="true"><a id="drawer-link" href="/hidden">Drawer Services</a></nav>
            <div inert><button id="inert-btn">Inert Action</button></div>
            <button id="pe-btn" class="pe-none">Ghost Button</button>
            <div class="op-zero"><button id="op-btn">Invisible Button</button></div>
            <button id="real-btn"><svg aria-hidden="true"></svg>Book Now</button>
        </body></html>"#;
        let ctx = Arc::new(BrowserContext::new("phantom-vis-test".to_string()));
        let mut page = Page::new("phantom-vis-page".to_string(), ctx);
        page.dom = Some(obscura_dom::parse_html(html));

        let refs = page.collect_dom_refs(32);
        assert!(
            !refs.iter().any(|r| r.accessible_name.contains("Drawer Services")),
            "aria-hidden subtree must be skipped"
        );
        assert!(
            !refs.iter().any(|r| r.accessible_name.contains("Inert Action")),
            "inert subtree must be skipped"
        );
        let pe = refs.iter().find(|r| r.accessible_name.contains("Ghost Button"));
        assert!(
            pe.is_none_or(|r| r.bbox.is_none()),
            "pointer-events: none control must not report clickable bbox"
        );
        let op = refs.iter().find(|r| r.accessible_name.contains("Invisible Button"));
        assert!(
            op.is_none_or(|r| r.bbox.is_none()),
            "opacity: 0 subtree control must not report clickable bbox"
        );
        let real = refs
            .iter()
            .find(|r| r.accessible_name.contains("Book Now"))
            .expect("visible real button must be present");
        assert!(
            real.bbox.is_some(),
            "visible button with decorative aria-hidden child must keep bbox"
        );
    }

    #[cfg(feature = "layout")]
    #[tokio::test]
    async fn dispatch_pointer_click_activates_hashchange_blank_popup_label_and_shadow_link() {
        use super::PointerEventInput;

        let html = r##"<!doctype html><html><head><style>
            * { margin: 0; padding: 0; }
            a, label, #host { display: block; width: 160px; height: 40px; }
            #agree-cb { display: block; width: 20px; height: 20px; }
        </style></head><body>
            <a id="hash-link" href="#step2">Go Step 2</a>
            <a id="blank-link" href="https://partner.example/book" target="_blank">Partner Book</a>
            <label id="agree-label" for="agree-cb">Agree Terms</label>
            <input id="agree-cb" type="checkbox">
            <div id="host"></div>
            <div id="step2" style="margin-top:900px;height:40px">Step 2</div>
            <script>
                window.__hashes = [];
                window.addEventListener('hashchange', function() { window.__hashes.push(location.hash); });
                var host = document.getElementById('host');
                var sr = host.attachShadow({ mode: 'open' });
                sr.innerHTML = '<a id="shadow-hash" href="#shadow-open" style="display:block;width:160px;height:40px"><span id="inner-span">Shadow Open</span></a>';
            </script>
        </body></html>"##;
        let (url, handle) = spawn_test_html(html).await;
        let ctx = Arc::new(BrowserContext::with_storage_and_network(
            "click-act-test".to_string(),
            None,
            false,
            None,
            None,
            true,
        ));
        let mut page = Page::new("click-act-page".to_string(), ctx);
        page.navigate(&url).await.expect("navigate");
        handle.abort();

        // 1. Hash link dispatches hashchange
        let r1 = page.dispatch_pointer_event(PointerEventInput::click(40.0, 20.0));
        assert!(r1.dispatched);
        let _ = page.wait_for_quiescence(15, 250).await;
        let hashes = page.evaluate("JSON.stringify(window.__hashes)");
        assert!(
            hashes.as_str().is_some_and(|s| s.contains("#step2")),
            "expected #step2 hashchange, got {hashes:?}"
        );
        let _ = page.evaluate("window.scrollTo(0, 0)");

        // 2. target="_blank" queues popup via window.open
        let r2 = page.dispatch_pointer_event(PointerEventInput::click(40.0, 60.0));
        assert!(r2.dispatched);
        let popups = page.take_pending_popups();
        assert_eq!(popups.len(), 1, "target=_blank link must queue window.open popup");
        assert!(popups[0].url.contains("partner.example/book"));

        // 3. <label for="agree-cb"> toggles checkbox
        let r3 = page.dispatch_pointer_event(PointerEventInput::click(40.0, 100.0));
        assert!(r3.dispatched);
        let checked = page.evaluate("document.getElementById('agree-cb').checked");
        assert_eq!(checked.as_bool(), Some(true), "clicking label must toggle checkbox");

        // 4. Shadow DOM nested span inside <a href="#shadow-open"> activates via closestComposed
        let r4 = page.dispatch_pointer_event(PointerEventInput::click(40.0, 160.0));
        assert!(r4.dispatched);
        let _ = page.wait_for_quiescence(15, 250).await;
        let hashes2 = page.evaluate("JSON.stringify(window.__hashes)");
        assert!(
            hashes2.as_str().is_some_and(|s| s.contains("#shadow-open")),
            "expected #shadow-open hashchange from shadow DOM link, got {hashes2:?}"
        );
    }

    #[cfg(feature = "render")]
    #[tokio::test]
    async fn node_viewport_rect_matches_prepared_render_below_decoded_image_and_hits_target() {
        use super::PointerEventInput;

        let html: &'static str = r##"<!doctype html><html><head><style>
                html, body { margin: 0; padding: 0; }
                img { display: block; }
                #below-img { display: block; width: 160px; height: 40px; }
            </style></head><body>
                <img id="hero" src="data:image/svg+xml,%3Csvg%20xmlns='http://www.w3.org/2000/svg'%20width='200'%20height='400'%3E%3Crect%20width='200'%20height='400'%20fill='%23cccccc'/%3E%3C/svg%3E">
                <button id="below-img" onclick="window.__clicked = true">Book</button>
            </body></html>"##;
        let (url, handle) = spawn_test_html(html).await;
        let ctx = Arc::new(BrowserContext::with_storage_and_network(
            "prepared-rect-test".to_string(),
            None,
            false,
            None,
            None,
            true,
        ));
        let mut page = Page::new("prepared-rect-page".to_string(), ctx);
        page.navigate(&url).await.expect("navigate");
        handle.abort();
        let _ = page.prepare_screenshot_resources(1_000).await;

        let btn_id = page
            .with_dom(|dom| dom.get_element_by_id("below-img").map(|n| u64::from(n.raw())))
            .flatten()
            .expect("button id");
        let rect = page.node_viewport_rect(btn_id).expect("prepared rect");
        assert!(
            rect.y >= 395.0,
            "node_viewport_rect must use PreparedRender intrinsic image height (y >= 395), got {rect:?}"
        );

        let cx = rect.x + rect.width * 0.5;
        let cy = rect.y + rect.height * 0.5;
        assert_eq!(
            page.js
                .as_ref()
                .expect("js")
                .native_hit_is_within(obscura_dom::NodeId::new(btn_id as u32), cx, cy),
            Some(true),
            "native_hit_is_within at node_viewport_rect center must match target button"
        );
        let res = page.dispatch_pointer_event(PointerEventInput::click(cx, cy));
        assert!(res.dispatched);
        assert_eq!(res.hit_node_id, Some(btn_id));
        assert_eq!(page.evaluate("window.__clicked === true").as_bool(), Some(true));
    }

    #[cfg(feature = "layout")]
    #[tokio::test]
    async fn manual_slot_assign_cursor_pointer_cards_and_offviewport_fixed_drawer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let html: &'static str = r##"<!doctype html>
<html>
<head>
<style>
  body { margin: 0; }
  #full-wrap { width: 1280px; height: 720px; cursor: pointer; }
  .card { width: 240px; height: 120px; cursor: pointer; }
  .drawer { position: fixed; top: 0; left: 2133px; width: 400px; height: 720px; }
  .drawer a { display: block; width: 300px; height: 32px; }
</style>
</head>
<body>
  <div id="full-wrap">
    <div id="card-a" class="card">Location Alpha</div>
    <div id="card-b" onclick="window.__cardClicked = true" style="width:200px;height:60px">Location Beta</div>
  </div>
  <div class="drawer"><a id="drawer-link" href="/hidden-drawer">Offscreen Fixed Link</a></div>
  <div id="hidden-box" hidden><button id="hidden-btn">Should Skip</button></div>
  <div id="host"><span id="slotted-child">Slotted</span></div>
  <script>
    const host = document.getElementById('host');
    const root = host.attachShadow({ mode: 'open', slotAssignment: 'manual' });
    const slot = document.createElement('slot');
    root.appendChild(slot);
    const child = document.getElementById('slotted-child');
    window.__beforeCount = slot.assignedNodes().length;
    window.__beforeSlot = child.assignedSlot;
    slot.assign(child);
    window.__afterCount = slot.assignedNodes().length;
    window.__afterMatch = child.assignedSlot === slot;
    let threw = false;
    try { slot.assign(123); } catch (e) { threw = e instanceof TypeError; }
    window.__invalidThrew = threw;
  </script>
</body>
</html>"##;
        let handle = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let url = format!("http://127.0.0.1:{port}/");
        let ctx = Arc::new(BrowserContext::with_storage_and_network(
            "t71-t100-tighten-test".to_string(),
            None,
            false,
            None,
            None,
            true,
        ));
        let mut page = Page::new("t71-t100-page".to_string(), ctx);
        page.navigate(&url).await.expect("navigate");
        handle.abort();

        // 1. HTMLSlotElement.prototype.assign manual slot assignment
        assert_eq!(page.evaluate("window.__beforeCount === 0").as_bool(), Some(true));
        assert!(page.evaluate("window.__beforeSlot").is_null());
        assert_eq!(page.evaluate("window.__afterCount === 1").as_bool(), Some(true));
        assert_eq!(page.evaluate("window.__afterMatch").as_bool(), Some(true));
        assert_eq!(page.evaluate("window.__invalidThrew").as_bool(), Some(true));

        // 2. Compact cursor:pointer / onclick cards exposed, full-page wrapper NOT exposed
        let refs = page.collect_dom_refs(64);
        assert!(
            refs.iter()
                .any(|r| r.accessible_name.contains("Location Alpha") && r.bbox.is_some()),
            "compact cursor:pointer card must be exposed with bbox: {refs:?}"
        );
        assert!(
            refs.iter()
                .any(|r| r.accessible_name.contains("Location Beta") && r.bbox.is_some()),
            "compact onclick card must be exposed with bbox: {refs:?}"
        );
        assert!(
            !refs.iter().any(|r| r.bbox.as_ref().is_some_and(|b| b.width >= 1000.0)),
            "full-page cursor:pointer wrapper must not be emitted: {refs:?}"
        );

        // 3. Permanently off-viewport position:fixed drawer has bbox == None & hidden subtree skipped
        let drawer = refs
            .iter()
            .find(|r| r.accessible_name.contains("Offscreen Fixed Link"))
            .expect("drawer link present");
        assert!(
            drawer.bbox.is_none(),
            "off-viewport position:fixed drawer link must have bbox=None, got {:?}",
            drawer.bbox
        );
        assert!(
            !refs.iter().any(|r| r.accessible_name.contains("Should Skip")),
            "hidden subtree must be skipped"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wait_for_quiescence_settles_promptly_with_attached_child_iframe() {
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = if path == "/child" {
                        "<!doctype html><html><body><p>Child Ready</p></body></html>"
                    } else {
                        "<!doctype html><html><body><h1>Host</h1><iframe src=\"/child\"></iframe></body></html>"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let ctx = BrowserContext::with_proxy_options(
            String::from("quiescence-iframe"),
            None,
            false,
            true,
            false,
        );
        ctx.http_client.set_block_trackers(false);
        let mut page = Page::new(String::from("quiescence-iframe-page"), Arc::new(ctx));
        let url = format!("http://127.0.0.1:{}/", addr.port());
        page.navigate(&url).await.expect("navigate");
        assert!(
            page.frame_count() >= 2,
            "expected at least 1 attached child iframe, got frame_count={}",
            page.frame_count()
        );

        let started = Instant::now();
        let settled = page.wait_for_quiescence(150, 5_000).await;
        let elapsed = started.elapsed();
        handle.abort();

        assert!(
            settled,
            "quiet page with attached child iframe must reach quiescence instead of timing out"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "wait_for_quiescence with attached child iframe stalled for {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn child_iframe_concurrent_scripts_and_stylesheets_preserve_dom_order_and_apply_css() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (ct, body) = match path {
                        "/child.css" => {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            ("text/css", "#box { width: 222px; }")
                        }
                        "/s1.js" => {
                            // Deliberately slower than s2.js to prove concurrent fetch still executes s1 before s2.
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            (
                                "application/javascript",
                                "window.__order = (window.__order || []).concat(['s1:' + document.styleSheets.length]);",
                            )
                        }
                        "/s2.js" => (
                            "application/javascript",
                            "window.__order = (window.__order || []).concat(['s2']);",
                        ),
                        "/child" => (
                            "text/html",
                            "<!doctype html><html><head><link rel=\"stylesheet\" href=\"/child.css\"></head>\
                             <body><div id=\"box\">hi</div>\
                             <script src=\"/s1.js\"></script><script src=\"/s2.js\"></script></body></html>",
                        ),
                        _ => (
                            "text/html",
                            "<!doctype html><html><body><iframe src=\"/child\"></iframe></body></html>",
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let ctx = BrowserContext::with_proxy_options(
            String::from("iframe-concurrent-order"),
            None,
            false,
            true,
            false,
        );
        ctx.http_client.set_block_trackers(false);
        let mut page = Page::new(String::from("iframe-concurrent-order-page"), Arc::new(ctx));
        let url = format!("http://127.0.0.1:{}/", addr.port());
        page.navigate(&url).await.expect("navigate");
        handle.abort();

        assert!(page.frame_count() >= 2);
        let order = page
            .evaluate_in_frame(0, "window.__order")
            .expect("evaluate child frame order");
        assert_eq!(
            order,
            serde_json::json!(["s1:1", "s2"]),
            "external stylesheet must install before scripts and scripts must run in strict DOM order"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn child_iframe_navigation_respects_tight_navigation_deadline() {
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/hang.js" {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                    let (ct, body) = match path {
                        "/child" => (
                            "text/html",
                            "<!doctype html><html><body><script src=\"/hang.js\"></script></body></html>",
                        ),
                        "/hang.js" => ("application/javascript", "window.__hung = true;"),
                        _ => (
                            "text/html",
                            "<!doctype html><html><body><iframe src=\"/child\"></iframe></body></html>",
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let ctx = BrowserContext::with_proxy_options(
            String::from("iframe-deadline"),
            None,
            false,
            true,
            false,
        );
        ctx.http_client.set_block_trackers(false);
        let mut page = Page::new(String::from("iframe-deadline-page"), Arc::new(ctx));
        page.set_navigation_timeout(Duration::from_millis(600));
        let url = format!("http://127.0.0.1:{}/", addr.port());
        let started = Instant::now();
        let _ = page.navigate(&url).await;
        let elapsed = started.elapsed();
        handle.abort();

        assert!(
            elapsed < Duration::from_secs(2),
            "hanging child-iframe script must be bounded by navigation deadline, elapsed={elapsed:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wait_for_quiescence_short_window_is_not_stalled_by_distant_timer() {
        use std::time::{Duration, Instant};

        let ctx = BrowserContext::with_proxy_options(
            String::from("quiescence-distant-timer"),
            None,
            false,
            true,
            false,
        );
        let mut page = Page::new(String::from("quiescence-timer-page"), Arc::new(ctx));
        let url = concat!(
            "data:text/html,",
            "<!doctype html><html><body><div id='state'>init</div>",
            "<script>",
            "window.__dcl = false; window.__loaded = false;",
            "document.addEventListener('DOMContentLoaded', () => { window.__dcl = true; });",
            "window.addEventListener('load', () => { window.__loaded = true; });",
            "setTimeout(() => { document.getElementById('state').textContent = 'late'; }, 500);",
            "</script></body></html>"
        );
        page.navigate(url).await.expect("navigate");

        let started = Instant::now();
        let settled = page.wait_for_quiescence(15, 1_000).await;
        let elapsed = started.elapsed();
        assert!(settled, "short quiet window must settle before distant 500ms timer");
        assert!(
            elapsed < Duration::from_millis(120),
            "initial drain must not stall behind distant timer; elapsed={elapsed:?}"
        );
        assert_eq!(page.evaluate("document.readyState").as_str(), Some("complete"));
        assert_eq!(page.evaluate("window.__dcl").as_bool(), Some(true));
        assert_eq!(page.evaluate("window.__loaded").as_bool(), Some(true));
        assert_eq!(
            page.evaluate("typeof globalThis.__obscura_registerLinkedStylesheet").as_str(),
            Some("undefined")
        );
    }

    #[cfg(feature = "stealth")]
    #[tokio::test(flavor = "current_thread")]
    async fn page_stealth_client_forwards_context_headers_and_suppresses_webkit_client_hints() {
        use std::io::{Read, Write};
        use obscura_net::{ClientHintsPolicy, StealthPlatform, StealthTlsProfile};

        let spawn_echo = || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            let handle = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = Read::read(&mut socket, &mut buf).unwrap();
                    assert!(n > 0);
                    req.extend_from_slice(&buf[..n]);
                }
                let body = "<!doctype html><html><body>ok</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                Write::write_all(&mut socket, resp.as_bytes()).unwrap();
                String::from_utf8(req).unwrap()
            });
            (url, handle)
        };

        let safari_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15";
        let custom_accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
        let custom_lang = "fr-FR,fr;q=0.9";
        let custom_enc = "gzip, deflate, br";

        // 1. Page::new forwards context.http_client headers + WebKit profile + ClientHintsPolicy::Disabled.
        let mut ctx = BrowserContext::with_proxy_options(
            String::from("stealth-webkit-ctx"),
            None,
            true,
            true,
            false,
        );
        ctx.stealth_platform = StealthPlatform::MacOS;
        ctx.user_agent_override = Some(safari_ua.to_string());
        ctx.http_client.set_block_trackers(false);
        ctx.http_client
            .set_client_hints_policy(ClientHintsPolicy::Disabled)
            .await;
        ctx.http_client.set_accept_language(custom_lang).await;
        ctx.http_client
            .set_custom_accept(Some(custom_accept.to_string()))
            .await;
        ctx.http_client
            .set_custom_accept_encoding(Some(custom_enc.to_string()))
            .await;
        if let Some(http) = Arc::get_mut(&mut ctx.http_client) {
            http.set_stealth_tls_profile(StealthTlsProfile::WebKit);
        }

        let mut page = Page::new(String::from("stealth-webkit-page"), Arc::new(ctx));
        let (url, server) = spawn_echo();
        page.navigate(&url).await.expect("webkit stealth navigate");
        let wire = server.join().unwrap().to_ascii_lowercase();
        assert!(!wire.contains("sec-ch-ua"), "WebKit Page::new leaked sec-ch-ua: {wire}");
        assert!(wire.contains(&format!("accept-language: {}", custom_lang.to_ascii_lowercase())), "{wire}");
        assert!(wire.contains(&format!("accept: {custom_accept}")), "{wire}");
        assert!(wire.contains(&format!("accept-encoding: {custom_enc}")), "{wire}");

        // 2. Switching profile via Page::set_stealth_tls_profile preserves all forwarded headers/policies.
        page.set_stealth_tls_profile(StealthTlsProfile::Blink);
        let (url2, server2) = spawn_echo();
        page.navigate(&url2).await.expect("blink disabled-hints navigate");
        let wire2 = server2.join().unwrap().to_ascii_lowercase();
        assert!(
            !wire2.contains("sec-ch-ua"),
            "set_stealth_tls_profile(Blink) must preserve ClientHintsPolicy::Disabled: {wire2}"
        );
        assert!(wire2.contains(&format!("accept-language: {}", custom_lang.to_ascii_lowercase())), "{wire2}");
        assert!(wire2.contains(&format!("accept: {custom_accept}")), "{wire2}");
        assert!(wire2.contains(&format!("accept-encoding: {custom_enc}")), "{wire2}");
    }
}
