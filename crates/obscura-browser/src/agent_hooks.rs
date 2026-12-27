//! Native Rust agent hooks on [`crate::Page`] eliminating CDP JSON/WebSocket overhead.
//!
//! Provides native interactive DOM reference extraction (with optional pure-layout
//! bounding boxes), trusted `PointerEvent` + `MouseEvent` dispatch with `elementFromPoint`
//! hit-testing, framework-compatible input/select mutation, event-driven network + DOM
//! quiescence barriers, and in-memory cookie/storage hydration & export.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use obscura_dom::{DomTree, NodeData, NodeId};
use obscura_net::{CookieInfo, ResponseCapturePolicy};
use serde::{Deserialize, Serialize};

use crate::Page;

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

/// Outcome of [`Page::dispatch_pointer_event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerDispatchResult {
    /// Native DOM node id resolved by `document.elementFromPoint(x, y)` (if any).
    pub hit_node_id: Option<u64>,
    /// True if trusted event dispatch executed on a resolved target element.
    pub dispatched: bool,
}

fn attr_value(attrs: &[(String, String)], name: &str) -> Option<String> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn has_attr(attrs: &[(String, String)], name: &str) -> bool {
    attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn is_password_control(tag: &str, attrs: &[(String, String)]) -> bool {
    if !tag.eq_ignore_ascii_case("input") {
        return false;
    }
    if let Some(ty) = attr_value(attrs, "type") {
        if ty.trim().eq_ignore_ascii_case("password") {
            return true;
        }
    }
    if let Some(ac) = attr_value(attrs, "autocomplete") {
        let lower = ac.to_ascii_lowercase();
        if lower.contains("password") || lower.contains("one-time-code") {
            return true;
        }
    }
    false
}

fn implicit_role(tag: &str, attrs: &[(String, String)]) -> &'static str {
    match tag {
        "button" => "button",
        "a" if has_attr(attrs, "href") => "link",
        "select" => "combobox",
        "textarea" => "textbox",
        "summary" => "button",
        "input" => match attr_value(attrs, "type")
            .unwrap_or_else(|| "text".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "button" | "submit" | "reset" | "image" => "button",
            "checkbox" => "checkbox",
            "radio" => "radio",
            "search" => "searchbox",
            "number" => "spinbutton",
            "range" => "slider",
            "hidden" => "none",
            _ => "textbox",
        },
        _ => "generic",
    }
}

fn is_interactive_element(tag: &str, attrs: &[(String, String)]) -> bool {
    if matches!(tag, "button" | "select" | "textarea" | "summary") {
        return true;
    }
    if tag == "a" && has_attr(attrs, "href") {
        return true;
    }
    if tag == "input" {
        let ty = attr_value(attrs, "type").unwrap_or_default();
        return !ty.trim().eq_ignore_ascii_case("hidden");
    }
    if let Some(role) = attr_value(attrs, "role") {
        let r = role.trim().to_ascii_lowercase();
        if matches!(
            r.as_str(),
            "button"
                | "link"
                | "textbox"
                | "checkbox"
                | "radio"
                | "combobox"
                | "listbox"
                | "option"
                | "menuitem"
                | "tab"
                | "switch"
                | "searchbox"
                | "spinbutton"
        ) {
            return true;
        }
    }
    if let Some(ce) = attr_value(attrs, "contenteditable") {
        let lower = ce.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "true" || lower == "plaintext-only" {
            return true;
        }
    }
    if let Some(tabindex) = attr_value(attrs, "tabindex") {
        if tabindex.trim().parse::<i32>().is_ok_and(|n| n >= 0) {
            return true;
        }
    }
    false
}

fn collect_subtree_text(dom: &DomTree, id: NodeId, max_chars: usize) -> String {
    let mut out = String::new();
    let mut stack = vec![id];
    while let Some(cur) = stack.pop() {
        if out.len() >= max_chars {
            break;
        }
        let Some(node) = dom.get_node(cur) else {
            continue;
        };
        match &node.data {
            NodeData::Text { contents } => {
                let trimmed = contents.trim();
                if !trimmed.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(trimmed);
                }
            }
            NodeData::Element { name, .. } => {
                let t = name.local.as_ref();
                if matches!(t, "script" | "style" | "noscript" | "template") {
                    continue;
                }
                for &child in dom.children(cur).iter().rev() {
                    stack.push(child);
                }
            }
            _ => {
                for &child in dom.children(cur).iter().rev() {
                    stack.push(child);
                }
            }
        }
    }
    let trimmed = out.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

fn build_label_map(dom: &DomTree) -> HashMap<String, String> {
    let mut labels = HashMap::new();
    let mut stack = vec![dom.document()];
    while let Some(id) = stack.pop() {
        let Some(node) = dom.get_node(id) else {
            continue;
        };
        if let NodeData::Element { name, attrs, .. } = &node.data {
            if name.local.as_ref().eq_ignore_ascii_case("label") {
                if let Some(for_id) = attrs
                    .iter()
                    .find(|a| a.name.local.as_ref().eq_ignore_ascii_case("for"))
                    .map(|a| a.value.to_string())
                {
                    let text = collect_subtree_text(dom, id, 128);
                    if !for_id.is_empty() && !text.is_empty() {
                        labels.entry(for_id).or_insert(text);
                    }
                }
            }
        }
        for &child in dom.children(id).iter().rev() {
            stack.push(child);
        }
    }
    labels
}

impl Page {
    /// Configures the [`ResponseCapturePolicy`] applied before invoking
    /// `on_response` callbacks registered on this page.
    pub fn set_response_capture_policy(&self, policy: Option<ResponseCapturePolicy>) {
        self.callbacks_ref().set_response_capture_policy(policy);
    }

    /// Collects up to `max_refs` interactive DOM elements natively from the
    /// Rust [`DomTree`] with optional pure-layout bounding boxes (zero CDP).
    pub fn collect_dom_refs(&mut self, max_refs: usize) -> Vec<DomRefInfo> {
        if max_refs == 0 {
            return Vec::new();
        }
        let viewport = self.layout_viewport();
        let Some(refs) = self.with_dom(|dom| {
            #[cfg(feature = "layout")]
            let laid = obscura_render::layout_dom(dom, viewport);

            let label_map = build_label_map(dom);
            let mut results = Vec::new();
            let mut stack = vec![dom.document()];

            while let Some(id) = stack.pop() {
                if results.len() >= max_refs {
                    break;
                }
                let Some(node) = dom.get_node(id) else {
                    continue;
                };
                if let NodeData::Element { name, attrs, .. } = &node.data {
                    let tag = name.local.as_ref().to_ascii_lowercase();
                    if matches!(tag.as_str(), "script" | "style" | "noscript" | "template") {
                        continue;
                    }
                    let attr_pairs: Vec<(String, String)> = attrs
                        .iter()
                        .map(|a| (a.name.local.as_ref().to_string(), a.value.to_string()))
                        .collect();

                    if is_interactive_element(&tag, &attr_pairs) {
                        let role = attr_value(&attr_pairs, "role")
                            .map(|r| r.trim().to_ascii_lowercase())
                            .filter(|r| !r.is_empty())
                            .unwrap_or_else(|| implicit_role(&tag, &attr_pairs).to_string());
                        let aria_label = attr_value(&attr_pairs, "aria-label")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let placeholder = attr_value(&attr_pairs, "placeholder")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let title_attr = attr_value(&attr_pairs, "title")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let element_id = attr_value(&attr_pairs, "id");
                        let label_text = element_id
                            .as_deref()
                            .and_then(|eid| label_map.get(eid).cloned());
                        let text = collect_subtree_text(dom, id, 128);
                        let accessible_name = aria_label
                            .clone()
                            .or(label_text)
                            .or_else(|| (!text.is_empty()).then_some(text))
                            .or_else(|| placeholder.clone())
                            .or(title_attr)
                            .unwrap_or_default();

                        let is_password = is_password_control(&tag, &attr_pairs);
                        let input_type = if tag == "input" {
                            Some(
                                attr_value(&attr_pairs, "type")
                                    .unwrap_or_else(|| "text".to_string())
                                    .to_ascii_lowercase(),
                            )
                        } else {
                            None
                        };
                        let value = if is_password {
                            None
                        } else {
                            attr_value(&attr_pairs, "value")
                        };
                        let test_id = attr_value(&attr_pairs, "data-testid")
                            .or_else(|| attr_value(&attr_pairs, "data-test-id"));
                        let href = if tag == "a" {
                            attr_value(&attr_pairs, "href")
                        } else {
                            None
                        };
                        let disabled = has_attr(&attr_pairs, "disabled")
                            || attr_value(&attr_pairs, "aria-disabled")
                                .is_some_and(|v| v.eq_ignore_ascii_case("true"));

                        #[cfg(feature = "layout")]
                        let bbox = laid.viewport_rect(id).map(|r| DomBoundingBox {
                            x: f64::from(r.x),
                            y: f64::from(r.y),
                            width: f64::from(r.width),
                            height: f64::from(r.height),
                        });
                        #[cfg(not(feature = "layout"))]
                        let bbox = {
                            let _ = viewport;
                            None
                        };

                        results.push(DomRefInfo {
                            node_id: id.index() as u64,
                            frame_index: 0,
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
                for &child in dom.children(id).iter().rev() {
                    stack.push(child);
                }
            }
            results
        }) else {
            return Vec::new();
        };
        refs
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
                var target = (typeof document.elementFromPoint === 'function')
                    ? document.elementFromPoint(x, y)
                    : null;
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
                            var link = target.closest ? target.closest('a[href]') : null;
                            var submitBtn = tag === 'BUTTON' ? target : (target.closest ? target.closest('button') : null);
                            var submitType = submitBtn ? ((submitBtn.getAttribute('type') || '').toLowerCase()) : '';
                            var isInputSubmit = tag === 'INPUT' && ty === 'submit';
                            if (link) {{
                                var href = link.getAttribute('href');
                                if (href && !href.startsWith('javascript:')) {{
                                    if (href.startsWith('#')) history.pushState(null, '', href);
                                    else location.assign(href);
                                }}
                            }} else if ((submitBtn && submitType !== 'button' && submitType !== 'reset') || isInputSubmit) {{
                                var ctrl = submitBtn || target;
                                var form = ctrl.form || (ctrl.closest ? ctrl.closest('form') : null);
                                if (form) {{
                                    try {{
                                        if (typeof form.requestSubmit === 'function') form.requestSubmit(ctrl);
                                        else if (typeof form.submit === 'function') form.submit();
                                    }} catch (_) {{}}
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

    /// Returns the number of currently in-flight network requests for this page.
    pub fn in_flight_requests(&self) -> usize {
        let js_in_flight = self.js.as_ref().map_or(0, |js| js.in_flight_count());
        let client_in_flight = self.http_client.in_flight.load(Ordering::Relaxed) as usize;
        js_in_flight.saturating_add(client_in_flight)
    }

    /// Event-driven readiness barrier: waits until `in_flight_requests() == 0`
    /// and DOM/JS `activity_generation` stays unchanged for `quiet_window_ms`,
    /// bounded by `deadline_ms`. Returns `true` if quiescence was reached.
    pub async fn wait_for_quiescence(&mut self, quiet_window_ms: u64, deadline_ms: u64) -> bool {
        let start = Instant::now();
        let deadline = Duration::from_millis(deadline_ms.max(1));
        let quiet_window = Duration::from_millis(quiet_window_ms);

        let mut last_activity = self.js.as_ref().map_or(0, |js| js.activity_generation());
        let mut quiet_since: Option<Instant> = None;

        loop {
            if let Some(js) = &mut self.js {
                js.pump_event_loop_bounded(15).await;
            }
            let in_flight = self.in_flight_requests();
            let cur_activity = self.js.as_ref().map_or(0, |js| js.activity_generation());

            if in_flight == 0 && cur_activity == last_activity {
                let since = *quiet_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= quiet_window {
                    return true;
                }
            } else {
                last_activity = cur_activity;
                quiet_since = None;
            }

            if start.elapsed() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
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
        </body></html>"#;
        page.dom = Some(obscura_dom::parse_html(html));

        let refs = page.collect_dom_refs(32);
        assert_eq!(refs.len(), 3);

        let email = refs.iter().find(|r| r.accessible_name == "Work Email").unwrap();
        assert!(!email.is_password);
        assert_eq!(email.value.as_deref(), Some("a@b.com"));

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
}
