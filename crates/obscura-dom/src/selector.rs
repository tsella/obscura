use std::hash::{Hash, Hasher};
use std::sync::Arc;

use cssparser::{CowRcStr, ToCss};
use html5ever::{LocalName, Namespace};
use precomputed_hash::PrecomputedHash;
use selectors::attr::{AttrSelectorOperation, CaseSensitivity, NamespaceConstraint};
use selectors::bloom::BloomFilter;
use selectors::context::QuirksMode;
use selectors::matching::{
    ElementSelectorFlags, MatchingContext, MatchingForInvalidation, MatchingMode,
    NeedsSelectorFlags,
};
use selectors::parser::{self, ParseRelative, SelectorParseErrorKind};
use selectors::visitor::SelectorVisitor;
use selectors::{Element, OpaqueElement, SelectorList};

use crate::tree::{
    ascii_lower_tag_nibble, DomTree, DomTreeInner, FxHashMap, Node, NodeData, NodeId,
    NODE_FLAG_MAY_HAVE_ELEMENT_CHILD, NODE_KIND_ELEMENT, NODE_KIND_FREE, NODE_KIND_MASK,
    NODE_TAG_NIBBLE_SHIFT,
};

#[inline]
fn djb2_hash(bytes: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &b in bytes {
        h = h.wrapping_mul(33).wrapping_add(b as u32);
    }
    h
}

#[inline]
fn is_ascii_html_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0C' | b'\r')
}

/// Fast HTML class-list token match over ASCII whitespace without UTF-8 char
/// decoding or intermediate allocations.
#[inline]
fn class_attr_contains(class_attr: &str, target: &[u8], case_sensitivity: CaseSensitivity) -> bool {
    let bytes = class_attr.as_bytes();
    let tlen = target.len();
    if tlen == 0 || bytes.len() < tlen {
        return false;
    }
    if bytes.len() == tlen {
        return case_sensitivity.eq(bytes, target);
    }
    bytes
        .split(|&b| b <= b' ' && is_ascii_html_whitespace(b))
        .any(|tok| tok.len() == tlen && case_sensitivity.eq(tok, target))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObscuraSelector;

impl parser::SelectorImpl for ObscuraSelector {
    type ExtraMatchingData<'a> = ();
    type AttrValue = CssString;
    type Identifier = CssString;
    type LocalName = CssLocalName;
    type NamespaceUrl = CssNamespace;
    type NamespacePrefix = CssString;
    type BorrowedLocalName = CssLocalName;
    type BorrowedNamespaceUrl = CssNamespace;
    type NonTSPseudoClass = PseudoClass;
    type PseudoElement = PseudoElement;
}

#[derive(Debug, Clone)]
pub struct CssString {
    value: String,
    hash: u32,
}

impl CssString {
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

impl PartialEq for CssString {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.value == other.value
    }
}

impl Eq for CssString {}

impl Hash for CssString {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl<'a> From<&'a str> for CssString {
    #[inline]
    fn from(s: &'a str) -> Self {
        CssString {
            value: s.to_owned(),
            hash: djb2_hash(s.as_bytes()),
        }
    }
}

impl AsRef<str> for CssString {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.value
    }
}

impl ToCss for CssString {
    fn to_css<W: std::fmt::Write>(&self, dest: &mut W) -> std::fmt::Result {
        cssparser::serialize_string(&self.value, dest)
    }
}

impl PrecomputedHash for CssString {
    #[inline]
    fn precomputed_hash(&self) -> u32 {
        self.hash
    }
}

impl Default for CssString {
    #[inline]
    fn default() -> Self {
        CssString {
            value: String::new(),
            hash: 5381,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CssLocalName(pub LocalName);

impl<'a> From<&'a str> for CssLocalName {
    fn from(s: &'a str) -> Self {
        CssLocalName(LocalName::from(s))
    }
}

impl ToCss for CssLocalName {
    fn to_css<W: std::fmt::Write>(&self, dest: &mut W) -> std::fmt::Result {
        dest.write_str(&self.0)
    }
}

impl PrecomputedHash for CssLocalName {
    fn precomputed_hash(&self) -> u32 {
        self.0.precomputed_hash()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct CssNamespace(pub Namespace);

impl PrecomputedHash for CssNamespace {
    fn precomputed_hash(&self) -> u32 {
        self.0.precomputed_hash()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PseudoClass {
    Hover,
    Active,
    Focus,
    FocusVisible,
    FocusWithin,
    Enabled,
    Disabled,
    Checked,
    /// `:link` / `:any-link`: an `<a>`/`<area>` with an `href`. Extremely
    /// common (`a:link { color: ... }` is the standard way sites set their
    /// base link color), so treating it as unsupported silently drops the
    /// whole rule from the cascade, not just the pseudo-class.
    Link,
    /// `:visited`. We have no browsing history, so this never matches, the
    /// same fallback real browsers use when history-based styling is
    /// suppressed for privacy. `:link`/unvisited styling wins by default.
    Visited,
}

impl parser::NonTSPseudoClass for PseudoClass {
    type Impl = ObscuraSelector;

    fn is_active_or_hover(&self) -> bool {
        matches!(self, PseudoClass::Hover | PseudoClass::Active)
    }

    fn is_user_action_state(&self) -> bool {
        matches!(
            self,
            PseudoClass::Hover
                | PseudoClass::Active
                | PseudoClass::Focus
                | PseudoClass::FocusVisible
                | PseudoClass::FocusWithin
        )
    }

    fn visit<V>(&self, _visitor: &mut V) -> bool
    where
        V: SelectorVisitor<Impl = Self::Impl>,
    {
        true
    }
}

impl ToCss for PseudoClass {
    fn to_css<W: std::fmt::Write>(&self, dest: &mut W) -> std::fmt::Result {
        match self {
            PseudoClass::Hover => dest.write_str(":hover"),
            PseudoClass::Active => dest.write_str(":active"),
            PseudoClass::Focus => dest.write_str(":focus"),
            PseudoClass::FocusVisible => dest.write_str(":focus-visible"),
            PseudoClass::FocusWithin => dest.write_str(":focus-within"),
            PseudoClass::Enabled => dest.write_str(":enabled"),
            PseudoClass::Disabled => dest.write_str(":disabled"),
            PseudoClass::Checked => dest.write_str(":checked"),
            PseudoClass::Link => dest.write_str(":link"),
            PseudoClass::Visited => dest.write_str(":visited"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PseudoElement {
    Before,
    After,
}

impl parser::PseudoElement for PseudoElement {
    type Impl = ObscuraSelector;
}

impl ToCss for PseudoElement {
    fn to_css<W: std::fmt::Write>(&self, dest: &mut W) -> std::fmt::Result {
        match self {
            PseudoElement::Before => dest.write_str("::before"),
            PseudoElement::After => dest.write_str("::after"),
        }
    }
}

pub struct ObscuraSelectorParser;

impl<'i> parser::Parser<'i> for ObscuraSelectorParser {
    type Impl = ObscuraSelector;
    type Error = SelectorParseErrorKind<'i>;

    // Allow `:has()`. The selectors crate gates relative-selector parsing on
    // this (default false), so without it `a:has(p)` failed to parse and the
    // error was swallowed into an empty match set. Matching already passes a
    // SelectorCaches (which holds the relative-selector cache), so enabling
    // parsing is sufficient.
    fn parse_has(&self) -> bool {
        true
    }

    // Allow `:is()` and `:where()`. The selectors crate gates these on this hook
    // (default false), so without it every `:where(...)`/`:is(...)` selector
    // failed to parse and was dropped, discarding those rules from both the
    // render cascade and querySelectorAll. Tailwind's preflight and most modern
    // resets wrap their rules in `:where(...)` for zero specificity, so this
    // blanked large parts of many sites. Matching (Component::Is/Where) is built
    // into the crate, so enabling parsing is sufficient.
    fn parse_is_and_where(&self) -> bool {
        true
    }

    // `:host` is parsed by the selectors crate itself. Ordinary document
    // matching still cannot match it because those contexts deliberately have
    // no `current_host`.
    fn parse_host(&self) -> bool {
        true
    }

    // The selectors crate implements the `::slotted()` grammar and matching
    // combinator. DomElement's slot hooks below provide the tree-specific
    // assignment boundary.
    fn parse_slotted(&self) -> bool {
        true
    }

    fn parse_non_ts_pseudo_class(
        &self,
        _location: cssparser::SourceLocation,
        name: CowRcStr<'i>,
    ) -> Result<PseudoClass, cssparser::ParseError<'i, Self::Error>> {
        match name.as_ref() {
            "hover" => Ok(PseudoClass::Hover),
            "active" => Ok(PseudoClass::Active),
            "focus" => Ok(PseudoClass::Focus),
            "focus-visible" => Ok(PseudoClass::FocusVisible),
            "focus-within" => Ok(PseudoClass::FocusWithin),
            "enabled" => Ok(PseudoClass::Enabled),
            "disabled" => Ok(PseudoClass::Disabled),
            "checked" => Ok(PseudoClass::Checked),
            "link" | "any-link" => Ok(PseudoClass::Link),
            "visited" => Ok(PseudoClass::Visited),
            _ => Err(cssparser::ParseError {
                kind: cssparser::ParseErrorKind::Custom(
                    SelectorParseErrorKind::UnsupportedPseudoClassOrElement(name),
                ),
                location: _location,
            }),
        }
    }
}

#[derive(Clone, Copy)]
pub struct DomElement<'a> {
    pub tree: &'a DomTree,
    pub node_id: NodeId,
}

impl<'a> DomElement<'a> {
    pub fn new(tree: &'a DomTree, node_id: NodeId) -> Self {
        DomElement { tree, node_id }
    }

    /// Is this a form control element that `:enabled`/`:disabled` apply to?
    fn is_form_control(&self) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.as_element()
                    .map(|name| {
                        matches!(
                            name.local.as_ref(),
                            "input"
                                | "button"
                                | "select"
                                | "textarea"
                                | "optgroup"
                                | "option"
                                | "fieldset"
                        )
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    /// A boolean HTML attribute's presence (its value does not matter: per
    /// HTML, `disabled=""`, `disabled="disabled"`, and bare `disabled` are
    /// all equally "set").
    fn has_boolean_attr(&self, name: &str) -> bool {
        self.tree
            .with_node(self.node_id, |n| n.get_attribute(name).is_some())
            .unwrap_or(false)
    }
}

fn node_has_attr_in_no_namespace(node: &Node, local_name: &CssLocalName) -> bool {
    node.attrs().is_some_and(|attrs| {
        attrs
            .iter()
            .any(|attr| attr.name.ns == ns!() && attr.name.local == local_name.0)
    })
}

impl<'a> std::fmt::Debug for DomElement<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DomElement({:?})", self.node_id)
    }
}

impl<'a> PartialEq for DomElement<'a> {
    fn eq(&self, other: &Self) -> bool {
        self.node_id == other.node_id
    }
}

impl<'a> Eq for DomElement<'a> {}

impl<'a> Element for DomElement<'a> {
    type Impl = ObscuraSelector;

    fn opaque(&self) -> OpaqueElement {
        // Must be stable per node. DomElement is Copy and gets a fresh stack
        // address on every traversal step, so OpaqueElement::new(self) returns a
        // different id for the same node each call. That breaks `:has` anchor
        // matching, which compares the anchor's opaque against the element
        // reached by walking up the tree. Key off the node's stable slot in the
        // tree's Vec instead (OpaqueElement only compares the address, never
        // dereferences it, and the Vec is not mutated during a query).
        let inner = self.tree.borrow_inner();
        match inner.nodes.get(self.node_id.index()) {
            Some(slot) => OpaqueElement::new(slot),
            None => OpaqueElement::new(self),
        }
    }

    fn parent_element(&self) -> Option<Self> {
        let inner = self.tree.borrow_inner();
        let parent_id = inner.nodes.get(self.node_id.index())?.as_ref()?.parent?;
        if (*inner.node_kinds.get(parent_id.index())? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
            Some(DomElement::new(self.tree, parent_id))
        } else {
            None
        }
    }

    fn parent_node_is_shadow_root(&self) -> bool {
        self.tree
            .with_node(self.node_id, |node| node.parent)
            .flatten()
            .is_some_and(|parent| self.tree.is_shadow_root(parent))
    }

    fn containing_shadow_host(&self) -> Option<Self> {
        let root = self.tree.containing_shadow_root(self.node_id)?;
        let host = self.tree.shadow_root_info(root)?.host;
        Some(DomElement::new(self.tree, host))
    }

    fn pseudo_element_originating_element(&self) -> Option<Self> {
        None
    }

    fn is_pseudo_element(&self) -> bool {
        false
    }

    fn prev_sibling_element(&self) -> Option<Self> {
        let inner = self.tree.borrow_inner();
        let kinds = inner.node_kinds.as_slice();
        let links = inner.sibling_links.as_slice();
        let mut current = links.get(self.node_id.index())?.0;
        while let Some(sibling_id) = current {
            let idx = sibling_id.index();
            if (*kinds.get(idx)? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
                return Some(DomElement::new(self.tree, sibling_id));
            }
            current = links.get(idx)?.0;
        }
        None
    }

    fn next_sibling_element(&self) -> Option<Self> {
        let inner = self.tree.borrow_inner();
        let kinds = inner.node_kinds.as_slice();
        let links = inner.sibling_links.as_slice();
        let mut current = links.get(self.node_id.index())?.1;
        while let Some(sibling_id) = current {
            let idx = sibling_id.index();
            if (*kinds.get(idx)? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
                return Some(DomElement::new(self.tree, sibling_id));
            }
            current = links.get(idx)?.1;
        }
        None
    }

    fn first_element_child(&self) -> Option<Self> {
        let inner = self.tree.borrow_inner();
        let mut current = inner.nodes.get(self.node_id.index())?.as_ref()?.first_child;
        let kinds = inner.node_kinds.as_slice();
        let links = inner.sibling_links.as_slice();
        while let Some(child_id) = current {
            let idx = child_id.index();
            if (*kinds.get(idx)? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
                return Some(DomElement::new(self.tree, child_id));
            }
            current = links.get(idx)?.1;
        }
        None
    }

    fn is_html_element_in_html_document(&self) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.as_element()
                    .map(|name| name.ns == ns!(html))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn has_local_name(&self, local_name: &CssLocalName) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.as_element()
                    .map(|name| name.local == local_name.0)
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn has_namespace(&self, ns: &CssNamespace) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.as_element().map(|name| name.ns == ns.0).unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn is_same_type(&self, other: &Self) -> bool {
        let self_name = self
            .tree
            .with_node(self.node_id, |n| {
                n.as_element()
                    .map(|name| (name.local.clone(), name.ns.clone()))
            })
            .flatten();
        let other_name = self
            .tree
            .with_node(other.node_id, |n| {
                n.as_element()
                    .map(|name| (name.local.clone(), name.ns.clone()))
            })
            .flatten();
        match (self_name, other_name) {
            (Some((al, ans)), Some((bl, bns))) => al == bl && ans == bns,
            _ => false,
        }
    }

    fn attr_matches(
        &self,
        ns: &NamespaceConstraint<&CssNamespace>,
        local_name: &CssLocalName,
        operation: &AttrSelectorOperation<&CssString>,
    ) -> bool {
        self.tree
            .with_node(self.node_id, |node| {
                let attrs = match node.attrs() {
                    Some(a) => a,
                    None => return false,
                };
                attrs.iter().any(|attr| {
                    let ns_match = match ns {
                        NamespaceConstraint::Any => true,
                        NamespaceConstraint::Specific(expected_ns) => attr.name.ns == expected_ns.0,
                    };
                    if !ns_match || attr.name.local != local_name.0 {
                        return false;
                    }
                    operation.eval_str(&attr.value)
                })
            })
            .unwrap_or(false)
    }

    fn has_attr_in_no_namespace(&self, local_name: &CssLocalName) -> bool {
        self.tree
            .with_node(self.node_id, |node| node_has_attr_in_no_namespace(node, local_name))
            .unwrap_or(false)
    }

    fn match_non_ts_pseudo_class(
        &self,
        pc: &PseudoClass,
        _context: &mut MatchingContext<'_, Self::Impl>,
    ) -> bool {
        match pc {
            PseudoClass::Link => self.is_link(),
            PseudoClass::Visited => false,
            // :enabled/:disabled/:checked reflect real, static DOM state (the
            // disabled/checked attributes), not live user interaction, so
            // they resolve the same way against a static snapshot as they
            // would in a browser that never received an input event. Modern
            // component systems (Codex, Material, Bootstrap, ...) lean on
            // :enabled constantly for their default/base styling, so
            // treating it as unconditionally false (as :hover/:active
            // correctly are) made every such base rule silently inert.
            PseudoClass::Enabled => self.is_form_control() && !self.has_boolean_attr("disabled"),
            PseudoClass::Disabled => self.is_form_control() && self.has_boolean_attr("disabled"),
            PseudoClass::Checked => {
                self.tree
                    .form_control_checked(self.node_id)
                    .unwrap_or_else(|| self.has_boolean_attr("checked") || self.has_boolean_attr("selected"))
            }
            PseudoClass::Hover => self.tree.is_hovered(self.node_id),
            PseudoClass::Focus => self.tree.is_focused(self.node_id),
            // These dynamic states are not tracked yet.
            PseudoClass::Active
            | PseudoClass::FocusVisible
            | PseudoClass::FocusWithin => false,
        }
    }

    fn match_pseudo_element(
        &self,
        _pe: &PseudoElement,
        _context: &mut MatchingContext<'_, Self::Impl>,
    ) -> bool {
        false
    }

    fn apply_selector_flags(&self, _flags: ElementSelectorFlags) {}

    fn is_link(&self) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.as_element()
                    .map(|name| {
                        matches!(name.local.as_ref(), "a" | "area" | "link")
                            && n.get_attribute("href").is_some()
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn is_html_slot_element(&self) -> bool {
        self.tree.is_html_slot_element(self.node_id)
    }

    fn assigned_slot(&self) -> Option<Self> {
        self.tree
            .assigned_slot(self.node_id)
            .map(|node_id| DomElement::new(self.tree, node_id))
    }

    fn has_id(&self, id: &CssString, case_sensitivity: CaseSensitivity) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.get_local_attr(&local_name!("id"))
                    .map(|value| case_sensitivity.eq(value.as_bytes(), id.as_str().as_bytes()))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn has_class(&self, name: &CssString, case_sensitivity: CaseSensitivity) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.get_local_attr(&local_name!("class"))
                    .map(|class_attr| {
                        class_attr_contains(class_attr, name.as_str().as_bytes(), case_sensitivity)
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn has_custom_state(&self, _name: &CssString) -> bool {
        false
    }

    fn imported_part(&self, _name: &CssString) -> Option<CssString> {
        None
    }

    fn is_part(&self, _name: &CssString) -> bool {
        false
    }

    fn is_empty(&self) -> bool {
        self.tree
            .with_node(self.node_id, |node| {
                let mut child = node.first_child;
                while let Some(child_id) = child {
                    if let Some((nonempty, next)) = self.tree.with_node(child_id, |child| {
                        let nonempty = match &child.data {
                            NodeData::Element { .. } => true,
                            NodeData::Text { contents } => !contents.is_empty(),
                            _ => false,
                        };
                        (nonempty, child.next_sibling)
                    }) {
                        if nonempty {
                            return false;
                        }
                        child = next;
                    } else {
                        break;
                    }
                }
                true
            })
            .unwrap_or(true)
    }

    fn is_root(&self) -> bool {
        self.tree
            .with_node(self.node_id, |n| {
                n.parent
                    .map(|parent_id| {
                        !self.tree.is_shadow_root(parent_id)
                            && self
                                .tree
                                .with_node(parent_id, |p| p.is_document())
                                .unwrap_or(false)
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    fn ignores_nth_child_selectors(&self) -> bool {
        false
    }

    fn add_element_unique_hashes(&self, _filter: &mut BloomFilter) -> bool {
        false
    }
}

/// Zero-RefCell-borrow element wrapper holding a direct reference to
/// `DomTreeInner` for the duration of a read-only selector query or cascade
/// match.
#[derive(Clone, Copy)]
struct BorrowedDomElement<'a> {
    tree: &'a DomTree,
    inner: &'a DomTreeInner,
    node_id: NodeId,
}

impl<'a> BorrowedDomElement<'a> {
    #[inline]
    fn new(tree: &'a DomTree, inner: &'a DomTreeInner, node_id: NodeId) -> Self {
        Self {
            tree,
            inner,
            node_id,
        }
    }

    #[inline]
    fn node(&self) -> Option<&'a Node> {
        self.inner.nodes.get(self.node_id.index())?.as_ref()
    }

    #[inline]
    fn is_form_control(&self) -> bool {
        self.node()
            .and_then(Node::as_element)
            .is_some_and(|name| {
                name.local == local_name!("input")
                    || name.local == local_name!("button")
                    || name.local == local_name!("select")
                    || name.local == local_name!("textarea")
                    || name.local == local_name!("optgroup")
                    || name.local == local_name!("option")
                    || name.local == local_name!("fieldset")
            })
    }

    #[inline]
    fn has_local_attr(&self, local: &LocalName) -> bool {
        self.node()
            .is_some_and(|n| n.get_local_attr(local).is_some())
    }
}

impl<'a> std::fmt::Debug for BorrowedDomElement<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BorrowedDomElement({:?})", self.node_id)
    }
}

impl<'a> PartialEq for BorrowedDomElement<'a> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.node_id == other.node_id
    }
}

impl<'a> Eq for BorrowedDomElement<'a> {}

impl<'a> Element for BorrowedDomElement<'a> {
    type Impl = ObscuraSelector;

    #[inline]
    fn opaque(&self) -> OpaqueElement {
        match self.inner.nodes.get(self.node_id.index()) {
            Some(slot) => OpaqueElement::new(slot),
            None => OpaqueElement::new(self),
        }
    }

    #[inline]
    fn parent_element(&self) -> Option<Self> {
        let parent_id = self.node()?.parent?;
        if (*self.inner.node_kinds.get(parent_id.index())? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
            Some(Self::new(self.tree, self.inner, parent_id))
        } else {
            None
        }
    }

    #[inline]
    fn parent_node_is_shadow_root(&self) -> bool {
        if self.inner.shadow_roots.is_empty() {
            return false;
        }
        self.node()
            .and_then(|n| n.parent)
            .is_some_and(|parent| self.inner.shadow_roots.contains_key(&parent))
    }

    fn containing_shadow_host(&self) -> Option<Self> {
        if self.inner.shadow_roots.is_empty() {
            return None;
        }
        let mut current = self.node_id;
        for _ in 0..=self.inner.nodes.len() {
            let current_node = self.inner.nodes.get(current.index())?.as_ref()?;
            match current_node.parent {
                Some(parent) => current = parent,
                None => {
                    let host = self.inner.shadow_roots.get(&current)?.host;
                    return Some(Self::new(self.tree, self.inner, host));
                }
            }
        }
        None
    }

    #[inline]
    fn pseudo_element_originating_element(&self) -> Option<Self> {
        None
    }

    #[inline]
    fn is_pseudo_element(&self) -> bool {
        false
    }

    #[inline]
    fn prev_sibling_element(&self) -> Option<Self> {
        let kinds = self.inner.node_kinds.as_slice();
        let links = self.inner.sibling_links.as_slice();
        let mut current = links.get(self.node_id.index())?.0;
        while let Some(sibling_id) = current {
            let idx = sibling_id.index();
            if (*kinds.get(idx)? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
                return Some(Self::new(self.tree, self.inner, sibling_id));
            }
            current = links.get(idx)?.0;
        }
        None
    }

    #[inline]
    fn next_sibling_element(&self) -> Option<Self> {
        let kinds = self.inner.node_kinds.as_slice();
        let links = self.inner.sibling_links.as_slice();
        let mut current = links.get(self.node_id.index())?.1;
        while let Some(sibling_id) = current {
            let idx = sibling_id.index();
            if (*kinds.get(idx)? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
                return Some(Self::new(self.tree, self.inner, sibling_id));
            }
            current = links.get(idx)?.1;
        }
        None
    }

    #[inline]
    fn first_element_child(&self) -> Option<Self> {
        let mut current = self.node()?.first_child;
        let kinds = self.inner.node_kinds.as_slice();
        let links = self.inner.sibling_links.as_slice();
        while let Some(child_id) = current {
            let idx = child_id.index();
            if (*kinds.get(idx)? & NODE_KIND_MASK) == NODE_KIND_ELEMENT {
                return Some(Self::new(self.tree, self.inner, child_id));
            }
            current = links.get(idx)?.1;
        }
        None
    }

    #[inline]
    fn is_html_element_in_html_document(&self) -> bool {
        self.node()
            .and_then(Node::as_element)
            .is_some_and(|name| name.ns == ns!(html))
    }

    #[inline]
    fn has_local_name(&self, local_name: &CssLocalName) -> bool {
        self.node()
            .and_then(Node::as_element)
            .is_some_and(|name| name.local == local_name.0)
    }

    #[inline]
    fn has_namespace(&self, ns: &CssNamespace) -> bool {
        self.node()
            .and_then(Node::as_element)
            .is_some_and(|name| name.ns == ns.0)
    }

    #[inline]
    fn is_same_type(&self, other: &Self) -> bool {
        match (
            self.node().and_then(Node::as_element),
            other.node().and_then(Node::as_element),
        ) {
            (Some(a), Some(b)) => a.local == b.local && a.ns == b.ns,
            _ => false,
        }
    }

    #[inline]
    fn attr_matches(
        &self,
        ns: &NamespaceConstraint<&CssNamespace>,
        local_name: &CssLocalName,
        operation: &AttrSelectorOperation<&CssString>,
    ) -> bool {
        let Some(attrs) = self.node().and_then(Node::attrs) else {
            return false;
        };
        attrs.iter().any(|attr| {
            if attr.name.local != local_name.0 {
                return false;
            }
            let ns_match = match ns {
                NamespaceConstraint::Any => true,
                NamespaceConstraint::Specific(expected_ns) => attr.name.ns == expected_ns.0,
            };
            ns_match && operation.eval_str(&attr.value)
        })
    }

    #[inline]
    fn has_attr_in_no_namespace(&self, local_name: &CssLocalName) -> bool {
        let Some(attrs) = self.node().and_then(Node::attrs) else {
            return false;
        };
        attrs
            .iter()
            .any(|a| a.name.local == local_name.0 && a.name.ns == html5ever::ns!())
    }

    #[inline]
    fn match_non_ts_pseudo_class(
        &self,
        pc: &PseudoClass,
        _context: &mut MatchingContext<'_, Self::Impl>,
    ) -> bool {
        match pc {
            PseudoClass::Link => self.is_link(),
            PseudoClass::Visited => false,
            PseudoClass::Enabled => {
                self.is_form_control() && !self.has_local_attr(&local_name!("disabled"))
            }
            PseudoClass::Disabled => {
                self.is_form_control() && self.has_local_attr(&local_name!("disabled"))
            }
            PseudoClass::Checked => {
                let live = if self.inner.form_controls.is_empty() {
                    None
                } else {
                    self.inner
                        .form_controls
                        .get(&self.node_id)
                        .and_then(|c| c.checked)
                };
                live.unwrap_or_else(|| {
                    self.has_local_attr(&local_name!("checked"))
                        || self.has_local_attr(&local_name!("selected"))
                })
            }
            PseudoClass::Hover => {
                let mut current = self.inner.hovered;
                while let Some(id) = current {
                    if id == self.node_id {
                        return true;
                    }
                    current = self
                        .inner
                        .nodes
                        .get(id.index())
                        .and_then(Option::as_ref)
                        .and_then(|n| n.parent);
                }
                false
            }
            PseudoClass::Focus => {
                self.inner.focused == Some(self.node_id)
                    && self.node().is_some_and(|n| n.connected)
            }
            PseudoClass::Active
            | PseudoClass::FocusVisible
            | PseudoClass::FocusWithin => false,
        }
    }

    #[inline]
    fn match_pseudo_element(
        &self,
        _pe: &PseudoElement,
        _context: &mut MatchingContext<'_, Self::Impl>,
    ) -> bool {
        false
    }

    #[inline]
    fn apply_selector_flags(&self, _flags: ElementSelectorFlags) {}

    #[inline]
    fn is_link(&self) -> bool {
        self.node().is_some_and(|n| {
            n.as_element().is_some_and(|name| {
                (name.local == local_name!("a")
                    || name.local == local_name!("area")
                    || name.local == local_name!("link"))
                    && n.get_local_attr(&local_name!("href")).is_some()
            })
        })
    }

    #[inline]
    fn is_html_slot_element(&self) -> bool {
        self.node()
            .and_then(Node::as_element)
            .is_some_and(|name| name.ns == ns!(html) && name.local == local_name!("slot"))
    }

    #[inline]
    fn assigned_slot(&self) -> Option<Self> {
        if self.inner.shadow_roots_by_host.is_empty() {
            return None;
        }
        self.tree
            .assigned_slot(self.node_id)
            .map(|node_id| Self::new(self.tree, self.inner, node_id))
    }

    #[inline]
    fn has_id(&self, id: &CssString, case_sensitivity: CaseSensitivity) -> bool {
        self.node()
            .and_then(|n| n.get_local_attr(&local_name!("id")))
            .is_some_and(|value| case_sensitivity.eq(value.as_bytes(), id.as_str().as_bytes()))
    }

    #[inline]
    fn has_class(&self, name: &CssString, case_sensitivity: CaseSensitivity) -> bool {
        self.node()
            .and_then(|n| n.get_local_attr(&local_name!("class")))
            .is_some_and(|class_attr| {
                class_attr_contains(class_attr, name.as_str().as_bytes(), case_sensitivity)
            })
    }

    #[inline]
    fn has_custom_state(&self, _name: &CssString) -> bool {
        false
    }

    #[inline]
    fn imported_part(&self, _name: &CssString) -> Option<CssString> {
        None
    }

    #[inline]
    fn is_part(&self, _name: &CssString) -> bool {
        false
    }

    fn is_empty(&self) -> bool {
        let Some(node) = self.node() else {
            return true;
        };
        let mut child = node.first_child;
        while let Some(child_id) = child {
            let Some(child_node) = self.inner.nodes.get(child_id.index()).and_then(Option::as_ref)
            else {
                break;
            };
            match &child_node.data {
                NodeData::Element { .. } => return false,
                NodeData::Text { contents } if !contents.is_empty() => return false,
                _ => {}
            }
            child = child_node.next_sibling;
        }
        true
    }

    #[inline]
    fn is_root(&self) -> bool {
        self.node()
            .and_then(|n| n.parent)
            .is_some_and(|parent_id| {
                (self.inner.shadow_roots.is_empty()
                    || !self.inner.shadow_roots.contains_key(&parent_id))
                    && self
                        .inner
                        .nodes
                        .get(parent_id.index())
                        .and_then(Option::as_ref)
                        .is_some_and(Node::is_document)
            })
    }

    #[inline]
    fn ignores_nth_child_selectors(&self) -> bool {
        false
    }

    #[inline]
    fn add_element_unique_hashes(&self, _filter: &mut BloomFilter) -> bool {
        false
    }
}

/// Precomputed tag-presence requirement for a parsed `SelectorList`:
/// `None` means at least one selector in the list has no subject type selector,
/// so any element could match. `Some(hashes)` holds `(name_hash, lower_hash)`
/// pairs; if none of those hashes exist in `DomTreeInner::element_name_hashes`,
/// no element in the tree can match.
type SubjectTagHashes = Option<Box<[(u32, u32)]>>;

enum FastAttrOp {
    Exists,
    Exact(String, CaseSensitivity),
    Prefix(String, CaseSensitivity),
    Suffix(String, CaseSensitivity),
    Substring(String, CaseSensitivity),
}

struct FastAttrCheck {
    orig: LocalName,
    lower: LocalName,
    op: FastAttrOp,
}

impl FastAttrCheck {
    #[inline]
    fn matches(&self, is_html: bool, attrs: &[crate::tree::Attribute]) -> bool {
        let expected = if is_html { &self.lower } else { &self.orig };
        for a in attrs {
            if a.name.local == *expected && a.name.ns == html5ever::ns!() {
                let matched = match &self.op {
                    FastAttrOp::Exists => true,
                    FastAttrOp::Exact(val, cs) => (*cs).eq(a.value.as_bytes(), val.as_bytes()),
                    FastAttrOp::Prefix(val, cs) => {
                        !val.is_empty()
                            && a.value.len() >= val.len()
                            && (*cs).eq(&a.value.as_bytes()[..val.len()], val.as_bytes())
                    }
                    FastAttrOp::Suffix(val, cs) => {
                        !val.is_empty()
                            && a.value.len() >= val.len()
                            && (*cs).eq(
                                &a.value.as_bytes()[a.value.len() - val.len()..],
                                val.as_bytes(),
                            )
                    }
                    FastAttrOp::Substring(val, cs) => {
                        !val.is_empty() && (*cs).contains(&a.value, val)
                    }
                };
                if matched {
                    return true;
                }
            }
        }
        false
    }
}

/// Conjunctive rightmost-compound filter for a single-selector list. Every
/// present field MUST match an element for the full selector to have any chance
/// of matching.
struct SubjectPreFilter {
    local: Option<(LocalName, LocalName)>,
    id: Option<CssString>,
    classes: Box<[CssString]>,
    attr: Option<FastAttrCheck>,
}

impl SubjectPreFilter {
    #[inline]
    fn matches(&self, node: &Node, case_sensitivity: CaseSensitivity) -> bool {
        let NodeData::Element { name, attrs, .. } = &node.data else {
            return false;
        };
        let is_html = name.ns == ns!(html);
        if let Some((orig, lower)) = &self.local {
            let expected = if is_html { lower } else { orig };
            if name.local != *expected {
                return false;
            }
        }
        if attrs.is_empty() {
            return self.id.is_none() && self.classes.is_empty() && self.attr.is_none();
        }
        if let Some(id) = &self.id {
            let found = attrs.iter().any(|a| {
                a.name.prefix.is_none()
                    && a.name.local == local_name!("id")
                    && case_sensitivity.eq(a.value.as_bytes(), id.as_str().as_bytes())
            });
            if !found {
                return false;
            }
        }
        if !self.classes.is_empty() {
            let Some(class_attr) = attrs.iter().find_map(|a| {
                if a.name.prefix.is_none() && a.name.local == local_name!("class") {
                    Some(a.value.as_str())
                } else {
                    None
                }
            }) else {
                return false;
            };
            for cls in self.classes.iter() {
                if !class_attr_contains(class_attr, cls.as_str().as_bytes(), case_sensitivity) {
                    return false;
                }
            }
        }
        if let Some(attr) = &self.attr {
            if !attr.matches(is_html, attrs) {
                return false;
            }
        }
        true
    }
}

enum FastSelector {
    /// Single bare tag selector (`div`, `li`, `body`).
    Tag { orig: LocalName, lower: LocalName },
    /// Comma-separated list of bare tag selectors (`header, footer, nav`).
    TagList(Box<[(LocalName, LocalName)]>),
    /// Single bare class selector (`.card`).
    Class(CssString),
    /// Single bare id selector (`#main`).
    Id(CssString),
    /// Single tag + class selector (`li.card-item`).
    TagClass {
        orig: LocalName,
        lower: LocalName,
        class: CssString,
    },
    /// Single bare attribute selector (`[href]`, `[aria-label^="Book"]`).
    Attr(FastAttrCheck),
    /// Single tag + attribute selector (`button[data-testid^="book-"]`).
    TagAttr {
        orig: LocalName,
        lower: LocalName,
        attr: FastAttrCheck,
    },
    /// General selector list with optional single-selector subject pre-filter.
    General(Option<SubjectPreFilter>),
}

struct CachedSelector {
    list: SelectorList<ObscuraSelector>,
    subject_tag_hashes: SubjectTagHashes,
    /// Bitmask over the 16 4-bit tag nibbles stored in `DomTreeInner::node_kinds`.
    /// `u16::MAX` means any element tag may match.
    subject_tag_nibble_mask: u16,
    /// Innermost required ancestor `#id` for a single selector whose combinators
    /// from subject up to that `#id` are strictly `Descendant` or `Child`.
    /// Used only when `!inner.quirks && !inner.ambiguous_ids.contains(id)`.
    ancestor_id: Option<CssString>,
    fast: FastSelector,
}

impl CachedSelector {
    fn from_list(list: SelectorList<ObscuraSelector>) -> Self {
        let subject_tag_hashes = compute_subject_tag_hashes(&list);
        let ancestor_id = compute_required_ancestor_id(&list);
        let fast = classify_fast_selector(&list);
        let subject_tag_nibble_mask = compute_subject_tag_nibble_mask(&fast);
        Self {
            list,
            subject_tag_hashes,
            subject_tag_nibble_mask,
            ancestor_id,
            fast,
        }
    }

    #[inline]
    fn may_match_in(&self, inner: &DomTreeInner) -> bool {
        let Some(hashes) = &self.subject_tag_hashes else {
            return true;
        };
        hashes.iter().any(|&(orig, lower)| {
            inner.element_name_hashes.contains(&orig) || inner.element_name_hashes.contains(&lower)
        })
    }
}

fn compute_subject_tag_nibble_mask(fast: &FastSelector) -> u16 {
    match fast {
        FastSelector::Tag { lower, .. }
        | FastSelector::TagClass { lower, .. }
        | FastSelector::TagAttr { lower, .. } => 1u16 << ascii_lower_tag_nibble(lower.as_ref()),
        FastSelector::TagList(tags) => {
            let mut mask = 0u16;
            for (_, lower) in tags.iter() {
                mask |= 1u16 << ascii_lower_tag_nibble(lower.as_ref());
            }
            mask
        }
        FastSelector::General(Some(pf)) => match &pf.local {
            Some((_, lower)) => 1u16 << ascii_lower_tag_nibble(lower.as_ref()),
            None => u16::MAX,
        },
        _ => u16::MAX,
    }
}

/// Extract the rightmost required ancestor `#id` from a single selector when
/// every combinator between the subject and that ancestor is `Descendant` or
/// `Child`. Never crosses sibling, shadow, or pseudo-element combinators.
fn compute_required_ancestor_id(list: &SelectorList<ObscuraSelector>) -> Option<CssString> {
    use parser::{Combinator, Component};
    let slice = list.slice();
    if slice.len() != 1 {
        return None;
    }
    let mut in_ancestor = false;
    for comp in slice[0].iter_raw_match_order() {
        match comp {
            Component::Combinator(Combinator::Descendant | Combinator::Child) => {
                in_ancestor = true;
            }
            Component::Combinator(_) => {
                return None;
            }
            Component::ID(id) if in_ancestor => {
                return Some(id.clone());
            }
            _ => {}
        }
    }
    None
}

enum ScopedWalkRoot {
    /// Walk descendants of this node (either `root` itself or the unique `#id`
    /// ancestor strictly beneath `root`).
    Root(NodeId),
    /// Proven impossible for any descendant of `root` to match.
    Empty,
}

/// Resolve a duplicate-ID-safe walk root for a complex selector that requires
/// `ancestor_id` on some strict ancestor of every matching subject.
#[inline]
fn resolve_scoped_walk_root(
    inner: &DomTreeInner,
    root: NodeId,
    ancestor_id: Option<&CssString>,
) -> ScopedWalkRoot {
    let Some(id) = ancestor_id else {
        return ScopedWalkRoot::Root(root);
    };
    if inner.quirks {
        return ScopedWalkRoot::Root(root);
    }
    let id_str = id.as_str();
    if inner.ambiguous_ids.contains(id_str) {
        return ScopedWalkRoot::Root(root);
    }
    let Some(&id_node) = inner.id_index.get(id_str) else {
        return ScopedWalkRoot::Empty;
    };
    let valid_id_node = inner
        .nodes
        .get(id_node.index())
        .and_then(Option::as_ref)
        .is_some_and(|node| node.get_local_attr(&local_name!("id")) == Some(id_str));
    if !valid_id_node {
        return ScopedWalkRoot::Root(root);
    }
    if DomTree::is_inclusive_ancestor_inner(inner, root, id_node) {
        ScopedWalkRoot::Root(id_node)
    } else if DomTree::is_inclusive_ancestor_inner(inner, id_node, root) {
        ScopedWalkRoot::Root(root)
    } else {
        ScopedWalkRoot::Empty
    }
}

fn compute_subject_tag_hashes(list: &SelectorList<ObscuraSelector>) -> SubjectTagHashes {
    let mut hashes = Vec::new();
    for selector in list.slice() {
        let mut found = false;
        for component in selector.iter() {
            if let parser::Component::LocalName(local) = component {
                found = true;
                let pair = (
                    local.name.0.precomputed_hash(),
                    local.lower_name.0.precomputed_hash(),
                );
                if !hashes.contains(&pair) {
                    hashes.push(pair);
                }
            }
        }
        if !found {
            return None;
        }
    }
    Some(hashes.into_boxed_slice())
}

/// Extract a single bare tag from `selector` if it consists solely of one
/// `Component::LocalName`.
fn single_bare_tag(selector: &parser::Selector<ObscuraSelector>) -> Option<(LocalName, LocalName)> {
    let mut iter = selector.iter_raw_match_order();
    match (iter.next(), iter.next()) {
        (Some(parser::Component::LocalName(local)), None) => {
            Some((local.name.0.clone(), local.lower_name.0.clone()))
        }
        _ => None,
    }
}

fn classify_fast_selector(list: &SelectorList<ObscuraSelector>) -> FastSelector {
    use parser::Component;
    use selectors::attr::{AttrSelectorOperator, ParsedCaseSensitivity};
    let slice = list.slice();
    if slice.is_empty() {
        return FastSelector::General(None);
    }

    if slice.len() > 1 {
        let mut tags = Vec::with_capacity(slice.len());
        for sel in slice {
            let Some(pair) = single_bare_tag(sel) else {
                return FastSelector::General(None);
            };
            tags.push(pair);
        }
        return FastSelector::TagList(tags.into_boxed_slice());
    }

    let sel = &slice[0];
    let mut local: Option<(LocalName, LocalName)> = None;
    let mut id: Option<CssString> = None;
    let mut classes: Vec<CssString> = Vec::new();
    let mut attr: Option<FastAttrCheck> = None;
    let mut simple_only = true;
    let mut hit_combinator = false;
    let mut unsupported_for_prefilter = false;

    for comp in sel.iter_raw_match_order() {
        match comp {
            Component::Combinator(_) => {
                hit_combinator = true;
                simple_only = false;
                break;
            }
            Component::LocalName(l) => {
                if local.is_some() {
                    simple_only = false;
                } else {
                    local = Some((l.name.0.clone(), l.lower_name.0.clone()));
                }
            }
            Component::ID(v) => {
                if id.is_some() {
                    simple_only = false;
                } else {
                    id = Some(v.clone());
                }
            }
            Component::Class(v) => {
                classes.push(v.clone());
            }
            Component::AttributeInNoNamespaceExists {
                local_name,
                local_name_lower,
            } => {
                if attr.is_some() {
                    simple_only = false;
                } else {
                    attr = Some(FastAttrCheck {
                        orig: local_name.0.clone(),
                        lower: local_name_lower.0.clone(),
                        op: FastAttrOp::Exists,
                    });
                }
            }
            Component::AttributeInNoNamespace {
                local_name,
                operator,
                value,
                case_sensitivity,
                ..
            } => {
                if attr.is_some() {
                    simple_only = false;
                } else {
                    let cs = match case_sensitivity {
                        ParsedCaseSensitivity::CaseSensitive
                        | ParsedCaseSensitivity::ExplicitCaseSensitive => {
                            Some(CaseSensitivity::CaseSensitive)
                        }
                        ParsedCaseSensitivity::AsciiCaseInsensitive => {
                            Some(CaseSensitivity::AsciiCaseInsensitive)
                        }
                        // HTML-dependent case-insensitivity varies by document type;
                        // keep existence check for pre-filtering and let `selectors` decide.
                        ParsedCaseSensitivity::AsciiCaseInsensitiveIfInHtmlElementInHtmlDocument => {
                            None
                        }
                    };
                    let op = match (operator, cs) {
                        (AttrSelectorOperator::Equal, Some(cs)) => {
                            Some(FastAttrOp::Exact(value.as_str().to_owned(), cs))
                        }
                        (AttrSelectorOperator::Prefix, Some(cs)) => {
                            Some(FastAttrOp::Prefix(value.as_str().to_owned(), cs))
                        }
                        (AttrSelectorOperator::Suffix, Some(cs)) => {
                            Some(FastAttrOp::Suffix(value.as_str().to_owned(), cs))
                        }
                        (AttrSelectorOperator::Substring, Some(cs)) => {
                            Some(FastAttrOp::Substring(value.as_str().to_owned(), cs))
                        }
                        _ => None,
                    };
                    if let Some(op) = op {
                        attr = Some(FastAttrCheck {
                            orig: local_name.0.clone(),
                            lower: local_name.0.clone(),
                            op,
                        });
                    } else {
                        simple_only = false;
                        attr = Some(FastAttrCheck {
                            orig: local_name.0.clone(),
                            lower: local_name.0.clone(),
                            op: FastAttrOp::Exists,
                        });
                    }
                }
            }
            Component::PseudoElement(_) | Component::Slotted(_) | Component::Host(_) => {
                simple_only = false;
                unsupported_for_prefilter = true;
                break;
            }
            _ => {
                simple_only = false;
            }
        }
    }

    if simple_only && !hit_combinator {
        match (local.as_ref(), id.as_ref(), classes.len(), attr.is_some()) {
            (Some((orig, lower)), None, 0, false) => {
                return FastSelector::Tag {
                    orig: orig.clone(),
                    lower: lower.clone(),
                };
            }
            (None, None, 1, false) => {
                return FastSelector::Class(classes.swap_remove(0));
            }
            (None, Some(id_str), 0, false) => {
                return FastSelector::Id(id_str.clone());
            }
            (Some((orig, lower)), None, 1, false) => {
                return FastSelector::TagClass {
                    orig: orig.clone(),
                    lower: lower.clone(),
                    class: classes.swap_remove(0),
                };
            }
            (None, None, 0, true) => {
                if let Some(attr) = attr {
                    return FastSelector::Attr(attr);
                }
            }
            (Some((orig, lower)), None, 0, true) => {
                if let Some(attr) = attr {
                    return FastSelector::TagAttr {
                        orig: orig.clone(),
                        lower: lower.clone(),
                        attr,
                    };
                }
            }
            _ => {}
        }
    }

    if unsupported_for_prefilter
        || (local.is_none() && id.is_none() && classes.is_empty() && attr.is_none())
    {
        return FastSelector::General(None);
    }

    FastSelector::General(Some(SubjectPreFilter {
        local,
        id,
        classes: classes.into_boxed_slice(),
        attr,
    }))
}

#[inline]
fn node_matches_tag(node: &Node, orig: &LocalName, lower: &LocalName) -> bool {
    let NodeData::Element { name, .. } = &node.data else {
        return false;
    };
    if name.ns == ns!(html) {
        name.local == *lower
    } else {
        name.local == *orig
    }
}

/// Preorder walk over all descendant elements of `root` inside an already
/// borrowed `DomTreeInner`, honoring the arena-size cycle backstop.
/// Uses an inline stack array for typical tree depths (<= 32) to avoid heap
/// allocation per query. When `tag_nibble_mask != u16::MAX`, skips leaf
/// elements whose 4-bit tag nibble in `node_kinds` cannot match without loading
/// the full 88 B `Node`, and skips invoking `visit` for non-matching parents.
/// Stops early if `visit` returns `false`.
#[inline]
fn walk_descendant_elements_inner(
    inner: &DomTreeInner,
    root: NodeId,
    tag_nibble_mask: u16,
    mut visit: impl FnMut(NodeId, &Node) -> bool,
) {
    let nodes = inner.nodes.as_slice();
    let kinds = inner.node_kinds.as_slice();
    let links = inner.sibling_links.as_slice();
    let mut next = nodes
        .get(root.index())
        .and_then(Option::as_ref)
        .and_then(|n| n.first_child);
    let mut inline_stack = [NodeId::new(0); 32];
    let mut inline_len = 0usize;
    let mut overflow_stack: Vec<NodeId> = Vec::new();
    let mut remaining = nodes.len();
    while let Some(desc_id) = next {
        if remaining == 0 {
            eprintln!(
                "obscura: descendants iterator cap hit at node {} - tree has a cycle",
                root.index()
            );
            break;
        }
        remaining -= 1;
        let idx = desc_id.index();
        let kind = *kinds.get(idx).unwrap_or(&NODE_KIND_FREE);
        let is_element = (kind & NODE_KIND_MASK) == NODE_KIND_ELEMENT;
        let may_descend = (kind & NODE_FLAG_MAY_HAVE_ELEMENT_CHILD) != 0;
        let tag_matches = is_element
            && (tag_nibble_mask == u16::MAX
                || ((tag_nibble_mask >> ((kind >> NODE_TAG_NIBBLE_SHIFT) & 0x0F)) & 1) != 0);
        // Fast-skip nodes that cannot match and have no element descendants
        // (Text, Comment, Doctype, PI, Free, and non-matching text-only/leaf
        // Elements) using the dense side-tables without loading the 88 B `Node`.
        if !tag_matches && !may_descend {
            next = if let Some(sibling) = links.get(idx).and_then(|l| l.1) {
                Some(sibling)
            } else if !overflow_stack.is_empty() {
                overflow_stack.pop()
            } else if inline_len > 0 {
                inline_len -= 1;
                Some(inline_stack[inline_len])
            } else {
                None
            };
            continue;
        }
        let Some(node) = nodes.get(idx).and_then(Option::as_ref) else {
            next = if !overflow_stack.is_empty() {
                overflow_stack.pop()
            } else if inline_len > 0 {
                inline_len -= 1;
                Some(inline_stack[inline_len])
            } else {
                None
            };
            continue;
        };
        if tag_matches && !visit(desc_id, node) {
            break;
        }
        if may_descend {
            if let Some(child) = node.first_child {
                if let Some(sibling) = node.next_sibling {
                    if inline_len < inline_stack.len() && overflow_stack.is_empty() {
                        inline_stack[inline_len] = sibling;
                        inline_len += 1;
                    } else {
                        overflow_stack.push(sibling);
                    }
                }
                next = Some(child);
                continue;
            }
        }
        if let Some(sibling) = node.next_sibling {
            next = Some(sibling);
        } else if !overflow_stack.is_empty() {
            next = overflow_stack.pop();
        } else if inline_len > 0 {
            inline_len -= 1;
            next = Some(inline_stack[inline_len]);
        } else {
            next = None;
        }
    }
}

// Thread-local bounded cache of parsed selectors. Without this every
// querySelector / querySelectorAll re-parses the selector string;
// for batch-heavy DOM access (agent scraping a table, framework
// repeatedly polling for elements) the parse cost adds up to tens
// of ms per page. Cap of 256 entries fits a typical page's distinct
// selectors without unbounded memory growth.
thread_local! {
    static SELECTOR_CACHE: std::cell::RefCell<
        FxHashMap<String, Arc<CachedSelector>>,
    > = std::cell::RefCell::new(FxHashMap::with_capacity_and_hasher(64, Default::default()));
}
const SELECTOR_CACHE_CAP: usize = 256;

fn parse_selector_uncached(selector: &str) -> Result<SelectorList<ObscuraSelector>, String> {
    let mut parser_input = cssparser::ParserInput::new(selector);
    let mut parser = cssparser::Parser::new(&mut parser_input);
    SelectorList::parse(&ObscuraSelectorParser, &mut parser, ParseRelative::No)
        .map_err(|e| format!("Failed to parse selector '{}': {:?}", selector, e))
}

fn parse_selector_cached(selector: &str) -> Result<Arc<CachedSelector>, String> {
    if let Some(cached) = SELECTOR_CACHE.with(|c| c.borrow().get(selector).map(Arc::clone)) {
        return Ok(cached);
    }
    let parsed = Arc::new(CachedSelector::from_list(parse_selector_uncached(selector)?));
    SELECTOR_CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        if cache.len() >= SELECTOR_CACHE_CAP {
            cache.clear();
        }
        cache.insert(selector.to_owned(), Arc::clone(&parsed));
    });
    Ok(parsed)
}

pub fn parse_selector(selector: &str) -> Result<SelectorList<ObscuraSelector>, String> {
    Ok(parse_selector_cached(selector)?.list.clone())
}

/// If `selector` is a bare ASCII id selector like `#main`, return the id (without
/// the `#`). Conservative: escapes, combinators, commas, whitespace, non-ASCII, or
/// a non-letter/underscore first character fall through to the full selector engine.
fn simple_id_selector(selector: &str) -> Option<&str> {
    let id = selector.trim().strip_prefix('#')?;
    let first = id.as_bytes().first().copied()?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    if id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(id)
    } else {
        None
    }
}

impl DomTree {
    pub fn query_selector(&self, selector: &str) -> Result<Option<NodeId>, String> {
        self.query_selector_from(self.document(), selector)
    }

    pub fn query_selector_all(&self, selector: &str) -> Result<Vec<NodeId>, String> {
        self.query_selector_all_from(self.document(), selector)
    }

    pub fn query_selector_from(
        &self,
        root: NodeId,
        selector: &str,
    ) -> Result<Option<NodeId>, String> {
        // Fast path: a bare "#id" selector resolves through the id index in O(1)
        // instead of scanning every descendant. The index holds the first element
        // in tree order per id, which is exactly what the full scan would return.
        // In quirks mode `#id` matches ASCII-case-insensitively, but the id
        // index is keyed on the exact-case id, so skip the fast path and let the
        // selector engine (below) do the case-insensitive match.
        if !self.is_quirks() {
            if let Some(id) = simple_id_selector(selector) {
                match self.get_element_by_id(id) {
                    // querySelector matches strict descendants of root only, so the
                    // indexed element must have root among its ancestors.
                    Some(nid) if nid != root && self.is_inclusive_ancestor(root, nid) => {
                        return Ok(Some(nid));
                    }
                    // Index miss or stale entry (detached node) — fall through to full scan.
                    // The id_index is best-effort: it only registers nodes at creation time
                    // and does not update on reparent, so it can point to a detached clone
                    // while the live node (with the same id) is elsewhere in the tree.
                    _ => {}
                }
            }
        }
        let cached = parse_selector_cached(selector)?;
        let inner = self.borrow_inner();
        if !cached.may_match_in(&inner) {
            return Ok(None);
        }
        let case_sensitivity = if inner.quirks {
            CaseSensitivity::AsciiCaseInsensitive
        } else {
            CaseSensitivity::CaseSensitive
        };
        let tag_mask = cached.subject_tag_nibble_mask;
        let mut found = None;
        match &cached.fast {
            FastSelector::Tag { orig, lower } => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node_matches_tag(node, orig, lower) {
                        found = Some(id);
                        return false;
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::TagList(tags) => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if tags
                        .iter()
                        .any(|(orig, lower)| node_matches_tag(node, orig, lower))
                    {
                        found = Some(id);
                        return false;
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::Class(cls) => {
                let target = cls.as_str().as_bytes();
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node
                        .get_local_attr(&local_name!("class"))
                        .is_some_and(|attr| class_attr_contains(attr, target, case_sensitivity))
                    {
                        found = Some(id);
                        return false;
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::Id(target_id) => {
                let target = target_id.as_str().as_bytes();
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node
                        .get_local_attr(&local_name!("id"))
                        .is_some_and(|val| case_sensitivity.eq(val.as_bytes(), target))
                    {
                        found = Some(id);
                        return false;
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::TagClass { orig, lower, class } => {
                let target = class.as_str().as_bytes();
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node_matches_tag(node, orig, lower)
                        && node
                            .get_local_attr(&local_name!("class"))
                            .is_some_and(|attr| class_attr_contains(attr, target, case_sensitivity))
                    {
                        found = Some(id);
                        return false;
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::Attr(attr) => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if let NodeData::Element { name, attrs, .. } = &node.data {
                        if attr.matches(name.ns == ns!(html), attrs) {
                            found = Some(id);
                            return false;
                        }
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::TagAttr { orig, lower, attr } => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if let NodeData::Element { name, attrs, .. } = &node.data {
                        let is_html = name.ns == ns!(html);
                        let expected = if is_html { lower } else { orig };
                        if name.local == *expected && attr.matches(is_html, attrs) {
                            found = Some(id);
                            return false;
                        }
                    }
                    true
                });
                return Ok(found);
            }
            FastSelector::General(prefilter) => {
                let walk_root = match resolve_scoped_walk_root(
                    &inner,
                    root,
                    cached.ancestor_id.as_ref(),
                ) {
                    ScopedWalkRoot::Root(r) => r,
                    ScopedWalkRoot::Empty => return Ok(None),
                };
                let quirks = if inner.quirks {
                    QuirksMode::Quirks
                } else {
                    QuirksMode::NoQuirks
                };
                let mut caches = selectors::context::SelectorCaches::default();
                let mut context = MatchingContext::new(
                    MatchingMode::Normal,
                    None,
                    &mut caches,
                    quirks,
                    NeedsSelectorFlags::No,
                    MatchingForInvalidation::No,
                );
                // Element.querySelector() scopes :scope to the element on which it was
                // called. Leaving this unset makes the selector crate use the document
                // element, so `root.querySelector(':scope .nested .item')` can treat
                // `root` itself as `.nested` and return direct children incorrectly.
                if inner
                    .nodes
                    .get(root.index())
                    .and_then(Option::as_ref)
                    .is_some_and(Node::is_element)
                {
                    context.scope_element =
                        Some(BorrowedDomElement::new(self, &inner, root).opaque());
                }
                walk_descendant_elements_inner(&inner, walk_root, tag_mask, |desc_id, node| {
                    if let Some(pf) = prefilter {
                        if !pf.matches(node, case_sensitivity) {
                            return true;
                        }
                    }
                    let element = BorrowedDomElement::new(self, &inner, desc_id);
                    if selectors::matching::matches_selector_list(
                        &cached.list,
                        &element,
                        &mut context,
                    ) {
                        found = Some(desc_id);
                        return false;
                    }
                    true
                });
            }
        }
        Ok(found)
    }

    // Map the document's quirks flag onto the selector crate's QuirksMode. In
    // quirks mode the crate matches class/id selectors ASCII-case-insensitively.
    fn selector_quirks_mode(&self) -> QuirksMode {
        if self.is_quirks() {
            QuirksMode::Quirks
        } else {
            QuirksMode::NoQuirks
        }
    }

    pub fn query_selector_all_from(
        &self,
        root: NodeId,
        selector: &str,
    ) -> Result<Vec<NodeId>, String> {
        let cached = parse_selector_cached(selector)?;
        let inner = self.borrow_inner();
        if !cached.may_match_in(&inner) {
            return Ok(Vec::new());
        }
        let case_sensitivity = if inner.quirks {
            CaseSensitivity::AsciiCaseInsensitive
        } else {
            CaseSensitivity::CaseSensitive
        };
        let tag_mask = cached.subject_tag_nibble_mask;
        let mut results = Vec::new();
        match &cached.fast {
            FastSelector::Tag { orig, lower } => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node_matches_tag(node, orig, lower) {
                        results.push(id);
                    }
                    true
                });
            }
            FastSelector::TagList(tags) => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if tags
                        .iter()
                        .any(|(orig, lower)| node_matches_tag(node, orig, lower))
                    {
                        results.push(id);
                    }
                    true
                });
            }
            FastSelector::Class(cls) => {
                let target = cls.as_str().as_bytes();
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node
                        .get_local_attr(&local_name!("class"))
                        .is_some_and(|attr| class_attr_contains(attr, target, case_sensitivity))
                    {
                        results.push(id);
                    }
                    true
                });
            }
            FastSelector::Id(target_id) => {
                let id_str = target_id.as_str();
                if !inner.quirks && !inner.ambiguous_ids.contains(id_str) {
                    if let Some(&id_node) = inner.id_index.get(id_str) {
                        if id_node != root
                            && DomTree::is_inclusive_ancestor_inner(&inner, root, id_node)
                            && inner
                                .nodes
                                .get(id_node.index())
                                .and_then(Option::as_ref)
                                .is_some_and(|n| n.get_local_attr(&local_name!("id")) == Some(id_str))
                        {
                            results.push(id_node);
                        }
                    }
                    return Ok(results);
                }
                let target = id_str.as_bytes();
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node
                        .get_local_attr(&local_name!("id"))
                        .is_some_and(|val| case_sensitivity.eq(val.as_bytes(), target))
                    {
                        results.push(id);
                    }
                    true
                });
            }
            FastSelector::TagClass { orig, lower, class } => {
                let target = class.as_str().as_bytes();
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if node_matches_tag(node, orig, lower)
                        && node
                            .get_local_attr(&local_name!("class"))
                            .is_some_and(|attr| class_attr_contains(attr, target, case_sensitivity))
                    {
                        results.push(id);
                    }
                    true
                });
            }
            FastSelector::Attr(attr) => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if let NodeData::Element { name, attrs, .. } = &node.data {
                        if attr.matches(name.ns == ns!(html), attrs) {
                            results.push(id);
                        }
                    }
                    true
                });
            }
            FastSelector::TagAttr { orig, lower, attr } => {
                walk_descendant_elements_inner(&inner, root, tag_mask, |id, node| {
                    if let NodeData::Element { name, attrs, .. } = &node.data {
                        let is_html = name.ns == ns!(html);
                        let expected = if is_html { lower } else { orig };
                        if name.local == *expected && attr.matches(is_html, attrs) {
                            results.push(id);
                        }
                    }
                    true
                });
            }
            FastSelector::General(prefilter) => {
                let walk_root = match resolve_scoped_walk_root(
                    &inner,
                    root,
                    cached.ancestor_id.as_ref(),
                ) {
                    ScopedWalkRoot::Root(r) => r,
                    ScopedWalkRoot::Empty => return Ok(results),
                };
                let quirks = if inner.quirks {
                    QuirksMode::Quirks
                } else {
                    QuirksMode::NoQuirks
                };
                let mut caches = selectors::context::SelectorCaches::default();
                let mut context = MatchingContext::new(
                    MatchingMode::Normal,
                    None,
                    &mut caches,
                    quirks,
                    NeedsSelectorFlags::No,
                    MatchingForInvalidation::No,
                );
                if inner
                    .nodes
                    .get(root.index())
                    .and_then(Option::as_ref)
                    .is_some_and(Node::is_element)
                {
                    context.scope_element =
                        Some(BorrowedDomElement::new(self, &inner, root).opaque());
                }
                walk_descendant_elements_inner(&inner, walk_root, tag_mask, |desc_id, node| {
                    if let Some(pf) = prefilter {
                        if !pf.matches(node, case_sensitivity) {
                            return true;
                        }
                    }
                    let element = BorrowedDomElement::new(self, &inner, desc_id);
                    if selectors::matching::matches_selector_list(
                        &cached.list,
                        &element,
                        &mut context,
                    ) {
                        results.push(desc_id);
                    }
                    true
                });
            }
        }
        Ok(results)
    }

    /// Test one element as the selector subject, including when it is
    /// detached or is a direct child of a shadow-tree compatibility root.
    pub fn matches_selector(&self, nid: NodeId, selector: &str) -> Result<bool, String> {
        let cached = parse_selector_cached(selector)?;
        let inner = self.borrow_inner();
        let Some(node) = inner.nodes.get(nid.index()).and_then(Option::as_ref) else {
            return Ok(false);
        };
        if !node.is_element() {
            return Ok(false);
        }
        let case_sensitivity = if inner.quirks {
            CaseSensitivity::AsciiCaseInsensitive
        } else {
            CaseSensitivity::CaseSensitive
        };
        match &cached.fast {
            FastSelector::Tag { orig, lower } => return Ok(node_matches_tag(node, orig, lower)),
            FastSelector::TagList(tags) => {
                return Ok(tags
                    .iter()
                    .any(|(orig, lower)| node_matches_tag(node, orig, lower)));
            }
            FastSelector::Class(cls) => {
                return Ok(node.get_local_attr(&local_name!("class")).is_some_and(
                    |attr| class_attr_contains(attr, cls.as_str().as_bytes(), case_sensitivity),
                ));
            }
            FastSelector::Id(target_id) => {
                return Ok(node.get_local_attr(&local_name!("id")).is_some_and(|val| {
                    case_sensitivity.eq(val.as_bytes(), target_id.as_str().as_bytes())
                }));
            }
            FastSelector::TagClass { orig, lower, class } => {
                return Ok(node_matches_tag(node, orig, lower)
                    && node.get_local_attr(&local_name!("class")).is_some_and(
                        |attr| {
                            class_attr_contains(
                                attr,
                                class.as_str().as_bytes(),
                                case_sensitivity,
                            )
                        },
                    ));
            }
            FastSelector::Attr(attr) => {
                return Ok(match &node.data {
                    NodeData::Element { name, attrs, .. } => {
                        attr.matches(name.ns == ns!(html), attrs)
                    }
                    _ => false,
                });
            }
            FastSelector::TagAttr { orig, lower, attr } => {
                return Ok(match &node.data {
                    NodeData::Element { name, attrs, .. } => {
                        let is_html = name.ns == ns!(html);
                        let expected = if is_html { lower } else { orig };
                        name.local == *expected && attr.matches(is_html, attrs)
                    }
                    _ => false,
                });
            }
            FastSelector::General(prefilter) => {
                if let Some(pf) = prefilter {
                    if !pf.matches(node, case_sensitivity) {
                        return Ok(false);
                    }
                }
            }
        }
        let quirks = if inner.quirks {
            QuirksMode::Quirks
        } else {
            QuirksMode::NoQuirks
        };
        let mut caches = selectors::context::SelectorCaches::default();
        let mut context = MatchingContext::new(
            MatchingMode::Normal,
            None,
            &mut caches,
            quirks,
            NeedsSelectorFlags::No,
            MatchingForInvalidation::No,
        );
        let element = BorrowedDomElement::new(self, &inner, nid);
        context.scope_element = Some(element.opaque());
        Ok(selectors::matching::matches_selector_list(
            &cached.list,
            &element,
            &mut context,
        ))
    }

    /// Parse a single selector once for repeated single-element matching, and
    /// precompute its specificity, ancestor hashes, and "subject key" (the
    /// rightmost id/class/attribute/tag used to bucket the rule for fast candidate
    /// lookup). Returns `None` if the selector fails to parse.
    ///
    /// This is the primitive a stylesheet cascade builds on: compile every rule
    /// once, index by key, then only test the handful of candidate rules against
    /// each element instead of scanning the whole tree per rule.
    pub fn compile_rule_selector(&self, selector: &str) -> Option<CompiledSelector> {
        let cached = parse_selector_cached(selector).ok()?;
        let sel = cached.list.slice().first()?.clone();
        let specificity = sel.specificity();
        let keys = SubjectKeys::from_vec(subject_keys(&sel));
        let hashes = parser::AncestorHashes::new(&sel, self.selector_quirks_mode());
        let ancestor_attr_mask = compute_ancestor_attr_mask(&sel);
        Some(CompiledSelector {
            sel,
            specificity,
            keys,
            hashes,
            ancestor_attr_mask,
        })
    }

    /// Does a single element match a precompiled selector? Allocates a fresh
    /// match cache each call; for many matches in a row use [`DomTree::matcher`].
    pub fn element_matches(&self, nid: NodeId, compiled: &CompiledSelector) -> bool {
        self.matcher().matches(self, nid, compiled)
    }

    /// A reusable matcher that holds the selector caches and an ancestor bloom
    /// filter, so a cascade can fast-reject most (element, rule) pairs without
    /// walking the selector's combinators. Reuse one across a whole cascade
    /// pass and drive [`Matcher::push_ancestor`] / [`Matcher::pop_ancestor`] as
    /// you descend/ascend the tree so the filter tracks the current path.
    pub fn matcher(&self) -> Matcher {
        Matcher {
            caches: selectors::context::SelectorCaches::default(),
            ancestors: AncestorFilter::new(),
            candidate_generation: 0,
            candidate_seen: Vec::new(),
        }
    }
}

/// Holds the servo selector match caches plus an incremental ancestor bloom
/// filter so a treewalk cascade can test thousands of (element, rule) pairs
/// cheaply: most rules are fast-rejected by the filter before any combinator
/// walking happens.
pub struct Matcher {
    caches: selectors::context::SelectorCaches,
    ancestors: AncestorFilter,
    candidate_generation: u32,
    candidate_seen: Vec<u32>,
}

impl Matcher {
    /// Start one indexed-candidate collection without clearing the reusable
    /// seen table. Stylesheet rules that live in several selector buckets use
    /// this to avoid matching and cascading the same rule twice.
    #[doc(hidden)]
    pub fn begin_candidate_collection(&mut self, candidate_count: usize) {
        self.candidate_generation = self.candidate_generation.wrapping_add(1);
        if self.candidate_generation == 0 {
            self.candidate_seen.fill(0);
            self.candidate_generation = 1;
        }
        self.candidate_seen.resize(candidate_count, 0);
    }

    /// Return true once per candidate index in the current collection.
    #[doc(hidden)]
    pub fn mark_candidate(&mut self, index: usize) -> bool {
        debug_assert!(index < self.candidate_seen.len());
        let Some(seen) = self.candidate_seen.get_mut(index) else {
            // Candidate collection is an optimization. If a future caller
            // supplies inconsistent bounds, fail open to an extra match rather
            // than silently dropping authored CSS.
            return true;
        };
        if *seen == self.candidate_generation {
            return false;
        }
        *seen = self.candidate_generation;
        true
    }

    /// Match `nid` (matched as if it were the subject element; the ancestor
    /// filter reflects `nid`'s ancestors, not `nid` itself) against `compiled`.
    pub fn matches(&mut self, tree: &DomTree, nid: NodeId, compiled: &CompiledSelector) -> bool {
        if compiled.ancestor_attr_mask != 0
            && (compiled.ancestor_attr_mask & self.ancestors.attr_mask)
                != compiled.ancestor_attr_mask
        {
            return false;
        }
        let inner = tree.borrow_inner();
        if !inner
            .node_kinds
            .get(nid.index())
            .is_some_and(|&k| (k & NODE_KIND_MASK) == NODE_KIND_ELEMENT)
        {
            return false;
        }
        let quirks = if inner.quirks {
            QuirksMode::Quirks
        } else {
            QuirksMode::NoQuirks
        };
        let mut context = MatchingContext::new(
            MatchingMode::Normal,
            Some(self.ancestors.filter()),
            &mut self.caches,
            quirks,
            NeedsSelectorFlags::No,
            MatchingForInvalidation::No,
        );
        let element = BorrowedDomElement::new(tree, &inner, nid);
        selectors::matching::matches_selector(
            &compiled.sel,
            0,
            Some(&compiled.hashes),
            &element,
            &mut context,
        )
    }

    /// Match a selector from `host`'s shadow-tree scope against the host.
    /// Supplying the scope explicitly prevents `:host` from leaking into
    /// document stylesheets or a different shadow root.
    pub fn matches_shadow_host(
        &mut self,
        tree: &DomTree,
        nid: NodeId,
        compiled: &CompiledSelector,
        host: NodeId,
    ) -> bool {
        if nid != host {
            return false;
        }
        self.matches_in_shadow_scope(tree, nid, compiled, host)
    }

    /// Match `compiled` in the shadow tree hosted by `host`. This supplies the
    /// scope used by `::slotted()`'s slot-assignment combinator without making
    /// shadow-only selectors observable to document matching.
    pub fn matches_in_shadow_scope(
        &mut self,
        tree: &DomTree,
        nid: NodeId,
        compiled: &CompiledSelector,
        host: NodeId,
    ) -> bool {
        let inner = tree.borrow_inner();
        if !inner
            .node_kinds
            .get(nid.index())
            .is_some_and(|&k| (k & NODE_KIND_MASK) == NODE_KIND_ELEMENT)
        {
            return false;
        }
        let quirks = if inner.quirks {
            QuirksMode::Quirks
        } else {
            QuirksMode::NoQuirks
        };
        let mut context = MatchingContext::new(
            MatchingMode::Normal,
            // The caller's reusable bloom tracks the subject's DOM ancestors.
            // A slotted selector crosses to the assigned slot and then walks
            // that slot's shadow-tree ancestors, so the DOM bloom would cause
            // false negatives for `.wrapper slot::slotted(...)`. Scoped rules
            // are already narrowed to a small per-shadow index; match them
            // without an incompatible ancestor filter.
            None,
            &mut self.caches,
            quirks,
            NeedsSelectorFlags::No,
            MatchingForInvalidation::No,
        );
        let element = BorrowedDomElement::new(tree, &inner, nid);
        context.current_host = Some(BorrowedDomElement::new(tree, &inner, host).opaque());
        selectors::matching::matches_selector(
            &compiled.sel,
            0,
            Some(&compiled.hashes),
            &element,
            &mut context,
        )
    }

    /// Push `nid`'s hashes onto the ancestor filter before descending into its
    /// children. Must be paired with a matching [`Matcher::pop_ancestor`].
    pub fn push_ancestor(&mut self, tree: &DomTree, nid: NodeId) {
        self.ancestors.push(tree, nid);
    }

    /// Pop the hashes pushed by the most recent unmatched [`Matcher::push_ancestor`].
    pub fn pop_ancestor(&mut self) {
        self.ancestors.pop();
    }
}

/// An incremental ancestor bloom filter (the same structure browsers use to
/// fast-reject selector matches during a treewalk). `push` is called with each
/// element on the way down the tree, `pop` on the way back up, so at any point
/// the filter holds exactly the hashes of the current node's ancestor chain.
struct AncestorFilter {
    filter: Box<selectors::bloom::BloomFilter>,
    /// Flat stack of masked hashes pushed across all active ancestor levels.
    hashes: Vec<u32>,
    /// Start index in `hashes` for each pushed tree-depth level.
    level_starts: Vec<usize>,
    /// Compact 64-bit counting bloom tracking exact `(local_name, value)`
    /// no-namespace attribute pairs on active ancestors so descendant rules
    /// like `.card[data-index="42"] .title` fast-reject in O(1) without
    /// walking the ancestor chain.
    attr_mask: u64,
    attr_counts: [u16; 64],
    attr_buckets: Vec<u8>,
    attr_level_starts: Vec<usize>,
}

impl AncestorFilter {
    fn new() -> Self {
        AncestorFilter {
            filter: Box::default(),
            hashes: Vec::with_capacity(64),
            level_starts: Vec::with_capacity(32),
            attr_mask: 0,
            attr_counts: [0; 64],
            attr_buckets: Vec::with_capacity(64),
            attr_level_starts: Vec::with_capacity(32),
        }
    }

    #[inline]
    fn filter(&self) -> &selectors::bloom::BloomFilter {
        &self.filter
    }

    fn push(&mut self, tree: &DomTree, nid: NodeId) {
        self.level_starts.push(self.hashes.len());
        self.attr_level_starts.push(self.attr_buckets.len());
        let inner = tree.borrow_inner();
        if let Some(node) = inner.nodes.get(nid.index()).and_then(Option::as_ref) {
            if let Some(elem) = node.as_element() {
                push_hash(
                    &mut self.hashes,
                    &mut self.filter,
                    elem.local.precomputed_hash(),
                );
                if let Some(attrs) = node.attrs() {
                    let mut saw_id = false;
                    let mut saw_class = false;
                    for attr in attrs {
                        if !saw_id && attr.name.local == local_name!("id") {
                            saw_id = true;
                            push_hash(
                                &mut self.hashes,
                                &mut self.filter,
                                djb2_hash(attr.value.as_bytes()),
                            );
                        } else if !saw_class && attr.name.local == local_name!("class") {
                            saw_class = true;
                            let bytes = attr.value.as_bytes();
                            let mut i = 0;
                            let len = bytes.len();
                            while i < len {
                                while i < len && is_ascii_html_whitespace(bytes[i]) {
                                    i += 1;
                                }
                                let start = i;
                                while i < len && !is_ascii_html_whitespace(bytes[i]) {
                                    i += 1;
                                }
                                if i > start {
                                    push_hash(
                                        &mut self.hashes,
                                        &mut self.filter,
                                        djb2_hash(&bytes[start..i]),
                                    );
                                }
                            }
                        }
                        if attr.name.ns == ns!() {
                            let (b1, b2) =
                                attr_pair_hash_bits(attr.name.local.as_ref(), &attr.value);
                            push_attr_bit(
                                &mut self.attr_buckets,
                                &mut self.attr_counts,
                                &mut self.attr_mask,
                                b1,
                            );
                            if b2 != b1 {
                                push_attr_bit(
                                    &mut self.attr_buckets,
                                    &mut self.attr_counts,
                                    &mut self.attr_mask,
                                    b2,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn pop(&mut self) {
        if let Some(start) = self.level_starts.pop() {
            for h in self.hashes.drain(start..) {
                self.filter.remove_hash(h);
            }
        }
        if let Some(start) = self.attr_level_starts.pop() {
            for bucket in self.attr_buckets.drain(start..) {
                let count = &mut self.attr_counts[bucket as usize];
                // Preserve bit conservatively if a pathological tree ever
                // saturated the u16 counter so we never introduce false negatives.
                if *count != u16::MAX && *count > 0 {
                    *count -= 1;
                    if *count == 0 {
                        self.attr_mask &= !(1u64 << bucket);
                    }
                }
            }
        }
    }
}

#[inline]
fn push_attr_bit(buckets: &mut Vec<u8>, counts: &mut [u16; 64], mask: &mut u64, bit: u8) {
    let idx = bit as usize;
    let count = &mut counts[idx];
    if *count == 0 {
        *mask |= 1u64 << bit;
    }
    *count = count.saturating_add(1);
    buckets.push(bit);
}

#[inline]
fn attr_pair_hash_bits(local_name: &str, value: &str) -> (u8, u8) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in local_name.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
    for &b in value.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    ((h & 63) as u8, ((h >> 6) & 63) as u8)
}

/// Extract a 64-bit mask of exact case-sensitive `(local_name, value)`
/// no-namespace attributes that must appear on some ancestor of any matching
/// subject element. Never collects across sibling (`+`/`~`) or shadow/pseudo
/// combinators, or inside `:is()`/`:where()`/`:not()`, so it has zero false
/// negatives.
fn compute_ancestor_attr_mask(sel: &parser::Selector<ObscuraSelector>) -> u64 {
    use parser::{Combinator, Component};
    use selectors::attr::{AttrSelectorOperator, ParsedCaseSensitivity};
    let mut mask = 0u64;
    let mut in_ancestor = false;
    for comp in sel.iter_raw_match_order() {
        match comp {
            Component::Combinator(Combinator::Descendant | Combinator::Child) => {
                in_ancestor = true;
            }
            Component::Combinator(Combinator::NextSibling | Combinator::LaterSibling) => {
                in_ancestor = false;
            }
            Component::Combinator(_) => {
                break;
            }
            Component::AttributeInNoNamespace {
                local_name,
                operator: AttrSelectorOperator::Equal,
                value,
                case_sensitivity:
                    ParsedCaseSensitivity::CaseSensitive
                    | ParsedCaseSensitivity::ExplicitCaseSensitive,
                ..
            } if in_ancestor
                && !local_name.0.as_ref().bytes().any(|b| b.is_ascii_uppercase()) =>
            {
                let (b1, b2) = attr_pair_hash_bits(local_name.0.as_ref(), value.as_str());
                mask |= (1u64 << b1) | (1u64 << b2);
            }
            _ => {}
        }
    }
    mask
}

#[inline]
fn push_hash(hashes: &mut Vec<u32>, filter: &mut selectors::bloom::BloomFilter, hash: u32) {
    let masked = hash & selectors::bloom::BLOOM_HASH_MASK;
    filter.insert_hash(masked);
    hashes.push(masked);
}

/// The rightmost simple selector used to index a rule for fast lookup. A rule is
/// only tested against elements that carry its key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SelectorKey {
    /// The document element. `:root` can match only this one subject, so it is
    /// substantially more selective than the universal bucket despite having
    /// no id/class/tag token.
    Root,
    Id(String),
    Class(String),
    Attribute(String),
    Local(String),
    Universal,
}

/// A parsed selector plus its cached specificity and subject key.
pub struct CompiledSelector {
    sel: parser::Selector<ObscuraSelector>,
    specificity: u32,
    keys: SubjectKeys,
    hashes: parser::AncestorHashes,
    ancestor_attr_mask: u64,
}

impl CompiledSelector {
    /// True when this selector is a single bare component whose bucket lookup
    /// (`by_local`, `by_class`, `by_id`, `by_root`, or `universal`) already
    /// proves the element matches without invoking full selector matching.
    pub fn matches_single_bucket_key(&self) -> bool {
        use parser::Component;
        let mut iter = self.sel.iter_raw_match_order();
        match (iter.next(), iter.next()) {
            (Some(Component::Class(_)), None)
            | (Some(Component::ID(_)), None)
            | (Some(Component::Root), None)
            | (Some(Component::ExplicitUniversalType), None) => true,
            (Some(Component::LocalName(local)), None) => local.name.0 == local.lower_name.0,
            _ => false,
        }
    }
    /// Whether this selector is eligible to match a featureless shadow host.
    /// Shadow-tree stylesheets use this to retain only `:host` selectors when
    /// matching against the host in their own tree scope.
    pub fn matches_featureless_host(&self) -> bool {
        self.sel
            .matches_featureless_host(/* scope_matches_featureless_host = */ false)
            .may_match()
    }

    /// Whether this selector contains the `::slotted()` pseudo-element and
    /// must be collected at a slot-assignment boundary.
    pub fn is_slotted(&self) -> bool {
        self.sel.is_slotted()
    }

    /// The one bucket usable by legacy selector indexes. Selectors whose
    /// subject has multiple disjoint alternatives deliberately report
    /// `Universal`; use [`Self::candidate_keys`] to opt into multi-bucket
    /// indexing.
    pub fn key(&self) -> &SelectorKey {
        match &self.keys {
            SubjectKeys::One(key) => key,
            // Existing single-bucket consumers must keep treating disjoint
            // alternatives as universal until they opt into `candidate_keys`.
            SubjectKeys::Many(_) => &SelectorKey::Universal,
        }
    }

    /// Deduplicated buckets that together cover every element this selector
    /// can match. A consumer must insert the rule in every returned bucket and
    /// deduplicate rule candidates before matching, since one element can
    /// carry keys from more than one alternative.
    pub fn candidate_keys(&self) -> &[SelectorKey] {
        match &self.keys {
            SubjectKeys::One(key) => std::slice::from_ref(key),
            SubjectKeys::Many(keys) => keys,
        }
    }
    pub fn specificity(&self) -> u32 {
        self.specificity
    }
}

enum SubjectKeys {
    One(SelectorKey),
    Many(Box<[SelectorKey]>),
}

impl SubjectKeys {
    fn from_vec(mut keys: Vec<SelectorKey>) -> Self {
        if keys.len() == 1 {
            Self::One(keys.pop().unwrap())
        } else {
            Self::Many(keys.into_boxed_slice())
        }
    }
}

fn key_rank(key: &SelectorKey) -> u8 {
    match key {
        SelectorKey::Universal => 0,
        SelectorKey::Local(_) => 1,
        SelectorKey::Attribute(_) => 2,
        SelectorKey::Class(_) => 3,
        SelectorKey::Id(_) => 4,
        SelectorKey::Root => 5,
    }
}

fn push_unique_key(keys: &mut Vec<SelectorKey>, key: SelectorKey) {
    if !keys.contains(&key) {
        keys.push(key);
    }
}

/// Candidate buckets for a selector's rightmost compound. A single ordinary
/// id/class/local selector keeps the allocation-free common path. A pure
/// `:is()`/`:where()` subject returns the deduplicated union of its arms, but
/// only when every arm has a concrete key; one universal/pseudo-only
/// arm makes the whole set universal because that arm can match an element
/// carrying none of the other keys.
///
/// When an outer compound key exists, disjoint functional-pseudo keys replace
/// it only if every arm is strictly more selective. This is the same
/// conservative contract as Gecko's `SelectorMap::find_bucket`: for
/// `.control:is(button, #save)` keep `.control`, while
/// `.control:is(#save, #cancel)` may use the two id buckets.
fn subject_keys(sel: &parser::Selector<ObscuraSelector>) -> Vec<SelectorKey> {
    use parser::Component;
    let mut local: Option<String> = None;
    let mut attribute: Option<String> = None;
    let mut class: Option<String> = None;
    let mut id: Option<String> = None;
    let mut root = false;
    let mut disjoint_sets: Vec<Vec<SelectorKey>> = Vec::new();
    for comp in sel.iter_raw_match_order() {
        match comp {
            Component::Combinator(_) => break,
            Component::ID(v) => id = Some(v.as_str().to_owned()),
            Component::Root => root = true,
            Component::Class(v) => class = Some(v.as_str().to_owned()),
            Component::LocalName(l) => local = Some(l.lower_name.0.to_string()),
            Component::AttributeInNoNamespaceExists {
                local_name_lower, ..
            } => attribute = Some(local_name_lower.0.to_string()),
            Component::AttributeInNoNamespace { local_name, .. } => {
                attribute = Some(local_name.0.to_string())
            }
            Component::AttributeOther(selector) => {
                attribute = Some(selector.local_name_lower.0.to_string())
            }
            Component::Is(list) | Component::Where(list) => {
                let mut keys = Vec::new();
                let mut universal = false;
                for alternative in list.slice() {
                    let alternative_keys = subject_keys(alternative);
                    if alternative_keys
                        .iter()
                        .any(|key| matches!(key, SelectorKey::Universal))
                    {
                        universal = true;
                        break;
                    }
                    for key in alternative_keys {
                        push_unique_key(&mut keys, key);
                    }
                }
                if universal || keys.is_empty() {
                    keys.clear();
                    keys.push(SelectorKey::Universal);
                }
                disjoint_sets.push(keys);
            }
            _ => {}
        }
    }
    let direct = if root {
        SelectorKey::Root
    } else if let Some(i) = id {
        SelectorKey::Id(i)
    } else if let Some(c) = class {
        SelectorKey::Class(c)
    } else if let Some(a) = attribute {
        SelectorKey::Attribute(a)
    } else if let Some(l) = local {
        SelectorKey::Local(l)
    } else {
        SelectorKey::Universal
    };

    let direct_rank = key_rank(&direct);
    let mut best: Option<Vec<SelectorKey>> = None;
    for keys in disjoint_sets {
        if keys.iter().any(|key| key_rank(key) <= direct_rank) {
            continue;
        }
        let min_rank = keys.iter().map(key_rank).min().unwrap_or(0);
        let replaces = best.as_ref().is_none_or(|current| {
            let current_min = current.iter().map(key_rank).min().unwrap_or(0);
            min_rank > current_min || (min_rank == current_min && keys.len() < current.len())
        });
        if replaces {
            best = Some(keys);
        }
    }
    best.unwrap_or_else(|| vec![direct])
}

#[cfg(test)]
mod tests {
    use html5ever::{LocalName, Namespace, QualName};
    use selectors::Element;

    use crate::tree::{Attribute, NodeData, ShadowRootMode};
    use crate::tree_sink::parse_html;

    use super::{DomElement, SelectorKey};

    /// A query for a tag the document never held is answered without a walk.
    /// It must still agree with matching every element one by one, before and
    /// after such an element appears.
    #[test]
    fn tag_presence_prefilter_agrees_with_per_element_matching() {
        let tree = parse_html(
            "<!doctype html><html><head><title>t</title></head><body><section><div class=a><p>one</p>\
             <span>two</span></div><ul><li>x</li><li class=a>y</li></ul></section></body></html>",
        );
        let selectors = [
            "iframe", "IFRAME", "object", "div iframe", "iframe, p", "p, iframe", "frame, object, embed",
            ":not(iframe)", "*", "section > *", "li.a", "video source", "svg", "linearGradient",
            "div > span", "body iframe.a", "iframe[src]", ":is(iframe, li)", "ul > li + li",
        ];
        let check = |when: &str| {
            for selector in selectors {
                let expected: Vec<_> = tree.descendants(tree.document()).into_iter()
                    .filter(|id| tree.matches_selector(*id, selector).unwrap_or(false))
                    .collect();
                assert_eq!(tree.query_selector_all(selector).unwrap(), expected, "{selector} {when}");
            }
        };
        check("before any such element exists");
        assert!(tree.query_selector_all("iframe").unwrap().is_empty());

        let body = tree.query_selector_all("body").unwrap()[0];
        let element = |ns, tag: &str| tree.new_node(NodeData::Element {
            name: QualName::new(None, ns, LocalName::from(tag)),
            attrs: Vec::new(),
            template_contents: None,
            mathml_annotation_xml_integration_point: false,
        });
        let iframe = element(ns!(html), "iframe");
        tree.append_child(body, iframe);
        let gradient = element(ns!(svg), "linearGradient");
        tree.append_child(body, gradient);
        check("after the elements were appended");
        assert_eq!(tree.query_selector_all("iframe").unwrap(), vec![iframe]);

        tree.remove(iframe);
        check("after the iframe was removed");
        assert!(tree.query_selector_all("iframe").unwrap().is_empty());
    }

    #[test]
    fn simple_query_compounds_agree_with_general_matching() {
        for doctype in ["", "<!doctype html>"] {
            let tree = parse_html(&format!(
                "{doctype}<main id=root><a id=html-link HREF class='Item active'></a>\
                 <a id=pending></a><svg><a id=svg-link href=''></a>\
                 <a id=namespaced xlink:href='only-namespaced'></a>\
                 <linearGradient id=gradient data-kind=''></linearGradient></svg></main>\
                 <a href=outside></a>"
            ));
            let root = tree.get_element_by_id("root").unwrap();
            let check = || {
                for selector in [
                    "a[href]", "A[HREF]", "a[HREF]", "[href]", "[|href]", "[*|href]",
                    ".item.active", ".Item.active", "linearGradient[data-kind]",
                    "lineargradient[data-kind]", "a[href], .Item", "main a[href]",
                ] {
                    let expected: Vec<_> = tree
                        .descendants_iter(root)
                        .filter(|&id| tree.matches_selector(id, selector).unwrap())
                        .collect();
                    assert_eq!(
                        tree.query_selector_all_from(root, selector).unwrap(),
                        expected,
                        "{selector} in {doctype:?}",
                    );
                    assert_eq!(
                        tree.query_selector_from(root, selector).unwrap(),
                        expected.first().copied(),
                        "{selector} in {doctype:?}",
                    );
                }
            };
            check();

            let html_link = tree.get_element_by_id("html-link").unwrap();
            let pending = tree.get_element_by_id("pending").unwrap();
            tree.with_node_mut(html_link, |node| node.remove_attribute_ns("", "href"));
            tree.with_node_mut(pending, |node| node.set_attribute("href", String::new()));
            check();
        }
    }

    #[test]
    fn streaming_selectors_keep_scope_order_and_see_reparented_matches() {
        let tree = parse_html("<!doctype html><i id='duplicate'></i><main id='root'><section id='duplicate' class='hit early'><b class='hit'></b></section>text<!--gap--><span class='hit late'></span></main><aside class='hit'></aside>");
        let root = tree.get_element_by_id("root").unwrap();
        let hits = tree.query_selector_all_from(root, ".hit").unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(tree.query_selector_from(root, ".late, .early").unwrap(), Some(hits[0]));
        assert_eq!(tree.query_selector_from(root, "#duplicate").unwrap(), Some(hits[0]));
        assert_eq!(tree.query_selector_all_from(root, ":scope > .hit").unwrap(), vec![hits[0], hits[2]]);
        assert_eq!(tree.query_selector_from(root, ":scope").unwrap(), None);
        assert_eq!(tree.query_selector_from(root, "aside").unwrap(), None);
        tree.append_child(root, hits[0]);
        assert_eq!(tree.query_selector_from(root, ".hit").unwrap(), Some(hits[2]));
        assert_eq!(tree.query_selector_all_from(root, ".hit").unwrap(), vec![hits[2], hits[0], hits[1]]);
        tree.remove(hits[2]);
        assert_eq!(tree.query_selector_from(root, ".hit").unwrap(), Some(hits[0]));
        assert!(tree.query_selector_from(root, "[").is_err());
    }


    #[test]
    fn borrowed_selector_traversal_preserves_links_and_shadow_boundaries() {
        let payload = "x".repeat(4096);
        let tree = parse_html(&format!(
            "<main id='parent' data-payload='{payload}'>text<!--gap--><i id='a'></i>text<!--gap--><b id='b'></b></main><div id='host'></div>"
        ));
        let parent = tree.get_element_by_id("parent").unwrap();
        let a = tree.get_element_by_id("a").unwrap();
        let b = tree.get_element_by_id("b").unwrap();
        let element = |id| DomElement::new(&tree, id);
        assert_eq!(element(parent).first_element_child(), Some(element(a)));
        assert_eq!(element(a).next_sibling_element(), Some(element(b)));
        assert_eq!(element(b).prev_sibling_element(), Some(element(a)));
        assert_eq!(element(b).parent_element(), Some(element(parent)));
        assert!(tree.matches_selector(b, "main:has(> i) > i + b:nth-child(2)").unwrap());
        tree.detach(a);
        assert_eq!(element(a).parent_element(), None);
        assert_eq!(element(a).next_sibling_element(), None);
        assert_eq!(element(parent).first_element_child(), Some(element(b)));
        assert_eq!(element(b).prev_sibling_element(), None);
        assert!(tree.matches_selector(b, "main > b:first-child").unwrap());
        let host = tree.get_element_by_id("host").unwrap();
        let root = tree.attach_shadow_root(host, ShadowRootMode::Open).unwrap();
        tree.append_child(root, a);
        assert_eq!(element(a).parent_element(), None);
        assert!(element(a).parent_node_is_shadow_root());
        assert_eq!(element(a).containing_shadow_host(), Some(element(host)));
        tree.remove(a);
        assert_eq!(element(a).parent_element(), None);
        assert_eq!(element(a).first_element_child(), None);
        assert_eq!(element(a).next_sibling_element(), None);
        assert_eq!(element(a).prev_sibling_element(), None);
    }

    fn shadow_element(
        tree: &crate::tree::DomTree,
        tag: &str,
        attrs: &[(&str, &str)],
    ) -> crate::tree::NodeId {
        tree.new_node(NodeData::Element {
            name: QualName::new(None, ns!(html), LocalName::from(tag)),
            attrs: attrs
                .iter()
                .map(|(name, value)| Attribute {
                    name: QualName::new(None, Namespace::default(), LocalName::from(*name)),
                    value: (*value).to_string(),
                })
                .collect(),
            template_contents: None,
            mathml_annotation_xml_integration_point: false,
        })
    }

    fn candidate_keys(tree: &crate::tree::DomTree, selector: &str) -> Vec<SelectorKey> {
        tree.compile_rule_selector(selector)
            .unwrap_or_else(|| panic!("failed to compile {selector}"))
            .candidate_keys()
            .to_vec()
    }

    fn element_has_selector_key(
        tree: &crate::tree::DomTree,
        node: crate::tree::NodeId,
        key: &SelectorKey,
    ) -> bool {
        let node = tree.get_node(node).expect("matched node must exist");
        match key {
            SelectorKey::Root => node
                .parent
                .and_then(|parent| tree.get_node(parent))
                .is_some_and(|parent| parent.is_document()),
            SelectorKey::Universal => true,
            SelectorKey::Id(id) => node.get_attribute("id") == Some(id.as_str()),
            SelectorKey::Class(class) => node.get_attribute("class").is_some_and(|classes| {
                classes.split_ascii_whitespace().any(|value| value == class)
            }),
            SelectorKey::Attribute(attribute) => node.get_attribute(attribute).is_some(),
            SelectorKey::Local(local) => node
                .as_element()
                .is_some_and(|element| element.local.as_ref() == local),
        }
    }

    #[test]
    fn selector_candidate_keys_expand_rightmost_is_and_where() {
        let tree = parse_html("<main></main>");

        assert_eq!(
            candidate_keys(&tree, ":is(.IssueLabel, .Label):hover"),
            vec![
                SelectorKey::Class("IssueLabel".into()),
                SelectorKey::Class("Label".into()),
            ]
        );
        assert_eq!(
            candidate_keys(&tree, ":where(button, input, select)"),
            vec![
                SelectorKey::Local("button".into()),
                SelectorKey::Local("input".into()),
                SelectorKey::Local("select".into()),
            ]
        );

        // A legacy single-bucket index stays correct until it explicitly opts
        // into inserting all candidate keys.
        let compiled = tree
            .compile_rule_selector(":is(.IssueLabel, .Label):hover")
            .unwrap();
        assert_eq!(compiled.key(), &SelectorKey::Universal);
    }

    #[test]
    fn selector_candidate_keys_deduplicate_equivalent_arms() {
        let tree = parse_html("<main></main>");
        let compiled = tree
            .compile_rule_selector(":is(.btn, .btn:hover, :where(.btn))")
            .unwrap();

        assert_eq!(
            compiled.candidate_keys(),
            &[SelectorKey::Class("btn".into())]
        );
        assert_eq!(compiled.key(), &SelectorKey::Class("btn".into()));
    }

    #[test]
    fn selector_candidate_keys_index_attributes_and_fall_back_for_pseudos() {
        let tree = parse_html("<main></main>");
        assert_eq!(
            candidate_keys(&tree, ":is(.btn, [data-kind])"),
            vec![
                SelectorKey::Class("btn".into()),
                SelectorKey::Attribute("data-kind".into()),
            ]
        );
        assert_eq!(
            candidate_keys(&tree, ":is(.btn, :first-child)"),
            vec![SelectorKey::Universal]
        );
    }

    #[test]
    fn selector_candidate_keys_index_root_subjects_and_functional_arms() {
        let tree = parse_html("<html><body><main class=app></main></body></html>");
        assert_eq!(candidate_keys(&tree, ":root"), vec![SelectorKey::Root]);
        assert_eq!(
            candidate_keys(&tree, ":root[data-color-mode]"),
            vec![SelectorKey::Root],
        );
        assert_eq!(
            candidate_keys(&tree, ":is(:root, .app)"),
            vec![SelectorKey::Root, SelectorKey::Class("app".into())],
        );
    }

    #[test]
    fn selector_candidate_keys_only_replace_outer_key_when_more_selective() {
        let tree = parse_html("<main></main>");
        assert_eq!(
            candidate_keys(&tree, ".control:is(#save, #cancel)"),
            vec![
                SelectorKey::Id("save".into()),
                SelectorKey::Id("cancel".into()),
            ]
        );
        assert_eq!(
            candidate_keys(&tree, ".control:is(button, #save)"),
            vec![SelectorKey::Class("control".into())]
        );
    }

    #[test]
    fn selector_candidate_keys_use_subjects_of_complex_is_arms() {
        let tree = parse_html("<main></main>");
        assert_eq!(
            candidate_keys(&tree, ".scope :is(.a > .x, .b > .y)"),
            vec![
                SelectorKey::Class("x".into()),
                SelectorKey::Class("y".into()),
            ]
        );
    }

    #[test]
    fn selector_candidate_keys_cover_every_actual_match() {
        let tree = parse_html(
            r#"<section class="scope">
                <div class="alpha control" id="save" data-kind="x"></div>
                <button class="beta control"></button>
                <input class="control" id="cancel">
                <div class="a"><span class="x"></span></div>
                <div class="b"><span class="y"></span></div>
            </section>"#,
        );
        let selectors = [
            ":is(.alpha, .beta)",
            ":where(button, input)",
            ".control:is(#save, #cancel)",
            ".control:is(button, #save)",
            ":is(.alpha, [data-kind])",
            ":is(:root, .control)",
            ".scope :is(.a > .x, .b > .y)",
        ];

        for selector in selectors {
            let keys = candidate_keys(&tree, selector);
            let matches = tree.query_selector_all(selector).unwrap();
            assert!(!matches.is_empty(), "fixture must exercise {selector}");
            for matched in matches {
                assert!(
                    keys.iter()
                        .any(|key| element_has_selector_key(&tree, matched, key)),
                    "{selector} matched an element outside all candidate buckets: {keys:?}"
                );
            }
        }
    }

    #[test]
    fn matcher_candidate_collection_deduplicates_and_reuses_indices() {
        let tree = parse_html("<main></main>");
        let mut matcher = tree.matcher();

        matcher.begin_candidate_collection(4);
        assert!(matcher.mark_candidate(2));
        assert!(!matcher.mark_candidate(2));

        matcher.begin_candidate_collection(4);
        assert!(matcher.mark_candidate(2));
        assert!(!matcher.mark_candidate(2));

        matcher.begin_candidate_collection(9);
        assert!(matcher.mark_candidate(8));
        assert!(!matcher.mark_candidate(8));

        matcher.candidate_generation = u32::MAX;
        matcher.begin_candidate_collection(9);
        assert_eq!(matcher.candidate_generation, 1);
        assert!(matcher.mark_candidate(2));
        assert!(!matcher.mark_candidate(2));
    }

    #[test]
    fn id_scoped_complex_selectors_are_duplicate_mutation_and_quirks_safe() {
        // 1. Duplicate IDs: must return matches from BOTH subtrees in document order.
        let dup_tree = parse_html(
            "<!doctype html><html><body>\
             <section id='dup'><a class='hit' href='/1'>one</a></section>\
             <section id='dup'><a class='hit' href='/2'>two</a></section>\
             </body></html>",
        );
        let hits = dup_tree.query_selector_all("#dup a.hit[href]").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(dup_tree.text_content(hits[0]), "one");
        assert_eq!(dup_tree.text_content(hits[1]), "two");
        assert_eq!(dup_tree.query_selector_all("#dup").unwrap().len(), 2);

        // 2. Unique ID scoped walk + root-inside-id + unrelated-subtree-root.
        let tree = parse_html(
            "<!doctype html><html><body>\
             <form id='filter-form'><select name='tier'><option value='a'>A</option><option value='b'>B</option></select></form>\
             <section id='other'><option value='c'>C</option></section>\
             </body></html>",
        );
        let opts = tree
            .query_selector_all("form#filter-form select[name='tier'] option")
            .unwrap();
        assert_eq!(opts.len(), 2);
        let select = tree.query_selector("select").unwrap().unwrap();
        // Root is INSIDE `#filter-form`: `#filter-form` is an ancestor of `select`.
        assert_eq!(
            tree.query_selector_all_from(select, "form#filter-form option")
                .unwrap(),
            opts
        );
        // Root is `#other`: neither ancestor nor descendant of `#filter-form`.
        let other = tree.get_element_by_id("other").unwrap();
        assert!(tree
            .query_selector_all_from(other, "form#filter-form option")
            .unwrap()
            .is_empty());

        // 3. Mutating an element's `id` via `with_node_mut` invalidates unique-id scoping.
        tree.with_node_mut(other, |node| node.set_attribute("id", "filter-form".into()));
        let after_mut = tree.query_selector_all("#filter-form option").unwrap();
        assert_eq!(after_mut.len(), 3);

        // 4. Quirks mode matches `#id` ASCII-case-insensitively.
        let quirks_tree = parse_html(
            "<div id='Catalog'><span class='item'>Q</span></div>",
        );
        assert!(quirks_tree.is_quirks());
        let q = quirks_tree.query_selector_all("#catalog .item").unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(quirks_tree.text_content(q[0]), "Q");

        // 5. remove_child followed by re-append must still find `#id` matches.
        let reattach_tree = parse_html(
            "<!doctype html><html><body><div id='box'><em>hi</em></div></body></html>",
        );
        let body = reattach_tree.query_selector("body").unwrap().unwrap();
        let box_node = reattach_tree.get_element_by_id("box").unwrap();
        reattach_tree.remove_child(box_node);
        assert!(reattach_tree.query_selector_all("#box em").unwrap().is_empty());
        reattach_tree.append_child(body, box_node);
        assert_eq!(reattach_tree.query_selector_all("#box em").unwrap().len(), 1);
    }

    #[test]
    fn test_query_selector_tag() {
        let tree = parse_html("<html><body><h1>Title</h1><p>Text</p></body></html>");
        let result = tree.query_selector("h1").unwrap();
        assert!(result.is_some());
        let node = tree.get_node(result.unwrap()).unwrap();
        assert_eq!(node.as_element().unwrap().local.as_ref(), "h1");
    }

    #[test]
    fn test_query_selector_class() {
        let tree = parse_html(r#"<div class="foo bar">Content</div><div class="baz">Other</div>"#);
        let result = tree.query_selector(".foo").unwrap();
        assert!(result.is_some());
        let node = tree.get_node(result.unwrap()).unwrap();
        assert_eq!(node.get_attribute("class"), Some("foo bar"));
    }

    #[test]
    fn test_query_selector_id() {
        let tree = parse_html(r#"<div id="main">Content</div>"#);
        let result = tree.query_selector("#main").unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_query_selector_all() {
        let tree = parse_html("<ul><li>1</li><li>2</li><li>3</li></ul>");
        let results = tree.query_selector_all("li").unwrap();
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn test_has_parses() {
        // Isolate parse from match: :has must parse, not error.
        assert!(
            super::parse_selector("a:has(p.bt)").is_ok(),
            ":has failed to parse"
        );
    }

    #[test]
    fn test_query_selector_has() {
        let tree = parse_html(r#"<a><p class="bt">x</p></a>"#);
        let all = tree.query_selector_all("a:has(p.bt)").unwrap();
        assert_eq!(all.len(), 1, "a:has(p.bt) should match the <a>");
        let none = tree.query_selector_all("a:has(span.bt)").unwrap();
        assert_eq!(none.len(), 0, "a:has(span.bt) should match nothing");
    }

    #[test]
    fn test_enabled_matches_form_control_without_disabled_attr() {
        let tree = parse_html(r#"<button>Click</button><button disabled>Nope</button>"#);
        let enabled = tree.query_selector_all("button:enabled").unwrap();
        assert_eq!(
            enabled.len(),
            1,
            ":enabled should match only the non-disabled button"
        );
        let disabled = tree.query_selector_all("button:disabled").unwrap();
        assert_eq!(
            disabled.len(),
            1,
            ":disabled should match only the disabled button"
        );
    }

    #[test]
    fn test_enabled_does_not_match_non_form_elements() {
        // :enabled/:disabled only apply to form controls; a plain div should
        // never match either, disabled attribute or not.
        let tree = parse_html(r#"<div disabled>x</div>"#);
        assert_eq!(tree.query_selector_all("div:enabled").unwrap().len(), 0);
        assert_eq!(tree.query_selector_all("div:disabled").unwrap().len(), 0);
    }

    #[test]
    fn test_checked_matches_checked_attribute() {
        let tree = parse_html(r#"<input type="checkbox" checked><input type="checkbox">"#);
        assert_eq!(tree.query_selector_all("input:checked").unwrap().len(), 1);
    }

    #[test]
    fn unfocused_snapshot_matches_focus_negation_selectors() {
        let tree = parse_html(r#"<div class="visually-hidden-focusable">Skip</div>"#);
        let hidden = tree
            .query_selector_all(".visually-hidden-focusable:not(:focus):not(:focus-within)")
            .unwrap();
        assert_eq!(hidden.len(), 1);
        assert_eq!(tree.query_selector_all(":focus-visible").unwrap().len(), 0);
    }

    #[test]
    fn test_query_selector_descendant() {
        let tree = parse_html(r#"<div id="outer"><div id="inner"><span>Target</span></div></div>"#);
        let result = tree.query_selector("#outer span").unwrap();
        assert!(result.is_some());
        let node = tree.get_node(result.unwrap()).unwrap();
        assert_eq!(node.as_element().unwrap().local.as_ref(), "span");
    }

    #[test]
    fn compiled_nested_is_descendant_matches_with_ancestor_filter() {
        let tree = parse_html(
            r#"<div class="**:[.line]:block"><code><span id="target" class="line">x</span></code></div>"#,
        );
        let target = tree.get_element_by_id("target").unwrap();
        let compiled = tree
            .compile_rule_selector(r#":is(.\*\*\:\[\.line\]\:block *).line"#)
            .unwrap();
        let mut matcher = tree.matcher();
        for ancestor in tree.ancestors(target).into_iter().rev() {
            matcher.push_ancestor(&tree, ancestor);
        }
        assert!(matcher.matches(&tree, target, &compiled));
    }

    #[test]
    fn test_query_selector_attribute() {
        let tree =
            parse_html(r#"<input type="text" name="user"><input type="password" name="pass">"#);
        let result = tree.query_selector(r#"input[type="password"]"#).unwrap();
        assert!(result.is_some());
        let node = tree.get_node(result.unwrap()).unwrap();
        assert_eq!(node.get_attribute("name"), Some("pass"));
    }

    #[test]
    fn test_query_selector_no_match() {
        let tree = parse_html("<div>Hello</div>");
        let result = tree.query_selector("span").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn quirks_mode_matches_class_and_id_case_insensitively() {
        // No doctype => quirks mode; class/id match ASCII case-insensitively.
        let tree = parse_html(r#"<div class="Foo" id="Bar">x</div>"#);
        assert!(
            tree.query_selector(".foo").unwrap().is_some(),
            ".foo should match class=\"Foo\" in quirks mode"
        );
        assert!(
            tree.query_selector("#bar").unwrap().is_some(),
            "#bar should match id=\"Bar\" in quirks mode"
        );
    }

    #[test]
    fn standards_mode_matches_class_and_id_case_sensitively() {
        // With a doctype => no-quirks; class/id remain case-sensitive.
        let tree = parse_html(r#"<!DOCTYPE html><div class="Foo" id="Bar">x</div>"#);
        assert!(
            tree.query_selector(".foo").unwrap().is_none(),
            ".foo must NOT match class=\"Foo\" in standards mode"
        );
        assert!(
            tree.query_selector("#bar").unwrap().is_none(),
            "#bar must NOT match id=\"Bar\" in standards mode"
        );
    }

    #[test]
    fn test_query_selector_complex() {
        let tree = parse_html(
            r#"<div class="container">
                <ul class="list">
                    <li class="item active">First</li>
                    <li class="item">Second</li>
                    <li class="item active">Third</li>
                </ul>
            </div>"#,
        );
        let results = tree.query_selector_all(".list .item.active").unwrap();
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_query_selector_all_from_scopes_to_subtree() {
        let tree = parse_html(
            r#"<div id="a"><span class="x">in a</span></div><div id="b"><span class="x">in b</span></div>"#,
        );
        let a = tree.get_element_by_id("a").expect("div#a");
        let b = tree.get_element_by_id("b").expect("div#b");

        // Document-rooted: sees both spans.
        assert_eq!(tree.query_selector_all(".x").unwrap().len(), 2);
        // Scoped to #a: only its descendant span.
        let in_a = tree.query_selector_all_from(a, ".x").unwrap();
        assert_eq!(in_a.len(), 1);
        let in_b = tree.query_selector_all_from(b, ".x").unwrap();
        assert_eq!(in_b.len(), 1);
        assert_ne!(in_a[0], in_b[0]);
    }

    #[test]
    fn test_query_selector_from_returns_first_in_subtree_only() {
        let tree =
            parse_html(r#"<section id="s"><p>first</p><p>second</p></section><p>outside</p>"#);
        let s = tree.get_element_by_id("s").expect("section#s");

        // Scoped to #s: skip the outside paragraph; return the first inside.
        let first_in_s = tree
            .query_selector_from(s, "p")
            .unwrap()
            .expect("a p inside");
        assert_eq!(tree.text_content(first_in_s), "first");
    }

    #[test]
    fn test_query_selector_from_excludes_self() {
        // The root element itself must not match its own scoped query, per
        // the spec: querySelector matches descendants only.
        let tree = parse_html(r#"<div id="root" class="x"><span>child</span></div>"#);
        let root = tree.get_element_by_id("root").expect("div#root");

        // Only descendants are candidates: `.x` on root finds nothing.
        assert!(tree.query_selector_from(root, ".x").unwrap().is_none());
        // `span` finds the child.
        assert!(tree.query_selector_from(root, "span").unwrap().is_some());
    }

    #[test]
    fn scoped_queries_bind_scope_to_the_element_root() {
        let tree = parse_html(
            r#"<ul id="root" class="menu">
                <li id="direct" class="item">direct</li>
                <li><ul class="menu"><li id="nested" class="item">nested</li></ul></li>
            </ul>"#,
        );
        let root = tree.get_element_by_id("root").expect("ul#root");
        let direct = tree.get_element_by_id("direct").expect("li#direct");
        let nested = tree.get_element_by_id("nested").expect("li#nested");

        assert_eq!(
            tree.query_selector_all_from(root, ":scope > .item")
                .unwrap(),
            vec![direct]
        );
        assert_eq!(
            tree.query_selector_all_from(root, ":scope .menu .item")
                .unwrap(),
            vec![nested]
        );
        assert!(tree.matches_selector(root, ":scope").unwrap());
    }

    #[test]
    fn selectors_respect_native_shadow_tree_scopes_and_host_hooks() {
        let tree = parse_html(
            r#"<!doctype html><x-card id="host"><span id="light-only" class="target">light</span></x-card>"#,
        );
        let host = tree.get_element_by_id("host").unwrap();
        let light = tree.get_element_by_id("light-only").unwrap();
        let root = tree.attach_shadow_root(host, ShadowRootMode::Open).unwrap();
        let shadow = shadow_element(&tree, "span", &[("id", "shadow-only"), ("class", "target")]);
        tree.append_child(root, shadow);

        // Document- and host-rooted selectors walk only the light tree. The
        // id assertion exercises the O(1) id-index fast path as well as its
        // scoped fallback; neither path may expose a shadow descendant.
        assert_eq!(tree.query_selector_all(".target").unwrap(), vec![light]);
        assert_eq!(tree.query_selector("#shadow-only").unwrap(), None);
        assert_eq!(
            tree.query_selector_all_from(host, ".target").unwrap(),
            vec![light]
        );

        // A query rooted at the ShadowRoot remains useful to the shadow DOM
        // API and sees only that local tree scope.
        assert_eq!(
            tree.query_selector_all_from(root, ".target").unwrap(),
            vec![shadow]
        );
        assert_eq!(
            tree.query_selector_from(root, "#shadow-only").unwrap(),
            Some(shadow)
        );

        let matched_shadow = DomElement::new(&tree, shadow);
        assert!(matched_shadow.parent_node_is_shadow_root());
        assert_eq!(
            matched_shadow
                .containing_shadow_host()
                .map(|element| element.node_id),
            Some(host)
        );
        assert!(!matched_shadow.is_root());
        assert!(!tree.matches_selector(shadow, ":root").unwrap());

        // Each nested shadow scope reports its nearest host. Walking the same
        // hook again from that inner host reaches the outer host.
        let inner_host = shadow_element(&tree, "x-inner", &[]);
        tree.append_child(root, inner_host);
        let inner_root = tree
            .attach_shadow_root(inner_host, ShadowRootMode::Closed)
            .unwrap();
        let inner_child = shadow_element(&tree, "b", &[]);
        tree.append_child(inner_root, inner_child);
        assert_eq!(
            DomElement::new(&tree, inner_child)
                .containing_shadow_host()
                .map(|element| element.node_id),
            Some(inner_host)
        );
        assert_eq!(
            DomElement::new(&tree, inner_host)
                .containing_shadow_host()
                .map(|element| element.node_id),
            Some(host)
        );
    }

    #[test]
    fn host_selectors_require_and_respect_explicit_shadow_scope() {
        let tree = parse_html(
            r#"<!doctype html><x-card id="host" class="active"></x-card><x-card id="other"></x-card>"#,
        );
        let host = tree.get_element_by_id("host").unwrap();
        let other = tree.get_element_by_id("other").unwrap();
        tree.attach_shadow_root(host, ShadowRootMode::Open).unwrap();

        let plain = tree.compile_rule_selector(":host").unwrap();
        let qualified = tree.compile_rule_selector(":host(.active)").unwrap();
        let rejected = tree.compile_rule_selector(":host([hidden])").unwrap();
        assert!(plain.matches_featureless_host());
        assert!(qualified.matches_featureless_host());

        let mut matcher = tree.matcher();
        assert!(matcher.matches_shadow_host(&tree, host, &plain, host));
        assert!(matcher.matches_shadow_host(&tree, host, &qualified, host));
        assert!(!matcher.matches_shadow_host(&tree, host, &rejected, host));
        assert!(!matcher.matches_shadow_host(&tree, other, &plain, host));

        // Parsing support must not make `:host` observable in document scope.
        assert!(!tree.matches_selector(host, ":host").unwrap());
        assert!(tree.query_selector_all(":host").unwrap().is_empty());
    }

    #[test]
    fn slotted_selectors_match_only_assigned_elements_in_their_shadow_scope() {
        let tree = parse_html(
            r#"<!doctype html><x-card id="host"><span id="item" class="item" slot="title"></span><span id="unslotted" class="item" slot="missing"></span></x-card>"#,
        );
        let host = tree.get_element_by_id("host").unwrap();
        let item = tree.get_element_by_id("item").unwrap();
        let unslotted = tree.get_element_by_id("unslotted").unwrap();
        let root = tree.attach_shadow_root(host, ShadowRootMode::Open).unwrap();
        let slot = shadow_element(
            &tree,
            "slot",
            &[("name", "title"), ("class", "outlet")],
        );
        let wrapper = shadow_element(&tree, "div", &[("class", "wrapper")]);
        tree.append_child(root, wrapper);
        tree.append_child(wrapper, slot);

        let plain = tree.compile_rule_selector("::slotted(.item)").unwrap();
        let qualified = tree
            .compile_rule_selector("slot.outlet::slotted(.item)")
            .unwrap();
        let descendant = tree
            .compile_rule_selector(".wrapper slot.outlet::slotted(.item)")
            .unwrap();
        let rejected = tree.compile_rule_selector("::slotted(.other)").unwrap();
        assert!(plain.is_slotted());

        let mut matcher = tree.matcher();
        assert!(matcher.matches_in_shadow_scope(&tree, item, &plain, host));
        assert!(matcher.matches_in_shadow_scope(&tree, item, &qualified, host));
        assert!(matcher.matches_in_shadow_scope(&tree, item, &descendant, host));
        assert!(!matcher.matches_in_shadow_scope(&tree, item, &rejected, host));
        assert!(!matcher.matches_in_shadow_scope(&tree, unslotted, &plain, host));
        assert!(!matcher.matches_in_shadow_scope(&tree, item, &plain, item));

        // Document matching parses the selector but has no shadow scope.
        assert!(!tree.matches_selector(item, "::slotted(.item)").unwrap());
    }

    #[test]
    fn css_string_stores_precomputed_hash_and_fast_selectors_match_spec() {
        use precomputed_hash::PrecomputedHash;

        let a = super::CssString::from("badge");
        let b = super::CssString::from("badge");
        let c = super::CssString::from("card");
        assert_eq!(a, b);
        assert_eq!(a.precomputed_hash(), b.precomputed_hash());
        assert_ne!(a, c);
        assert_eq!(super::CssString::default().precomputed_hash(), 5381);

        let tree = parse_html(
            r#"<!doctype html><html><body>
                <header class="TopBar"><nav id="Nav1"></nav></header>
                <main>
                    <button class="btn primary" data-testid="book-1" aria-label="Book Service 1">Go</button>
                    <button class="btn" data-testid="other-2" aria-label="Other">No</button>
                </main>
                <footer></footer>
            </body></html>"#,
        );
        // FastSelector::TagList, TagAttr, Attr, TagClass, Class, Id
        assert_eq!(tree.query_selector_all("header, footer, nav").unwrap().len(), 3);
        assert_eq!(tree.query_selector_all(r#"button[data-testid^="book-"]"#).unwrap().len(), 1);
        assert_eq!(tree.query_selector_all(r#"[aria-label^="Book Service"]"#).unwrap().len(), 1);
        assert_eq!(tree.query_selector_all(r#"[data-testid$="-2"]"#).unwrap().len(), 1);
        assert_eq!(tree.query_selector_all(r#"[data-testid*="her-"]"#).unwrap().len(), 1);
        assert_eq!(tree.query_selector_all(r#"[data-testid^=""]"#).unwrap().len(), 0);
        assert_eq!(tree.query_selector_all(r#"[data-testid$=""]"#).unwrap().len(), 0);
        assert_eq!(tree.query_selector_all(r#"[data-testid*=""]"#).unwrap().len(), 0);
        assert_eq!(tree.query_selector_all("button.primary").unwrap().len(), 1);
        assert_eq!(tree.query_selector_all(".topbar").unwrap().len(), 0);
        assert_eq!(tree.query_selector_all("#nav1").unwrap().len(), 0);
    }

    #[test]
    fn ancestor_attr_filter_agrees_with_combinator_semantics() {
        let tree = parse_html(
            r#"<!doctype html><html><body>
                <section data-theme="dark">
                    <div class="sib" data-flag="prev"></div>
                    <div class="card" data-index="7">
                        <span class="title">match</span>
                    </div>
                    <div class="card" data-index="8">
                        <span class="title">other</span>
                    </div>
                </section>
            </body></html>"#,
        );
        let titles = tree.query_selector_all(".title").unwrap();
        assert_eq!(titles.len(), 2);

        let selectors = [
            r#".card[data-index="7"] .title"#,
            r#".card[data-index="8"] .title"#,
            r#".card[data-index="99"] .title"#,
            r#"[data-theme="dark"] > .card[data-index="7"] > .title"#,
            r#"[data-flag="prev"] + .card[data-index="7"] .title"#,
            r#"[data-theme="dark"] [data-flag="prev"] + .card[data-index="7"] .title"#,
            r#"[data-index="7" i] .title"#,
            r#":not([data-index="99"]) .title"#,
            r#".title"#,
        ];

        for sel_text in selectors {
            let compiled = tree.compile_rule_selector(sel_text).unwrap();
            let direct_matches = tree.query_selector_all(sel_text).unwrap();
            for &title in &titles {
                let mut matcher = tree.matcher();
                for anc in tree.ancestors(title).into_iter().rev() {
                    if tree.borrow_node(anc).is_some_and(|n| n.is_element()) {
                        matcher.push_ancestor(&tree, anc);
                    }
                }
                assert_eq!(
                    matcher.matches(&tree, title, &compiled),
                    direct_matches.contains(&title),
                    "ancestor attr filter mismatch for selector `{sel_text}`"
                );
            }
        }
    }
}
