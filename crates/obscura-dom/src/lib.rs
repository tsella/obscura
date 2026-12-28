#[macro_use]
extern crate html5ever;

pub mod extract;
pub mod tree;
pub mod tree_sink;
pub mod selector;
pub mod serialize;

pub use extract::{extract, extract_document, ExtractionPolicy, OutputFormat};

pub use tree::{
    AttachShadowError, Attribute, DoctypeData, DomTree, Node, NodeData, NodeId, ShadowRoot,
    ShadowRootMode, SlotAssignmentMode,
};
pub use tree_sink::{parse_fragment, parse_fragment_with_context, parse_html, parse_srcdoc};
