// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The spiral profile's baked materialization: a flow's derived spiral layouts as a sidecar that small
//! targets consume as data.
//!
//! One profile, two materializations. A capable endpoint derives the layout from the signed policy
//! (`spiral::SpiralLayout`), and a small one receives this sidecar inside the pack it already verifies.
//! The two are bound by byte equality: [`verify_derived_equals_baked`] derives every baked node again and
//! names each difference. The twin of `prismpath/telemetry/spiral_pack.py`, held to it by the
//! `spiral_pack` part of `telemetry_tools.json`, which freezes the sidecar bytes of every baked flow.
//!
//! The builder refuses what Python refuses: a flow that does not declare `packing: spiral`, a flow whose
//! lint fails, a flow with nothing to pack and a field that is not numeric or boolean. This crate has no
//! static analyzer, so the lint gate takes the findings of the caller's analysis and refuses when there
//! are any (see DIVERGENCES.md). Sidecar version 1 bakes numeric and boolean fields only, because a
//! categorical field needs the intern table, and it refuses them rather than approximate.

use prismpath_rs::{Graph, V};

use crate::quantizer::FieldKind;
use crate::spiral::SpiralLayout;

pub const MAGIC: u32 = 0x4C53_5050; // "PPSL"
pub const VERSION: u16 = 1;
const KIND_NUMERIC: u8 = 0;
const KIND_BOOLEAN: u8 = 1;
const FLAG_LOW_OPEN: u8 = 1;
const FLAG_HIGH_OPEN: u8 = 2;

/// How a sidecar failed to read. Each is a refusal, never a guess: a reader that cannot place every
/// byte has no sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarError {
    BadMagic,
    BadVersion(u16),
    /// The data ends before a field the layout says is there (`struct.error` in Python).
    Truncated,
    /// A name or route that is not UTF-8 (`UnicodeDecodeError` in Python).
    BadText,
    /// A node the sidecar names that the flow cannot lay out, so the referee has nothing to compare.
    NoLayout(String),
}

impl std::fmt::Display for SidecarError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SidecarError::BadMagic => write!(formatter, "sidecar: bad magic"),
            SidecarError::BadVersion(version) => write!(formatter, "sidecar: unsupported version {version}"),
            SidecarError::Truncated => write!(formatter, "sidecar: the data ends inside a record"),
            SidecarError::BadText => write!(formatter, "sidecar: a name is not UTF-8"),
            SidecarError::NoLayout(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for SidecarError {}

/// A baked cell of a numeric field: the open ends are `None`, as they are in the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarCell {
    pub lo: Option<i32>,
    pub hi: Option<i32>,
    pub rep: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidecarKind {
    Numeric,
    Boolean,
}

impl SidecarKind {
    pub fn name(self) -> &'static str {
        match self {
            SidecarKind::Numeric => "numeric",
            SidecarKind::Boolean => "boolean",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarField {
    pub field: String,
    pub kind: SidecarKind,
    pub n: u16,
    pub cells: Vec<SidecarCell>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarBand {
    pub base: u32,
    pub width: u32,
    pub route: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarNode {
    pub fields: Vec<SidecarField>,
    pub bands: Vec<SidecarBand>,
    pub size: u32,
    pub cell_n: Vec<u32>,
}

/// A read sidecar. The nodes keep the order the bytes hold them in, which is the order the referee
/// reports its findings in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sidecar {
    pub version: u16,
    pub nodes: Vec<(String, SidecarNode)>,
}

/// Where a sidecar was written and what to record about it in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenSidecar {
    pub path: String,
    pub sha256: String,
    pub nodes: Vec<String>,
}

fn refusal(reason: &str) -> String {
    format!("refusing to bake: {reason}")
}

/// The gate before any byte is derived: the flow must declare the profile and the caller's analysis of it
/// must have found no error. A flow that breaks the profile's authoring rules cannot become a baked pack.
fn lint_gate(graph: &Graph, lint_errors: &[String]) -> Result<(), String> {
    let declared = graph.meta.get("packing").map(|value| value.trim().to_lowercase()).unwrap_or_default();
    if declared != "spiral" {
        return Err(refusal("flow does not declare `packing: spiral`"));
    }
    if !lint_errors.is_empty() {
        return Err(refusal(&format!("lint errors: {}", lint_errors.join("; "))));
    }
    Ok(())
}

/// Document order, every node whose layout is derivable (it routes on at least one decision relevant
/// field).
fn packable_nodes(graph: &Graph) -> Vec<String> {
    graph.order.iter().filter(|name| SpiralLayout::new(graph, name).is_ok()).cloned().collect()
}

/// A count or a value that must fit the width the sidecar gives it.
fn fits<T: TryFrom<usize>>(value: usize, what: &str) -> Result<T, String> {
    T::try_from(value).map_err(|_| refusal(&format!("{what} {value} does not fit the sidecar")))
}

fn fits_i32(value: i64, what: &str) -> Result<i32, String> {
    i32::try_from(value).map_err(|_| refusal(&format!("{what} {value} does not fit the sidecar")))
}

fn push_name(out: &mut Vec<u8>, name: &str, what: &str) -> Result<(), String> {
    out.push(fits::<u8>(name.len(), &format!("the {what} name length"))?);
    out.extend_from_slice(name.as_bytes());
    Ok(())
}

fn push_numeric_cells(out: &mut Vec<u8>, field: &str, layout: &SpiralLayout) -> Result<(), String> {
    for cell in &layout.parts[field].cells {
        let low_flag = if cell.lo.is_none() { FLAG_LOW_OPEN } else { 0 };
        let high_flag = if cell.hi.is_none() { FLAG_HIGH_OPEN } else { 0 };
        let flags = low_flag | high_flag;
        let rep = match cell.rep {
            V::Num(number) if number.fract() == 0.0 => number as i64,
            // The absent cell of a field that allows absence has no number, and sidecar v1 has no cell for it.
            _ => return Err(refusal(&format!("field {} has a cell with no whole number representative", prismpath_rs::contract::py_str_repr(field)))),
        };
        out.push(flags);
        out.extend_from_slice(&fits_i32(cell.lo.unwrap_or(0), "a cell bound")?.to_le_bytes());
        out.extend_from_slice(&fits_i32(cell.hi.unwrap_or(0), "a cell bound")?.to_le_bytes());
        out.extend_from_slice(&fits_i32(rep, "a cell representative")?.to_le_bytes());
    }
    Ok(())
}

fn push_node(out: &mut Vec<u8>, graph: &Graph, name: &str) -> Result<(), String> {
    let layout = SpiralLayout::new(graph, name)?;
    push_name(out, name, "node")?;
    out.push(fits::<u8>(layout.fields.len(), "the field count")?);
    out.push(0);
    for field in &layout.fields {
        let part = &layout.parts[field];
        let kind = match part.kind {
            FieldKind::Numeric => KIND_NUMERIC,
            FieldKind::Boolean => KIND_BOOLEAN,
            FieldKind::Categorical => {
                return Err(refusal(&format!(
                    "field {} is categorical  -  sidecar v1 bakes numeric/boolean fields only",
                    prismpath_rs::contract::py_str_repr(field)
                )))
            }
        };
        push_name(out, field, "field")?;
        out.push(kind);
        out.extend_from_slice(&fits::<u16>(part.n, "the cell count")?.to_le_bytes());
        if kind == KIND_NUMERIC {
            push_numeric_cells(out, field, &layout)?;
        }
    }
    out.extend_from_slice(&fits::<u16>(layout.routes.len(), "the band count")?.to_le_bytes());
    for (band, route) in layout.routes.iter().enumerate() {
        let route = route.as_deref().unwrap_or("");
        out.extend_from_slice(&fits::<u32>(layout.band_base[band], "a band base")?.to_le_bytes());
        out.extend_from_slice(&fits::<u32>(layout.band_width[band], "a band width")?.to_le_bytes());
        push_name(out, route, "route")?;
    }
    // The cell to index map in plain counting (row major) order over the radices: the device computes a
    // linear cell index from its symbols and looks the spiral index up in constant time.
    out.extend_from_slice(&fits::<u32>(layout.size, "the layout size")?.to_le_bytes());
    let mut by_linear_index = vec![0u32; layout.size];
    for (cell, spiral_index) in &layout.n_of {
        by_linear_index[linear_index(cell, &layout.radices)] = fits::<u32>(*spiral_index, "a spiral index")?;
    }
    for spiral_index in by_linear_index {
        out.extend_from_slice(&spiral_index.to_le_bytes());
    }
    Ok(())
}

fn linear_index(cell: &[usize], radices: &[usize]) -> usize {
    cell.iter().zip(radices).fold(0, |linear, (symbol, radix)| linear * radix + symbol)
}

/// Derives every packed node's layout and emits the deterministic version 1 sidecar bytes. `lint_errors`
/// are the findings the caller's static analysis of the flow reported as errors, each as `code@node`.
pub fn serialize_layouts(graph: &Graph, nodes: Option<&[String]>, lint_errors: &[String]) -> Result<Vec<u8>, String> {
    lint_gate(graph, lint_errors)?;
    let names: Vec<String> = nodes.map(<[String]>::to_vec).unwrap_or_else(|| packable_nodes(graph));
    if names.is_empty() {
        return Err(refusal("no packable nodes (no decision-relevant fields)"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&fits::<u16>(names.len(), "the node count")?.to_le_bytes());
    for name in &names {
        push_node(&mut out, graph, name)?;
    }
    Ok(out)
}

/// A cursor over the bytes that fails with `Truncated` where Python's `struct.unpack_from` raises.
struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], SidecarError> {
        let end = self.offset.checked_add(count).filter(|end| *end <= self.data.len()).ok_or(SidecarError::Truncated)?;
        let bytes = &self.data[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, SidecarError> {
        Ok(self.take(1)?[0])
    }

    fn short(&mut self) -> Result<u16, SidecarError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| SidecarError::Truncated)?))
    }

    fn word(&mut self) -> Result<u32, SidecarError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| SidecarError::Truncated)?))
    }

    fn signed(&mut self) -> Result<i32, SidecarError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(|_| SidecarError::Truncated)?))
    }

    /// Text of a stated length. Python slices what is there, so a name cut short by the end of the data
    /// reads as the shorter name and the next field is what fails.
    fn text(&mut self, length: usize) -> Result<String, SidecarError> {
        let end = self.offset.saturating_add(length).min(self.data.len());
        let start = self.offset.min(end);
        let text = std::str::from_utf8(&self.data[start..end]).map_err(|_| SidecarError::BadText)?.to_string();
        self.offset = self.offset.saturating_add(length);
        Ok(text)
    }
}

fn read_field(cursor: &mut Cursor) -> Result<SidecarField, SidecarError> {
    let name_length = usize::from(cursor.byte()?);
    let field = cursor.text(name_length)?;
    let kind = cursor.byte()?;
    let n = cursor.short()?;
    let mut cells = Vec::new();
    if kind == KIND_NUMERIC {
        for _ in 0..n {
            let flags = cursor.byte()?;
            let (lo, hi, rep) = (cursor.signed()?, cursor.signed()?, cursor.signed()?);
            cells.push(SidecarCell {
                lo: (flags & FLAG_LOW_OPEN == 0).then_some(lo),
                hi: (flags & FLAG_HIGH_OPEN == 0).then_some(hi),
                rep,
            });
        }
    }
    let kind = if kind == KIND_NUMERIC { SidecarKind::Numeric } else { SidecarKind::Boolean };
    Ok(SidecarField { field, kind, n, cells })
}

fn read_node(cursor: &mut Cursor) -> Result<(String, SidecarNode), SidecarError> {
    let name_length = usize::from(cursor.byte()?);
    let name = cursor.text(name_length)?;
    let field_count = cursor.byte()?;
    cursor.byte()?; // the padding byte
    let fields = (0..field_count).map(|_| read_field(cursor)).collect::<Result<Vec<_>, _>>()?;
    let band_count = cursor.short()?;
    let mut bands = Vec::new();
    for _ in 0..band_count {
        let (base, width, route_length) = (cursor.word()?, cursor.word()?, usize::from(cursor.byte()?));
        let route = cursor.text(route_length)?;
        bands.push(SidecarBand { base, width, route: (!route.is_empty()).then_some(route) });
    }
    let size = cursor.word()?;
    let cell_bytes = (u64::from(size) * 4) as usize;
    let mut table = Cursor { data: cursor.take(cell_bytes)?, offset: 0 };
    let cell_n = (0..size).map(|_| table.word()).collect::<Result<Vec<_>, _>>()?;
    Ok((name, SidecarNode { fields, bands, size, cell_n }))
}

/// Decodes version 1 sidecar bytes into plain structures, the referee's and the tests' view. Bytes after
/// the last node are not read, as Python does not read them.
pub fn parse_sidecar(data: &[u8]) -> Result<Sidecar, SidecarError> {
    let mut cursor = Cursor { data, offset: 0 };
    let magic = cursor.word()?;
    let version = cursor.short()?;
    let node_count = cursor.short()?;
    if magic != MAGIC {
        return Err(SidecarError::BadMagic);
    }
    if version != VERSION {
        return Err(SidecarError::BadVersion(version));
    }
    let mut nodes: Vec<(String, SidecarNode)> = Vec::new();
    for _ in 0..node_count {
        let (name, node) = read_node(&mut cursor)?;
        // A name the data repeats replaces the first node in place, as a dictionary does.
        match nodes.iter_mut().find(|(existing, _)| *existing == name) {
            Some(slot) => slot.1 = node,
            None => nodes.push((name, node)),
        }
    }
    Ok(Sidecar { version, nodes })
}

/// Bakes `<ppt_path>.spiral` beside the pack and returns what the manifest records.
pub fn write_sidecar(graph: &Graph, ppt_path: &str, nodes: Option<&[String]>, lint_errors: &[String]) -> Result<WrittenSidecar, String> {
    use sha2::{Digest, Sha256};
    let blob = serialize_layouts(graph, nodes, lint_errors)?;
    let path = format!("{ppt_path}.spiral");
    std::fs::write(&path, &blob).map_err(|error| format!("cannot write {path:?}: {error}"))?;
    let mut names: Vec<String> = parse_sidecar(&blob).map_err(|error| error.to_string())?.nodes.into_iter().map(|(name, _)| name).collect();
    names.sort();
    Ok(WrittenSidecar { path, sha256: hex::encode(Sha256::digest(&blob)), nodes: names })
}

/// A cell as Python prints a tuple of integers: `(1, 1)`, and `(1,)` for one.
fn tuple_text(cell: &[usize]) -> String {
    match cell {
        [only] => format!("({only},)"),
        many => format!("({})", many.iter().map(usize::to_string).collect::<Vec<_>>().join(", ")),
    }
}

fn partition_differs(baked: &SidecarField, layout: &SpiralLayout, field: &str) -> bool {
    let part = &layout.parts[field];
    let kind = match part.kind {
        FieldKind::Numeric => "numeric",
        FieldKind::Boolean => "boolean",
        FieldKind::Categorical => "categorical",
    };
    let wanted: Vec<(Option<i64>, Option<i64>, V)> = if part.kind == FieldKind::Numeric {
        part.cells.iter().map(|cell| (cell.lo, cell.hi, cell.rep.clone())).collect()
    } else {
        Vec::new()
    };
    let baked_cells: Vec<(Option<i64>, Option<i64>, V)> =
        baked.cells.iter().map(|cell| (cell.lo.map(i64::from), cell.hi.map(i64::from), V::Num(f64::from(cell.rep)))).collect();
    baked.kind.name() != kind || usize::from(baked.n) != part.n || baked_cells != wanted
}

fn bands_differ(baked: &SidecarNode, layout: &SpiralLayout) -> bool {
    let wanted: Vec<(usize, usize, Option<&String>)> =
        layout.routes.iter().enumerate().map(|(band, route)| (layout.band_base[band], layout.band_width[band], route.as_ref())).collect();
    let got: Vec<(usize, usize, Option<&String>)> =
        baked.bands.iter().map(|band| (band.base as usize, band.width as usize, band.route.as_ref())).collect();
    wanted != got
}

/// The semantic referee: derives every baked node's layout from the graph again and compares it with the
/// sidecar, field by field. An empty list means the two layouts are equal. A node the flow cannot lay out
/// is an error, not a finding, because there is nothing to compare it with.
pub fn verify_derived_equals_baked(graph: &Graph, data: &[u8]) -> Result<Vec<String>, SidecarError> {
    let baked = parse_sidecar(data)?;
    let mut findings = Vec::new();
    for (name, record) in &baked.nodes {
        let layout = SpiralLayout::new(graph, name).map_err(SidecarError::NoLayout)?;
        let baked_names: Vec<&String> = record.fields.iter().map(|field| &field.field).collect();
        if baked_names != layout.fields.iter().collect::<Vec<_>>() {
            findings.push(format!("{name}: field set/order differs"));
            continue;
        }
        for (field, baked_field) in layout.fields.iter().zip(&record.fields) {
            if partition_differs(baked_field, &layout, field) {
                findings.push(format!("{name}/{}: partition differs", baked_field.field));
            }
        }
        if bands_differ(record, &layout) {
            findings.push(format!("{name}: bands differ"));
        }
        if record.size as usize != layout.size {
            findings.push(format!("{name}: size differs"));
            continue;
        }
        for (spiral_index, cell) in layout.cell_of.iter().enumerate() {
            if record.cell_n[linear_index(cell, &layout.radices)] as usize != spiral_index {
                findings.push(format!("{name}: cell map differs at {}", tuple_text(cell)));
                break;
            }
        }
    }
    Ok(findings)
}
