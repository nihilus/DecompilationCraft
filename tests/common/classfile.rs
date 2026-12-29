//! Shared hand-built `.class` fixture helpers.
//!
//! Inclusion: `mod common;` in the test file, then e.g.
//! `use common::classfile::{ClassBuilder, push_u2};`.

#![allow(dead_code)]

use std::collections::HashMap;

pub fn push_u2(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn push_u4(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
}

pub fn push_attr(out: &mut Vec<u8>, name_idx: u16, body: &[u8]) {
    push_u2(out, name_idx);
    push_u4(out, body.len() as u32);
    push_bytes(out, body);
}

/// Constant-pool builder with deduplicated entries; indices are
/// assigned in registration order starting at 1.
#[derive(Default)]
pub struct ClassBuilder {
    pub bytes: Vec<u8>,
    next: u16,
    utf8s: HashMap<String, u16>,
    classes: HashMap<String, u16>,
    strings: HashMap<u16, u16>,
    nts: HashMap<(u16, u16), u16>,
    frefs: HashMap<(u16, u16), u16>,
    mrefs: HashMap<(u16, u16), u16>,
}

/// Name used by the pattern-matching fixture this builder was ported from.
pub type Cp = ClassBuilder;

impl ClassBuilder {
    pub fn new() -> Self {
        Self {
            next: 1,
            ..Default::default()
        }
    }

    fn add_entry(&mut self, tag: u8, payload: &[u8]) -> u16 {
        let idx = self.next;
        self.next += 1;
        self.bytes.push(tag);
        self.bytes.extend_from_slice(payload);
        idx
    }

    pub fn utf8(&mut self, s: &str) -> u16 {
        if let Some(&idx) = self.utf8s.get(s) {
            return idx;
        }
        let mut payload = Vec::new();
        push_u2(&mut payload, s.len() as u16);
        payload.extend_from_slice(s.as_bytes());
        let idx = self.add_entry(1, &payload);
        self.utf8s.insert(s.to_string(), idx);
        idx
    }

    pub fn class(&mut self, internal_name: &str) -> u16 {
        if let Some(&idx) = self.classes.get(internal_name) {
            return idx;
        }
        let name_idx = self.utf8(internal_name);
        let mut payload = Vec::new();
        push_u2(&mut payload, name_idx);
        let idx = self.add_entry(7, &payload);
        self.classes.insert(internal_name.to_string(), idx);
        idx
    }

    pub fn class_(&mut self, internal_name: &str) -> u16 {
        self.class(internal_name)
    }

    pub fn string(&mut self, s: &str) -> u16 {
        let name_idx = self.utf8(s);
        if let Some(&idx) = self.strings.get(&name_idx) {
            return idx;
        }
        let mut payload = Vec::new();
        push_u2(&mut payload, name_idx);
        let idx = self.add_entry(8, &payload);
        self.strings.insert(name_idx, idx);
        idx
    }

    pub fn name_and_type(&mut self, name: &str, desc: &str) -> u16 {
        let (n, d) = (self.utf8(name), self.utf8(desc));
        if let Some(&idx) = self.nts.get(&(n, d)) {
            return idx;
        }
        let mut payload = Vec::new();
        push_u2(&mut payload, n);
        push_u2(&mut payload, d);
        let idx = self.add_entry(12, &payload);
        self.nts.insert((n, d), idx);
        idx
    }

    pub fn field_ref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
        let cls = self.class(class);
        let nt = self.name_and_type(name, desc);
        if let Some(&idx) = self.frefs.get(&(cls, nt)) {
            return idx;
        }
        let mut payload = Vec::new();
        push_u2(&mut payload, cls);
        push_u2(&mut payload, nt);
        let idx = self.add_entry(9, &payload);
        self.frefs.insert((cls, nt), idx);
        idx
    }

    pub fn fieldref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
        self.field_ref(class, name, desc)
    }

    pub fn method_ref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
        let cls = self.class(class);
        let nt = self.name_and_type(name, desc);
        if let Some(&idx) = self.mrefs.get(&(cls, nt)) {
            return idx;
        }
        let mut payload = Vec::new();
        push_u2(&mut payload, cls);
        push_u2(&mut payload, nt);
        let idx = self.add_entry(10, &payload);
        self.mrefs.insert((cls, nt), idx);
        idx
    }

    pub fn methodref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
        self.method_ref(class, name, desc)
    }

    pub fn count(&self) -> u16 {
        self.next
    }
}
