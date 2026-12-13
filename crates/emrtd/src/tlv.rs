//! The small subset of BER-TLV the chip protocols use: single-byte tags, definite lengths.

use crate::error::EmrtdError;

/// DER definite-length encoding.
pub fn encode_len(len: usize) -> Vec<u8> {
    match len {
        0..=0x7F => vec![len as u8],
        0x80..=0xFF => vec![0x81, len as u8],
        0x100..=0xFFFF => vec![0x82, (len >> 8) as u8, len as u8],
        _ => vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8],
    }
}

pub fn encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(encode_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// [`encode`] for the tags that span several bytes (`7F21`, `5F37`).
pub fn encode_object(tag: u32, value: &[u8]) -> Vec<u8> {
    let tag = tag.to_be_bytes();
    let skip = tag.iter().take_while(|byte| **byte == 0).count().min(3);
    let mut out = tag[skip..].to_vec();
    out.extend(encode_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// Reads a length at `data[0..]`, returning `(length, bytes consumed)`.
pub fn decode_len(data: &[u8]) -> Result<(usize, usize), EmrtdError> {
    let first = *data
        .first()
        .ok_or(EmrtdError::Malformed("missing TLV length"))?;
    match first {
        0..=0x7F => Ok((first as usize, 1)),
        0x81 => data
            .get(1)
            .map(|b| (*b as usize, 2))
            .ok_or(EmrtdError::Malformed("truncated TLV length")),
        0x82 => match data.get(1..3) {
            Some(b) => Ok((((b[0] as usize) << 8) | b[1] as usize, 3)),
            None => Err(EmrtdError::Malformed("truncated TLV length")),
        },
        0x83 => match data.get(1..4) {
            Some(b) => Ok((
                ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize,
                4,
            )),
            None => Err(EmrtdError::Malformed("truncated TLV length")),
        },
        _ => Err(EmrtdError::Malformed("unsupported TLV length form")),
    }
}

/// Splits a run of single-byte-tag TLVs into `(tag, value)` pairs.
pub fn parse(mut data: &[u8]) -> Result<Vec<(u8, &[u8])>, EmrtdError> {
    let mut out = Vec::new();
    while let Some((&tag, rest)) = data.split_first() {
        let (len, used) = decode_len(rest)?;
        let value = rest
            .get(used..used + len)
            .ok_or(EmrtdError::Malformed("TLV value overruns buffer"))?;
        out.push((tag, value));
        data = &rest[used + len..];
    }
    Ok(out)
}

pub fn find<'a>(items: &[(u8, &'a [u8])], tag: u8) -> Option<&'a [u8]> {
    items.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
}

/// One BER data object whose tag may span several bytes, as the LDS uses (`5F1F`, `7F61`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object<'a> {
    pub tag: u32,
    pub value: &'a [u8],
    /// Tag, length and value as encoded — what a signature over the object covers.
    pub raw: &'a [u8],
}

impl<'a> Object<'a> {
    /// The data objects nested in a constructed value.
    pub fn children(&self) -> Result<Vec<Object<'a>>, EmrtdError> {
        parse_objects(self.value)
    }

    /// The first child carrying `tag`.
    pub fn child(&self, tag: u32) -> Result<Object<'a>, EmrtdError> {
        self.children()?
            .into_iter()
            .find(|object| object.tag == tag)
            .ok_or(EmrtdError::Malformed("expected data object is missing"))
    }
}

/// Splits a run of BER data objects, accepting multi-byte tags.
pub fn parse_objects(mut data: &[u8]) -> Result<Vec<Object<'_>>, EmrtdError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (object, rest) = first_object(data)?;
        out.push(object);
        data = rest;
    }
    Ok(out)
}

/// The data object at the start of `data`, and what follows it: for files that carry filler
/// after their content.
pub fn first_object(data: &[u8]) -> Result<(Object<'_>, &[u8]), EmrtdError> {
    let (&first, mut rest) = data
        .split_first()
        .ok_or(EmrtdError::Malformed("missing TLV tag"))?;
    let mut tag = first as u32;
    if first & 0x1F == 0x1F {
        loop {
            let (&next, tail) = rest
                .split_first()
                .ok_or(EmrtdError::Malformed("truncated TLV tag"))?;
            if tag > 0xFF_FFFF {
                return Err(EmrtdError::Malformed("TLV tag longer than four bytes"));
            }
            tag = (tag << 8) | next as u32;
            rest = tail;
            if next & 0x80 == 0 {
                break;
            }
        }
    }
    let (len, used) = decode_len(rest)?;
    let end = used
        .checked_add(len)
        .ok_or(EmrtdError::Malformed("TLV length overflows"))?;
    let value = rest
        .get(used..end)
        .ok_or(EmrtdError::Malformed("TLV value overruns buffer"))?;
    let raw = &data[..data.len() - (rest.len() - end)];
    Ok((Object { tag, value, raw }, &rest[end..]))
}

/// The encoded length of the data object `data` starts with, as soon as its tag and length field
/// are there: for reading a file up to the end of its object and no further.
pub fn object_len(data: &[u8]) -> Option<usize> {
    let (&first, mut rest) = data.split_first()?;
    let mut header = 1usize;
    if first & 0x1F == 0x1F {
        loop {
            let (&next, tail) = rest.split_first()?;
            rest = tail;
            header += 1;
            if next & 0x80 == 0 {
                break;
            }
            if header > 4 {
                return None;
            }
        }
    }
    let (len, used) = decode_len(rest).ok()?;
    header.checked_add(used)?.checked_add(len)
}

/// Parses `data` as exactly one data object with the given tag.
pub fn expect_object(data: &[u8], tag: u32) -> Result<Object<'_>, EmrtdError> {
    match parse_objects(data)?.as_slice() {
        [object] if object.tag == tag => Ok(*object),
        _ => Err(EmrtdError::Malformed("unexpected outer data object")),
    }
}
