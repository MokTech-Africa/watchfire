//! The uncompressed international text chunks (iTXt) of a PNG, which is how
//! an Open Badge is baked into its image: one iTXt chunk with the keyword
//! `openbadgecredential` whose text is the credential. Every other chunk is
//! kept exactly as it was.

const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not a PNG image")]
    NotPng,
    #[error("not a PNG text keyword")]
    InvalidKeyword,
}

struct Chunk<'a> {
    kind: &'a [u8],
    data: &'a [u8],
}

/// The PNG with `text` under `keyword`, in a single iTXt chunk right after
/// the header. An earlier chunk with the same keyword is dropped, so there
/// is never more than one.
pub fn with_text(png: &[u8], keyword: &str, text: &str) -> Result<Vec<u8>, Error> {
    if !valid_keyword(keyword) {
        return Err(Error::InvalidKeyword);
    }
    let chunks = chunks(png).ok_or(Error::NotPng)?;
    if chunks.first().is_none_or(|chunk| chunk.kind != b"IHDR") {
        return Err(Error::NotPng);
    }

    // keyword, null, compression flag and method (none), empty language tag
    // and translated keyword, each null-terminated, then the UTF-8 text.
    let data = [keyword.as_bytes(), b"\0\0\0\0\0", text.as_bytes()].concat();
    let mut out = SIGNATURE.to_vec();
    for (index, existing) in chunks.iter().enumerate() {
        if existing.kind == b"iTXt" && keyword_of(existing.data) == keyword.as_bytes() {
            continue;
        }
        write_chunk(&mut out, existing.kind, existing.data);
        if index == 0 {
            write_chunk(&mut out, b"iTXt", &data);
        }
    }
    Ok(out)
}

/// The text under `keyword` in an uncompressed iTXt chunk, or `None`.
#[must_use]
pub fn text(png: &[u8], keyword: &str) -> Option<String> {
    let chunk = chunks(png)?
        .into_iter()
        .find(|chunk| chunk.kind == b"iTXt" && keyword_of(chunk.data) == keyword.as_bytes())?;
    // keyword \0 flag method language \0 translated \0 text
    let rest = &chunk.data[keyword.len() + 1..];
    if rest.len() < 2 || rest[0] != 0 {
        return None;
    }
    let mut parts = rest[2..].splitn(3, |byte| *byte == 0);
    let (_language, _translated, text) = (parts.next()?, parts.next()?, parts.next()?);
    String::from_utf8(text.to_vec()).ok()
}

/// The chunks in order, each with a valid CRC, up to and including IEND,
/// or `None` when it isn't a PNG.
fn chunks(png: &[u8]) -> Option<Vec<Chunk<'_>>> {
    let mut rest = png.strip_prefix(SIGNATURE)?;
    let mut chunks = Vec::new();
    while rest.len() >= 12 {
        let size = usize::try_from(u32::from_be_bytes(rest[..4].try_into().ok()?)).ok()?;
        if rest.len() < 12 + size {
            return None;
        }
        let (kind, data) = (&rest[4..8], &rest[8..8 + size]);
        let crc = u32::from_be_bytes(rest[8 + size..12 + size].try_into().ok()?);
        if crc != crc_of(kind, data) {
            return None;
        }
        chunks.push(Chunk { kind, data });
        rest = &rest[12 + size..];
        if kind == b"IEND" {
            return Some(chunks);
        }
    }
    None
}

fn write_chunk(out: &mut Vec<u8>, kind: &[u8], data: &[u8]) {
    let length = u32::try_from(data.len()).expect("a PNG chunk is under 4 GiB");
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc_of(kind, data).to_be_bytes());
}

fn crc_of(kind: &[u8], data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(kind);
    hasher.update(data);
    hasher.finalize()
}

fn keyword_of(data: &[u8]) -> &[u8] {
    data.iter()
        .position(|byte| *byte == 0)
        .map_or(&[][..], |end| &data[..end])
}

/// 1 to 79 printable Latin characters, no leading, trailing or double spaces.
fn valid_keyword(keyword: &str) -> bool {
    let bytes = keyword.as_bytes();
    (1..=79).contains(&bytes.len())
        && bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
        && bytes[0] != b' '
        && bytes[bytes.len() - 1] != b' '
        && !keyword.contains("  ")
}
