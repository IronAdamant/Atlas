//! Pure-`std`, line-preserving Rust lexical masker.
//!
//! Blanks out `//` line comments, doc comments, arbitrarily nested `/* ... /* ... */ ... */`
//! block comments, regular/byte/C strings (`"..."`, `b"..."`, `c"..."`), raw strings
//! (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), and ASCII or multi-byte UTF-8
//! character/byte literals (`'a'`, `'\''`, `'🦀'`, `b'x'`) without confusing Rust
//! lifetimes (`'a`, `'static`, `'label`).

/// Line-preserving Rust lexical masker that replaces comment and literal interiors
/// with ASCII spaces while keeping line numbers, outer quotes, and lifetimes intact.
pub fn mask_rust_source(content: &str) -> Vec<String> {
    mask_rust_impl(content, true)
}

/// Line-preserving Rust comment masker that replaces `//` line comments and arbitrarily
/// nested `/* ... */` block comments with ASCII spaces while preserving string, raw-string,
/// and char literal interiors verbatim (used for attribute parsing so trailing comments
/// like `#[allow(dead_code)] // #[cfg(test)]` cannot poison `cfg_test`/`cfg_gates`).
pub fn mask_rust_comments(content: &str) -> Vec<String> {
    mask_rust_impl(content, false)
}

fn mask_rust_impl(content: &str, mask_literals: bool) -> Vec<String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth: usize = 0;
    let mut in_double_quote = false;
    let mut raw_hashes: Option<usize> = None;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push(b'\n');
            i += 1;
            continue;
        }

        if block_depth > 0 {
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                out.extend_from_slice(b"  ");
                block_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                out.extend_from_slice(b"  ");
                block_depth -= 1;
                i += 2;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        if let Some(hashes) = raw_hashes {
            if b == b'"' && i + hashes < len && bytes[i + 1..=i + hashes].iter().all(|&c| c == b'#')
            {
                if mask_literals {
                    out.push(b'"');
                    out.resize(out.len() + hashes, b' ');
                } else {
                    out.extend_from_slice(&bytes[i..=i + hashes]);
                }
                raw_hashes = None;
                i += 1 + hashes;
            } else {
                out.push(if mask_literals { b' ' } else { b });
                i += 1;
            }
            continue;
        }

        if in_double_quote {
            if b == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
                if mask_literals {
                    out.extend_from_slice(b"  ");
                } else {
                    out.extend_from_slice(&bytes[i..i + 2]);
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                out.push(b'"');
                in_double_quote = false;
            } else {
                out.push(if mask_literals { b' ' } else { b });
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            out.extend_from_slice(b"  ");
            block_depth = 1;
            i += 2;
            continue;
        }
        if let Some((plen, hashes)) = match_raw_string_start(bytes, i) {
            if mask_literals {
                out.resize(out.len() + plen - 1, b' ');
                out.push(b'"');
            } else {
                out.extend_from_slice(&bytes[i..i + plen]);
            }
            raw_hashes = Some(hashes);
            i += plen;
            continue;
        }
        if (b == b'b' || b == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'"'
            && (i == 0 || !is_ident_cont(bytes[i - 1]))
        {
            if mask_literals {
                out.push(b' ');
                out.push(b'"');
            } else {
                out.extend_from_slice(&bytes[i..i + 2]);
            }
            in_double_quote = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            out.push(b'"');
            in_double_quote = true;
            i += 1;
            continue;
        }
        if b == b'b'
            && i + 1 < len
            && bytes[i + 1] == b'\''
            && (i == 0 || !is_ident_cont(bytes[i - 1]))
        {
            if let Some(end) = match_rust_char_literal_end(content, i + 1) {
                if mask_literals {
                    out.push(b' ');
                    out.push(b'\'');
                    let inner_len = end.saturating_sub(i + 2);
                    out.resize(out.len() + inner_len, b' ');
                    out.push(b'\'');
                } else {
                    out.extend_from_slice(&bytes[i..=end]);
                }
                i = end + 1;
                continue;
            }
        }
        if b == b'\'' {
            if let Some(end) = match_rust_char_literal_end(content, i) {
                if mask_literals {
                    out.push(b'\'');
                    let inner_len = end.saturating_sub(i + 1);
                    out.resize(out.len() + inner_len, b' ');
                    out.push(b'\'');
                } else {
                    out.extend_from_slice(&bytes[i..=end]);
                }
                i = end + 1;
                continue;
            }
        }

        out.push(b);
        i += 1;
    }

    let masked = String::from_utf8_lossy(&out).into_owned();
    masked.split('\n').map(str::to_string).collect()
}

/// Strips leading inline Rust outer/inner attributes (`#[...]` / `#![...]`) from a masked line.
pub fn strip_leading_rust_attrs(s: &str) -> &str {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    loop {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let open = if i + 1 < len && bytes[i] == b'#' && bytes[i + 1] == b'[' {
            i + 1
        } else if i + 2 < len && bytes[i] == b'#' && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
            i + 2
        } else {
            return &s[i..];
        };
        let mut depth = 0usize;
        let mut j = open;
        while j < len {
            if bytes[j] == b'[' {
                depth += 1;
            } else if bytes[j] == b']' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    j += 1;
                    break;
                }
            }
            j += 1;
        }
        if depth != 0 {
            return "";
        }
        i = j;
    }
}

/// Counts net square-bracket delta (`[` minus `]`) on a masked line to track multi-line attributes.
pub fn bracket_delta(masked_line: &str) -> i32 {
    let mut d = 0i32;
    for b in masked_line.bytes() {
        if b == b'[' {
            d += 1;
        } else if b == b']' {
            d -= 1;
        }
    }
    d
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_ident_cont(bytes[i - 1]) {
        return None;
    }
    let len = bytes.len();
    let r_pos = if bytes[i] == b'r' {
        i
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
        i + 1
    } else {
        return None;
    };
    let mut j = r_pos + 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < len && bytes[j] == b'"' {
        Some((j - i + 1, hashes))
    } else {
        None
    }
}

/// If `content` at `quote_pos` (`'`) starts a Rust character literal (ASCII, escaped,
/// `\xHH`, `\u{...}`, or multi-byte UTF-8 like `'🦀'`), returns the byte index of the
/// closing `'`. Returns `None` for lifetimes (`'a`, `'static`).
fn match_rust_char_literal_end(content: &str, quote_pos: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    if quote_pos + 2 >= len || bytes[quote_pos] != b'\'' {
        return None;
    }
    if bytes[quote_pos + 1] == b'\\' {
        let mut j = quote_pos + 2;
        if j >= len || bytes[j] == b'\n' {
            return None;
        }
        let limit = (quote_pos + 14).min(len);
        j += 1;
        while j < limit && bytes[j] != b'\n' {
            if bytes[j] == b'\'' {
                return Some(j);
            }
            j += 1;
        }
        return None;
    }
    let rest = content.get(quote_pos + 1..)?;
    let ch = rest.chars().next()?;
    if ch == '\n' || ch == '\r' || ch == '\'' {
        return None;
    }
    let close_pos = quote_pos + 1 + ch.len_utf8();
    if close_pos < len && bytes[close_pos] == b'\'' {
        Some(close_pos)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_nested_comments_raw_strings_and_multibyte_chars_preserving_lifetimes() {
        let src = r##"// fn fake_line_comment() {}
/* outer fn fake_outer() {} /* inner fn fake_inner() {} */ still_fake(); */
pub fn real<'a>(x: &'a str) -> char {
    let s = "fn fake_in_str() {}";
    let r = r#"fn fake_in_raw() { /* not comment */ }"#;
    let b = b"fn fake_bytes() {}";
    let c = '🦀';
    let q = '\'';
    c
}
"##;
        let masked = mask_rust_source(src);
        let joined = masked.join("\n");
        assert!(!joined.contains("fake_line_comment"));
        assert!(!joined.contains("fake_outer"));
        assert!(!joined.contains("fake_inner"));
        assert!(!joined.contains("still_fake"));
        assert!(!joined.contains("fake_in_str"));
        assert!(!joined.contains("fake_in_raw"));
        assert!(!joined.contains("fake_bytes"));
        assert!(joined.contains("pub fn real<'a>(x: &'a str) -> char"));
    }
}
