//! 用于 CCID applet 数据对象的 BER-TLV 读写器。

/// 遍历 BER-TLV 字节串中的 `(标签, 值)` 对。
pub struct TlvIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> TlvIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let tag = read_tag(self.data, &mut self.pos)?;
        let len = read_len(self.data, &mut self.pos)?;
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let value = &self.data[self.pos..end];
        self.pos = end;
        Some((tag, value))
    }
}

/// 从 `*pos` 处读取 BER 标签，并将位置推进到标签之后。
pub fn read_tag(data: &[u8], pos: &mut usize) -> Option<u32> {
    let first = *data.get(*pos)?;
    *pos += 1;
    let mut tag = first as u32;
    // 多字节标签：低 5 位全为 1，最高位为 1 时继续读取。
    if first & 0x1F == 0x1F {
        loop {
            let b = *data.get(*pos)?;
            *pos += 1;
            tag = (tag << 8) | b as u32;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    Some(tag)
}

/// 从 `*pos` 处读取 BER 长度，并将位置推进到长度字节之后。
pub fn read_len(data: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *data.get(*pos)?;
    *pos += 1;
    if first & 0x80 == 0 {
        return Some(first as usize);
    }
    let nbytes = (first & 0x7F) as usize;
    if nbytes == 0 || nbytes > 4 {
        return None; // 不定长格式 / 过长 —— 这些 applet 不使用
    }
    let mut len = 0usize;
    for _ in 0..nbytes {
        let b = *data.get(*pos)?;
        *pos += 1;
        len = (len << 8) | b as usize;
    }
    Some(len)
}

/// `data` 顶层第一个携带 `tag` 的值（若存在）。
pub fn find(data: &[u8], tag: u32) -> Option<&[u8]> {
    TlvIter::new(data).find(|(t, _)| *t == tag).map(|(_, v)| v)
}

/// 追加一个 TLV（`tag` 以其最短大端字节表示、BER 长度、值）。
pub fn write(out: &mut Vec<u8>, tag: u32, value: &[u8]) {
    // 标签：去除前导零字节，但至少保留一个。
    let tag_bytes = tag.to_be_bytes();
    let start = tag_bytes.iter().position(|&b| b != 0).unwrap_or(3);
    out.extend_from_slice(&tag_bytes[start..]);
    write_len(out, value.len());
    out.extend_from_slice(value);
}

/// 追加 BER 长度八位位组序列。
pub fn write_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_single_byte_tags() {
        let mut buf = Vec::new();
        write(&mut buf, 0x71, b"Example:alice");
        write(&mut buf, 0x73, &[0x21, 0x06, 0xDE, 0xAD]);
        let items: Vec<_> = TlvIter::new(&buf).collect();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0], (0x71, b"Example:alice".as_slice()));
        assert_eq!(items[1], (0x73, [0x21, 0x06, 0xDE, 0xAD].as_slice()));
    }

    #[test]
    fn parses_multi_byte_tag_and_len() {
        // 标签 0x7F49，长度 0x81 0x80（128 字节）。
        let mut buf = vec![0x7F, 0x49, 0x81, 0x80];
        buf.extend(std::iter::repeat_n(0xAB, 128));
        let (tag, val) = TlvIter::new(&buf).next().unwrap();
        assert_eq!(tag, 0x7F49);
        assert_eq!(val.len(), 128);
    }

    #[test]
    fn write_encodes_extended_length() {
        let mut buf = Vec::new();
        write(&mut buf, 0x5FC105, &vec![0u8; 300]);
        assert_eq!(&buf[..6], &[0x5F, 0xC1, 0x05, 0x82, 0x01, 0x2C]);
    }

    #[test]
    fn find_returns_first_match() {
        let mut buf = Vec::new();
        write(&mut buf, 0x71, b"one");
        write(&mut buf, 0x71, b"two");
        assert_eq!(find(&buf, 0x71), Some(b"one".as_slice()));
        assert_eq!(find(&buf, 0x99), None);
    }

    #[test]
    fn truncated_value_yields_no_item() {
        // 声明长度 5，但后面只有 2 个字节。
        let buf = [0x71, 0x05, 0xAA, 0xBB];
        assert_eq!(TlvIter::new(&buf).next(), None);
    }
}
