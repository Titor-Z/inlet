use anyhow::{Context, Result};
use std::io::Write;

/// 最小压缩阈值（太小不值得压缩）。
const MIN_SIZE: usize = 1024;

/// 判断响应是否应该 gzip 压缩。
/// 规则：站点 gzip 非 off、客户端接受 gzip、状态 200、无既有 Content-Encoding、
/// 文本类 MIME、体积 >= 1KB。
pub fn should_compress(
    policy: &str,
    accept_encoding: Option<&str>,
    status: u16,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    body_len: usize,
) -> bool {
    if policy == "off" || status != 200 || body_len < MIN_SIZE {
        return false;
    }
    if content_encoding.is_some() {
        return false;
    }
    let accepts = accept_encoding
        .map(|v| v.split(',').any(|part| part.trim().starts_with("gzip")))
        .unwrap_or(false);
    if !accepts {
        return false;
    }
    is_compressible(content_type.unwrap_or(""))
}

/// 文本类 MIME 才压缩，图片/音视频/压缩包原样透传。
fn is_compressible(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    mime.starts_with("text/")
        || mime == "application/json"
        || mime == "application/javascript"
        || mime == "application/xml"
        || mime == "image/svg+xml"
}

/// gzip 压缩（默认级别 6）。
pub fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes).context("gzip 压缩失败")?;
    encoder.finish().context("gzip 收尾失败")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// 文本 + 接受 gzip + 足够大 → 压缩。
    fn compresses_text() {
        assert!(should_compress(
            "auto",
            Some("gzip, deflate"),
            200,
            Some("text/html; charset=utf-8"),
            None,
            4096
        ));
    }

    #[test]
    /// 关闭策略、图片、已编码、未声明 gzip 均不压缩。
    fn skips_when_ineligible() {
        let big = 4096;
        assert!(!should_compress(
            "off",
            Some("gzip"),
            200,
            Some("text/html"),
            None,
            big
        ));
        assert!(!should_compress(
            "on",
            Some("gzip"),
            200,
            Some("image/png"),
            None,
            big
        ));
        assert!(!should_compress(
            "auto",
            Some("br"),
            200,
            Some("text/html"),
            None,
            big
        ));
        assert!(!should_compress(
            "auto",
            Some("gzip"),
            200,
            Some("text/html"),
            Some("br"),
            big
        ));
        assert!(!should_compress(
            "auto",
            Some("gzip"),
            204,
            Some("text/html"),
            None,
            big
        ));
        assert!(!should_compress(
            "auto",
            Some("gzip"),
            200,
            Some("text/html"),
            None,
            100
        ));
    }

    #[test]
    /// 压缩后可被解压还原。
    fn roundtrip() {
        let raw = "hello inlet ".repeat(200).into_bytes();
        let packed = gzip(&raw).expect("压缩");
        assert!(packed.len() < raw.len());
        let mut decoder = flate2::read::GzDecoder::new(&packed[..]);
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut out).expect("解压");
        assert_eq!(out, raw);
    }
}
