use std::fmt::Write as _;
use std::io::Cursor;

use sha2::{Digest, Sha256};

use crate::CoreError;

/// 防止异常超大分辨率图片触发内存炸弹的单边最大像素。
pub const MAX_IMAGE_DIMENSION: u32 = 16_384;
/// 防止恶意图片耗尽内存的最大解码总像素数（64MP ≈ 256 MiB RGBA 临时缓冲上限）。
pub const MAX_IMAGE_PIXELS: u64 = 64_000_000;

/// 已解码验证后的 PNG 图片元信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PngInspection {
    pub width: u32,
    pub height: u32,
    pub content_sha256: String,
    pub pixel_sha256: String,
}

/// 计算任意字节切片的小写十六进制 SHA-256 摘要。
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// 将 `\r\n` 与孤立 `\r` 统一归一化为 `\n` 后计算文本指纹，防止跨平台换行改写引发回环。
pub fn normalized_text_sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            hasher.update(b"\n");
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\r' {
                i += 1;
            }
            hasher.update(&bytes[start..i]);
        }
    }
    hex_encode(&hasher.finalize())
}

/// 计算像素级 SHA-256 摘要，绑定宽高与 RGBA8 原始像素，容忍不同工具重新压缩 PNG。
pub fn compute_pixel_sha256(width: u32, height: u32, rgba: &[u8]) -> Result<String, CoreError> {
    let expected_len = usize::try_from(u64::from(width) * u64::from(height) * 4)
        .map_err(|_| CoreError::InvalidImage("图片尺寸溢出".to_owned()))?;
    if rgba.len() != expected_len {
        return Err(CoreError::InvalidImage(format!(
            "RGBA 缓冲长度与尺寸不匹配：期望 {expected_len} 字节，实际 {} 字节",
            rgba.len()
        )));
    }

    let mut hasher = Sha256::new();
    hasher.update(b"clipdrift-v1-px|");
    hasher.update(width.to_be_bytes());
    hasher.update(height.to_be_bytes());
    hasher.update(rgba);
    Ok(hex_encode(&hasher.finalize()))
}

/// 校验并解析 PNG 字节，返回宽高、PNG 字节摘要及像素级摘要；解析完成后立即释放 RGBA 临时缓冲。
pub fn inspect_png(png_bytes: &[u8]) -> Result<PngInspection, CoreError> {
    let (width, height, rgba) = decode_png_to_rgba8(png_bytes)?;
    let pixel_sha256 = compute_pixel_sha256(width, height, &rgba)?;
    drop(rgba);

    Ok(PngInspection {
        width,
        height,
        content_sha256: sha256_hex(png_bytes),
        pixel_sha256,
    })
}

/// 将标准 PNG 解码为 RGBA8 像素缓冲（供 Windows DIB 写回或像素指纹校验使用）。
pub fn decode_png_to_rgba8(png_bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), CoreError> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    // 将调色板、灰度与 16-bit 统一展开/归一化到 8-bit
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| CoreError::InvalidImage(format!("PNG 头解析失败：{e}")))?;

    let info = reader.info();
    let width = info.width;
    let height = info.height;
    validate_dimensions(width, height)?;

    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| CoreError::InvalidImage("PNG 输出缓冲区尺寸溢出".to_owned()))?;
    let mut raw = vec![0u8; buf_size];
    let frame = reader
        .next_frame(&mut raw)
        .map_err(|e| CoreError::InvalidImage(format!("PNG 像素解码失败：{e}")))?;
    let samples = &raw[..frame.buffer_size()];

    let rgba = match frame.color_type {
        png::ColorType::Rgba => samples.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((samples.len() / 3) * 4);
            for &[r, g, b] in samples.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(samples.len() * 4);
            for &g in samples {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity((samples.len() / 2) * 4);
            for &[g, a] in samples.as_chunks::<2>().0 {
                out.extend_from_slice(&[g, g, g, a]);
            }
            out
        }
        png::ColorType::Indexed => {
            return Err(CoreError::InvalidImage(
                "PNG 索引色展开失败，无法转为 RGBA8".to_owned(),
            ));
        }
    };

    Ok((width, height, rgba))
}

/// 将 RGBA8 像素编码为标准 PNG 字节（采用快速默认压缩，兼顾桌面截图延迟与体积）。
pub fn encode_rgba8_to_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, CoreError> {
    validate_dimensions(width, height)?;
    let expected = usize::try_from(u64::from(width) * u64::from(height) * 4)
        .map_err(|_| CoreError::InvalidImage("图片尺寸溢出".to_owned()))?;
    if rgba.len() != expected {
        return Err(CoreError::InvalidImage(format!(
            "编码 PNG 失败：RGBA 长度期望 {expected}，实际 {}",
            rgba.len()
        )));
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| CoreError::InvalidImage(format!("写入 PNG 头失败：{e}")))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| CoreError::InvalidImage(format!("写入 PNG 数据失败：{e}")))?;
    }
    Ok(out)
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), CoreError> {
    if width == 0 || height == 0 {
        return Err(CoreError::InvalidImage("图片宽高不能为 0".to_owned()));
    }
    if width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err(CoreError::InvalidImage(format!(
            "图片尺寸 {width}x{height} 超出单边上限 {MAX_IMAGE_DIMENSION}"
        )));
    }
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_IMAGE_PIXELS {
        return Err(CoreError::InvalidImage(format!(
            "图片总像素数 {pixels} 超出安全上限 {MAX_IMAGE_PIXELS}"
        )));
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_roundtrip_and_pixel_hash_stability_across_compression_levels() {
        let rgba = vec![
            255, 0, 0, 255, // 红
            0, 255, 0, 255, // 绿
            0, 0, 255, 255, // 蓝
            12, 34, 56, 200, // 半透明
        ];

        let fast_png = encode_rgba8_to_png(2, 2, &rgba).expect("encode fast png");

        // 用不同压缩等级编码同一张图，模拟第三方软件重写 PNG
        let mut best_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut best_png, 2, 2);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_compression(png::Compression::High);
            let mut writer = enc.write_header().expect("write header");
            writer.write_image_data(&rgba).expect("write data");
        }

        let info_fast = inspect_png(&fast_png).expect("inspect fast");
        let info_best = inspect_png(&best_png).expect("inspect best");

        assert_eq!(info_fast.width, 2);
        assert_eq!(info_fast.height, 2);
        assert_eq!(info_fast.pixel_sha256, info_best.pixel_sha256);

        let (w, h, decoded) = decode_png_to_rgba8(&fast_png).expect("decode back");
        assert_eq!((w, h), (2, 2));
        assert_eq!(decoded, rgba);
    }

    #[test]
    fn normalized_text_hash_unifies_crlf_and_lf() {
        assert_eq!(
            normalized_text_sha256_hex("hello\r\nworld\r\n"),
            normalized_text_sha256_hex("hello\nworld\n")
        );
        assert_ne!(
            normalized_text_sha256_hex("hello\nworld"),
            normalized_text_sha256_hex("hello world")
        );
    }
}
