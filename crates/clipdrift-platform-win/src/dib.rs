use clipdrift_core::{MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS};

use crate::PlatformError;

const BITMAPINFOHEADER_SIZE: usize = 40;
const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;

/// 将 Windows 剪贴板 `CF_DIB` / `CF_DIBV5` 字节解码为标准顶行优先的 `RGBA8` 像素缓冲。
///
/// 支持最常见的 32-bit (`BI_RGB` / `BI_BITFIELDS`) 与 24-bit (`BI_RGB`) 位图，
/// 并自动处理 bottom-up / top-down 扫描行以及 GDI 常见“全零 Alpha 通道”兼容问题。
pub fn dib_to_rgba8(dib: &[u8]) -> Result<(u32, u32, Vec<u8>), PlatformError> {
    if dib.len() < BITMAPINFOHEADER_SIZE {
        return Err(PlatformError::Clipboard(
            "CF_DIB 数据长度不足 40 字节".to_owned(),
        ));
    }

    let header_size = read_u32_le(dib, 0) as usize;
    if header_size < BITMAPINFOHEADER_SIZE || header_size > dib.len() {
        return Err(PlatformError::Clipboard(format!(
            "CF_DIB 头部尺寸异常：{header_size}"
        )));
    }

    let raw_width = read_i32_le(dib, 4);
    let raw_height = read_i32_le(dib, 8);
    let planes = read_u16_le(dib, 12);
    let bit_count = read_u16_le(dib, 14);
    let compression = read_u32_le(dib, 16);
    let clr_used = read_u32_le(dib, 32) as usize;

    if planes != 1 || raw_width <= 0 || raw_height == 0 {
        return Err(PlatformError::Clipboard(format!(
            "不支持的 CF_DIB 几何参数：width={raw_width}, height={raw_height}, planes={planes}"
        )));
    }

    let width = raw_width as u32;
    let top_down = raw_height < 0;
    let height = raw_height.unsigned_abs();
    validate_dimensions(width, height)?;

    // 计算像素数据偏移与掩码
    let (pixel_offset, masks) = match (bit_count, compression) {
        (32, BI_RGB) => {
            let offset = header_size.saturating_add(clr_used.saturating_mul(4));
            (offset, None)
        }
        (32, BI_BITFIELDS) => {
            // BITMAPINFOHEADER (40B) 在头部后紧跟 12 字节 RGB 掩码；
            // BITMAPV4HEADER / BITMAPV5HEADER (>= 56B) 掩码内嵌在偏移 40..56 处。
            if header_size == BITMAPINFOHEADER_SIZE {
                if dib.len() < header_size + 12 {
                    return Err(PlatformError::Clipboard(
                        "CF_DIB BI_BITFIELDS 缺少颜色掩码".to_owned(),
                    ));
                }
                let r = read_u32_le(dib, 40);
                let g = read_u32_le(dib, 44);
                let b = read_u32_le(dib, 48);
                (header_size + 12, Some((r, g, b, 0u32)))
            } else if header_size >= 56 {
                let r = read_u32_le(dib, 40);
                let g = read_u32_le(dib, 44);
                let b = read_u32_le(dib, 48);
                let a = read_u32_le(dib, 52);
                (header_size, Some((r, g, b, a)))
            } else {
                return Err(PlatformError::Clipboard(format!(
                    "不支持的 BI_BITFIELDS 头尺寸：{header_size}"
                )));
            }
        }
        (24, BI_RGB) => {
            let offset = header_size.saturating_add(clr_used.saturating_mul(4));
            (offset, None)
        }
        _ => {
            return Err(PlatformError::Clipboard(format!(
                "暂不支持的 CF_DIB 格式：bit_count={bit_count}, compression={compression}"
            )));
        }
    };

    let row_stride = match bit_count {
        32 => (width as usize)
            .checked_mul(4)
            .ok_or_else(|| PlatformError::Clipboard("DIB 行步长溢出".to_owned()))?,
        24 => (width as usize)
            .checked_mul(3)
            .and_then(|n| n.checked_add(3))
            .map(|n| n & !3)
            .ok_or_else(|| PlatformError::Clipboard("DIB 行步长溢出".to_owned()))?,
        _ => unreachable!(),
    };

    let needed = row_stride
        .checked_mul(height as usize)
        .and_then(|n| n.checked_add(pixel_offset))
        .ok_or_else(|| PlatformError::Clipboard("DIB 像素区尺寸溢出".to_owned()))?;
    if dib.len() < needed {
        return Err(PlatformError::Clipboard(format!(
            "CF_DIB 像素区被截断：需要 {needed} 字节，实际 {} 字节",
            dib.len()
        )));
    }

    let pixel_data = &dib[pixel_offset..needed];
    let mut rgba = vec![0u8; (width as usize) * (height as usize) * 4];
    let mut any_non_zero_alpha = false;

    for dst_y in 0..(height as usize) {
        let src_y = if top_down {
            dst_y
        } else {
            (height as usize) - 1 - dst_y
        };
        let src_row = &pixel_data[src_y * row_stride..(src_y + 1) * row_stride];
        let dst_row = &mut rgba[dst_y * (width as usize) * 4..(dst_y + 1) * (width as usize) * 4];

        match bit_count {
            32 => {
                if let Some((rm, gm, bm, am)) = masks {
                    for x in 0..(width as usize) {
                        let px = read_u32_le(src_row, x * 4);
                        let r = extract_masked_u8(px, rm);
                        let g = extract_masked_u8(px, gm);
                        let b = extract_masked_u8(px, bm);
                        let a = if am == 0 {
                            255
                        } else {
                            let av = extract_masked_u8(px, am);
                            if av != 0 {
                                any_non_zero_alpha = true;
                            }
                            av
                        };
                        let di = x * 4;
                        dst_row[di] = r;
                        dst_row[di + 1] = g;
                        dst_row[di + 2] = b;
                        dst_row[di + 3] = a;
                    }
                    if am == 0 {
                        any_non_zero_alpha = true;
                    }
                } else {
                    for x in 0..(width as usize) {
                        let si = x * 4;
                        let di = x * 4;
                        let b = src_row[si];
                        let g = src_row[si + 1];
                        let r = src_row[si + 2];
                        let a = src_row[si + 3];
                        if a != 0 {
                            any_non_zero_alpha = true;
                        }
                        dst_row[di] = r;
                        dst_row[di + 1] = g;
                        dst_row[di + 2] = b;
                        dst_row[di + 3] = a;
                    }
                }
            }
            24 => {
                any_non_zero_alpha = true;
                for x in 0..(width as usize) {
                    let si = x * 3;
                    let di = x * 4;
                    dst_row[di] = src_row[si + 2];
                    dst_row[di + 1] = src_row[si + 1];
                    dst_row[di + 2] = src_row[si];
                    dst_row[di + 3] = 255;
                }
            }
            _ => unreachable!(),
        }
    }

    // 兼容 Windows GDI 截图工具在 32-bit BI_RGB 中将保留字节全置 0 的情况
    if !any_non_zero_alpha {
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
    }

    Ok((width, height, rgba))
}

/// 将标准 `RGBA8` 像素编码为兼容性最广的 32-bit bottom-up `CF_DIB` 字节流。
pub fn rgba8_to_cf_dib(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, PlatformError> {
    validate_dimensions(width, height)?;
    let expected = (width as usize) * (height as usize) * 4;
    if rgba.len() != expected {
        return Err(PlatformError::Clipboard(format!(
            "编码 CF_DIB 失败：期望 {expected} 字节 RGBA，实际 {} 字节",
            rgba.len()
        )));
    }

    let image_size = u32::try_from(expected)
        .map_err(|_| PlatformError::Clipboard("CF_DIB 体积超过 4 GiB 上限".to_owned()))?;
    let mut out = Vec::with_capacity(BITMAPINFOHEADER_SIZE + expected);

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&(BITMAPINFOHEADER_SIZE as u32).to_le_bytes()); // biSize
    out.extend_from_slice(&(width as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&(height as i32).to_le_bytes()); // biHeight (positive = bottom-up)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&BI_RGB.to_le_bytes()); // biCompression
    out.extend_from_slice(&image_size.to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    let row_bytes = (width as usize) * 4;
    for src_y in (0..(height as usize)).rev() {
        let row = &rgba[src_y * row_bytes..(src_y + 1) * row_bytes];
        for &[r, g, b, a] in row.as_chunks::<4>().0 {
            // RGBA -> BGRA
            out.push(b);
            out.push(g);
            out.push(r);
            out.push(a);
        }
    }

    Ok(out)
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), PlatformError> {
    if width == 0 || height == 0 {
        return Err(PlatformError::Clipboard("位图尺寸不能为 0".to_owned()));
    }
    if width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err(PlatformError::Clipboard(format!(
            "位图尺寸 {width}x{height} 超过上限 {MAX_IMAGE_DIMENSION}"
        )));
    }
    if u64::from(width) * u64::from(height) > MAX_IMAGE_PIXELS {
        return Err(PlatformError::Clipboard("位图总像素超过安全上限".to_owned()));
    }
    Ok(())
}

fn extract_masked_u8(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let val = (pixel & mask) >> shift;
    if max_val == 255 {
        val as u8
    } else {
        ((u64::from(val) * 255) / u64::from(max_val)) as u8
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_i32_le(buf: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use clipdrift_core::{ClipboardPayload, decode_png_to_rgba8};

    use super::*;

    #[test]
    fn rgba_to_dib_and_back_to_png_is_lossless() {
        let rgba = vec![
            255, 10, 20, 255, // (0,0)
            30, 200, 40, 255, // (1,0)
            50, 60, 240, 128, // (0,1)
            90, 80, 70, 255, // (1,1)
        ];

        let dib = rgba8_to_cf_dib(2, 2, &rgba).expect("encode dib");
        let (w, h, decoded) = dib_to_rgba8(&dib).expect("decode dib");
        assert_eq!((w, h), (2, 2));
        assert_eq!(decoded, rgba);

        // 统一转为 PNG 后再还原 RGBA 应与原图完全一致
        let payload = ClipboardPayload::from_rgba8(w, h, &decoded).expect("png payload");
        let ClipboardPayload::Image(img) = payload else {
            panic!("expected image");
        };
        let (pw, ph, png_rgba) = decode_png_to_rgba8(&img.png_bytes).expect("decode png");
        assert_eq!((pw, ph), (2, 2));
        assert_eq!(png_rgba, rgba);
    }

    #[test]
    fn dib_all_zero_alpha_32bit_is_promoted_to_opaque() {
        // 模拟老式 GDI 32-bit BI_RGB 截图，alpha 字节全为 0
        let mut dib = rgba8_to_cf_dib(1, 1, &[10, 20, 30, 0]).expect("dib");
        // 确保最后一个像素字节确实为 0
        assert_eq!(dib[BITMAPINFOHEADER_SIZE + 3], 0);
        let (_, _, rgba) = dib_to_rgba8(&dib).expect("decode");
        assert_eq!(rgba, vec![10, 20, 30, 255]);

        // 若是 24-bit 带行填充（1px 宽需要 1 字节填充到 4 字节对齐）
        dib.clear();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&24u16.to_le_bytes());
        dib.extend_from_slice(&0u32.to_le_bytes());
        dib.extend_from_slice(&[0u8; 20]);
        dib.extend_from_slice(&[30, 20, 10, 0]); // BGR + 1B padding
        let (_, _, rgba24) = dib_to_rgba8(&dib).expect("decode 24-bit");
        assert_eq!(rgba24, vec![10, 20, 30, 255]);
    }
}
