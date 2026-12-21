use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

/// Pure-Rust RGBA8 PNG encoder using uncompressed zlib (DEFLATE `STORE` blocks).
///
/// Requires zero external crates. Guest screenshot tooling may optionally
/// re-compress the resulting PNG files for distribution size.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 {
        return Err("PNG dimensions must be non-zero".to_string());
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "PNG dimensions overflow usize".to_string())?;
    if rgba.len() != expected {
        return Err(format!(
            "RGBA buffer length mismatch: expected {}, got {}",
            expected,
            rgba.len()
        ));
    }

    // Build raw filtered scanlines (filter type 0 = None per row).
    let row_bytes = (width as usize) * 4;
    let raw_len = (row_bytes + 1) * (height as usize);
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..(height as usize) {
        raw.push(0u8); // Filter: None
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    // Wrap raw scanlines in a zlib stream using DEFLATE stored blocks (max 65535 bytes each).
    let zlib_data = zlib_store_compress(&raw);

    let mut out = Vec::with_capacity(64 + zlib_data.len());
    // PNG signature
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

    // IHDR chunk
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth: 8
    ihdr[9] = 6; // color type: RGBA
    ihdr[10] = 0; // compression: deflate
    ihdr[11] = 0; // filter: adaptive
    ihdr[12] = 0; // interlace: none
    write_chunk(&mut out, b"IHDR", &ihdr);

    // IDAT chunk
    write_chunk(&mut out, b"IDAT", &zlib_data);

    // IEND chunk
    write_chunk(&mut out, b"IEND", &[]);

    Ok(out)
}

/// Saves an RGBA8 pixel buffer as a PNG file, creating parent directories if needed.
pub fn save_rgba_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> Result<(), String> {
    let bytes = encode_rgba_png(width, height, rgba)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {}", e))?;
        }
    }
    let file = File::create(path).map_err(|e| format!("create png failed: {}", e))?;
    let mut writer = BufWriter::new(file);
    writer
        .write_all(&bytes)
        .map_err(|e| format!("write png failed: {}", e))?;
    writer
        .flush()
        .map_err(|e| format!("flush png failed: {}", e))?;
    Ok(())
}

fn zlib_store_compress(data: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let block_count = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(MAX_BLOCK)
    };
    let mut out = Vec::with_capacity(2 + data.len() + block_count * 5 + 4);
    // Zlib header: CMF = 0x78 (DEFLATE, 32K window), FLG = 0x01 (check bits valid, no dict, fastest)
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0usize;
    if data.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(MAX_BLOCK);
            let is_final = offset + chunk_len >= data.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let len_u16 = chunk_len as u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&(!len_u16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    let adler = adler32(data);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn write_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_png_header_and_chunks() {
        let rgba = vec![
            16, 185, 129, 255, // emerald
            11, 15, 23, 255, // canvas
            245, 158, 11, 255, // amber
            239, 68, 68, 255, // crimson
        ];
        let png = encode_rgba_png(2, 2, &rgba).expect("encode should succeed");
        assert_eq!(
            &png[0..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );
        // IHDR length = 13
        assert_eq!(u32::from_be_bytes(png[8..12].try_into().unwrap()), 13);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 2);
        // Verify IHDR CRC
        let expected_crc = crc32(&png[12..29]);
        let actual_crc = u32::from_be_bytes(png[29..33].try_into().unwrap());
        assert_eq!(expected_crc, actual_crc);
        // Verify IEND trailer
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        let iend_crc = u32::from_be_bytes(png[png.len() - 4..].try_into().unwrap());
        assert_eq!(iend_crc, crc32(b"IEND"));
    }

    #[test]
    fn rejects_invalid_buffer_size() {
        assert!(encode_rgba_png(2, 2, &[0u8; 4]).is_err());
        assert!(encode_rgba_png(0, 2, &[]).is_err());
    }

    #[test]
    fn saves_png_to_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("nested").join("shot.png");
        let rgba = vec![255u8; 4 * 4 * 4];
        save_rgba_png(&out, 4, 4, &rgba).expect("save should succeed");
        let bytes = fs::read(&out).expect("read back");
        assert_eq!(
            &bytes[0..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );
    }
}
