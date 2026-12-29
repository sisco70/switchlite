//! Binary codec for the UniFi Inform (`TNBU`) protocol.

use aes::Aes128;
use aes_gcm::{
    aead::{consts::U16, Aead, KeyInit, Payload},
    AesGcm, Nonce,
};
use anyhow::{anyhow, bail, Result};
use cbc::cipher::{generic_array::GenericArray, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use std::io::{Read, Write};

/// Magic header for UniFi Inform binary packets (`"TNBU"`).
pub const MAGIC: [u8; 4] = *b"TNBU";
/// Fixed length of the TNBU binary header in bytes.
pub const HEADER_LEN: usize = 40;

pub const FLAG_ENCRYPTED: u16 = 0x0001;
pub const FLAG_ZLIB: u16 = 0x0002;
pub const FLAG_SNAPPY: u16 = 0x0004;
pub const FLAG_GCM: u16 = 0x0008;

/// MD5("ubnt"), default key used by unadopted UniFi devices.
pub const DEFAULT_AUTH_KEY_HEX: &str = "ba86f2bbe107c7c57eb5f2690775c712";

const AES_BLOCK_SIZE: usize = 16;
const GCM_TAG_LEN: usize = 16;

type Aes128Gcm16 = AesGcm<Aes128, U16>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Decoded UniFi TNBU binary packet.
#[derive(Debug, Clone)]
pub struct Packet {
    pub version: u32,
    pub mac: String,
    pub flags: u16,
    pub iv: [u8; 16],
    pub data_version: u32,
    /// Decrypted and decompressed JSON payload.
    pub payload: Vec<u8>,
    pub raw_header: [u8; HEADER_LEN],
}

impl Packet {
    /// Returns the human-readable encryption name for the packet.
    pub fn encryption_name(&self) -> &'static str {
        if (self.flags & FLAG_ENCRYPTED) == 0 {
            return "none";
        }
        if (self.flags & FLAG_GCM) != 0 {
            return "AES-128-GCM";
        }
        "AES-128-CBC"
    }

    /// Returns the compression algorithm indicated by the flags.
    pub fn compression_name(&self) -> &'static str {
        if (self.flags & FLAG_SNAPPY) != 0 {
            "snappy"
        } else if (self.flags & FLAG_ZLIB) != 0 {
            "zlib"
        } else {
            "none"
        }
    }
}

/// Inspects the 40-byte TNBU header without decrypting the payload, returning `(mac, flags, header_hex)`.
pub fn peek_header(raw: &[u8]) -> Result<(String, u16, String)> {
    if raw.len() < HEADER_LEN {
        bail!("packet too short: {} bytes", raw.len());
    }
    if raw[0..4] != MAGIC {
        let magic = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        bail!("invalid magic 0x{magic:08x} (expected TNBU)");
    }
    let mac = format_mac(&raw[8..14]);
    let flags = u16::from_be_bytes([raw[14], raw[15]]);
    let header_hex = hex::encode(&raw[..HEADER_LEN]);
    Ok((mac, flags, header_hex))
}

/// Decodes a TNBU binary packet using the 32-character hex AES-128 key.
pub fn decode_packet(raw: &[u8], auth_key_hex: &str) -> Result<Packet> {
    if raw.len() < HEADER_LEN {
        bail!("packet too short: {} bytes", raw.len());
    }
    if raw[0..4] != MAGIC {
        bail!("invalid magic header (expected TNBU)");
    }

    let version = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let mac = format_mac(&raw[8..14]);
    let flags = u16::from_be_bytes([raw[14], raw[15]]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&raw[16..32]);
    let data_version = u32::from_be_bytes([raw[32], raw[33], raw[34], raw[35]]);
    let payload_len = u32::from_be_bytes([raw[36], raw[37], raw[38], raw[39]]) as usize;

    let available = raw.len() - HEADER_LEN;
    if available < payload_len {
        bail!("truncated payload: have {available}, header claims {payload_len}");
    }
    let body = &raw[HEADER_LEN..HEADER_LEN + payload_len];
    let mut raw_header = [0u8; HEADER_LEN];
    raw_header.copy_from_slice(&raw[..HEADER_LEN]);

    let plaintext = if (flags & FLAG_ENCRYPTED) != 0 {
        let key = decode_auth_key(auth_key_hex)?;
        if (flags & FLAG_GCM) != 0 {
            // UniFi AES-GCM uses a 16-byte nonce (full IV) and the 40-byte header as AAD.
            let cipher = Aes128Gcm16::new_from_slice(&key)
                .map_err(|e| anyhow!("aes-gcm init failed: {e}"))?;
            let nonce = Nonce::<U16>::from_slice(&iv);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: body,
                        aad: &raw_header,
                    },
                )
                .map_err(|_| anyhow!("aes-gcm decrypt failed: authentication tag mismatch"))?
        } else {
            if body.is_empty() || body.len() % AES_BLOCK_SIZE != 0 {
                bail!(
                    "cbc ciphertext length {} not multiple of block size",
                    body.len()
                );
            }
            let mut decrypted = body.to_vec();
            let mut dec = Aes128CbcDec::new_from_slices(&key, &iv)
                .map_err(|e| anyhow!("aes-cbc init failed: {e}"))?;
            for chunk in decrypted.chunks_exact_mut(AES_BLOCK_SIZE) {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
            pkcs7_unpad(&decrypted, AES_BLOCK_SIZE)
                .map_err(|e| anyhow!("cbc unpad failed: {e}"))?
                .to_vec()
        }
    } else {
        body.to_vec()
    };

    // Decompress payload according to flags (Snappy takes precedence over Zlib, matching UniFi firmware).
    let payload = if (flags & FLAG_SNAPPY) != 0 {
        snap::raw::Decoder::new()
            .decompress_vec(&plaintext)
            .map_err(|e| anyhow!("snappy decode failed: {e}"))?
    } else if (flags & FLAG_ZLIB) != 0 {
        let mut decoder = ZlibDecoder::new(plaintext.as_slice());
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| anyhow!("zlib read failed: {e}"))?;
        out
    } else {
        plaintext
    };

    Ok(Packet {
        version,
        mac,
        flags,
        iv,
        data_version,
        payload,
        raw_header,
    })
}

/// Encodes a JSON payload into a TNBU binary packet with the specified flags and key.
pub fn encode_packet(mac: &str, flags: u16, auth_key_hex: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let hw = parse_mac(mac)?;

    // 1. Compression
    let data = if (flags & FLAG_SNAPPY) != 0 {
        snap::raw::Encoder::new()
            .compress_vec(payload)
            .map_err(|e| anyhow!("snappy encode failed: {e}"))?
    } else if (flags & FLAG_ZLIB) != 0 {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload)?;
        encoder.finish()?
    } else {
        payload.to_vec()
    };

    // 2. Random IV generation (16 bytes) and TNBU header
    let mut iv = [0u8; 16];
    rand::fill(&mut iv);

    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC);
    header[4..8].copy_from_slice(&0u32.to_be_bytes()); // packet version 0
    header[8..14].copy_from_slice(&hw);
    header[14..16].copy_from_slice(&flags.to_be_bytes());
    header[16..32].copy_from_slice(&iv);
    header[32..36].copy_from_slice(&1u32.to_be_bytes()); // data version 1

    // 3. Encryption
    let body = if (flags & FLAG_ENCRYPTED) != 0 {
        let key = decode_auth_key(auth_key_hex)?;
        if (flags & FLAG_GCM) != 0 {
            let cipher = Aes128Gcm16::new_from_slice(&key)
                .map_err(|e| anyhow!("aes-gcm init failed: {e}"))?;
            // PayloadLen (including the 16-byte tag) must be written before encryption because the header is AAD.
            let total_len = (data.len() + GCM_TAG_LEN) as u32;
            header[36..40].copy_from_slice(&total_len.to_be_bytes());
            let nonce = Nonce::<U16>::from_slice(&iv);
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: &data,
                        aad: &header,
                    },
                )
                .map_err(|_| anyhow!("aes-gcm encrypt failed"))?
        } else {
            let mut buf = pkcs7_pad(&data, AES_BLOCK_SIZE);
            let mut enc = Aes128CbcEnc::new_from_slices(&key, &iv)
                .map_err(|e| anyhow!("aes-cbc init failed: {e}"))?;
            for chunk in buf.chunks_exact_mut(AES_BLOCK_SIZE) {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }
            header[36..40].copy_from_slice(&(buf.len() as u32).to_be_bytes());
            buf
        }
    } else {
        header[36..40].copy_from_slice(&(data.len() as u32).to_be_bytes());
        data
    };

    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes a 32-character hex AES-128 key (16 bytes).
fn decode_auth_key(hex_key: &str) -> Result<[u8; 16]> {
    let bytes = hex::decode(hex_key).map_err(|_| anyhow!("invalid 16-byte hex authkey"))?;
    if bytes.len() != 16 {
        bail!("invalid 16-byte hex authkey");
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Formats 6 MAC bytes into the canonical `aa:bb:cc:dd:ee:ff` format.
fn format_mac(b: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

/// Parses a MAC address (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, or `aabbccddeeff`).
fn parse_mac(mac: &str) -> Result<[u8; 6]> {
    let clean: String = mac
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-')
        .collect();
    if clean.len() != 12 {
        bail!("invalid MAC {mac:?}");
    }
    let bytes = hex::decode(&clean).map_err(|_| anyhow!("invalid MAC {mac:?}"))?;
    let mut out = [0u8; 6];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Applies PKCS#7 padding for AES-CBC.
fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let pad_len = block_size - (data.len() % block_size);
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.resize(data.len() + pad_len, pad_len as u8);
    out
}

/// Validates and removes PKCS#7 padding.
fn pkcs7_unpad(data: &[u8], block_size: usize) -> Result<&[u8]> {
    if data.is_empty() || data.len() % block_size != 0 {
        bail!("invalid padded length");
    }
    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > block_size || pad_len > data.len() {
        bail!("invalid padding byte");
    }
    if !data[data.len() - pad_len..]
        .iter()
        .all(|&b| b as usize == pad_len)
    {
        bail!("corrupt pkcs7 padding");
    }
    Ok(&data[..data.len() - pad_len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_round_trip() {
        let mac = "74:ac:b9:25:05:11";
        let payload = br#"{"mac":"74:ac:b9:25:05:11","model":"USW-Flex-2.5G-5","version":"2.1.4","uptime":12345}"#;

        let cases = [
            ("plain", 0u16, "", "none", "none"),
            ("cbc-raw", FLAG_ENCRYPTED, DEFAULT_AUTH_KEY_HEX, "AES-128-CBC", "none"),
            (
                "cbc-zlib",
                FLAG_ENCRYPTED | FLAG_ZLIB,
                DEFAULT_AUTH_KEY_HEX,
                "AES-128-CBC",
                "zlib",
            ),
            (
                "cbc-snappy",
                FLAG_ENCRYPTED | FLAG_ZLIB | FLAG_SNAPPY,
                DEFAULT_AUTH_KEY_HEX,
                "AES-128-CBC",
                "snappy",
            ),
            (
                "gcm-zlib",
                FLAG_ENCRYPTED | FLAG_GCM | FLAG_ZLIB,
                "00112233445566778899aabbccddeeff",
                "AES-128-GCM",
                "zlib",
            ),
            (
                "gcm-snappy",
                FLAG_ENCRYPTED | FLAG_GCM | FLAG_SNAPPY,
                "00112233445566778899aabbccddeeff",
                "AES-128-GCM",
                "snappy",
            ),
        ];

        for (name, flags, key, want_enc, want_comp) in cases {
            let raw = encode_packet(mac, flags, key, payload)
                .unwrap_or_else(|e| panic!("{name}: encode failed: {e}"));

            let (peek_mac, peek_flags, header_hex) = peek_header(&raw)
                .unwrap_or_else(|e| panic!("{name}: peek failed: {e}"));
            assert_eq!(peek_mac, mac, "{name}: mac mismatch");
            assert_eq!(peek_flags, flags, "{name}: flags mismatch");
            assert_eq!(header_hex.len(), HEADER_LEN * 2, "{name}: header hex len");

            let pkt = decode_packet(&raw, key)
                .unwrap_or_else(|e| panic!("{name}: decode failed: {e}"));
            assert_eq!(pkt.payload, payload, "{name}: payload mismatch");
            assert_eq!(pkt.encryption_name(), want_enc, "{name}: encryption name");
            assert_eq!(pkt.compression_name(), want_comp, "{name}: compression name");
        }
    }

    #[test]
    fn test_decode_go_gcm_16byte_nonce_vector() {
        // Packet generated by Go `packet.go` (AES-128-GCM with 16-byte nonce + 40-byte AAD + Zlib).
        let raw = hex::decode(
            "544e42550000000074acb9250511000b0102030405060708090a0b0c0d0e0f100000000100000070\
             c4a91fa42c96c52f5bd648d7533dd9c0f93f12865cf43bd82aafbe4305a79c93b664c63a47764cf7\
             902d5cead478dd434f3e2dabf7e5368a8623ffe5fc2b5df06538ac99fc5ef8367d592bbc9e39ff4b\
             f4e20e3324dee8b4ac89e4086dfee68fd1a9659e214c955203f7efbf86711986",
        )
        .unwrap();
        let pkt = decode_packet(&raw, "00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(pkt.mac, "74:ac:b9:25:05:11");
        assert_eq!(pkt.encryption_name(), "AES-128-GCM");
        assert_eq!(pkt.compression_name(), "zlib");
        assert_eq!(
            pkt.payload,
            br#"{"mac":"74:ac:b9:25:05:11","model":"USW-Flex-2.5G-5","version":"2.1.4","uptime":12345}"#
        );
    }
}
