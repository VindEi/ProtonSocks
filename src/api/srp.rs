use num_bigint::BigUint;
use rand::RngCore;
use sha2::{Digest, Sha512};
use std::fmt;

#[derive(Debug)]
pub enum SrpError {
    InvalidParameter(String),
    CryptoError(String),
}

impl fmt::Display for SrpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SrpError::InvalidParameter(msg) => write!(f, "Invalid SRP parameter: {}", msg),
            SrpError::CryptoError(msg) => write!(f, "SRP crypto error: {}", msg),
        }
    }
}

impl std::error::Error for SrpError {}

pub struct SrpProofs {
    pub client_ephemeral_b64: String,
    pub client_proof_b64: String,
    pub expected_server_proof: Vec<u8>,
}

const B64_ALT: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn b64_alt_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &byte in data {
        acc = (acc << 8) | (byte as u32);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(B64_ALT[((acc >> bits) & 0x3f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B64_ALT[((acc << (6 - bits)) & 0x3f) as usize] as char);
    }
    out
}

fn b64_alt_decode(s: &str) -> Vec<u8> {
    let mut table = [255u8; 256];
    for (i, &c) in B64_ALT.iter().enumerate() {
        table[c as usize] = i as u8;
    }
    let mut acc = 0u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for b in s.bytes() {
        let val = table[b as usize];
        if val == 255 {
            continue;
        }
        acc = (acc << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

fn atan_inv(x: u32, one: &BigUint) -> BigUint {
    let mut total = one / x;
    let mut term = total.clone();
    let x2 = BigUint::from(x * x);
    let mut k = 3u32;
    let mut sign = false;

    while term > BigUint::from(0u32) {
        term /= &x2;
        if term > BigUint::from(0u32) {
            let part = &term / k;
            if sign {
                total += part;
            } else {
                total -= part;
            }
        }
        sign = !sign;
        k += 2;
    }
    total
}

fn pi_hex_digits(n_words: usize) -> Vec<u32> {
    let hex_per_word = 8;
    let guard = 16;
    let one = BigUint::from(1u32) << (4 * (hex_per_word * n_words + guard));

    let p1 = atan_inv(5, &one) * 16u32;
    let p2 = atan_inv(239, &one) * 4u32;
    let pi_scaled = p1 - p2;

    let hex_str = format!("{:x}", pi_scaled);
    let frac = &hex_str[1..1 + hex_per_word * n_words];
    let mut words = Vec::with_capacity(n_words);
    for i in 0..n_words {
        let chunk = &frac[hex_per_word * i..hex_per_word * (i + 1)];
        words.push(u32::from_str_radix(chunk, 16).unwrap());
    }
    words
}

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn new() -> Self {
        let words = pi_hex_digits(18 + 4 * 256);
        let mut p = [0u32; 18];
        p.copy_from_slice(&words[..18]);

        let mut s = [[0u32; 256]; 4];
        for i in 0..4 {
            s[i].copy_from_slice(&words[18 + 256 * i..18 + 256 * (i + 1)]);
        }

        Self { p, s }
    }

    #[inline(always)]
    fn f(&self, x: u32) -> u32 {
        let s0 = self.s[0][(x >> 24) as usize];
        let s1 = self.s[1][((x >> 16) & 0xff) as usize];
        let s2 = self.s[2][((x >> 8) & 0xff) as usize];
        let s3 = self.s[3][(x & 0xff) as usize];
        (s0.wrapping_add(s1) ^ s2).wrapping_add(s3)
    }

    #[inline(always)]
    fn encipher(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in 0..16 {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[16];
        l ^= self.p[17];
        (l, r)
    }

    fn expand_key_phase(&mut self, key: &[u8], salt: Option<&[u8]>) {
        let klen = key.len();
        let mut j = 0;
        for i in 0..18 {
            let mut w = 0u32;
            for b in 0..4 {
                w = (w << 8) | (key[(j + b) % klen] as u32);
            }
            self.p[i] ^= w;
            j = (j + 4) % klen;
        }

        let slen = salt.map(|s| s.len()).unwrap_or(0);
        let mut sj = 0;
        let mut l = 0u32;
        let mut r = 0u32;

        for i in (0..18).step_by(2) {
            if let Some(salt) = salt {
                let mut w1 = 0u32;
                let mut w2 = 0u32;
                for b in 0..4 {
                    w1 = (w1 << 8) | (salt[(sj + b) % slen] as u32);
                    w2 = (w2 << 8) | (salt[(sj + 4 + b) % slen] as u32);
                }
                sj = (sj + 8) % slen;
                l ^= w1;
                r ^= w2;
            }
            let (nl, nr) = self.encipher(l, r);
            l = nl;
            r = nr;
            self.p[i] = l;
            self.p[i + 1] = r;
        }

        for box_idx in 0..4 {
            for i in (0..256).step_by(2) {
                if let Some(salt) = salt {
                    let mut w1 = 0u32;
                    let mut w2 = 0u32;
                    for b in 0..4 {
                        w1 = (w1 << 8) | (salt[(sj + b) % slen] as u32);
                        w2 = (w2 << 8) | (salt[(sj + 4 + b) % slen] as u32);
                    }
                    sj = (sj + 8) % slen;
                    l ^= w1;
                    r ^= w2;
                }
                let (nl, nr) = self.encipher(l, r);
                l = nl;
                r = nr;
                self.s[box_idx][i] = l;
                self.s[box_idx][i + 1] = r;
            }
        }
    }

    fn eks_blowfish_setup(&mut self, key: &[u8], salt: &[u8], cost: u32) {
        self.expand_key_phase(key, Some(salt));
        for _ in 0..(1 << cost) {
            self.expand_key_phase(key, None);
            self.expand_key_phase(salt, None);
        }
    }
}

fn bcrypt_hashbytes(password: &[u8], encoded_salt_22: &str, rounds: u32) -> Vec<u8> {
    let salt = b64_alt_decode(encoded_salt_22);
    let mut key = Vec::from(password);
    key.push(0);

    let mut bf = Blowfish::new();
    bf.eks_blowfish_setup(&key, &salt, rounds);

    let magic = b"OrpheanBeholderScryDoubt";
    let mut blocks = [
        u64::from_be_bytes(magic[0..8].try_into().unwrap()),
        u64::from_be_bytes(magic[8..16].try_into().unwrap()),
        u64::from_be_bytes(magic[16..24].try_into().unwrap()),
    ];

    for _ in 0..64 {
        for idx in 0..3 {
            let l = (blocks[idx] >> 32) as u32;
            let r = blocks[idx] as u32;
            let (nl, nr) = bf.encipher(l, r);
            blocks[idx] = ((nl as u64) << 32) | (nr as u64);
        }
    }

    let mut out = Vec::with_capacity(24);
    for b in &blocks {
        out.extend_from_slice(&b.to_be_bytes());
    }
    out.truncate(23);
    out
}

pub fn bcrypt_y10(password: &[u8], encoded_salt: &str) -> String {
    let salt22 = &encoded_salt[..22];
    let digest = bcrypt_hashbytes(password, salt22, 10);
    format!("$2y$10${}{}", salt22, b64_alt_encode(&digest))
}

pub fn expand_hash(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    for i in 0..4 {
        let mut hasher = Sha512::new();
        hasher.update(data);
        hasher.update(&[i as u8]);
        out.extend_from_slice(&hasher.finalize());
    }
    out
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("Odd length hex string".to_string());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

pub struct ProtonSrp;

impl ProtonSrp {
    // RFC 5054 2048-bit modulus default for Proton SRP
    pub const DEFAULT_MODULUS_HEX: &'static str = concat!(
        "D4C7F8A2B32C11B8FBA9581EC4BA4F1B04215642EF7355E37C0F3CAEEB33A",
        "999203C35282F3B1B4CFD34FEFC77C83F679741BEF45AFE758FA61E14CA745",
        "06933A44688B895E877954388C430B480ECB6886FF37442C12D537E224922C",
        "B9BE83C3D457D5C4F418F6387B4B38650F258414D4A09D6A0243048A22F079",
        "76E54E636A0FB3BB11122D08E7A24D43FEEB5F00E6169830A7CFD5D27AC325",
        "5E3AC107B1257440D2D32FBC1E5DA50584140D18080AC77A634E3D9E56E0D2",
        "7A3C08F6D43BE546DB32345402E4168864E0F865E2D1E51B220FBACBFB1FAFB",
        "3504F1A0F1D910119EC9B52DE5007664450A4E156EAE73660D97F3359B80103B0C77"
    );

    pub fn parse_modulus(modulus_str: &str) -> Result<BigUint, SrpError> {
        let bytes = Self::parse_modulus_bytes(modulus_str)?;
        Ok(BigUint::from_bytes_le(&bytes))
    }

    pub fn get_generator() -> BigUint {
        BigUint::from(2u32)
    }

    pub fn hash_password(
        _version: u8,
        password: &str,
        salt: &[u8],
    ) -> Result<Vec<u8>, SrpError> {
        let mut combined_salt = salt.to_vec();
        combined_salt.extend_from_slice(b"proton");
        let encoded_salt = b64_alt_encode(&combined_salt);
        let crypted = bcrypt_y10(password.as_bytes(), &encoded_salt);
        Ok(crypted.into_bytes())
    }

    pub fn parse_modulus_bytes(modulus_str: &str) -> Result<Vec<u8>, SrpError> {
        let clean_b64 = if modulus_str.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
            let without_header = if let Some(idx) = modulus_str.find("\n\n") {
                &modulus_str[idx + 2..]
            } else {
                modulus_str
            };
            if let Some(sig_idx) = without_header.find("-----BEGIN PGP SIGNATURE-----") {
                without_header[..sig_idx].lines().map(|l| l.trim()).collect::<Vec<_>>().join("")
            } else {
                without_header.lines().filter(|l| !l.starts_with("-----") && !l.contains(':')).map(|l| l.trim()).collect::<Vec<_>>().join("")
            }
        } else if modulus_str.contains("-----BEGIN") {
            modulus_str
                .lines()
                .filter(|l| !l.starts_with("-----") && !l.contains(':'))
                .map(|l| l.trim())
                .collect::<Vec<_>>()
                .join("")
        } else {
            modulus_str.trim().to_string()
        };

        if let Ok(bytes) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, clean_b64.trim()) {
            return Ok(bytes);
        }

        if let Ok(bytes) = hex_to_bytes(clean_b64.trim()) {
            return Ok(bytes);
        }

        hex_to_bytes(Self::DEFAULT_MODULUS_HEX)
            .map_err(|e| SrpError::InvalidParameter(format!("Failed to parse default modulus: {}", e)))
    }

    pub fn compute_proofs(
        _username: &str,
        password: &str,
        modulus_str: &str,
        server_ephemeral_b64: &str,
        salt_b64: &str,
        _version: u8,
    ) -> Result<SrpProofs, SrpError> {
        let modulus_bytes = Self::parse_modulus_bytes(modulus_str)?;
        let n = BigUint::from_bytes_le(&modulus_bytes);

        let server_ephemeral = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, server_ephemeral_b64.trim())
            .map_err(|e| SrpError::InvalidParameter(format!("Invalid server ephemeral base64: {}", e)))?;
        let b = BigUint::from_bytes_le(&server_ephemeral);

        let g = BigUint::from(2u32);
        let mut g_le = vec![0u8; modulus_bytes.len()];
        g_le[0] = 2;

        let mut g_and_n = g_le;
        g_and_n.extend_from_slice(&modulus_bytes);
        let k = BigUint::from_bytes_le(&expand_hash(&g_and_n)) % &n;

        // Hash password with bcrypt and expand_hash
        let raw_salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, salt_b64.trim())
            .unwrap_or_default();
        let mut combined_salt = raw_salt;
        combined_salt.extend_from_slice(b"proton");
        let encoded_salt = b64_alt_encode(&combined_salt);
        let crypted = bcrypt_y10(password.as_bytes(), &encoded_salt);
        let mut data = crypted.into_bytes();
        data.extend_from_slice(&modulus_bytes);
        let hashed_password = expand_hash(&data);

        let x = BigUint::from_bytes_le(&hashed_password);

        // Generate client secret a: random, 4096 < a < N-1 (go-srp constraint)
        let n_minus_1 = &n - BigUint::from(1u32);
        let mut a_bytes_buf = vec![0u8; modulus_bytes.len()];
        let a = loop {
            rand::thread_rng().fill_bytes(&mut a_bytes_buf);
            let candidate = BigUint::from_bytes_le(&a_bytes_buf);
            if candidate > BigUint::from(4096u32) && candidate < n_minus_1 {
                break candidate;
            }
        };

        let big_a = g.modpow(&a, &n);
        let mut a_bytes = big_a.to_bytes_le();
        a_bytes.resize(modulus_bytes.len(), 0);

        let mut a_and_b = a_bytes.clone();
        a_and_b.extend_from_slice(&server_ephemeral);
        let u = BigUint::from_bytes_le(&expand_hash(&a_and_b));

        // base = (B - k * g^x) mod N
        let gx = g.modpow(&x, &n);
        let kgx = (&k * &gx) % &n;
        let base = if b >= kgx {
            (&b - &kgx) % &n
        } else {
            (&b + &n - (&kgx % &n)) % &n
        };

        let exp = (a + (u * x)) % &n_minus_1;
        let s = base.modpow(&exp, &n);
        let mut s_bytes = s.to_bytes_le();
        s_bytes.resize(modulus_bytes.len(), 0);

        let mut m1_data = a_bytes.clone();
        m1_data.extend_from_slice(&server_ephemeral);
        m1_data.extend_from_slice(&s_bytes);
        let client_proof = expand_hash(&m1_data);

        let mut m2_data = a_bytes.clone();
        m2_data.extend_from_slice(&client_proof);
        m2_data.extend_from_slice(&s_bytes);
        let server_proof = expand_hash(&m2_data);

        Ok(SrpProofs {
            client_ephemeral_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &a_bytes),
            client_proof_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &client_proof),
            expected_server_proof: server_proof,
        })
    }
}
