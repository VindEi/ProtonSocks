use proton_socks::api::srp::ProtonSrp;

/// Real 2048-bit Proton safe prime, PGP-clearsigned the way `/auth/info`
/// returns it (`testModulusClearSign` from Proton's go-srp).
const SIGNED_MODULUS: &str = concat!(
    "-----BEGIN PGP SIGNED MESSAGE-----\n",
    "Hash: SHA256\n",
    "\n",
    "W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n",
    "-----BEGIN PGP SIGNATURE-----\n",
    "Version: ProtonMail\n",
    "Comment: https://protonmail.com\n",
    "\n",
    "wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\n",
    "GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\n",
    "kvNM7qIK\n",
    "=q6vu\n",
    "-----END PGP SIGNATURE-----"
);

const RAW_MODULUS_B64: &str = concat!(
    "W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ=="
);

const SERVER_EPHEMERAL: &str = concat!(
    "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA=="
);

const SALT: &str = "yKlc5/CvObfoiw==";

#[test]
fn parses_clearsigned_modulus() {
    let parsed = ProtonSrp::parse_modulus_bytes(SIGNED_MODULUS).expect("clearsigned modulus");
    let expected = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        RAW_MODULUS_B64,
    )
    .unwrap();

    assert_eq!(parsed.len(), 256);
    assert_eq!(parsed, expected, "signature block must not leak into the modulus");
}

#[test]
fn rejects_unparseable_modulus_instead_of_guessing() {
    // Previously this silently fell back to a 2008-bit constant, which made
    // every login look like a wrong password.
    assert!(ProtonSrp::parse_modulus_bytes("not-a-modulus").is_err());
    assert!(ProtonSrp::parse_modulus_bytes("").is_err());
    // Valid base64, but far too short to be the group.
    assert!(ProtonSrp::parse_modulus_bytes("AAAA").is_err());
}

#[test]
fn generator_is_two() {
    assert_eq!(ProtonSrp::get_generator(), num_bigint::BigUint::from(2u32));
}

#[test]
fn password_hash_is_version_gated() {
    let salt = [0x01u8; 16];
    assert!(ProtonSrp::hash_password(4, "MySecretPass123", &salt).is_ok());
    assert!(ProtonSrp::hash_password(3, "MySecretPass123", &salt).is_ok());
    assert!(ProtonSrp::hash_password(1, "MySecretPass123", &salt).is_err());
}

#[test]
fn produces_proofs_for_real_parameters() {
    let proofs = ProtonSrp::compute_proofs(
        "jakubqa",
        "abc123",
        SIGNED_MODULUS,
        SERVER_EPHEMERAL,
        SALT,
        4,
    )
    .expect("proofs");

    assert_eq!(proofs.expected_server_proof.len(), 256);
    assert!(!proofs.client_ephemeral_b64.is_empty());
    assert!(!proofs.client_proof_b64.is_empty());
}

#[test]
fn refuses_out_of_bounds_server_ephemeral() {
    // 256 zero bytes: B = 0, which is outside (1, N-1).
    let zero = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 256]);
    assert!(ProtonSrp::compute_proofs("jakubqa", "abc123", SIGNED_MODULUS, &zero, SALT, 4).is_err());

    // Wrong length entirely.
    let short = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 16]);
    assert!(ProtonSrp::compute_proofs("jakubqa", "abc123", SIGNED_MODULUS, &short, SALT, 4).is_err());
}
