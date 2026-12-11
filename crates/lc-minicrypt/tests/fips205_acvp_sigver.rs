//! Independent Official NIST ACVP FIPS 205 `SLH-DSA-sigVer-FIPS205` KAT Test (`tcId=98`).
//!
//! Verifies an externally generated, official NIST ACVP 17,088-byte `SLH-DSA-SHAKE-128f`
//! pure-interface signature (`external`, `preHash = pure`, 254-byte context) WITHOUT invoking
//! our own signer at all!

use lc_minicrypt::slh_dsa::{SLH_PK_BYTES, SLH_SIG_BYTES, SlhPublicKey, SlhSignature, slh_verify_pure};

fn from_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn nist_fips205_acvp_independent_external_sigver_tc98() {
    let pk_bytes: [u8; SLH_PK_BYTES] =
        from_hex("D792020BB8A3DD1B0D645FBAD955EFBF1F9E6E0560AFD35E6E3C8896560F7D64")
            .try_into()
            .unwrap();
    let ctx = from_hex(
        "9493C5E74D7E19747111B80C03E1B39DD732EC1207C682AA56D80BF39EA5819D53C9459293935C081EFCDB5878A12DCD14A546254AB465DA26587BAA8738704C6A30AE31AFC7431D5836C66DA0A802D183932C0EF2EBCE02FAF559D6B1B43EE56A7C007B73B06040B4381018B660CF7F2E2C5FC61DDAC96AAC21E10F07F756684F7DCE702731FEE25949E9BB567A23DC0561CD081D8D6238EC28AC7193BA899DF36693DA3DD4E0FC347C547F13B693589374CA91944ACFE2570B45082D335FADC9FD71E9D3B751CFF36252EC70B9433230D9A5F267529A655066928EA4D35E8769C43957E8C331386731E42FAF1F48E999E9DC8BBAC872025459AD05F0B8",
    );
    let msg: &[u8] = include_bytes!("fips205_acvp_sigver_msg.bin");
    let raw_sig: &[u8] = include_bytes!("fips205_acvp_sigver_sig.bin");
    assert_eq!(raw_sig.len(), SLH_SIG_BYTES);

    let pk = SlhPublicKey::from_bytes(&pk_bytes);
    let sig = SlhSignature(raw_sig.to_vec());

    // Exact official NIST ACVP signature MUST verify!
    assert!(slh_verify_pure(&pk, msg, &ctx, &sig));

    // Mutating message, context, or any signature byte MUST fail!
    let mut bad_sig = sig.clone();
    bad_sig.0[8192] ^= 0x80;
    assert!(!slh_verify_pure(&pk, msg, &ctx, &bad_sig));

    let mut bad_ctx = ctx.clone();
    bad_ctx[0] ^= 0x01;
    assert!(!slh_verify_pure(&pk, msg, &bad_ctx, &sig));

    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    assert!(!slh_verify_pure(&pk, &bad_msg, &ctx, &sig));
}
