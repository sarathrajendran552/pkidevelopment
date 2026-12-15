//! Hardware smoke test for the AES multipart path used by `encrypt_aes`
//! and `decrypt_aes`. Requires a HYP2003 token and the vendor module.
//!
//! Run with: cargo test --test aes_multipart -- --ignored --nocapture

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType, ObjectClass};
use cryptoki::types::Ulong;

#[test]
#[ignore = "requires the HYP2003 token and vendor PKCS#11 module"]
fn aes_cbc_pad_multipart_roundtrip() {
    let context = Pkcs11::new("vendor/libcastle_v2.so.1.0.0").expect("load vendor module");
    context
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .expect("C_Initialize");
    let slot = *context
        .get_slots_with_token()
        .expect("list slots")
        .first()
        .expect("token present");
    let session = context.open_rw_session(slot).expect("open RW session");

    let template = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::Token(false),
        Attribute::Private(false),
        Attribute::Sensitive(true),
        Attribute::Encrypt(true),
        Attribute::Decrypt(true),
        Attribute::ValueLen(Ulong::try_from(32usize).expect("value len")),
    ];
    let key = session
        .generate_key(&Mechanism::AesKeyGen, &template)
        .expect("generate AES session key");

    let iv = [7u8; 16];
    let plaintext = b"hello world";

    session
        .encrypt_init(&Mechanism::AesCbcPad(iv), key)
        .expect("encrypt init");
    let mut ciphertext = session.encrypt_update(plaintext).expect("encrypt update");
    ciphertext.extend(session.encrypt_final().expect("encrypt final"));
    assert_eq!(ciphertext.len() % 16, 0);

    session
        .decrypt_init(&Mechanism::AesCbcPad(iv), key)
        .expect("decrypt init");
    let mut decrypted = session.decrypt_update(&ciphertext).expect("decrypt update");
    decrypted.extend(session.decrypt_final().expect("decrypt final"));

    assert_eq!(decrypted, plaintext);
}
