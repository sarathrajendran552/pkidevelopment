//! Phase 5 spike: `CKO_DATA` lifecycle probes and vendor auxiliary function
//! discovery for `token devinfo`, `token timeout`, and `token state`.
//!
//! The spike is a discovery tool: it prints what works and what fails and does
//! not assert on token behaviour (only on the harness baseline). Gated behind
//! `QRSIGN_HW_TESTS=1` like the rest of the hardware suite.
//!
//! Vendor auxiliary API references (OEM SDK):
//! - `oemfiles/HYP2003-Linux-x86_64/sample/include/auxiliary.h`:
//!   function indices and the packed `DEV_INFO` layout.
//! - `sample/source/{SetTimer,GetTimer}`: `EP_SetTokenTimeout` receives
//!   milliseconds (`ulTimer * 1000`), `EP_GetTokenTimeout` returns the same
//!   unit.
//!
//! The timeout probe always restores the original token timeout value before
//! finishing.

mod common;

use common::{HardwareScope, hardware_enabled, parse_hex_id};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as CryptokiError, RvError},
    object::{Attribute, AttributeType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    types::AuthPin,
};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

const SLOT_ID: libc::c_ulong = 1;
const CKR_OK: libc::c_ulong = 0;

const AUX_FUNC_VERSION_LEN: usize = 2;
const AUX_FUNC_MAX_COUNT: usize = 20;
const EP_SET_TOKEN_TIMEOUT: usize = 5;
const EP_GET_TOKEN_TIMEOUT: usize = 6;
const EP_GET_TOKEN_STATE: usize = 7;
const EP_GET_DEV_INFO: usize = 9;

type GetAuxFunctionList = unsafe extern "C" fn(*mut *mut libc::c_void) -> libc::c_ulong;
type GetDevInfo = unsafe extern "C" fn(libc::c_ulong, *mut u8) -> libc::c_ulong;
type SetTokenTimeout = unsafe extern "C" fn(libc::c_ulong, libc::c_ulong) -> libc::c_ulong;
type GetTokenTimeout = unsafe extern "C" fn(libc::c_ulong, *mut libc::c_ulong) -> libc::c_ulong;
type GetTokenState =
    unsafe extern "C" fn(libc::c_ulong, u8, *mut u8, *mut libc::c_ulong) -> libc::c_ulong;

const DATA_PRIVATE_ID_HEX: &str = "71727369676e2d646174612d707269763031"; // "qrsign-data-priv01"
const DATA_DUP_LABEL_ID_HEX: &str = "71727369676e2d646174612d6475706c"; // "qrsign-data-dupl"
const DATA_DUP_ID_ID_HEX: &str = "71727369676e2d646174612d64757069"; // "qrsign-data-dupi"
const DATA_PUBLIC_ID_HEX: &str = "71727369676e2d646174612d7075623031"; // "qrsign-data-pub01"

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn printable_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                (*byte as char).to_string()
            } else {
                ".".to_string()
            }
        })
        .collect()
}

fn rv_label(rv: libc::c_ulong) -> String {
    format!("0x{rv:08x}")
}

struct VendorTable {
    handle: *mut libc::c_void,
    table: *const u8,
}

impl VendorTable {
    fn load(module: &Path) -> Option<Self> {
        let path = CString::new(module.as_os_str().as_bytes()).ok()?;
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            eprintln!("[spike] vendor dlopen failed");
            return None;
        }
        let symbol = unsafe { libc::dlsym(handle, c"E_GetAuxFunctionList".as_ptr()) };
        if symbol.is_null() {
            eprintln!("[spike] E_GetAuxFunctionList not found");
            unsafe { libc::dlclose(handle) };
            return None;
        }
        let get_aux: GetAuxFunctionList = unsafe { std::mem::transmute(symbol) };
        let mut table = ptr::null_mut();
        let rv = unsafe { get_aux(&mut table) };
        if rv != CKR_OK || table.is_null() {
            eprintln!(
                "[spike] E_GetAuxFunctionList rv={} table_null={}",
                rv_label(rv),
                table.is_null()
            );
            unsafe { libc::dlclose(handle) };
            return None;
        }
        Some(Self {
            handle,
            table: table.cast::<u8>(),
        })
    }

    fn function(&self, index: usize) -> Option<*mut libc::c_void> {
        if index >= AUX_FUNC_MAX_COUNT {
            return None;
        }
        let offset = AUX_FUNC_VERSION_LEN + index * std::mem::size_of::<*mut libc::c_void>();
        let function =
            unsafe { ptr::read_unaligned(self.table.add(offset).cast::<*mut libc::c_void>()) };
        if function.is_null() {
            None
        } else {
            Some(function)
        }
    }
}

impl Drop for VendorTable {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.handle);
        }
    }
}

fn read_ulong(bytes: &[u8], offset: usize) -> libc::c_ulong {
    unsafe { ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<libc::c_ulong>()) }
}

fn open_context(module: &Path) -> Option<Pkcs11> {
    let context = match Pkcs11::new(module) {
        Ok(context) => context,
        Err(error) => {
            eprintln!("[spike] Pkcs11::new failed: {error}");
            return None;
        }
    };
    if let Err(error) = context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        && !matches!(
            error,
            CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)
        )
    {
        eprintln!("[spike] C_Initialize failed: {error}");
        return None;
    }
    Some(context)
}

fn open_logged_in_session(context: &Pkcs11, pin: &str) -> Option<Session> {
    let slot = *context
        .get_slots_with_token()
        .ok()?
        .first()
        .expect("slot with token");
    let session = match context.open_rw_session(slot) {
        Ok(session) => session,
        Err(error) => {
            eprintln!("[spike] C_OpenSession failed: {error}");
            return None;
        }
    };
    let auth = AuthPin::from(pin.to_string());
    match session.login(UserType::User, Some(&auth)) {
        Ok(()) => {}
        Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
        Err(error) => {
            eprintln!("[spike] C_Login failed: {error}");
            return None;
        }
    }
    Some(session)
}

fn describe_attributes(session: &Session, handle: ObjectHandle) -> Vec<String> {
    let mut lines = Vec::new();
    match session.get_attributes(
        handle,
        &[
            AttributeType::Class,
            AttributeType::Token,
            AttributeType::Private,
            AttributeType::Label,
            AttributeType::Id,
            AttributeType::Application,
            AttributeType::Value,
            AttributeType::ValueLen,
        ],
    ) {
        Ok(attributes) => {
            for attribute in attributes {
                let line = match attribute {
                    Attribute::Class(class) => format!("Class={class:?}"),
                    Attribute::Token(value) => format!("Token={value}"),
                    Attribute::Private(value) => format!("Private={value}"),
                    Attribute::Label(bytes) => {
                        format!(
                            "Label={:?} (hex {})",
                            String::from_utf8_lossy(&bytes),
                            hex_bytes(&bytes)
                        )
                    }
                    Attribute::Id(bytes) => format!("Id=hex {}", hex_bytes(&bytes)),
                    Attribute::Application(bytes) => format!(
                        "Application={:?} (hex {})",
                        String::from_utf8_lossy(&bytes),
                        hex_bytes(&bytes)
                    ),
                    Attribute::Value(bytes) => format!(
                        "Value[{}]={} (ascii {:?})",
                        bytes.len(),
                        hex_bytes(&bytes),
                        printable_ascii(&bytes)
                    ),
                    Attribute::ValueLen(length) => format!("ValueLen={length}"),
                    other => format!("{other:?}"),
                };
                lines.push(line);
            }
        }
        Err(error) => lines.push(format!("get_attributes failed: {error}")),
    }
    lines
}

fn probe_data(scope: &mut HardwareScope, session: &Session) {
    eprintln!("[spike] === Data probe: CKO_DATA lifecycle ===");

    // Baseline CKO_DATA objects (identity only; never modify them).
    match session.find_objects(&[Attribute::Class(ObjectClass::DATA)]) {
        Ok(handles) => {
            let mut summaries = Vec::new();
            for handle in handles {
                let mut summary = String::from("?");
                if let Ok(attrs) =
                    session.get_attributes(handle, &[AttributeType::Id, AttributeType::Label])
                {
                    let mut id = String::from("(none)");
                    let mut label = String::from("(none)");
                    for attribute in attrs {
                        match attribute {
                            Attribute::Id(bytes) => id = hex_bytes(&bytes),
                            Attribute::Label(bytes) => {
                                label = String::from_utf8_lossy(&bytes).to_string()
                            }
                            _ => {}
                        }
                    }
                    summary = format!("id={id} label={label:?}");
                }
                summaries.push(summary);
            }
            eprintln!(
                "[spike] data baseline objects: {} [{}]",
                summaries.len(),
                summaries.join("; ")
            );
        }
        Err(error) => eprintln!("[spike] data baseline find failed: {error}"),
    }

    let private_id = parse_hex_id(DATA_PRIVATE_ID_HEX);
    let label_private = b"qrsign-data-spike-private".to_vec();
    let app = b"qrsign-spike-app".to_vec();
    let value1 = b"qrsign-spike\0\xff\x01\x02binary-value".to_vec();

    // P1: create private data object with binary value.
    let created = session.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(label_private.clone()),
        Attribute::Id(private_id.clone()),
        Attribute::Application(app.clone()),
        Attribute::Value(value1.clone()),
    ]);
    let handle = match created {
        Ok(handle) => {
            scope.track(ObjectClass::DATA, &private_id);
            eprintln!("[spike] P1 create private CKO_DATA OK");
            Some(handle)
        }
        Err(error) => {
            eprintln!("[spike] P1 create private CKO_DATA FAIL: {error}");
            None
        }
    };
    if let Some(handle) = handle {
        for line in describe_attributes(session, handle) {
            eprintln!("[spike] P1 attr {line}");
        }

        // P2: lookups with Id / Label / Application templates.
        let queries: &[(&str, Vec<Attribute>)] = &[
            (
                "Class+Id",
                vec![
                    Attribute::Class(ObjectClass::DATA),
                    Attribute::Id(private_id.clone()),
                ],
            ),
            (
                "Class+Label",
                vec![
                    Attribute::Class(ObjectClass::DATA),
                    Attribute::Label(label_private.clone()),
                ],
            ),
            (
                "Class+Label+Application",
                vec![
                    Attribute::Class(ObjectClass::DATA),
                    Attribute::Label(label_private.clone()),
                    Attribute::Application(app.clone()),
                ],
            ),
            (
                "Class+Application",
                vec![
                    Attribute::Class(ObjectClass::DATA),
                    Attribute::Application(app.clone()),
                ],
            ),
            (
                "Class+Value",
                vec![
                    Attribute::Class(ObjectClass::DATA),
                    Attribute::Value(value1.clone()),
                ],
            ),
        ];
        for (name, template) in queries {
            match session.find_objects(template) {
                Ok(handles) => {
                    eprintln!("[spike] P2 find {name}: {} match(es)", handles.len());
                }
                Err(error) => eprintln!("[spike] P2 find {name} FAIL: {error}"),
            }
        }

        // P3: in-place update of CKA_VALUE only.
        let value2 = b"updated-value-\0\xfe\xff-2".to_vec();
        match session.update_attributes(handle, &[Attribute::Value(value2.clone())]) {
            Ok(()) => {
                eprintln!("[spike] P3 update CKA_VALUE OK");
            }
            Err(error) => eprintln!("[spike] P3 update CKA_VALUE FAIL: {error}"),
        }
        if let Ok(attrs) =
            session.get_attributes(handle, &[AttributeType::Value, AttributeType::ValueLen])
        {
            for attribute in attrs {
                match attribute {
                    Attribute::Value(bytes) => eprintln!(
                        "[spike] P3 value after update = {} (matches expected: {})",
                        hex_bytes(&bytes),
                        bytes == value2
                    ),
                    Attribute::ValueLen(length) => {
                        eprintln!("[spike] P3 ValueLen after update = {length}")
                    }
                    other => eprintln!("[spike] P3 other attr {other:?}"),
                }
            }
        }

        // P4: in-place update of Label + Application together.
        let label2 = b"qrsign-data-spike-renamed".to_vec();
        let app2 = b"qrsign-spike-app2".to_vec();
        match session.update_attributes(
            handle,
            &[
                Attribute::Label(label2.clone()),
                Attribute::Application(app2.clone()),
            ],
        ) {
            Ok(()) => eprintln!("[spike] P4 update Label+Application OK"),
            Err(error) => eprintln!("[spike] P4 update Label+Application FAIL: {error}"),
        }
        for line in describe_attributes(session, handle) {
            eprintln!("[spike] P4 attr {line}");
        }

        // P4b: can CKA_PRIVATE be updated in place?
        for private in [false, true] {
            match session.update_attributes(handle, &[Attribute::Private(private)]) {
                Ok(()) => {
                    let readback = session
                        .get_attributes(handle, &[AttributeType::Private])
                        .ok()
                        .and_then(|attrs| {
                            attrs.into_iter().find_map(|attribute| match attribute {
                                Attribute::Private(value) => Some(value),
                                _ => None,
                            })
                        });
                    eprintln!("[spike] P4b update CKA_PRIVATE={private} OK, readback={readback:?}");
                }
                Err(error) => {
                    eprintln!("[spike] P4b update CKA_PRIVATE={private} FAIL: {error}");
                }
            }
        }

        // P5: does Application search still find the updated object under app2?
        match session.find_objects(&[
            Attribute::Class(ObjectClass::DATA),
            Attribute::Application(app2.clone()),
        ]) {
            Ok(handles) => eprintln!(
                "[spike] P5 find Class+Application(app2): {} match(es)",
                handles.len()
            ),
            Err(error) => eprintln!("[spike] P5 find Class+Application(app2) FAIL: {error}"),
        }
    }

    // P6: duplicate-label behavior (same label, new id).
    let dup_label_id = parse_hex_id(DATA_DUP_LABEL_ID_HEX);
    match session.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(label_private.clone()),
        Attribute::Id(dup_label_id.clone()),
        Attribute::Application(app.clone()),
        Attribute::Value(b"duplicate-label".to_vec()),
    ]) {
        Ok(_) => {
            scope.track(ObjectClass::DATA, &dup_label_id);
            eprintln!(
                "[spike] P6 create duplicate Label (new Id) OK: module allows duplicate labels"
            );
        }
        Err(error) => eprintln!("[spike] P6 create duplicate Label (new Id) FAIL: {error}"),
    }

    // P7: duplicate-id behavior (same id, new label).
    match session.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(b"qrsign-data-spike-dup-id".to_vec()),
        Attribute::Id(private_id.clone()),
        Attribute::Application(app.clone()),
        Attribute::Value(b"duplicate-id".to_vec()),
    ]) {
        Ok(_) => {
            scope.track(ObjectClass::DATA, &private_id);
            eprintln!(
                "[spike] P7 create duplicate Id (new Label) OK: module allows duplicate CKA_IDs"
            );
        }
        Err(error) => eprintln!("[spike] P7 create duplicate Id (new Label) FAIL: {error}"),
    }

    // P8: public data object (CKA_PRIVATE=false).
    let public_id = parse_hex_id(DATA_PUBLIC_ID_HEX);
    match session.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(false),
        Attribute::Label(b"qrsign-data-spike-public".to_vec()),
        Attribute::Id(public_id.clone()),
        Attribute::Application(b"qrsign-spike-public-app".to_vec()),
        Attribute::Value(b"public-value".to_vec()),
    ]) {
        Ok(handle) => {
            scope.track(ObjectClass::DATA, &public_id);
            eprintln!("[spike] P8 create public CKO_DATA OK");
            for line in describe_attributes(session, handle) {
                eprintln!("[spike] P8 attr {line}");
            }
        }
        Err(error) => eprintln!("[spike] P8 create public CKO_DATA FAIL: {error}"),
    }

    // P9: CKA_TOKEN omitted defaults to session object (should disappear when
    // the session closes; record behavior only).
    match session.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Private(true),
        Attribute::Label(b"qrsign-data-spike-session".to_vec()),
        Attribute::Id(parse_hex_id("71727369676e2d646174612d73657373")),
        Attribute::Value(b"session-only".to_vec()),
    ]) {
        Ok(_) => eprintln!(
            "[spike] P9 create CKO_DATA without CKA_TOKEN OK (defaults to session object)"
        ),
        Err(error) => eprintln!("[spike] P9 create CKO_DATA without CKA_TOKEN FAIL: {error}"),
    }
    // P10: empty CKA_VALUE object (zero-length payload).
    let empty_id = parse_hex_id(DATA_DUP_ID_ID_HEX);
    match session.create_object(&[
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(b"qrsign-data-spike-empty".to_vec()),
        Attribute::Id(empty_id.clone()),
        Attribute::Application(b"qrsign-spike-app".to_vec()),
        Attribute::Value(Vec::new()),
    ]) {
        Ok(handle) => {
            scope.track(ObjectClass::DATA, &empty_id);
            eprintln!("[spike] P10 create CKO_DATA with empty value OK");
            for line in describe_attributes(session, handle) {
                eprintln!("[spike] P10 attr {line}");
            }
        }
        Err(error) => eprintln!("[spike] P10 create CKO_DATA with empty value FAIL: {error}"),
    }
}

#[test]
fn vendor_data_spike() {
    if !hardware_enabled() {
        eprintln!("skipping spike (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("vendor_data_spike");
    // Keep a PKCS#11 context initialized while calling vendor auxiliary
    // functions, since the vendor library expects C_Initialize to have run.
    let context = open_context(&scope.module);

    let vendor = VendorTable::load(&scope.module);
    if let Some(vendor) = &vendor {
        let version = unsafe { [*vendor.table, *vendor.table.add(1)] };
        eprintln!(
            "[spike] vendor aux table version {}.{}; present functions:",
            version[0], version[1]
        );
        for index in 0..AUX_FUNC_MAX_COUNT {
            if vendor.function(index).is_some() {
                eprintln!("[spike]   index {index}: present");
            }
        }
    }

    // --- Probe A: EP_GetDevInfo ------------------------------------------------
    eprintln!("[spike] === Vendor probe: EP_GetDevInfo (index {EP_GET_DEV_INFO}) ===");
    if let Some(vendor) = &vendor
        && let Some(function) = vendor.function(EP_GET_DEV_INFO)
    {
        let get_dev_info: GetDevInfo = unsafe { std::mem::transmute(function) };
        let mut raw = [0u8; 128];
        // Input struct version must be 1.0.
        raw[0] = 1;
        raw[1] = 0;
        let rv = unsafe { get_dev_info(SLOT_ID, raw.as_mut_ptr()) };
        eprintln!(
            "[spike] A EP_GetDevInfo rv={} raw={}",
            rv_label(rv),
            hex_bytes(&raw)
        );
        if rv == CKR_OK {
            let product_type = raw[2];
            let frequency = raw[3];
            let hw_major = raw[4];
            let hw_minor = raw[5];
            let atr_len = read_ulong(&raw, 38) as usize;
            let atr_storage = &raw[6..6 + 32];
            let atr_used = &atr_storage[..atr_len.min(32)];
            let date = &raw[46..52];
            let sn_len = read_ulong(&raw, 68) as usize;
            let sn_storage = &raw[52..52 + 16];
            let sn_used = &sn_storage[..sn_len.min(16)];
            let total_space = read_ulong(&raw, 76);
            eprintln!(
                "[spike] A parsed version={}.{} product_type=0x{product_type:02x} frequency={frequency} hw_version={hw_major}.{hw_minor}",
                raw[0], raw[1]
            );
            eprintln!(
                "[spike] A atr_len={atr_len} atr={} (hex {})",
                printable_ascii(atr_used),
                hex_bytes(atr_used)
            );
            eprintln!(
                "[spike] A date bytes={} ascii={:?}",
                hex_bytes(date),
                String::from_utf8_lossy(date)
            );
            eprintln!(
                "[spike] A sn_len={sn_len} serial_bytes={} ascii={:?}",
                hex_bytes(sn_used),
                String::from_utf8_lossy(sn_used)
            );
            eprintln!("[spike] A total_space={total_space}");
        }
    } else {
        eprintln!("[spike] A EP_GetDevInfo unavailable");
    }

    // --- Probe B: EP_GetTokenTimeout / EP_SetTokenTimeout ---------------------
    eprintln!("[spike] === Vendor probe: EP_GetTokenTimeout / EP_SetTokenTimeout ===");
    if let Some(vendor) = &vendor
        && let (Some(get_fn), Some(set_fn)) = (
            vendor.function(EP_GET_TOKEN_TIMEOUT),
            vendor.function(EP_SET_TOKEN_TIMEOUT),
        )
    {
        let get_timeout: GetTokenTimeout = unsafe { std::mem::transmute(get_fn) };
        let set_timeout: SetTokenTimeout = unsafe { std::mem::transmute(set_fn) };

        let mut timeout_before = 0u64 as libc::c_ulong;
        let rv_get = unsafe { get_timeout(SLOT_ID, &mut timeout_before) };
        eprintln!(
            "[spike] B get (before login) rv={} value={}ms ({}s)",
            rv_label(rv_get),
            timeout_before,
            timeout_before / 1000
        );

        // Try writing the *same* value without login: safe even if it succeeds
        // (no state change), and reveals whether the vendor function enforces
        // a login on the write path.
        if rv_get == CKR_OK {
            let rv_set_same = unsafe { set_timeout(SLOT_ID, timeout_before) };
            eprintln!(
                "[spike] B set(same={}ms) without login rv={}",
                timeout_before,
                rv_label(rv_set_same)
            );
            let mut check = 0u64 as libc::c_ulong;
            let rv_check = unsafe { get_timeout(SLOT_ID, &mut check) };
            eprintln!(
                "[spike] B get after same-value set rv={} value={}",
                rv_label(rv_check),
                check
            );
        }

        if let Some(context) = &context
            && let Some(session) = open_logged_in_session(context, &scope.pin)
        {
            let _ = session;
            let mut current = 0u64 as libc::c_ulong;
            let rv = unsafe { get_timeout(SLOT_ID, &mut current) };
            eprintln!(
                "[spike] B get (logged in) rv={} value={}ms",
                rv_label(rv),
                current
            );
            if rv == CKR_OK {
                let original = current;
                let alternative = if original >= 120_000 {
                    original - 60_000
                } else {
                    original + 60_000
                };
                let rv_set = unsafe { set_timeout(SLOT_ID, alternative) };
                eprintln!(
                    "[spike] B set (logged in) {} -> {} rv={}",
                    original,
                    alternative,
                    rv_label(rv_set)
                );
                let mut after_set = 0u64 as libc::c_ulong;
                let rv_after = unsafe { get_timeout(SLOT_ID, &mut after_set) };
                eprintln!(
                    "[spike] B get after set rv={} value={} (expected {})",
                    rv_label(rv_after),
                    after_set,
                    alternative
                );

                // Always restore the original timeout.
                let rv_restore = unsafe { set_timeout(SLOT_ID, original) };
                eprintln!("[spike] B restore {} rv={}", original, rv_label(rv_restore));
                let mut restored = 0u64 as libc::c_ulong;
                let rv_restored = unsafe { get_timeout(SLOT_ID, &mut restored) };
                eprintln!(
                    "[spike] B get after restore rv={} value={} (original {})",
                    rv_label(rv_restored),
                    restored,
                    original
                );
            }
        } else {
            eprintln!("[spike] B could not open logged-in session for set probe");
        }
    } else {
        eprintln!("[spike] B timeout functions unavailable");
    }

    // --- Probe C: EP_GetTokenState ---------------------------------------------
    eprintln!("[spike] === Vendor probe: EP_GetTokenState (index {EP_GET_TOKEN_STATE}) ===");
    if let Some(vendor) = &vendor
        && let Some(function) = vendor.function(EP_GET_TOKEN_STATE)
    {
        let get_state: GetTokenState = unsafe { std::mem::transmute(function) };

        // Query probe: buffer length 0 with a valid pointer; see whether the
        // function reports a required length.
        for &(timeout_flag, requested_len, label) in &[
            (1u8, 0usize, "bTimeout=1 len=0"),
            (1u8, 16usize, "bTimeout=1 len=16"),
            (1u8, 64usize, "bTimeout=1 len=64"),
            (1u8, 256usize, "bTimeout=1 len=256"),
            (0u8, 256usize, "bTimeout=0 len=256"),
        ] {
            let mut buffer = vec![0u8; 256];
            let mut length = requested_len as libc::c_ulong;
            let rv = unsafe { get_state(SLOT_ID, timeout_flag, buffer.as_mut_ptr(), &mut length) };
            let returned_len = length as usize;
            let dump_len = returned_len.min(buffer.len());
            eprintln!(
                "[spike] C {label}: rv={} ulStatLen_out={returned_len} bytes={} ascii={:?}",
                rv_label(rv),
                hex_bytes(&buffer[..dump_len]),
                printable_ascii(&buffer[..dump_len])
            );
        }
    } else {
        eprintln!("[spike] C EP_GetTokenState unavailable");
    }

    // --- Probe D: CKO_DATA ------------------------------------------------------
    if let Some(context) = &context
        && let Some(session) = open_logged_in_session(context, &scope.pin)
    {
        probe_data(&mut scope, &session);
    } else {
        eprintln!("[spike] D could not open logged-in session for data probes");
    }

    scope.finish();
}
