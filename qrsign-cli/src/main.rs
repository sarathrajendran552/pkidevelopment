mod cert;
mod error;
mod token;
mod usb;
mod x509;

use std::{
    env,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::{
    error::AppError,
    token::{
        AesKeyGenerationResult, CURVES, CertificateEntry, CertificateImportResult, CertificateList,
        KeyGenerationResult, KeySummary, ObjectList, PinChangeResult, PinInfo, SlotSummary,
        TokenInitResult, TokenLabelResult, TokenService, format_hex_id, parse_hex_id,
    },
    usb::{UsbDongle, scan_usb_dongles},
};

const AFTER_HELP: &str = "\
PIN handling:
  Prefer the secure prompt (omit --pin) or QRSIGN_PIN. Passing a PIN with --pin
  can expose it in shell history and process listings.
  Decryption (RSA and AES) needs the user PIN. On the HYP2003 module, decrypting
  a persistent AES key requires a login even when the key has CKA_PRIVATE=false.

Environment:
  QRSIGN_PKCS11_MODULE   PKCS#11 module path
  QRSIGN_PIN             User PIN for commands that need one
  QRSIGN_OLD_PIN         Current PIN for `pin change`
  QRSIGN_NEW_PIN         New PIN for `pin change`
  QRSIGN_SO_PIN          SO PIN for `init` (current, or new for a blank token)
                         and for `token label --role so`
  QRSIGN_USER_PIN        New user PIN for `init`

Examples:
  qrsign-cli devices
  qrsign-cli slots
  qrsign-cli objects --pin 12345678
  qrsign-cli cert list --pin 12345678
  qrsign-cli cert show --slot 1 --id 01
  qrsign-cli cert show --slot 1 --id 01 --pem
  qrsign-cli key export --id 01 --out public-key.pem
  qrsign-cli cert csr --id 01 --subject \"CN=Test User,O=Local,C=IN\" --out request.csr
  qrsign-cli cert self-sign --id 01 --subject \"CN=Test User,O=Local,C=IN\" --out cert.pem
  qrsign-cli keygen rsa --label \"Demo key\" --bits 2048
  qrsign-cli sign --key-id 01 --message \"hello\"
  qrsign-cli sign --key-id 01 --message-file message.txt --signature-out message.sig
  qrsign-cli encrypt --key-id 01 --message \"secret\"
  qrsign-cli decrypt --key-id 01 --ciphertext-file secret.enc --out secret.bin
  qrsign-cli keygen aes --label \"qrsign AES\" --bits 256
  qrsign-cli encrypt --mechanism aes-cbc-pad --key-id 01 --message \"secret\"
  qrsign-cli decrypt --mechanism aes-cbc-pad --key-id 01 --ciphertext-file secret.enc
  qrsign-cli pin info
  qrsign-cli token label \"My Token\" --role so

Use --help on any subcommand for its specific arguments.";

#[derive(Parser, Debug)]
#[command(
    name = "qrsign-cli",
    version,
    about = "Command-line PKCS#11 workbench for the Feitian ePass2003 / HYP2003",
    long_about = "A CLI equivalent of the qrsign web application. It drives the vendor \
                  PKCS#11 module directly, lists token objects, generates RSA keys, attempts \
                  EC generation, imports certificates, exports public keys, creates PKCS#10 \
                  requests and self-signed certificates, signs messages, encrypts and decrypts \
                  with RSA or token-backed AES, changes PINs, reads vendor PIN retry counters, renames the \
                  token without erasing objects, and can initialize the token with an explicit \
                  destructive-operation guard.",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Path to the vendor PKCS#11 module (default: auto-discover)
    #[arg(long, global = true, value_name = "PATH")]
    module: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout where supported
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// List detected Feitian/Hypersecu USB dongles
    Devices,

    /// Show module, USB dongle, and PKCS#11 slot overview
    Info,

    /// List PKCS#11 slots and token status
    Slots,

    /// List certificates, public keys, and private keys
    Objects(ObjectArgs),

    /// List EC curves accepted by `keygen ec`
    Curves,

    /// Certificate operations
    #[command(subcommand)]
    Cert(CertCommand),

    /// Key operations
    #[command(subcommand)]
    Keygen(KeygenCommand),

    /// Public-key operations
    #[command(subcommand)]
    Key(KeyCommand),

    /// Sign a text message with a token private key
    Sign(SignArgs),

    /// Encrypt with a token RSA public key or AES secret key
    Encrypt(EncryptArgs),

    /// Decrypt with a token RSA private key or AES secret key
    Decrypt(DecryptArgs),

    /// PIN management
    #[command(subcommand)]
    Pin(PinCommand),

    /// Token metadata operations
    #[command(subcommand)]
    Token(TokenCommand),

    /// Destructively initialize the token (requires --confirm INITIALIZE)
    Init(InitArgs),
}

#[derive(Args, Debug)]
struct ObjectArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,
}

#[derive(Args, Debug, Clone)]
struct PinOption {
    /// Token user PIN. If omitted, the command prompts when a PIN is required.
    ///
    /// Commands that only list public data (objects, cert list, cert show) leave
    /// the PIN optional. Set QRSIGN_PIN to avoid putting it on the command line.
    #[arg(long, value_name = "PIN")]
    pin: Option<String>,
}

#[derive(Subcommand, Debug)]
enum CertCommand {
    /// List X.509 certificates on a slot
    List(CertListArgs),

    /// Show one certificate, optionally printing PEM or writing DER
    Show(CertShowArgs),

    /// Import a certificate (PEM, base64 DER, or raw DER)
    Import(CertImportArgs),

    /// Create a PKCS#10 certificate signing request for a token key
    Csr(CertCsrArgs),

    /// Create a self-signed X.509 certificate with a token key
    SelfSign(CertSelfSignArgs),
}

#[derive(Args, Debug)]
struct CertListArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("selector").args(["id", "index"]).multiple(false)))]
struct CertShowArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Certificate CKA_ID in hex (for example 01 or 0x01)
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// One-based certificate index in the `cert list` output
    #[arg(long, value_name = "N")]
    index: Option<usize>,

    /// Print only the PEM certificate to stdout
    #[arg(long)]
    pem: bool,

    /// Write the decoded DER certificate to a file
    #[arg(long, value_name = "FILE")]
    der_out: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct CertImportArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Label for the certificate object
    #[arg(long, default_value = "Imported certificate", value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID for the certificate. Omit to match a public key by RSA modulus.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// Read the certificate from a file. Use - for stdin.
    #[arg(long, value_name = "FILE", conflicts_with = "pem")]
    file: Option<PathBuf>,

    /// Certificate text (PEM or base64 DER)
    #[arg(long, value_name = "TEXT", conflicts_with = "file")]
    pem: Option<String>,

    /// Input format. Auto detects PEM/base64 text and encodes raw DER.
    #[arg(long, value_enum, default_value = "auto", ignore_case = true)]
    format: CertFormat,

    /// Replace an existing certificate with the same CKA_ID
    #[arg(long)]
    replace: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum CertFormat {
    Auto,
    Pem,
    Base64,
    Der,
}

impl CertFormat {
    fn token_format(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Pem => Some("pem"),
            Self::Base64 | Self::Der => Some("base64"),
        }
    }
}

#[derive(Args, Debug)]
struct CertCsrArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the private key
    #[arg(long, value_name = "HEX")]
    id: String,

    /// Subject distinguished name in RFC 4514 form
    #[arg(long, value_name = "DN")]
    subject: String,

    /// Output file. Use - for stdout. Default: request.csr (or request.der).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Write DER instead of PEM
    #[arg(long)]
    der: bool,
}

#[derive(Args, Debug)]
struct CertSelfSignArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the private key
    #[arg(long, value_name = "HEX")]
    id: String,

    /// Subject distinguished name in RFC 4514 form
    #[arg(long, value_name = "DN")]
    subject: String,

    /// Validity period in days (1 to 3650)
    #[arg(long, default_value_t = 365, value_name = "DAYS")]
    days: u64,

    /// Output file. Use - for stdout. Default: selfsigned-cert.pem (or .der).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Write DER instead of PEM
    #[arg(long)]
    der: bool,

    /// Also import the generated certificate onto the token
    #[arg(long)]
    import: bool,

    /// Label for the imported certificate object
    #[arg(long, default_value = "Self-signed certificate", value_name = "LABEL")]
    label: String,

    /// Replace an existing certificate with the same CKA_ID when importing
    #[arg(long, requires = "import")]
    replace: bool,
}

#[derive(Subcommand, Debug)]
enum KeyCommand {
    /// Export the token RSA public key as X.509 SubjectPublicKeyInfo
    Export(KeyExportArgs),
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("selector").args(["id", "label"]).required(true).multiple(false)))]
struct KeyExportArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the public key
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// Label of the public key
    #[arg(long, value_name = "LABEL")]
    label: Option<String>,

    /// Output file. Use - for stdout. Default: public-key.pem (or public-key.der).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Write DER instead of PEM
    #[arg(long)]
    der: bool,
}

#[derive(Subcommand, Debug)]
enum KeygenCommand {
    /// Generate an RSA keypair on the token
    Rsa(RsaKeygenArgs),

    /// Generate an EC keypair on the token when supported
    Ec(EcKeygenArgs),

    /// Generate a persistent AES key on the token for token-side encryption
    Aes(AesKeygenArgs),

    /// Explain why private-key import is not supported on this token
    ImportPrivate,
}

#[derive(Args, Debug)]
struct AesKeygenArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Label for the AES key object
    #[arg(long, default_value = "AES key", value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID in hex. Omit to generate a random ID.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// AES key size in bits. The token supports 128 and 256.
    #[arg(long, default_value_t = 256, value_name = "BITS")]
    bits: usize,
}

#[derive(Args, Debug)]
struct RsaKeygenArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Label for both key objects
    #[arg(long, default_value = "RSA key", value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID in hex. Omit to generate a random ID.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// RSA key size. The token supports 1024 or 2048.
    #[arg(long, default_value_t = 2048, value_name = "BITS")]
    bits: usize,
}

#[derive(Args, Debug)]
struct EcKeygenArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Label for both key objects
    #[arg(long, default_value = "EC key", value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID in hex. Omit to generate a random ID.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// Curve alias (p256, p384, p521, secp256k1) or exact curve name/OID
    #[arg(long, default_value = "p256", value_name = "CURVE")]
    curve: String,

    /// Try the EC call even when the module does not advertise CKM_EC_KEY_PAIR_GEN
    #[arg(long)]
    force: bool,
}

#[derive(Args, Debug)]
struct SignArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the private key
    #[arg(long, value_name = "HEX")]
    key_id: String,

    /// Signing mechanism
    #[arg(
        long,
        value_enum,
        default_value = "sha256-rsa-pkcs",
        ignore_case = true,
        value_name = "MECHANISM"
    )]
    mechanism: SignMechanism,

    /// Message text to sign
    #[arg(long, value_name = "TEXT", conflicts_with = "message_file")]
    message: Option<String>,

    /// Read the text message from a file. Use - for stdin.
    #[arg(long, value_name = "FILE", conflicts_with = "message")]
    message_file: Option<PathBuf>,

    /// Write the raw signature bytes to a file instead of writing base64 to stdout
    #[arg(long, value_name = "FILE")]
    signature_out: Option<PathBuf>,
}

#[allow(clippy::enum_variant_names)]
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum SignMechanism {
    Sha256RsaPkcs,
    Sha1RsaPkcs,
    Sha384RsaPkcs,
    Sha512RsaPkcs,
}

impl SignMechanism {
    fn token_name(self) -> &'static str {
        match self {
            Self::Sha256RsaPkcs => "SHA256-RSA-PKCS",
            Self::Sha1RsaPkcs => "SHA1-RSA-PKCS",
            Self::Sha384RsaPkcs => "SHA384-RSA-PKCS",
            Self::Sha512RsaPkcs => "SHA512-RSA-PKCS",
        }
    }
}

#[derive(Args, Debug)]
struct EncryptArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the RSA public key or AES secret key
    #[arg(long, value_name = "HEX")]
    key_id: String,

    /// Encryption mechanism
    #[arg(
        long,
        value_enum,
        default_value = "aes-cbc-pad",
        ignore_case = true,
        value_name = "MECHANISM"
    )]
    mechanism: CryptMechanism,

    /// Plaintext to encrypt (raw UTF-8 bytes)
    #[arg(long, value_name = "TEXT", conflicts_with = "message_file")]
    message: Option<String>,

    /// Read the plaintext from a file. Use - for stdin. Raw binary is allowed.
    #[arg(long, value_name = "FILE", conflicts_with = "message")]
    message_file: Option<PathBuf>,

    /// Write the raw ciphertext bytes to a file instead of writing base64 to stdout
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct DecryptArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the RSA private key or AES secret key
    #[arg(long, value_name = "HEX")]
    key_id: String,

    /// Encryption mechanism
    #[arg(
        long,
        value_enum,
        default_value = "aes-cbc-pad",
        ignore_case = true,
        value_name = "MECHANISM"
    )]
    mechanism: CryptMechanism,

    /// Base64 ciphertext to decrypt
    #[arg(long, value_name = "BASE64", conflicts_with = "ciphertext_file")]
    ciphertext: Option<String>,

    /// Read the raw ciphertext from a file. Use - for stdin.
    #[arg(long, value_name = "FILE", conflicts_with = "ciphertext")]
    ciphertext_file: Option<PathBuf>,

    /// Write the raw plaintext bytes to a file instead of writing base64 to stdout
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum CryptMechanism {
    RsaPkcs,
    AesCbcPad,
}

impl CryptMechanism {
    fn token_name(self) -> &'static str {
        match self {
            Self::RsaPkcs => "RSA-PKCS",
            Self::AesCbcPad => "AES-CBC-PAD",
        }
    }

    fn is_aes(self) -> bool {
        matches!(self, Self::AesCbcPad)
    }
}

#[derive(Subcommand, Debug)]
enum PinCommand {
    /// Change the user or SO PIN
    Change(PinChangeArgs),

    /// Show vendor PIN retry counters and flags (read-only)
    Info(PinInfoArgs),
}

#[derive(Args, Debug)]
struct PinChangeArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    /// PIN role to change
    #[arg(long, value_enum, default_value = "user", ignore_case = true)]
    role: PinRole,

    /// Current user/SO PIN
    #[arg(long, value_name = "PIN")]
    old_pin: Option<String>,

    /// New PIN (8 to 255 characters)
    #[arg(long, value_name = "PIN")]
    new_pin: Option<String>,
}

#[derive(Args, Debug)]
struct PinInfoArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum PinRole {
    User,
    So,
}

impl PinRole {
    fn token_name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::So => "so",
        }
    }

    fn env_names(self) -> &'static [&'static str] {
        match self {
            Self::User => &["QRSIGN_PIN"],
            Self::So => &["QRSIGN_SO_PIN", "QRSIGN_PIN"],
        }
    }

    fn prompt(self) -> &'static str {
        match self {
            Self::User => "Token user PIN",
            Self::So => "Token SO PIN",
        }
    }
}

#[derive(Subcommand, Debug)]
enum TokenCommand {
    /// Change the token label without reinitializing or erasing objects
    Label(TokenLabelArgs),
}

#[derive(Args, Debug)]
struct TokenLabelArgs {
    /// New token label (1 to 32 UTF-8 bytes)
    #[arg(value_name = "LABEL")]
    label: String,

    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    /// PIN role used to authorize the label change
    #[arg(long, value_enum, default_value = "user", ignore_case = true)]
    role: PinRole,

    /// PIN for the selected role. If omitted, the command prompts securely.
    #[arg(long, value_name = "PIN")]
    pin: Option<String>,
}

#[derive(Args, Debug)]
struct InitArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    /// Current SO PIN. For a blank token this becomes the SO PIN.
    /// On an initialized token C_InitToken does not change it; use
    /// `pin change --role so` after initialization to set a different SO PIN.
    #[arg(long, value_name = "PIN")]
    so_pin: Option<String>,

    /// New user PIN for the initialized token
    #[arg(long, value_name = "PIN")]
    user_pin: Option<String>,

    /// New token label (maximum 32 bytes)
    #[arg(long, default_value = "HYP2003", value_name = "LABEL")]
    label: String,

    /// Must be exactly INITIALIZE. This operation erases all token objects.
    #[arg(long, value_name = "INITIALIZE")]
    confirm: String,
}

#[derive(Serialize)]
struct InfoOutput {
    module_path: Option<String>,
    module_loaded: bool,
    module_error: Option<String>,
    module_hint: Option<String>,
    module_details: Option<String>,
    usb: Vec<UsbDongle>,
    slots: Vec<SlotSummary>,
}

#[derive(Serialize)]
struct CertShowOutput<'a> {
    pin_used: bool,
    certificate: &'a CertificateEntry,
}

#[derive(Serialize)]
struct KeyExportOutput {
    slot_id: u64,
    key_id_hex: String,
    label: Option<String>,
    key_type: &'static str,
    key_bits: usize,
    format: &'static str,
    output: String,
    pem: String,
    der_base64: String,
}

#[derive(Serialize)]
struct CsrOutput {
    slot_id: u64,
    key_id_hex: String,
    subject: String,
    signature_algorithm: &'static str,
    format: &'static str,
    output: String,
    pem: String,
    der_base64: String,
}

#[derive(Serialize)]
struct SelfSignedOutput {
    slot_id: u64,
    key_id_hex: String,
    format: &'static str,
    output: String,
    certificate: cert::ParsedCertificate,
    imported: Option<CertificateImportResult>,
}

#[cfg(unix)]
fn reset_sigpipe() {
    // Ordinary CLI behavior: let a closed pipe terminate output quietly instead
    // of panicking inside println!.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn reset_sigpipe() {}

fn main() {
    reset_sigpipe();
    let cli = Cli::parse();
    // Some argument-parsing layers can adjust process-wide signal state. Make
    // sure the normal CLI pipe behavior is in effect before producing output.
    reset_sigpipe();
    let json = cli.json;
    if let Err(error) = run(cli) {
        print_cli_error(&error, json);
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), AppError> {
    let Cli {
        module,
        json,
        command,
    } = cli;
    let module_path = resolve_module(module);

    match command {
        Command::Devices => cmd_devices(json),
        Command::Info => cmd_info(module_path.as_deref(), json),
        Command::Slots => cmd_slots(module_path.as_deref(), json),
        Command::Objects(args) => cmd_objects(module_path.as_deref(), args, json),
        Command::Curves => cmd_curves(json),
        Command::Cert(command) => cmd_cert(module_path.as_deref(), command, json),
        Command::Keygen(command) => cmd_keygen(module_path.as_deref(), command, json),
        Command::Key(command) => cmd_key(module_path.as_deref(), command, json),
        Command::Sign(args) => cmd_sign(module_path.as_deref(), args, json),
        Command::Encrypt(args) => cmd_encrypt(module_path.as_deref(), args, json),
        Command::Decrypt(args) => cmd_decrypt(module_path.as_deref(), args, json),
        Command::Pin(command) => cmd_pin(module_path.as_deref(), command, json),
        Command::Token(command) => cmd_token(module_path.as_deref(), command, json),
        Command::Init(args) => cmd_init(module_path.as_deref(), args, json),
    }
}

fn cmd_devices(json: bool) -> Result<(), AppError> {
    let devices = scan_usb_dongles();
    if json {
        print_json(&devices)
    } else {
        print_devices(&devices);
        Ok(())
    }
}

fn cmd_info(module: Option<&Path>, json: bool) -> Result<(), AppError> {
    let usb = scan_usb_dongles();
    let mut module_loaded = false;
    let mut module_error = None;
    let mut slots = Vec::new();

    match module {
        Some(path) => match TokenService::open(path.to_path_buf()) {
            Ok(service) => {
                module_loaded = true;
                match service.slots() {
                    Ok(reported) => slots = reported,
                    Err(error) => module_error = Some(error),
                }
            }
            Err(error) => module_error = Some(error),
        },
        None => {
            module_error = Some(
                AppError::new(
                    "module_not_found",
                    "No libcastle_v2.so.1.0.0 module was found.",
                )
                .with_hint(
                    "Pass --module, set QRSIGN_PKCS11_MODULE, or place the vendor library at ./vendor/libcastle_v2.so.1.0.0.",
                ),
            );
        }
    }

    if json {
        return print_json(&InfoOutput {
            module_path: module.map(|path| path.display().to_string()),
            module_loaded,
            module_error: module_error.as_ref().map(|error| error.message.clone()),
            module_hint: module_error.as_ref().and_then(|error| error.hint.clone()),
            module_details: module_error
                .as_ref()
                .and_then(|error| error.details.clone()),
            usb,
            slots,
        });
    }

    reset_sigpipe();
    println!("qrsign-cli {}", env!("CARGO_PKG_VERSION"));
    match module {
        Some(path) => println!("  Module: {}", path.display()),
        None => println!("  Module: not found"),
    }
    println!("  Loaded: {}", yes_no(module_loaded));
    if let Some(error) = &module_error {
        println!("  Module error: {}", error.message);
        if let Some(hint) = &error.hint {
            println!("  Hint: {hint}");
        }
        if let Some(details) = &error.details {
            println!("  Details: {details}");
        }
    }

    println!();
    print_devices(&usb);
    println!();
    if module_loaded {
        print_slots(&slots);
    } else {
        println!("Slots: unavailable because the PKCS#11 module is not loaded.");
    }
    Ok(())
}

fn cmd_slots(module: Option<&Path>, json: bool) -> Result<(), AppError> {
    let service = open_service(module)?;
    let slots = service.slots()?;
    if json {
        print_json(&slots)
    } else {
        print_slots(&slots);
        Ok(())
    }
}

fn cmd_objects(module: Option<&Path>, args: ObjectArgs, json: bool) -> Result<(), AppError> {
    let service = open_service(module)?;
    let pin = optional_pin(args.pin.pin);
    let objects = service.list_objects(args.slot, pin.as_deref())?;
    if json {
        print_json(&objects)
    } else {
        print_objects(&objects);
        Ok(())
    }
}

fn cmd_curves(json: bool) -> Result<(), AppError> {
    if json {
        return print_json(&CURVES);
    }
    reset_sigpipe();
    println!("EC curves accepted by `keygen ec` (aliases: p256, p384, p521, secp256k1):");
    for curve in CURVES {
        println!(
            "  {:<20} {:>3} bits  OID {}",
            curve.name, curve.bits, curve.oid
        );
    }
    Ok(())
}

fn cmd_cert(module: Option<&Path>, command: CertCommand, json: bool) -> Result<(), AppError> {
    match command {
        CertCommand::List(args) => {
            let service = open_service(module)?;
            let pin = optional_pin(args.pin.pin);
            let certificates = service.list_certificates(args.slot, pin.as_deref())?;
            if json {
                print_json(&certificates)
            } else {
                print_certificate_list(&certificates);
                Ok(())
            }
        }
        CertCommand::Show(args) => cmd_cert_show(module, args, json),
        CertCommand::Import(args) => cmd_cert_import(module, args, json),
        CertCommand::Csr(args) => cmd_cert_csr(module, args, json),
        CertCommand::SelfSign(args) => cmd_cert_self_sign(module, args, json),
    }
}

fn cmd_cert_show(module: Option<&Path>, args: CertShowArgs, json: bool) -> Result<(), AppError> {
    if json && args.pem {
        return Err(AppError::bad_request(
            "conflicting_output",
            "Use either --json or --pem, not both.",
        ));
    }

    let service = open_service(module)?;
    let pin = optional_pin(args.pin.pin);
    let certificates = service.list_certificates(args.slot, pin.as_deref())?;
    let certificate = select_certificate(&certificates, args.id.as_deref(), args.index)?;

    if args.pem {
        let parsed = certificate.certificate.as_ref().ok_or_else(|| {
            AppError::not_found(
                "certificate_not_parsed",
                "The selected certificate could not be parsed as X.509.",
            )
            .with_hint("Use `cert show` without --pem to see the parse error.")
        })?;
        reset_sigpipe();
        print!("{}", parsed.pem);
        return Ok(());
    }

    if let Some(path) = args.der_out.as_deref() {
        let parsed = certificate.certificate.as_ref().ok_or_else(|| {
            AppError::not_found(
                "certificate_not_parsed",
                "The selected certificate could not be parsed as X.509.",
            )
            .with_hint("Use `cert show` without --der-out to see the parse error.")
        })?;
        let der = STANDARD
            .decode(parsed.der_base64.as_bytes())
            .map_err(|error| {
                AppError::internal(format!(
                    "Could not decode the cached certificate DER: {error}"
                ))
            })?;
        fs::write(path, der).map_err(|error| {
            AppError::new(
                "file_write_error",
                format!("Could not write {}: {error}", path.display()),
            )
        })?;
        eprintln!("Wrote DER certificate to {}", path.display());
    }

    if json {
        print_json(&CertShowOutput {
            pin_used: certificates.pin_used,
            certificate,
        })
    } else {
        print_certificate_details(certificate, certificates.pin_used);
        Ok(())
    }
}

fn cmd_key(module: Option<&Path>, command: KeyCommand, json: bool) -> Result<(), AppError> {
    match command {
        KeyCommand::Export(args) => cmd_key_export(module, args, json),
    }
}

fn cmd_key_export(module: Option<&Path>, args: KeyExportArgs, json: bool) -> Result<(), AppError> {
    let service = open_service(module)?;
    let pin = optional_pin(args.pin.pin);
    let key = service.read_rsa_public_key(
        args.slot,
        pin.as_deref(),
        args.id.as_deref(),
        args.label.as_deref(),
    )?;
    let public_key = x509::rsa_public_key(&key)?;
    let artifact = x509::encode_spki(&public_key)?;

    let format = if args.der { "DER" } else { "PEM" };
    let default_name = if args.der {
        "public-key.der"
    } else {
        "public-key.pem"
    };
    let (output, to_stdout) =
        write_pki_output(args.out.as_deref(), default_name, &artifact, args.der, json)?;

    if json {
        return print_json(&KeyExportOutput {
            slot_id: key.slot_id,
            key_id_hex: key.id_hex,
            label: key.label,
            key_type: "RSA",
            key_bits: key.key_bits,
            format,
            output,
            pem: artifact.pem,
            der_base64: STANDARD.encode(&artifact.der),
        });
    }

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Exported RSA public key for CKA_ID {} on slot {}",
        key.id_hex, key.slot_id
    );
    if let Some(label) = &key.label {
        let _ = writeln!(summary, "  Label: {label}");
    }
    let _ = writeln!(summary, "  Size: {} bits", key.key_bits);
    let _ = writeln!(summary, "  Format: SPKI {format}");
    let _ = writeln!(summary, "  Output: {output}");
    emit_summary(&summary, to_stdout);
    Ok(())
}

fn cmd_cert_csr(module: Option<&Path>, args: CertCsrArgs, json: bool) -> Result<(), AppError> {
    x509::validate_subject(&args.subject)?;
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let key = service.read_rsa_public_key(args.slot, Some(&pin), Some(&args.id), None)?;
    let built = x509::build_csr(&service, args.slot, &pin, &key, &args.subject)?;

    let format = if args.der { "DER" } else { "PEM" };
    let default_name = if args.der {
        "request.der"
    } else {
        "request.csr"
    };
    let (output, to_stdout) = write_pki_output(
        args.out.as_deref(),
        default_name,
        &built.artifact,
        args.der,
        json,
    )?;

    if json {
        return print_json(&CsrOutput {
            slot_id: key.slot_id,
            key_id_hex: key.id_hex,
            subject: built.subject,
            signature_algorithm: "sha256WithRSAEncryption",
            format,
            output,
            pem: built.artifact.pem,
            der_base64: STANDARD.encode(&built.artifact.der),
        });
    }

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Created a PKCS#10 certificate signing request for CKA_ID {} on slot {}",
        key.id_hex, key.slot_id
    );
    let _ = writeln!(summary, "  Subject: {}", built.subject);
    let _ = writeln!(summary, "  Signature: sha256WithRSAEncryption");
    let _ = writeln!(summary, "  Format: {format}");
    let _ = writeln!(summary, "  Output: {output}");
    let _ = writeln!(
        summary,
        "Submit this CSR to your CA. The CA will issue the certificate for the token key."
    );
    emit_summary(&summary, to_stdout);
    Ok(())
}

fn cmd_cert_self_sign(
    module: Option<&Path>,
    args: CertSelfSignArgs,
    json: bool,
) -> Result<(), AppError> {
    if !(1..=3650).contains(&args.days) {
        return Err(AppError::bad_request(
            "invalid_validity",
            "The validity period must be between 1 and 3650 days.",
        ));
    }
    x509::validate_subject(&args.subject)?;

    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let key = service.read_rsa_public_key(args.slot, Some(&pin), Some(&args.id), None)?;
    let artifact =
        x509::build_self_signed(&service, args.slot, &pin, &key, &args.subject, args.days)?;
    let certificate = cert::parse_certificate(&artifact.der)?;

    let format = if args.der { "DER" } else { "PEM" };
    let default_name = if args.der {
        "selfsigned-cert.der"
    } else {
        "selfsigned-cert.pem"
    };
    let (output, to_stdout) =
        write_pki_output(args.out.as_deref(), default_name, &artifact, args.der, json)?;

    let imported = if args.import {
        Some(service.import_certificate(
            args.slot,
            &pin,
            &args.label,
            Some(&key.id_hex),
            &artifact.pem,
            Some("pem"),
            args.replace,
        )?)
    } else {
        None
    };

    if json {
        return print_json(&SelfSignedOutput {
            slot_id: key.slot_id,
            key_id_hex: key.id_hex,
            format,
            output,
            certificate,
            imported,
        });
    }

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Created a self-signed certificate for CKA_ID {} on slot {}",
        key.id_hex, key.slot_id
    );
    let _ = writeln!(summary, "  Subject: {}", certificate.subject);
    let _ = writeln!(summary, "  Issuer: {}", certificate.issuer);
    let _ = writeln!(summary, "  Serial: {}", certificate.serial);
    let _ = writeln!(
        summary,
        "  Validity: {} -> {}",
        certificate.not_before, certificate.not_after
    );
    let _ = writeln!(summary, "  SHA-256: {}", certificate.sha256_fingerprint);
    let _ = writeln!(summary, "  Format: {format}");
    let _ = writeln!(summary, "  Output: {output}");
    if let Some(result) = &imported {
        let _ = writeln!(
            summary,
            "  Imported onto the token with label {:?} and CKA_ID {}",
            result.label, result.id_hex
        );
    }
    let _ = writeln!(
        summary,
        "Note: a self-signed certificate is for local testing only. Public CAs and most applications will not trust it."
    );
    emit_summary(&summary, to_stdout);
    Ok(())
}

fn cmd_cert_import(
    module: Option<&Path>,
    args: CertImportArgs,
    json: bool,
) -> Result<(), AppError> {
    let (certificate_input, format) =
        read_certificate_source(args.file.as_deref(), args.pem.as_deref(), args.format)?;
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result = service.import_certificate(
        args.slot,
        &pin,
        &args.label,
        args.id.as_deref(),
        &certificate_input,
        format,
        args.replace,
    )?;

    if json {
        print_json(&result)
    } else {
        print_certificate_import(&result);
        Ok(())
    }
}

fn cmd_keygen(module: Option<&Path>, command: KeygenCommand, json: bool) -> Result<(), AppError> {
    match command {
        KeygenCommand::Rsa(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let result = service.generate_rsa_key(
                args.slot,
                &pin,
                &args.label,
                args.id.as_deref(),
                args.bits,
            )?;
            if json {
                print_json(&result)
            } else {
                print_key_generation(&result);
                Ok(())
            }
        }
        KeygenCommand::Ec(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let curve = normalize_curve(&args.curve);
            let result = service.generate_ec_key(
                args.slot,
                &pin,
                &args.label,
                args.id.as_deref(),
                &curve,
                args.force,
            )?;
            if json {
                print_json(&result)
            } else {
                print_key_generation(&result);
                Ok(())
            }
        }
        KeygenCommand::Aes(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let result = service.generate_aes_key(
                args.slot,
                &pin,
                &args.label,
                args.id.as_deref(),
                args.bits,
            )?;
            if json {
                print_json(&result)
            } else {
                print_aes_key_generation(&result);
                Ok(())
            }
        }
        KeygenCommand::ImportPrivate => Err(AppError::unprocessable(
            "private_key_import_unsupported",
            "This token does not accept externally generated private keys.",
        )
        .with_hint(
            "Generate a new keypair on the token, create a CSR for that public key, and import only the CA-issued certificate. The vendor module rejects private-key import with CKR_TEMPLATE_INCONSISTENT.",
        )),
    }
}

fn cmd_sign(module: Option<&Path>, args: SignArgs, json: bool) -> Result<(), AppError> {
    let message = read_message(args.message, args.message_file.as_deref())?;
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result = service.sign(
        args.slot,
        &pin,
        &args.key_id,
        &message,
        args.mechanism.token_name(),
    )?;

    if let Some(path) = args.signature_out.as_deref() {
        let signature = STANDARD
            .decode(result.signature_base64.as_bytes())
            .map_err(|error| {
                AppError::internal(format!("Could not decode the generated signature: {error}"))
            })?;
        fs::write(path, signature).map_err(|error| {
            AppError::new(
                "file_write_error",
                format!("Could not write {}: {error}", path.display()),
            )
        })?;
    }

    if json {
        print_json(&result)
    } else if args.signature_out.is_some() {
        eprintln!(
            "Signed {} bytes with CKA_ID {} using {} and wrote the raw signature.",
            result.signature_bytes, result.key_id_hex, result.mechanism
        );
        eprintln!("Message SHA-256: {}", result.message_sha256);
        Ok(())
    } else {
        reset_sigpipe();
        println!("{}", result.signature_base64);
        eprintln!(
            "Signed {} bytes with CKA_ID {} using {}.",
            result.signature_bytes, result.key_id_hex, result.mechanism
        );
        eprintln!("Message SHA-256: {}", result.message_sha256);
        Ok(())
    }
}

fn cmd_encrypt(module: Option<&Path>, args: EncryptArgs, json: bool) -> Result<(), AppError> {
    let plaintext = read_binary_message(args.message, args.message_file.as_deref())?;
    let service = open_service(module)?;
    let result = if args.mechanism.is_aes() {
        let pin = optional_pin(args.pin.pin);
        service.encrypt_aes(args.slot, pin.as_deref(), &args.key_id, &plaintext)?
    } else {
        service.encrypt(
            args.slot,
            &args.key_id,
            &plaintext,
            args.mechanism.token_name(),
        )?
    };

    if let Some(path) = args.out.as_deref() {
        let ciphertext = STANDARD
            .decode(result.ciphertext_base64.as_bytes())
            .map_err(|error| {
                AppError::internal(format!(
                    "Could not decode the generated ciphertext: {error}"
                ))
            })?;
        fs::write(path, ciphertext).map_err(|error| {
            AppError::new(
                "file_write_error",
                format!("Could not write {}: {error}", path.display()),
            )
        })?;
    }

    if json {
        print_json(&result)
    } else if args.out.is_some() {
        eprintln!(
            "Encrypted {} bytes with CKA_ID {} using {} and wrote the raw ciphertext.",
            result.plaintext_bytes, result.key_id_hex, result.mechanism
        );
        eprintln!("Ciphertext size: {} bytes", result.ciphertext_bytes);
        Ok(())
    } else {
        reset_sigpipe();
        println!("{}", result.ciphertext_base64);
        eprintln!(
            "Encrypted {} bytes with CKA_ID {} using {}.",
            result.plaintext_bytes, result.key_id_hex, result.mechanism
        );
        eprintln!("Ciphertext size: {} bytes", result.ciphertext_bytes);
        Ok(())
    }
}

fn cmd_decrypt(module: Option<&Path>, args: DecryptArgs, json: bool) -> Result<(), AppError> {
    let ciphertext = read_ciphertext(args.ciphertext, args.ciphertext_file.as_deref())?;
    let service = open_service(module)?;
    let result = if args.mechanism.is_aes() {
        // Persistent (CKA_TOKEN) AES keys can only be decrypted in a logged-in
        // session; the vendor module reports the missing login as
        // CKR_SESSION_HANDLE_INVALID. Always obtain the user PIN here.
        let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
        service.decrypt_aes(args.slot, Some(&pin), &args.key_id, &ciphertext)?
    } else {
        let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
        service.decrypt(
            args.slot,
            &pin,
            &args.key_id,
            &ciphertext,
            args.mechanism.token_name(),
        )?
    };

    if let Some(path) = args.out.as_deref() {
        let plaintext = STANDARD
            .decode(result.plaintext_base64.as_bytes())
            .map_err(|error| {
                AppError::internal(format!("Could not decode the decrypted plaintext: {error}"))
            })?;
        fs::write(path, plaintext).map_err(|error| {
            AppError::new(
                "file_write_error",
                format!("Could not write {}: {error}", path.display()),
            )
        })?;
    }

    if json {
        print_json(&result)
    } else if args.out.is_some() {
        eprintln!(
            "Decrypted {} bytes with CKA_ID {} using {} and wrote the raw plaintext.",
            result.ciphertext_bytes, result.key_id_hex, result.mechanism
        );
        eprintln!("Plaintext size: {} bytes", result.plaintext_bytes);
        Ok(())
    } else {
        reset_sigpipe();
        println!("{}", result.plaintext_base64);
        eprintln!(
            "Decrypted {} bytes with CKA_ID {} using {}.",
            result.ciphertext_bytes, result.key_id_hex, result.mechanism
        );
        eprintln!("Plaintext size: {} bytes", result.plaintext_bytes);
        Ok(())
    }
}

fn cmd_pin(module: Option<&Path>, command: PinCommand, json: bool) -> Result<(), AppError> {
    match command {
        PinCommand::Change(args) => {
            let service = open_service(module)?;
            let old_pin = resolve_pin(
                args.old_pin,
                &["QRSIGN_OLD_PIN", "QRSIGN_PIN"],
                "Current user/SO PIN",
                "--old-pin",
            )?;
            let new_pin =
                resolve_new_pin(args.new_pin, &["QRSIGN_NEW_PIN"], "New PIN", "--new-pin")?;
            let result =
                service.change_pin(args.slot, args.role.token_name(), &old_pin, &new_pin)?;
            if json {
                print_json(&result)
            } else {
                print_pin_change(&result);
                Ok(())
            }
        }
        PinCommand::Info(args) => {
            let service = open_service(module)?;
            let info = service.get_pin_info(args.slot)?;
            if json {
                print_json(&info)
            } else {
                print_pin_info(&info);
                Ok(())
            }
        }
    }
}

fn cmd_token(module: Option<&Path>, command: TokenCommand, json: bool) -> Result<(), AppError> {
    match command {
        TokenCommand::Label(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin, args.role.env_names(), args.role.prompt(), "--pin")?;
            let result =
                service.set_token_label(args.slot, args.role.token_name(), &pin, &args.label)?;
            if json {
                print_json(&result)
            } else {
                print_token_label(&result);
                Ok(())
            }
        }
    }
}

fn cmd_init(module: Option<&Path>, args: InitArgs, json: bool) -> Result<(), AppError> {
    if args.confirm != "INITIALIZE" {
        return Err(AppError::bad_request(
            "confirmation_required",
            "Token initialization is destructive.",
        )
        .with_hint("Pass --confirm INITIALIZE exactly (case-sensitive)."));
    }

    let service = open_service(module)?;
    let so_pin = resolve_pin(
        args.so_pin,
        &["QRSIGN_SO_PIN"],
        "SO PIN (current, or new for a blank token)",
        "--so-pin",
    )?;
    let user_pin = resolve_new_pin(
        args.user_pin,
        &["QRSIGN_USER_PIN", "QRSIGN_NEW_PIN"],
        "New user PIN",
        "--user-pin",
    )?;

    eprintln!(
        "WARNING: initializing slot {} will erase all certificates, keys, and token objects.",
        args.slot
    );
    let result = service.init_token(args.slot, &so_pin, &user_pin, &args.label, &args.confirm)?;
    if json {
        print_json(&result)
    } else {
        print_init(&result);
        Ok(())
    }
}

fn open_service(module: Option<&Path>) -> Result<TokenService, AppError> {
    let path = module.ok_or_else(|| {
        AppError::new(
            "module_not_found",
            "No libcastle_v2.so.1.0.0 module was found.",
        )
        .with_hint(
            "Pass --module, set QRSIGN_PKCS11_MODULE, or place the vendor library at ./vendor/libcastle_v2.so.1.0.0.",
        )
        .with_details(
            "Searched: ./vendor/, $CARGO_MANIFEST_DIR/vendor/, /usr/lib/, ../qrsign/vendor/, ../token-sign-web/vendor/, and ../hyp2003/.",
        )
    })?;
    TokenService::open(path.to_path_buf())
}

fn resolve_module(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit
        .or_else(|| env::var_os("QRSIGN_PKCS11_MODULE").map(PathBuf::from))
        .or_else(discover_module)
}

fn discover_module() -> Option<PathBuf> {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();

    let candidates = [
        cwd.join("vendor/libcastle_v2.so.1.0.0"),
        manifest.join("vendor/libcastle_v2.so.1.0.0"),
        PathBuf::from("/usr/lib/libcastle_v2.so.1.0.0"),
        cwd.join("../qrsign/vendor/libcastle_v2.so.1.0.0"),
        manifest.join("../qrsign/vendor/libcastle_v2.so.1.0.0"),
        cwd.join("../token-sign-web/vendor/libcastle_v2.so.1.0.0"),
        manifest.join("../token-sign-web/vendor/libcastle_v2.so.1.0.0"),
        cwd.join("../hyp2003/libcastle_v2.so.1.0.0"),
        manifest.join("../hyp2003/libcastle_v2.so.1.0.0"),
    ];

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .and_then(|candidate| candidate.canonicalize().ok())
}

fn optional_pin(explicit: Option<String>) -> Option<String> {
    explicit
        .or_else(|| env::var("QRSIGN_PIN").ok())
        .filter(|pin| !pin.is_empty())
}

fn resolve_pin(
    explicit: Option<String>,
    env_names: &[&str],
    prompt: &str,
    explicit_flag: &str,
) -> Result<String, AppError> {
    if let Some(pin) = explicit {
        if pin.is_empty() {
            return Err(empty_pin_error(prompt));
        }
        return Ok(pin);
    }
    if let Some(pin) = pin_from_environment(env_names) {
        return Ok(pin);
    }
    let pin = rpassword::prompt_password(format!("{prompt}: ")).map_err(|error| {
        AppError::new("pin_prompt_failed", format!("Could not read {prompt}: {error}")).with_hint(
            format!("Pass {explicit_flag}, set the corresponding environment variable, or run in an interactive terminal."),
        )
    })?;
    if pin.is_empty() {
        return Err(empty_pin_error(prompt));
    }
    Ok(pin)
}

fn resolve_new_pin(
    explicit: Option<String>,
    env_names: &[&str],
    prompt: &str,
    explicit_flag: &str,
) -> Result<String, AppError> {
    if let Some(pin) = explicit {
        if pin.is_empty() {
            return Err(empty_pin_error(prompt));
        }
        return Ok(pin);
    }
    if let Some(pin) = pin_from_environment(env_names) {
        return Ok(pin);
    }
    let first = rpassword::prompt_password(format!("{prompt}: ")).map_err(|error| {
        AppError::new("pin_prompt_failed", format!("Could not read {prompt}: {error}")).with_hint(
            format!("Pass {explicit_flag}, set the corresponding environment variable, or run in an interactive terminal."),
        )
    })?;
    let second = rpassword::prompt_password("Confirm new PIN: ").map_err(|error| {
        AppError::new(
            "pin_prompt_failed",
            format!("Could not read the PIN confirmation: {error}"),
        )
    })?;
    if first != second {
        return Err(AppError::bad_request(
            "pin_mismatch",
            "The PIN confirmation did not match.",
        ));
    }
    if first.is_empty() {
        return Err(empty_pin_error(prompt));
    }
    Ok(first)
}

fn pin_from_environment(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(pin) = env::var(name)
            && !pin.is_empty()
        {
            return Some(pin);
        }
    }
    None
}

fn empty_pin_error(prompt: &str) -> AppError {
    AppError::bad_request("pin_required", format!("{prompt} cannot be empty."))
}

fn read_message(message: Option<String>, file: Option<&Path>) -> Result<String, AppError> {
    if let Some(message) = message {
        return Ok(message);
    }
    let bytes = match file {
        Some(path) => read_input_bytes(path, "message")?,
        None => read_stdin_bytes("message")?,
    };
    String::from_utf8(bytes).map_err(|_| {
        AppError::bad_request(
            "invalid_message",
            "The message is not valid UTF-8 text.",
        )
        .with_hint("This CLI signs text messages. Use the web application or a PKCS#11 tool for arbitrary binary input.")
    })
}

fn read_binary_message(message: Option<String>, file: Option<&Path>) -> Result<Vec<u8>, AppError> {
    if let Some(message) = message {
        return Ok(message.into_bytes());
    }
    match file {
        Some(path) => read_input_bytes(path, "plaintext"),
        None => read_stdin_bytes("plaintext"),
    }
}

fn read_ciphertext(ciphertext: Option<String>, file: Option<&Path>) -> Result<Vec<u8>, AppError> {
    if let Some(text) = ciphertext {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(AppError::bad_request(
                "invalid_ciphertext",
                "The base64 ciphertext is empty.",
            ));
        }
        return STANDARD.decode(trimmed).map_err(|error| {
            AppError::bad_request(
                "invalid_ciphertext",
                format!("The ciphertext is not valid base64: {error}"),
            )
            .with_hint(
                "Pass base64 with --ciphertext, or raw ciphertext bytes with --ciphertext-file.",
            )
        });
    }
    match file {
        Some(path) => read_input_bytes(path, "ciphertext"),
        None => read_stdin_bytes("ciphertext"),
    }
}

fn read_certificate_source(
    file: Option<&Path>,
    pem: Option<&str>,
    format: CertFormat,
) -> Result<(String, Option<&'static str>), AppError> {
    if let Some(text) = pem {
        if format == CertFormat::Der {
            return Err(AppError::bad_request(
                "conflicting_format",
                "Cannot combine --pem with --format der.",
            ));
        }
        return Ok((text.to_string(), format.token_format()));
    }

    let bytes = match file {
        Some(path) => read_input_bytes(path, "certificate")?,
        None => read_stdin_bytes("certificate")?,
    };

    match format {
        CertFormat::Pem | CertFormat::Base64 => {
            let text = String::from_utf8(bytes).map_err(|_| {
                AppError::bad_request(
                    "invalid_certificate_input",
                    "The certificate input is not UTF-8 text.",
                )
                .with_hint("Use --format der or --format auto for a raw DER file.")
            })?;
            Ok((text, format.token_format()))
        }
        CertFormat::Der => Ok((STANDARD.encode(bytes), Some("base64"))),
        CertFormat::Auto => {
            if let Ok(text) = String::from_utf8(bytes.clone()) {
                if text.contains("BEGIN CERTIFICATE") || looks_like_base64(&text) {
                    Ok((text, None))
                } else if bytes.first() == Some(&0x30) {
                    Ok((STANDARD.encode(bytes), Some("base64")))
                } else {
                    Ok((text, None))
                }
            } else {
                Ok((STANDARD.encode(bytes), Some("base64")))
            }
        }
    }
}

fn looks_like_base64(text: &str) -> bool {
    let text = text.trim();
    !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "+/=\r\n\t ".contains(character))
}

fn read_input_bytes(path: &Path, what: &str) -> Result<Vec<u8>, AppError> {
    if path.as_os_str() == "-" {
        return read_stdin_bytes(what);
    }
    fs::read(path).map_err(|error| {
        AppError::new(
            "file_read_error",
            format!("Could not read {what} file {}: {error}", path.display()),
        )
    })
}

fn read_stdin_bytes(what: &str) -> Result<Vec<u8>, AppError> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .read_to_end(&mut bytes)
        .map_err(|error| {
            AppError::new(
                "stdin_read_error",
                format!("Could not read {what} from stdin: {error}"),
            )
        })?;
    Ok(bytes)
}

fn select_certificate<'a>(
    list: &'a CertificateList,
    id: Option<&str>,
    index: Option<usize>,
) -> Result<&'a CertificateEntry, AppError> {
    if let Some(id) = id {
        let wanted = format_hex_id(&parse_hex_id(id)?);
        return list
            .certificates
            .iter()
            .find(|entry| entry.id_hex.as_deref() == Some(wanted.as_str()))
            .ok_or_else(|| {
                AppError::not_found(
                    "certificate_not_found",
                    format!("No certificate with CKA_ID {wanted} exists on this token."),
                )
                .with_hint("Run `cert list` to see the available CKA_ID values.")
            });
    }

    if let Some(index) = index {
        if index == 0 {
            return Err(AppError::bad_request(
                "invalid_index",
                "Certificate indexes are one-based.",
            ));
        }
        return list.certificates.get(index - 1).ok_or_else(|| {
            AppError::not_found(
                "certificate_not_found",
                format!(
                    "Certificate index {index} is out of range; the token has {} certificate(s).",
                    list.certificates.len()
                ),
            )
            .with_hint("Run `cert list` to see the available indexes.")
        });
    }

    match list.certificates.as_slice() {
        [entry] => Ok(entry),
        [] => Err(AppError::not_found(
            "certificate_not_found",
            format!("No certificates were found on slot {}.", list.slot_id),
        )),
        entries => Err(AppError::bad_request(
            "certificate_ambiguous",
            "Multiple certificates exist; select one with --id or --index.",
        )
        .with_details(
            entries
                .iter()
                .enumerate()
                .map(|(index, entry)| {
                    format!(
                        "[{}] CKA_ID {}  {}",
                        index + 1,
                        entry.id_hex.as_deref().unwrap_or("(none)"),
                        entry.label.as_deref().unwrap_or("(unlabeled)")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )),
    }
}

fn normalize_curve(value: &str) -> String {
    for curve in CURVES {
        if value.eq_ignore_ascii_case(curve.name) || value.eq_ignore_ascii_case(curve.oid) {
            return curve.name.to_string();
        }
    }
    match value.trim().to_ascii_lowercase().as_str() {
        "p256" | "p-256" | "prime256v1" | "secp256r1" => "P-256 (prime256v1)".to_string(),
        "p384" | "p-384" | "secp384r1" => "P-384 (secp384r1)".to_string(),
        "p521" | "p-521" | "secp521r1" => "P-521 (secp521r1)".to_string(),
        "k256" | "secp256k1" => "secp256k1".to_string(),
        _ => value.trim().to_string(),
    }
}

fn write_pki_output(
    explicit: Option<&Path>,
    default_name: &str,
    artifact: &x509::BuiltArtifact,
    der: bool,
    json: bool,
) -> Result<(String, bool), AppError> {
    let path = explicit
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(default_name));

    if path == Path::new("-") {
        if !json {
            if der {
                io::stdout().write_all(&artifact.der).map_err(|error| {
                    AppError::new(
                        "file_write_error",
                        format!("Could not write DER data to stdout: {error}"),
                    )
                })?;
            } else {
                reset_sigpipe();
                print!("{}", artifact.pem);
            }
            io::stdout().flush().map_err(|error| {
                AppError::new(
                    "file_write_error",
                    format!("Could not flush stdout: {error}"),
                )
            })?;
        }
        return Ok(("-".to_string(), true));
    }

    let bytes: &[u8] = if der {
        &artifact.der
    } else {
        artifact.pem.as_bytes()
    };
    fs::write(&path, bytes).map_err(|error| {
        AppError::new(
            "file_write_error",
            format!("Could not write {}: {error}", path.display()),
        )
    })?;
    Ok((path.display().to_string(), false))
}

fn emit_summary(summary: &str, to_stdout: bool) {
    if to_stdout {
        eprint!("{summary}");
    } else {
        print!("{summary}");
    }
}

fn print_json<T: Serialize + ?Sized>(value: &T) -> Result<(), AppError> {
    reset_sigpipe();
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| AppError::internal(format!("Could not encode JSON output: {error}")))?;
    println!("{text}");
    Ok(())
}

fn print_cli_error(error: &AppError, json: bool) {
    reset_sigpipe();
    if json {
        let body = serde_json::json!({
            "ok": false,
            "code": error.code,
            "error": error.message,
            "hint": error.hint,
            "details": error.details,
        });
        match serde_json::to_string_pretty(&body) {
            Ok(text) => eprintln!("{text}"),
            Err(_) => eprintln!("error[{}]: {}", error.code, error.message),
        }
        return;
    }
    eprintln!("error[{}]: {}", error.code, error.message);
    if let Some(hint) = &error.hint {
        eprintln!("  hint: {hint}");
    }
    if let Some(details) = &error.details {
        eprintln!("  details: {details}");
    }
}

fn print_devices(devices: &[UsbDongle]) {
    reset_sigpipe();
    if devices.is_empty() {
        println!("No Feitian/Hypersecu (096e/2ccf) USB dongles were found.");
        return;
    }

    println!("Feitian/Hypersecu USB dongles ({})", devices.len());
    for (index, device) in devices.iter().enumerate() {
        println!(
            "  [{}] {}:{}  {}",
            index + 1,
            device.vendor_id,
            device.product_id,
            device.product.as_deref().unwrap_or("(unknown product)")
        );
        if let Some(manufacturer) = &device.manufacturer {
            println!("      Manufacturer: {manufacturer}");
        }
        if let Some(serial) = &device.serial {
            println!("      Serial: {serial}");
        }
        if let Some(node) = &device.device_node {
            println!(
                "      Node: {node} ({})",
                if device.device_node_exists {
                    "present"
                } else {
                    "missing"
                }
            );
        }
        println!(
            "      Sysfs: {}  supported: {}",
            device.sysfs_name,
            yes_no(device.supported)
        );
    }
}

fn print_slots(slots: &[SlotSummary]) {
    reset_sigpipe();
    if slots.is_empty() {
        println!("No PKCS#11 slots were reported.");
        return;
    }

    for slot in slots {
        println!(
            "Slot {}  {}  [{}]",
            slot.slot_id, slot.slot_description, slot.slot_manufacturer
        );
        println!(
            "  Token present: {}  removable: {}  hardware: {}",
            yes_no(slot.token_present),
            yes_no(slot.removable_device),
            yes_no(slot.hardware_slot)
        );
        if let Some(token) = &slot.token {
            println!(
                "  Token: {} by {} (model {})",
                token.label, token.manufacturer, token.model
            );
            println!(
                "  Serial: {}  hardware: {}  firmware: {}",
                token.serial, token.hardware_version, token.firmware_version
            );
            println!(
                "  PIN length: {}..={}  user PIN initialized: {}  login required: {}",
                token.min_pin_length,
                token.max_pin_length,
                yes_no(token.user_pin_initialized),
                yes_no(token.login_required)
            );
            if !token.flags.is_empty() {
                println!("  Flags: {}", token.flags.join(", "));
            }
        }
        if let Some(error) = &slot.token_error {
            println!("  Token error: {error}");
        }
        println!(
            "  EC key generation advertised: {}",
            yes_no(slot.ec_keygen_supported)
        );
        if !slot.mechanisms.is_empty() {
            println!(
                "  Mechanisms ({}): {}",
                slot.mechanisms.len(),
                slot.mechanisms.join(", ")
            );
        }
        if let Some(error) = &slot.mechanism_error {
            println!("  Mechanism error: {error}");
        }
        println!();
    }
}

fn print_objects(objects: &ObjectList) {
    reset_sigpipe();
    println!(
        "Slot {}  {}",
        objects.slot_id,
        objects.token_label.as_deref().unwrap_or("(unknown token)")
    );
    println!(
        "PIN: {}",
        if objects.pin_used {
            "used (private keys visible)"
        } else {
            "not supplied (private keys may be hidden)"
        }
    );
    println!();
    println!("Certificates ({})", objects.certificates.len());
    if objects.certificates.is_empty() {
        println!("  (none)");
    } else {
        for (index, certificate) in objects.certificates.iter().enumerate() {
            print_certificate_summary(certificate, index + 1, objects.pin_used);
        }
    }

    println!();
    println!("Public keys ({})", objects.public_keys.len());
    if objects.public_keys.is_empty() {
        println!("  (none)");
    } else {
        for (index, key) in objects.public_keys.iter().enumerate() {
            print_key_summary(key, index + 1);
        }
    }

    println!();
    println!("Private keys ({})", objects.private_keys.len());
    if objects.private_keys.is_empty() {
        println!("  (none visible)");
    } else {
        for (index, key) in objects.private_keys.iter().enumerate() {
            print_key_summary(key, index + 1);
        }
    }

    println!();
    println!("Secret keys ({})", objects.secret_keys.len());
    if objects.secret_keys.is_empty() {
        println!("  (none visible)");
    } else {
        for (index, key) in objects.secret_keys.iter().enumerate() {
            print_key_summary(key, index + 1);
        }
    }

    print_warnings(&objects.warnings);
}

fn print_certificate_list(list: &CertificateList) {
    reset_sigpipe();
    println!(
        "Slot {}  {}",
        list.slot_id,
        list.token_label.as_deref().unwrap_or("(unknown token)")
    );
    println!(
        "PIN: {}",
        if list.pin_used {
            "used (private-key matching checked)"
        } else {
            "not supplied (private-key matching not checked)"
        }
    );
    println!("Certificates ({})", list.certificates.len());
    if list.certificates.is_empty() {
        println!("  (none)");
    } else {
        for (index, certificate) in list.certificates.iter().enumerate() {
            print_certificate_summary(certificate, index + 1, list.pin_used);
        }
    }
    print_warnings(&list.warnings);
}

fn print_certificate_summary(entry: &CertificateEntry, index: usize, pin_used: bool) {
    println!(
        "  [{index}] CKA_ID {}  {}",
        entry.id_hex.as_deref().unwrap_or("(none)"),
        entry.label.as_deref().unwrap_or("(unlabeled)")
    );
    if let Some(certificate) = &entry.certificate {
        println!("      Subject: {}", certificate.subject);
        println!("      Issuer:  {}", certificate.issuer);
        println!(
            "      Validity: {} -> {} ({})",
            certificate.not_before,
            certificate.not_after,
            if certificate.expired {
                "expired"
            } else {
                "valid"
            }
        );
        println!(
            "      Key: {} {}  signature: {}",
            certificate.key_algorithm,
            certificate
                .key_bits
                .map(|bits| format!("{bits} bits"))
                .unwrap_or_else(|| "unknown size".to_string()),
            certificate.signature_algorithm
        );
        println!("      SHA-256: {}", certificate.sha256_fingerprint);
    } else if let Some(error) = &entry.parse_error {
        println!("      Parse error: {error}");
    }
    println!("      Private key: {}", private_key_status(entry, pin_used));
}

fn print_certificate_details(entry: &CertificateEntry, pin_used: bool) {
    reset_sigpipe();
    println!(
        "Certificate CKA_ID {}  {}",
        entry.id_hex.as_deref().unwrap_or("(none)"),
        entry.label.as_deref().unwrap_or("(unlabeled)")
    );
    println!("  Private key: {}", private_key_status(entry, pin_used));

    match &entry.certificate {
        Some(certificate) => {
            println!("  Subject: {}", certificate.subject);
            if let Some(common_name) = &certificate.subject_cn {
                println!("  Subject CN: {common_name}");
            }
            println!("  Issuer: {}", certificate.issuer);
            println!("  Serial: {}", certificate.serial);
            println!(
                "  Validity: {} -> {} ({})",
                certificate.not_before,
                certificate.not_after,
                if certificate.expired {
                    "expired"
                } else {
                    "valid"
                }
            );
            println!(
                "  Public key: {} {} bits",
                certificate.key_algorithm,
                certificate
                    .key_bits
                    .map(|bits| bits.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            );
            println!("  Signature: {}", certificate.signature_algorithm);
            println!("  Self-signed: {}", yes_no(certificate.self_signed));
            println!("  SHA-256 fingerprint: {}", certificate.sha256_fingerprint);
        }
        None => println!(
            "  Parse error: {}",
            entry
                .parse_error
                .as_deref()
                .unwrap_or("The certificate could not be parsed.")
        ),
    }
}

fn private_key_status(entry: &CertificateEntry, pin_used: bool) -> String {
    if entry.has_private_key {
        format!(
            "matches {}",
            entry
                .private_key_label
                .as_deref()
                .unwrap_or("a token private key")
        )
    } else if pin_used {
        "no matching private key".to_string()
    } else {
        "not checked (supply --pin or set QRSIGN_PIN)".to_string()
    }
}

fn print_key_summary(key: &KeySummary, index: usize) {
    println!(
        "  [{index}] CKA_ID {}  {}",
        key.id_hex.as_deref().unwrap_or("(none)"),
        key.label.as_deref().unwrap_or("(unlabeled)")
    );
    println!("      Type: {}", key_type_text(key));
    if !key.usage.is_empty() {
        println!("      Usage: {}", key.usage.join(", "));
    }
    if !key.access.is_empty() {
        println!("      Access: {}", key.access.join(", "));
    }
    if let Some(params) = &key.ec_params_der_hex {
        println!("      EC parameters (DER hex): {params}");
    }
}

fn key_type_text(key: &KeySummary) -> String {
    let key_type = key
        .key_type
        .as_deref()
        .unwrap_or("unknown")
        .trim_start_matches("CKK_");
    match key.key_bits {
        Some(bits) => format!("{key_type} {bits} bits"),
        None => key_type.to_string(),
    }
}

fn print_key_generation(result: &KeyGenerationResult) {
    reset_sigpipe();
    println!(
        "Generated {} keypair on slot {}",
        result.key_type, result.slot_id
    );
    println!("  CKA_ID: {}", result.id_hex);
    println!("  Label: {}", result.label);
    println!(
        "  Key size: {}",
        result
            .key_bits
            .map(|bits| format!("{bits} bits"))
            .unwrap_or_else(|| "unknown".to_string())
    );
    println!("  Mechanism: {}", result.mechanism);
    if let Some(public_key) = &result.public_key {
        println!("  Public key:");
        print_key_summary(public_key, 1);
    }
    if let Some(private_key) = &result.private_key {
        println!("  Private key:");
        print_key_summary(private_key, 1);
    }
    println!("Issue or import a certificate for the public key before signing.");
}

fn print_aes_key_generation(result: &AesKeyGenerationResult) {
    reset_sigpipe();
    println!(
        "Generated {} key on slot {}",
        result.key_type, result.slot_id
    );
    println!("  CKA_ID: {}", result.id_hex);
    println!("  Label: {}", result.label);
    println!("  Key size: {} bits", result.key_bits);
    println!("  Mechanism: {}", result.mechanism);
    if let Some(key) = &result.key {
        print_key_summary(key, 1);
    }
    println!(
        "Encrypt with: qrsign-cli encrypt --mechanism aes-cbc-pad --key-id {} --message ...",
        result.id_hex
    );
}

fn print_certificate_import(result: &CertificateImportResult) {
    reset_sigpipe();
    println!(
        "Imported certificate on slot {} with CKA_ID {}",
        result.slot_id, result.id_hex
    );
    println!("  Label: {}", result.label);
    println!(
        "  Replaced existing certificates: {}",
        result.replaced_existing
    );
    println!("  Subject: {}", result.certificate.subject);
    println!("  Issuer: {}", result.certificate.issuer);
    println!("  SHA-256: {}", result.certificate.sha256_fingerprint);
}

fn print_pin_change(result: &PinChangeResult) {
    reset_sigpipe();
    println!("Changed {} PIN on slot {}.", result.role, result.slot_id);
}

fn print_pin_info(info: &PinInfo) {
    reset_sigpipe();
    println!("Vendor PIN information for slot {}", info.slot_id);
    if let Some(label) = &info.token_label {
        println!("  Token: {label}");
    }
    println!(
        "  SO PIN retry counter:   max {}, current {}",
        info.so_pin_max_retries, info.so_pin_current_counter
    );
    println!(
        "  User PIN retry counter: max {}, current {}",
        info.user_pin_max_retries, info.user_pin_current_counter
    );
    println!(
        "  PIN flags: {} (vendor-defined raw value)",
        info.pin_flags_hex
    );
    println!("Source: EP_GetPinInfo (vendor auxiliary API, no authentication).");
    println!(
        "The current counter is the vendor retry counter; it is normally the number of attempts left."
    );
}

fn print_token_label(result: &TokenLabelResult) {
    reset_sigpipe();
    if result.label_changed {
        println!(
            "Changed token label on slot {} from \"{}\" to \"{}\".",
            result.slot_id, result.old_label, result.new_label
        );
    } else {
        println!(
            "Token label on slot {} is already \"{}\"; EP_SetTokenLabel accepted the request.",
            result.slot_id, result.new_label
        );
    }
    println!("  Authorized role: {}", result.role);
    println!("  Token objects and certificates were not reinitialized or erased.");
}

fn print_init(result: &TokenInitResult) {
    reset_sigpipe();
    println!(
        "Initialized token on slot {} with label {}.",
        result.slot_id, result.label
    );
    println!(
        "  User PIN initialized: {}",
        yes_no(result.user_pin_initialized)
    );
    if let Some(token) = &result.token {
        println!(
            "  Token flags: {}",
            if token.flags.is_empty() {
                "(none)".to_string()
            } else {
                token.flags.join(", ")
            }
        );
    }
}

fn print_warnings(warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    println!();
    println!("Warnings:");
    for warning in warnings {
        println!("  - {warning}");
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}
