mod cert;
mod error;
mod pubkey;
mod sigfmt;
mod tlv;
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
    pubkey::parse_spki,
    token::{
        AesKeyGenerationResult, CURVES, CapabilitiesReport, CertificateEntry,
        CertificateImportResult, CertificateList, DataDeleteResult, DataGetResult, DataPutResult,
        HmacKeyGenerationResult, KeyGenerationResult, KeySummary, ObjectDeleteResult,
        ObjectLabelResult, ObjectList, PinChangeResult, PinInfo, PublicKeyImportResult,
        SlotSummary, TokenDevInfoResult, TokenInitResult, TokenLabelResult, TokenPublicKey,
        TokenService, TokenStateResult, TokenTimeoutResult, TokenTimeoutSetResult, VerifyKey,
        format_hex_id, format_object_refs, parse_hex_id,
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
  qrsign-cli data put --label \"note\" --application \"app\"
  qrsign-cli data get --label \"note\" --application \"app\"
  qrsign-cli data delete --label \"note\" --application \"app\" --dry-run
  qrsign-cli token devinfo
  qrsign-cli token timeout get
  qrsign-cli token state
  qrsign-cli token label \"My Token\" --role so

Use --help on any subcommand for its specific arguments.";

#[derive(Parser, Debug)]
#[command(
    name = "qrsign-cli",
    version,
    about = "Command-line PKCS#11 workbench for the Feitian ePass2003 / HYP2003",
    long_about = "A standalone command-line PKCS#11 workbench. It drives the vendor \
                  PKCS#11 module directly, lists and safely deletes/relabels token objects, \
                  stores CKO_DATA objects, generates RSA/EC/AES/HMAC keys, imports certificates \
                  and public keys, exports public keys, creates PKCS#10 requests and \
                  self-signed certificates, signs/verifies with RSA, ECDSA, or HMAC, digests, \
                  generates random bytes, encrypts and decrypts with RSA or token-backed AES, \
                  changes PINs, reads vendor PIN retry counters and auxiliary token metadata, \
                  renames the token without erasing objects, and can initialize the token with \
                  an explicit destructive-operation guard.",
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

    /// Show advertised, tested, and CLI-exposed mechanisms (three-state report)
    Capabilities(CapabilitiesArgs),

    /// List certificates, public keys, and private keys
    Objects(ObjectArgs),

    /// Safe object lifecycle operations
    #[command(subcommand)]
    Object(ObjectCommand),

    /// Store, retrieve, and delete CKO_DATA objects
    #[command(subcommand)]
    Data(DataCommand),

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

    /// Verify a signature with a token key or an external public key
    Verify(VerifyArgs),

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

    /// Compute a token-side hash (only CKM_SHA256 works on this firmware;
    /// a user PIN is required even though no key is involved)
    Digest(DigestArgs),

    /// Generate random bytes from the token's C_GenerateRandom
    Random(RandomArgs),

    /// Destructively initialize the token (requires --confirm INITIALIZE)
    Init(InitArgs),
}

#[derive(Args, Debug)]
struct DigestArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Digest mechanism. Only sha256 is implemented on this firmware;
    /// sha384/sha512 are advertised but rejected with a firmware-bug hint.
    #[arg(
        long,
        value_enum,
        default_value = "sha256",
        ignore_case = true,
        value_name = "MECHANISM"
    )]
    mechanism: DigestMechanism,

    /// Text to digest
    #[arg(long, value_name = "TEXT", conflicts_with = "message_file")]
    message: Option<String>,

    /// Read the data to digest from a file. Use - for stdin. Raw binary is allowed.
    #[arg(long, value_name = "FILE", conflicts_with = "message")]
    message_file: Option<PathBuf>,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum DigestMechanism {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestMechanism {
    fn token_name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Args, Debug)]
struct RandomArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    /// Number of random bytes to generate (1..=1024)
    #[arg(long, default_value_t = 32, value_name = "BYTES")]
    length: usize,

    /// Write the raw bytes to a file instead of writing hex to stdout
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ObjectArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    /// Show only objects of this class
    #[arg(long, value_enum, value_name = "CLASS")]
    class: Option<ObjectClassFilter>,

    #[command(flatten)]
    pin: PinOption,
}

#[derive(Args, Debug)]
struct CapabilitiesArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,
}

#[derive(Subcommand, Debug)]
enum ObjectCommand {
    /// Delete one object (or an explicitly opted-in key pair) with dry-run/list safety
    Delete(ObjectDeleteArgs),

    /// Relabel exactly one token object selected by CKA_ID or label
    SetLabel(ObjectSetLabelArgs),
}

#[derive(Args, Debug)]
struct ObjectSetLabelArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the object to relabel
    #[arg(long, value_name = "HEX", conflicts_with = "label")]
    id: Option<String>,

    /// Current label of the object to relabel
    #[arg(long, value_name = "LABEL", conflicts_with = "id")]
    label: Option<String>,

    /// Restrict the match to one object class (helps when --id is shared
    /// between a public and private key)
    #[arg(long, value_enum, value_name = "CLASS")]
    class: Option<ObjectClassFilter>,

    /// New label (1-64 bytes)
    #[arg(long, value_name = "LABEL")]
    new_label: String,
}

#[derive(Args, Debug)]
struct ObjectDeleteArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the object to delete
    #[arg(long, value_name = "HEX", conflicts_with = "label")]
    id: Option<String>,

    /// Label of the object to delete (certificates require --id instead)
    #[arg(long, value_name = "LABEL", conflicts_with = "id")]
    label: Option<String>,

    /// Restrict the match to one object class
    #[arg(long, value_enum, value_name = "CLASS")]
    class: Option<ObjectClassFilter>,

    /// Also delete the matching public/private key counterpart
    #[arg(long)]
    pair: bool,

    /// Show the exact objects that would be deleted without deleting them
    #[arg(long)]
    dry_run: bool,

    /// Actually delete the listed objects
    #[arg(long)]
    yes: bool,
}

#[derive(Subcommand, Debug)]
enum DataCommand {
    /// Store a persistent CKO_DATA object (private by default)
    Put(DataPutArgs),

    /// Read a CKO_DATA object value
    Get(DataGetArgs),

    /// Delete exactly one CKO_DATA object with dry-run/list safety
    Delete(DataDeleteArgs),
}

#[derive(Args, Debug)]
struct DataPutArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Object label (1-64 bytes)
    #[arg(long, value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID in hex. Omit to auto-generate a unique ID.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// Optional application name (CKA_APPLICATION, 1-64 bytes)
    #[arg(long, value_name = "TEXT")]
    application: Option<String>,

    /// Value text to store (raw UTF-8 bytes)
    #[arg(long, value_name = "TEXT", conflicts_with = "value_file")]
    value: Option<String>,

    /// Read the raw value bytes from a file. Use - for stdin. Binary is allowed.
    #[arg(long, value_name = "FILE", conflicts_with = "value")]
    value_file: Option<PathBuf>,

    /// Store the object as public (CKA_PRIVATE=false, readable without login)
    #[arg(long)]
    public: bool,

    /// Update an existing object with the same label+application in place
    #[arg(long)]
    replace: bool,
}

#[derive(Args, Debug)]
struct DataGetArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the data object
    #[arg(long, value_name = "HEX", conflicts_with = "label")]
    id: Option<String>,

    /// Label of the data object
    #[arg(long, value_name = "LABEL", conflicts_with = "id")]
    label: Option<String>,

    /// Application to disambiguate same-label objects (CKA_APPLICATION)
    #[arg(long, value_name = "TEXT")]
    application: Option<String>,

    /// Write the raw value bytes to a file instead of writing base64 to stdout
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct DataDeleteArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of the data object to delete
    #[arg(long, value_name = "HEX", conflicts_with = "label")]
    id: Option<String>,

    /// Label of the data object to delete
    #[arg(long, value_name = "LABEL", conflicts_with = "id")]
    label: Option<String>,

    /// Application to disambiguate same-label objects (CKA_APPLICATION)
    #[arg(long, value_name = "TEXT")]
    application: Option<String>,

    /// Show the exact object that would be deleted without deleting it
    #[arg(long)]
    dry_run: bool,

    /// Actually delete the listed object
    #[arg(long)]
    yes: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectClassFilter {
    Certificate,
    PublicKey,
    PrivateKey,
    SecretKey,
    Data,
}

impl ObjectClassFilter {
    fn token_name(self) -> &'static str {
        match self {
            Self::Certificate => "CKO_CERTIFICATE",
            Self::PublicKey => "CKO_PUBLIC_KEY",
            Self::PrivateKey => "CKO_PRIVATE_KEY",
            Self::SecretKey => "CKO_SECRET_KEY",
            Self::Data => "CKO_DATA",
        }
    }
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
    /// Export a token public key (RSA or EC) as X.509 SubjectPublicKeyInfo
    Export(KeyExportArgs),

    /// Import an external SubjectPublicKeyInfo as a persistent public key object
    ImportPublic(KeyImportPublicArgs),
}

#[derive(Args, Debug)]
struct KeyImportPublicArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Read the SubjectPublicKeyInfo from this file. Use - for stdin.
    /// PEM and DER are both accepted.
    #[arg(long, value_name = "FILE")]
    r#in: PathBuf,

    /// Label for the imported public key object
    #[arg(long, default_value = "Imported public key", value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID in hex. May match the CKA_ID of the corresponding
    /// private key. Omit to generate a globally unique random ID.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,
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

    /// Generate a persistent HMAC key on the token for token-side signing
    Hmac(HmacKeygenArgs),

    /// Explain why private-key import is not supported on this token
    ImportPrivate,
}

#[derive(Args, Debug)]
struct HmacKeygenArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Label for the HMAC key object
    #[arg(long, default_value = "HMAC key", value_name = "LABEL")]
    label: String,

    /// Explicit CKA_ID in hex. Omit to generate a random ID.
    #[arg(long, value_name = "HEX")]
    id: Option<String>,

    /// HMAC key size in bytes. The token accepts 16 to 64.
    #[arg(long, default_value_t = 32, value_name = "BYTES")]
    bytes: usize,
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

    /// Keep only the private key on the token; requires --export-public to save
    /// the public point first (the public object is destroyed after generation)
    #[arg(long, requires = "export_public")]
    private_only: bool,

    /// Write the public key (SPKI PEM, or DER with --der) to this file. Use -
    /// for stdout.
    #[arg(long, value_name = "FILE")]
    export_public: Option<PathBuf>,

    /// Write DER instead of PEM for --export-public
    #[arg(long, requires = "export_public")]
    der: bool,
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

    /// ECDSA signature encoding: p1363 (r||s) or der (SEQUENCE). Only valid with ECDSA mechanisms.
    #[arg(long, value_enum, ignore_case = true, value_name = "FORMAT")]
    format: Option<SignatureFormat>,
}

#[allow(clippy::enum_variant_names)]
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum SignMechanism {
    Sha256RsaPkcs,
    Sha1RsaPkcs,
    Sha384RsaPkcs,
    Sha512RsaPkcs,
    Sha256Ecdsa,
    Sha384Ecdsa,
    Sha512Ecdsa,
    Sha256Hmac,
    Sha384Hmac,
    Sha1Hmac,
}

impl SignMechanism {
    fn token_name(self) -> &'static str {
        match self {
            Self::Sha256RsaPkcs => "SHA256-RSA-PKCS",
            Self::Sha1RsaPkcs => "SHA1-RSA-PKCS",
            Self::Sha384RsaPkcs => "SHA384-RSA-PKCS",
            Self::Sha512RsaPkcs => "SHA512-RSA-PKCS",
            Self::Sha256Ecdsa => "SHA256-ECDSA",
            Self::Sha384Ecdsa => "SHA384-ECDSA",
            Self::Sha512Ecdsa => "SHA512-ECDSA",
            Self::Sha256Hmac => "SHA256-HMAC",
            Self::Sha384Hmac => "SHA384-HMAC",
            Self::Sha1Hmac => "SHA1-HMAC",
        }
    }

    fn is_ecdsa(self) -> bool {
        matches!(
            self,
            Self::Sha256Ecdsa | Self::Sha384Ecdsa | Self::Sha512Ecdsa
        )
    }

    fn is_hmac(self) -> bool {
        matches!(self, Self::Sha256Hmac | Self::Sha384Hmac | Self::Sha1Hmac)
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureFormat {
    #[value(name = "p1363")]
    P1363,
    #[value(name = "der")]
    Der,
}

impl SignatureFormat {
    fn token_name(self) -> &'static str {
        match self {
            Self::P1363 => "p1363",
            Self::Der => "der",
        }
    }
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("verify_key").args(["key_id", "pubkey"]).required(true).multiple(false)))]
struct VerifyArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// CKA_ID of a token key (public keys need no login; --pin also searches
    /// private and HMAC secret keys; HMAC verify requires --pin)
    #[arg(long, value_name = "HEX")]
    key_id: Option<String>,

    /// External public key file (SubjectPublicKeyInfo PEM or DER); loaded as a session object only
    #[arg(long, value_name = "FILE")]
    pubkey: Option<PathBuf>,

    /// Verification mechanism
    #[arg(
        long,
        value_enum,
        default_value = "sha256-rsa-pkcs",
        ignore_case = true,
        value_name = "MECHANISM"
    )]
    mechanism: SignMechanism,

    /// Message text whose signature is verified
    #[arg(long, value_name = "TEXT", conflicts_with = "message_file")]
    message: Option<String>,

    /// Read the text message from a file. Use - for stdin.
    #[arg(long, value_name = "FILE", conflicts_with = "message")]
    message_file: Option<PathBuf>,

    /// Signature file containing the raw signature bytes
    #[arg(long, value_name = "FILE")]
    signature_file: PathBuf,

    /// Encoding of the supplied signature file for ECDSA mechanisms (p1363 or der)
    #[arg(long, value_enum, ignore_case = true, value_name = "FORMAT")]
    signature_format: Option<SignatureFormat>,
}

/// Default ECDSA signature encoding for `sign --format` and `verify --signature-format`.
/// Set from live probing of the HYP2003 module (see docs/pki-summary.md).
const DEFAULT_ECDSA_FORMAT: SignatureFormat = SignatureFormat::P1363;

fn resolve_signature_format(
    requested: Option<SignatureFormat>,
    mechanism: SignMechanism,
    flag: &str,
) -> Result<&'static str, AppError> {
    if mechanism.is_ecdsa() {
        Ok(requested.unwrap_or(DEFAULT_ECDSA_FORMAT).token_name())
    } else if requested.is_some() {
        let always = if mechanism.is_hmac() {
            "HMAC MACs are raw token output with no encoding conversion"
        } else {
            "RSA-PKCS signatures are always PKCS#1 v1.5"
        };
        Err(AppError::bad_request(
            "invalid_signature_format",
            format!("{flag} only applies to ECDSA mechanisms; {always}."),
        ))
    } else {
        Ok("p1363")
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

    /// Read device metadata through vendor EP_GetDevInfo (read-only)
    Devinfo(TokenSlotArgs),

    /// Read or change the token inactivity timeout
    #[command(subcommand)]
    Timeout(TokenTimeoutCommand),

    /// Read the vendor token-state buffer through EP_GetTokenState (read-only)
    State(TokenSlotArgs),
}

#[derive(Args, Debug)]
struct TokenSlotArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,
}

#[derive(Subcommand, Debug)]
enum TokenTimeoutCommand {
    /// Read the current token timeout in milliseconds (no login required)
    Get(TokenSlotArgs),

    /// Set the token timeout (requires a user PIN and --yes)
    Set(TokenTimeoutSetArgs),
}

#[derive(Args, Debug)]
struct TokenTimeoutSetArgs {
    /// PKCS#11 slot ID
    #[arg(short, long, default_value_t = 1, value_name = "SLOT")]
    slot: u64,

    #[command(flatten)]
    pin: PinOption,

    /// Timeout in seconds
    #[arg(long, value_name = "SECONDS", conflicts_with = "milliseconds")]
    seconds: Option<u64>,

    /// Timeout in milliseconds
    #[arg(long, value_name = "MILLISECONDS", conflicts_with = "seconds")]
    milliseconds: Option<u64>,

    /// Confirm writing the new timeout to the token
    #[arg(long)]
    yes: bool,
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
    /// Curve name for EC keys; `null` for RSA.
    curve: Option<&'static str>,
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
        Command::Capabilities(args) => cmd_capabilities(module_path.as_deref(), args, json),
        Command::Objects(args) => cmd_objects(module_path.as_deref(), args, json),
        Command::Object(command) => cmd_object(module_path.as_deref(), command, json),
        Command::Data(command) => cmd_data(module_path.as_deref(), command, json),
        Command::Curves => cmd_curves(json),
        Command::Cert(command) => cmd_cert(module_path.as_deref(), command, json),
        Command::Keygen(command) => cmd_keygen(module_path.as_deref(), command, json),
        Command::Key(command) => cmd_key(module_path.as_deref(), command, json),
        Command::Sign(args) => cmd_sign(module_path.as_deref(), args, json),
        Command::Verify(args) => cmd_verify(module_path.as_deref(), args, json),
        Command::Encrypt(args) => cmd_encrypt(module_path.as_deref(), args, json),
        Command::Decrypt(args) => cmd_decrypt(module_path.as_deref(), args, json),
        Command::Pin(command) => cmd_pin(module_path.as_deref(), command, json),
        Command::Token(command) => cmd_token(module_path.as_deref(), command, json),
        Command::Digest(args) => cmd_digest(module_path.as_deref(), args, json),
        Command::Random(args) => cmd_random(module_path.as_deref(), args, json),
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
    let mut objects = service.list_objects(args.slot, pin.as_deref())?;

    // Client-side class filter: list everything, then keep one class. The
    // module-wide queries stay intact so warnings and counts remain truthful.
    if let Some(filter) = args.class {
        let wanted = filter.token_name();
        if wanted != ObjectClassFilter::Certificate.token_name() {
            objects.certificates.clear();
        }
        if wanted != ObjectClassFilter::PublicKey.token_name() {
            objects.public_keys.clear();
        }
        if wanted != ObjectClassFilter::PrivateKey.token_name() {
            objects.private_keys.clear();
        }
        if wanted != ObjectClassFilter::SecretKey.token_name() {
            objects.secret_keys.clear();
        }
        if wanted != ObjectClassFilter::Data.token_name() {
            objects.data_objects.clear();
        }
        objects.class_filter = Some(wanted.to_string());
    }

    if json {
        print_json(&objects)
    } else {
        print_objects(&objects);
        Ok(())
    }
}

fn cmd_capabilities(
    module: Option<&Path>,
    args: CapabilitiesArgs,
    json: bool,
) -> Result<(), AppError> {
    let service = open_service(module)?;
    let report = service.capabilities(args.slot)?;
    if json {
        print_json(&report)
    } else {
        print_capabilities(&report);
        Ok(())
    }
}

fn cmd_object(module: Option<&Path>, command: ObjectCommand, json: bool) -> Result<(), AppError> {
    match command {
        ObjectCommand::Delete(args) => cmd_object_delete(module, args, json),
        ObjectCommand::SetLabel(args) => cmd_object_set_label(module, args, json),
    }
}

fn cmd_object_delete(
    module: Option<&Path>,
    args: ObjectDeleteArgs,
    json: bool,
) -> Result<(), AppError> {
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result = service.delete_objects(
        args.slot,
        &pin,
        args.id.as_deref(),
        args.label.as_deref(),
        args.class.map(ObjectClassFilter::token_name),
        args.pair,
        args.dry_run,
        args.yes,
    )?;
    if json {
        print_json(&result)
    } else {
        print_object_delete(&result);
        Ok(())
    }
}

fn cmd_object_set_label(
    module: Option<&Path>,
    args: ObjectSetLabelArgs,
    json: bool,
) -> Result<(), AppError> {
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result: ObjectLabelResult = service.set_object_label(
        args.slot,
        &pin,
        args.id.as_deref(),
        args.label.as_deref(),
        args.class.map(ObjectClassFilter::token_name),
        &args.new_label,
    )?;
    if json {
        print_json(&result)
    } else {
        print_object_set_label(&result);
        Ok(())
    }
}

fn read_data_value(value: Option<String>, file: Option<&Path>) -> Result<Vec<u8>, AppError> {
    if let Some(value) = value {
        return Ok(value.into_bytes());
    }
    match file {
        Some(path) => read_input_bytes(path, "data value"),
        None => read_stdin_bytes("data value"),
    }
}

fn cmd_data(module: Option<&Path>, command: DataCommand, json: bool) -> Result<(), AppError> {
    match command {
        DataCommand::Put(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let value = read_data_value(args.value, args.value_file.as_deref())?;
            let result = service.put_data_object(
                args.slot,
                &pin,
                &args.label,
                args.id.as_deref(),
                args.application.as_deref(),
                &value,
                !args.public,
                args.replace,
            )?;
            if json {
                print_json(&result)
            } else {
                print_data_put(&result);
                Ok(())
            }
        }
        DataCommand::Get(args) => {
            let service = open_service(module)?;
            let pin = optional_pin(args.pin.pin);
            let result = service.get_data_object(
                args.slot,
                pin.as_deref(),
                args.id.as_deref(),
                args.label.as_deref(),
                args.application.as_deref(),
            )?;
            if let Some(path) = args.out.as_deref() {
                let bytes = STANDARD
                    .decode(result.value_base64.as_bytes())
                    .map_err(|error| {
                        AppError::internal(format!(
                            "Could not decode the data object value: {error}"
                        ))
                    })?;
                fs::write(path, bytes).map_err(|error| {
                    AppError::new(
                        "file_write_error",
                        format!("Could not write {}: {error}", path.display()),
                    )
                })?;
            }
            if json {
                print_json(&result)
            } else if args.out.is_some() {
                print_data_get_metadata(&result, true);
                Ok(())
            } else {
                reset_sigpipe();
                println!("{}", result.value_base64);
                print_data_get_metadata(&result, false);
                Ok(())
            }
        }
        DataCommand::Delete(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let result = service.delete_data_object(
                args.slot,
                &pin,
                args.id.as_deref(),
                args.label.as_deref(),
                args.application.as_deref(),
                args.dry_run,
                args.yes,
            )?;
            if json {
                print_json(&result)
            } else {
                print_data_delete(&result);
                Ok(())
            }
        }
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
        KeyCommand::ImportPublic(args) => cmd_key_import_public(module, args, json),
    }
}

fn cmd_key_import_public(
    module: Option<&Path>,
    args: KeyImportPublicArgs,
    json: bool,
) -> Result<(), AppError> {
    let public_key_input = read_input_bytes(&args.r#in, "public key")?;
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result: PublicKeyImportResult = service.import_public_key(
        args.slot,
        &pin,
        &args.label,
        args.id.as_deref(),
        &public_key_input,
    )?;
    if json {
        print_json(&result)
    } else {
        print_key_import(&result);
        Ok(())
    }
}

fn cmd_key_export(module: Option<&Path>, args: KeyExportArgs, json: bool) -> Result<(), AppError> {
    let service = open_service(module)?;
    let pin = optional_pin(args.pin.pin);
    let key = service.read_public_key(
        args.slot,
        pin.as_deref(),
        args.id.as_deref(),
        args.label.as_deref(),
    )?;

    // Build the SPKI and collect the display fields per key type.
    let (artifact, key_type, key_bits, curve, slot_id, id_hex, label) = match &key {
        TokenPublicKey::Rsa(key) => {
            let public_key = x509::rsa_public_key(key)?;
            (
                x509::encode_spki(&public_key)?,
                "RSA",
                key.key_bits,
                None,
                key.slot_id,
                key.id_hex.clone(),
                key.label.clone(),
            )
        }
        TokenPublicKey::Ec(key) => (
            x509::ec_public_key(&key.curve, &key.point)?,
            "EC",
            key.curve.bits,
            Some(key.curve.name),
            key.slot_id,
            key.id_hex.clone(),
            key.label.clone(),
        ),
    };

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
            slot_id,
            key_id_hex: id_hex,
            label,
            key_type,
            key_bits,
            curve,
            format,
            output,
            pem: artifact.pem,
            der_base64: STANDARD.encode(&artifact.der),
        });
    }

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Exported {key_type} public key for CKA_ID {id_hex} on slot {slot_id}"
    );
    if let Some(label) = &label {
        let _ = writeln!(summary, "  Label: {label}");
    }
    if let Some(curve) = curve {
        let _ = writeln!(summary, "  Curve: {curve}");
    }
    let _ = writeln!(summary, "  Size: {key_bits} bits");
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
            let mut result = service.generate_ec_key(
                args.slot,
                &pin,
                &args.label,
                args.id.as_deref(),
                &curve,
                args.force,
                args.private_only,
            )?;

            // Export the public key from the captured point. The point was read
            // off the token before any --private-only destruction, so this
            // works in both modes.
            if let Some(path) = args.export_public.as_deref() {
                let point_hex = result.ec_public_point_hex.as_deref().ok_or_else(|| {
                    AppError::internal(
                        "The token did not expose the EC public point; cannot export the public key.",
                    )
                })?;
                let point = hex::decode(point_hex.replace(':', ""))
                    .map_err(|error| {
                        AppError::internal(format!("Could not decode the EC public point: {error}"))
                    })?;
                let curve_entry = CURVES
                    .iter()
                    .find(|entry| entry.name == curve)
                    .ok_or_else(|| {
                        AppError::unprocessable(
                            "unsupported_curve",
                            format!("The CLI does not know curve {curve:?}."),
                        )
                    })?;
                let artifact = x509::ec_public_key(curve_entry, &point)?;
                let default_name = if args.der {
                    "ec-public-key.der"
                } else {
                    "ec-public-key.pem"
                };
                let (output, _) = write_pki_output(
                    Some(path),
                    default_name,
                    &artifact,
                    args.der,
                    json,
                )?;
                result.exported_public_key = Some(output);
            }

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
        KeygenCommand::Hmac(args) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let result = service.generate_hmac_key(
                args.slot,
                &pin,
                &args.label,
                args.id.as_deref(),
                args.bytes,
            )?;
            if json {
                print_json(&result)
            } else {
                print_hmac_key_generation(&result);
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
    let signature_format = resolve_signature_format(args.format, args.mechanism, "--format")?;
    let message = read_message(args.message, args.message_file.as_deref())?;
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result = service.sign(
        args.slot,
        &pin,
        &args.key_id,
        &message,
        args.mechanism.token_name(),
        signature_format,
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
            "Signed {} bytes with CKA_ID {} using {} ({} format) and wrote the raw signature.",
            result.signature_bytes, result.key_id_hex, result.mechanism, result.signature_format
        );
        eprintln!("Message SHA-256: {}", result.message_sha256);
        Ok(())
    } else {
        reset_sigpipe();
        println!("{}", result.signature_base64);
        eprintln!(
            "Signed {} bytes with CKA_ID {} using {} ({} format).",
            result.signature_bytes, result.key_id_hex, result.mechanism, result.signature_format
        );
        eprintln!("Message SHA-256: {}", result.message_sha256);
        Ok(())
    }
}

fn cmd_verify(module: Option<&Path>, args: VerifyArgs, json: bool) -> Result<(), AppError> {
    let signature_format =
        resolve_signature_format(args.signature_format, args.mechanism, "--signature-format")?;
    let message = read_message(args.message, args.message_file.as_deref())?;
    let signature = read_input_bytes(&args.signature_file, "signature")?;
    let key = if let Some(key_id) = args.key_id {
        VerifyKey::TokenId(key_id)
    } else {
        let path = args.pubkey.as_deref().ok_or_else(|| {
            AppError::bad_request("missing_public_key", "Pass --key-id or --pubkey.")
        })?;
        let input = read_input_bytes(path, "public key")?;
        VerifyKey::Imported(parse_spki(&input)?)
    };
    let service = open_service(module)?;
    let pin = optional_pin(args.pin.pin);
    let result = service.verify(
        args.slot,
        pin.as_deref(),
        key,
        &message,
        &signature,
        args.mechanism.token_name(),
        signature_format,
    )?;

    if json {
        print_json(&result)
    } else {
        println!("Signature is VALID.");
        eprintln!(
            "Verified {} signature bytes ({} format) over message SHA-256 {} using {} with {}.",
            result.signature_bytes,
            result.signature_format,
            result.message_sha256,
            result.mechanism,
            result.key_source
        );
        Ok(())
    }
}

fn cmd_digest(module: Option<&Path>, args: DigestArgs, json: bool) -> Result<(), AppError> {
    let input = read_binary_message(args.message, args.message_file.as_deref())?;
    let service = open_service(module)?;
    let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
    let result = service.digest(args.slot, &pin, args.mechanism.token_name(), &input)?;

    if json {
        print_json(&result)
    } else {
        reset_sigpipe();
        println!("{}", result.digest_hex);
        eprintln!(
            "Computed {} over {} input bytes on slot {}.",
            result.algorithm, result.input_bytes, result.slot_id
        );
        Ok(())
    }
}

fn cmd_random(module: Option<&Path>, args: RandomArgs, json: bool) -> Result<(), AppError> {
    let service = open_service(module)?;
    let result = service.random(args.slot, args.length)?;

    if let Some(path) = args.out.as_deref() {
        let bytes = hex::decode(&result.random_hex).map_err(|error| {
            AppError::internal(format!(
                "Could not decode the generated random bytes: {error}"
            ))
        })?;
        fs::write(path, bytes).map_err(|error| {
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
            "Generated {} random bytes on slot {}.",
            result.length, result.slot_id
        );
        Ok(())
    } else {
        reset_sigpipe();
        println!("{}", result.random_hex);
        eprintln!(
            "Generated {} random bytes on slot {}.",
            result.length, result.slot_id
        );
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
        TokenCommand::Devinfo(args) => {
            let service = open_service(module)?;
            let result = service.token_device_info(args.slot)?;
            if json {
                print_json(&result)
            } else {
                print_token_devinfo(&result);
                Ok(())
            }
        }
        TokenCommand::Timeout(TokenTimeoutCommand::Get(args)) => {
            let service = open_service(module)?;
            let result = service.get_token_timeout(args.slot)?;
            if json {
                print_json(&result)
            } else {
                print_token_timeout(&result);
                Ok(())
            }
        }
        TokenCommand::Timeout(TokenTimeoutCommand::Set(args)) => {
            let service = open_service(module)?;
            let pin = resolve_pin(args.pin.pin, &["QRSIGN_PIN"], "Token user PIN", "--pin")?;
            let timeout_ms = resolve_timeout_ms(args.seconds, args.milliseconds)?;
            let result = service.set_token_timeout(args.slot, &pin, timeout_ms, args.yes)?;
            if json {
                print_json(&result)
            } else {
                print_token_timeout_set(&result);
                Ok(())
            }
        }
        TokenCommand::State(args) => {
            let service = open_service(module)?;
            let result = service.token_state(args.slot)?;
            if json {
                print_json(&result)
            } else {
                print_token_state(&result);
                Ok(())
            }
        }
    }
}

fn resolve_timeout_ms(seconds: Option<u64>, milliseconds: Option<u64>) -> Result<u64, AppError> {
    match (seconds, milliseconds) {
        (Some(seconds), None) => seconds.checked_mul(1000).ok_or_else(|| {
            AppError::bad_request(
                "invalid_timeout",
                "The timeout in seconds is too large to convert to milliseconds.",
            )
        }),
        (None, Some(milliseconds)) => Ok(milliseconds),
        (Some(_), Some(_)) => Err(AppError::bad_request(
            "conflicting_timeout",
            "Use either --seconds or --milliseconds, not both.",
        )),
        (None, None) => Err(AppError::bad_request(
            "timeout_required",
            "Specify --seconds <N> or --milliseconds <MS>.",
        )),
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
            "Searched: ./vendor/, $CARGO_MANIFEST_DIR/vendor/, /usr/lib/, ../oemfiles/hyp2003/.",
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
        cwd.join("../oemfiles/hyp2003/libcastle_v2.so.1.0.0"),
        manifest.join("../oemfiles/hyp2003/libcastle_v2.so.1.0.0"),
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
        AppError::bad_request("invalid_message", "The message is not valid UTF-8 text.").with_hint(
            "This CLI signs text messages. Use a PKCS#11 tool for arbitrary binary input.",
        )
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
            if let Some(free) = token.free_public_memory {
                let total = token
                    .total_public_memory
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "?".into());
                println!("  Public memory: {free} free of {total} bytes");
            }
            if let (Some(total), Some(free)) =
                (token.total_private_memory, token.free_private_memory)
            {
                println!("  Private memory: {free} free of {total} bytes (shared pool on HYP2003)");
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

fn print_capabilities(report: &CapabilitiesReport) {
    reset_sigpipe();
    println!(
        "Capabilities for slot {} ({})",
        report.slot_id,
        report.token_label.as_deref().unwrap_or("(unknown token)")
    );
    println!(
        "  Advertised live by C_GetMechanismList: {}",
        report.advertised_count
    );
    println!("  Documented historical count: {}", report.documented_count);
    println!("  Note: {}", report.discrepancy_note);
    println!();
    println!(
        "{:<4} {:<6} {:<4} {:<28} DETAIL",
        "ADV", "TESTED", "CLI", "MECHANISM"
    );
    for mechanism in &report.mechanisms {
        let advertised = yes_no(mechanism.advertised);
        let tested = if mechanism.tested {
            mechanism.test_status
        } else {
            "no"
        };
        let cli = yes_no(mechanism.cli_exposed);
        let detail = mechanism
            .cli_command
            .or(mechanism.tested_note)
            .unwrap_or("");
        println!(
            "{:<4} {:<6} {:<4} {:<28} {}",
            advertised, tested, cli, mechanism.mechanism, detail
        );
        if let (Some(_), Some(note)) = (mechanism.cli_command, mechanism.tested_note) {
            println!("{:>40}{}", "note: ", note);
        }
    }
}

fn print_object_delete(result: &ObjectDeleteResult) {
    reset_sigpipe();
    let shown = if result.dry_run {
        &result.objects
    } else {
        &result.deleted
    };
    if result.dry_run {
        println!(
            "Dry run: would delete {} object(s) on slot {}.",
            shown.len(),
            result.slot_id
        );
    } else {
        println!(
            "Deleted {} object(s) on slot {}.",
            shown.len(),
            result.slot_id
        );
    }
    if let Some(class) = &result.class_filter {
        println!("  Class filter: {class}");
    }
    println!(
        "  Pair deletion: {}",
        if result.pair_delete {
            "enabled"
        } else {
            "disabled"
        }
    );
    if shown.is_empty() {
        println!("  (none)");
    } else {
        for line in format_object_refs(shown).lines() {
            println!("  {line}");
        }
    }
}

fn print_object_set_label(result: &ObjectLabelResult) {
    reset_sigpipe();
    println!(
        "Relabelled {} object on slot {}.",
        result.object.class, result.slot_id
    );
    if let Some(id) = &result.object.id_hex {
        println!("  CKA_ID: {id}");
    }
    match &result.old_label {
        Some(old) => println!("  Label: {old:?} -> {:?}", result.new_label),
        None => println!("  Label: (none) -> {:?}", result.new_label),
    }
}

fn print_data_put(result: &DataPutResult) {
    reset_sigpipe();
    println!("Stored data object on slot {}", result.slot_id);
    println!("  CKA_ID: {}", result.id_hex.as_deref().unwrap_or("(none)"));
    println!("  Label: {}", result.label);
    println!(
        "  Application: {}",
        result.application.as_deref().unwrap_or("(none)")
    );
    println!("  Value size: {} bytes", result.value_bytes);
    println!(
        "  Access: {}",
        if result.private {
            "private (login required)"
        } else {
            "public (readable without login)"
        }
    );
    println!(
        "  Action: {}",
        if result.replaced_existing {
            "replaced existing object in place"
        } else {
            "created new object"
        }
    );
    println!(
        "  Estimated memory: about {} bytes",
        result.memory_estimate_bytes
    );
    if let Some(warning) = &result.memory_warning {
        println!("  Memory warning: {warning}");
    }
}

fn print_data_get_metadata(result: &DataGetResult, wrote_file: bool) {
    if wrote_file {
        eprintln!(
            "Read {} bytes from data object CKA_ID {} on slot {} and wrote the raw value.",
            result.value_bytes,
            result.id_hex.as_deref().unwrap_or("(none)"),
            result.slot_id
        );
    } else {
        eprintln!(
            "Read {} bytes from data object CKA_ID {} on slot {}.",
            result.value_bytes,
            result.id_hex.as_deref().unwrap_or("(none)"),
            result.slot_id
        );
    }
    if let Some(label) = &result.label {
        eprintln!("Label: {label}");
    }
    if let Some(application) = &result.application {
        eprintln!("Application: {application}");
    }
    if let Some(private) = result.private {
        eprintln!(
            "Access: {}",
            if private {
                "private (login required)"
            } else {
                "public"
            }
        );
    }
}

fn print_data_delete(result: &DataDeleteResult) {
    reset_sigpipe();
    if result.dry_run {
        println!(
            "Dry run: would delete {} data object(s) on slot {}.",
            result.objects.len(),
            result.slot_id
        );
    } else {
        println!(
            "Deleted {} data object(s) on slot {}.",
            result.deleted.len(),
            result.slot_id
        );
    }
    let shown = if result.dry_run {
        &result.objects
    } else {
        &result.deleted
    };
    if shown.is_empty() {
        println!("  (none)");
    } else {
        for line in format_object_refs(shown).lines() {
            println!("  {line}");
        }
    }
}

fn print_key_import(result: &PublicKeyImportResult) {
    reset_sigpipe();
    println!(
        "Imported {} public key on slot {} with CKA_ID {}.",
        result.key_type, result.slot_id, result.id_hex
    );
    println!("  Label: {}", result.label);
    println!(
        "  Persistent: {}",
        if result.persistent { "yes" } else { "no" }
    );
    if let Some(key) = &result.key {
        print_key_summary(key, 1);
    }
    println!(
        "Use with: qrsign-cli verify --key-id {} ... (public operations need no PIN)",
        result.id_hex
    );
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

    println!();
    println!("Data objects ({})", objects.data_objects.len());
    if objects.data_objects.is_empty() {
        println!("  (none)");
    } else {
        for data in &objects.data_objects {
            println!(
                "  CKA_ID {}  {}{}  value: {}",
                data.id_hex.as_deref().unwrap_or("(none)"),
                data.label.as_deref().unwrap_or("(unlabeled)"),
                data.application
                    .as_deref()
                    .map(|application| format!("  application: {application}"))
                    .unwrap_or_default(),
                data.value_len
                    .map(|len| format!("{len} bytes"))
                    .unwrap_or_else(|| "unknown".to_string())
            );
        }
    }

    if let Some(class) = &objects.class_filter {
        println!();
        println!("Class filter: {class} (other classes hidden)");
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
    if let Some(point) = &result.ec_public_point_hex {
        println!("  EC public point: {point}");
    }
    if let Some(public_key) = &result.public_key {
        println!("  Public key:");
        print_key_summary(public_key, 1);
    } else if result.key_type == "EC" {
        println!("  Public key: not stored (--private-only)");
    }
    if let Some(private_key) = &result.private_key {
        println!("  Private key:");
        print_key_summary(private_key, 1);
    }
    if let Some(path) = &result.exported_public_key {
        println!("  Exported public key: {path}");
    }
    if let Some(warning) = &result.memory_warning {
        println!("  Memory warning: {warning}");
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
    if let Some(warning) = &result.memory_warning {
        println!("  Memory warning: {warning}");
    }
    println!(
        "Encrypt with: qrsign-cli encrypt --mechanism aes-cbc-pad --key-id {} --message ...",
        result.id_hex
    );
}

fn print_hmac_key_generation(result: &HmacKeyGenerationResult) {
    reset_sigpipe();
    println!(
        "Generated {} key on slot {}",
        result.key_type, result.slot_id
    );
    println!("  CKA_ID: {}", result.id_hex);
    println!("  Label: {}", result.label);
    println!("  Key size: {} bytes", result.key_bytes);
    println!("  Mechanism: {}", result.mechanism);
    if let Some(key) = &result.key {
        print_key_summary(key, 1);
    }
    if let Some(warning) = &result.memory_warning {
        println!("  Memory warning: {warning}");
    }
    println!(
        "Sign with: qrsign-cli sign --mechanism sha256-hmac --key-id {} --message ...",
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

fn print_token_devinfo(result: &TokenDevInfoResult) {
    reset_sigpipe();
    println!("Device information for slot {}", result.slot_id);
    println!("  Struct version: {}", result.version);
    println!(
        "  Product type: 0x{:02x}{}",
        result.product_type,
        result
            .product_type_name
            .as_deref()
            .map(|name| format!(" ({name})"))
            .unwrap_or_default()
    );
    println!("  Frequency: {}", result.frequency);
    println!("  Hardware version: {}", result.hardware_version);
    println!("  ATR ({} bytes): {}", result.atr_len, result.atr_hex);
    println!("  ATR ASCII: {}", result.atr_ascii);
    println!("  Date: {}", result.date);
    println!(
        "  Serial number ({} bytes): {}",
        result.serial_len, result.serial_number
    );
    println!("  Total user space: {} bytes", result.total_space);
    println!("Source: EP_GetDevInfo (vendor auxiliary API, read-only).");
}

fn print_token_timeout(result: &TokenTimeoutResult) {
    reset_sigpipe();
    println!(
        "Token timeout for slot {}: {} ms",
        result.slot_id, result.timeout_ms
    );
    println!("  Milliseconds: {}", result.timeout_ms);
    println!("  Seconds: {}", result.timeout_seconds);
    println!("Source: EP_GetTokenTimeout (vendor auxiliary API, read-only).");
}

fn print_token_timeout_set(result: &TokenTimeoutSetResult) {
    reset_sigpipe();
    println!(
        "Token timeout on slot {} is now {} ms (was {} ms).",
        result.slot_id, result.timeout_ms, result.previous_timeout_ms
    );
    println!(
        "  Requested: {} ms ({} s)",
        result.requested_timeout_ms, result.requested_timeout_seconds
    );
    println!(
        "  Actual after write: {} ms ({} s)",
        result.timeout_ms, result.timeout_seconds
    );
    println!("  Changed: {}", yes_no(result.changed));
    println!("Source: EP_SetTokenTimeout (authenticated user session + --yes confirmation).");
}

fn print_token_state(result: &TokenStateResult) {
    reset_sigpipe();
    println!(
        "Raw token state for slot {} (EP_GetTokenState, bTimeout=true):",
        result.slot_id
    );
    println!("  Raw length: {} bytes", result.raw_len);
    println!("  Raw hex: {}", result.raw_hex);
    println!("  ASCII preview: {}", result.ascii_preview);
    match &result.utf8_text {
        Some(text) => println!("  UTF-8 text: {text:?}"),
        None => println!("  UTF-8 text: (not printable UTF-8)"),
    }
    match result.little_endian_u64 {
        Some(value) => println!("  Little-endian u64 (best-effort): {value}"),
        None => println!("  Little-endian u64: (buffer is not 8 bytes)"),
    }
    println!("  Note: {}", result.note);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_curve_handles_aliases_and_exact_names() {
        assert_eq!(normalize_curve("p256"), "P-256 (prime256v1)");
        assert_eq!(normalize_curve("P-384"), "P-384 (secp384r1)");
        assert_eq!(normalize_curve("secp521r1"), "P-521 (secp521r1)");
        assert_eq!(normalize_curve("k256"), "secp256k1");
        assert_eq!(normalize_curve("1.2.840.10045.3.1.7"), "P-256 (prime256v1)");
        assert_eq!(normalize_curve("custom-curve"), "custom-curve");
    }

    #[test]
    fn object_class_filter_maps_to_pkcs11_constant_names() {
        assert_eq!(
            ObjectClassFilter::Certificate.token_name(),
            "CKO_CERTIFICATE"
        );
        assert_eq!(ObjectClassFilter::PublicKey.token_name(), "CKO_PUBLIC_KEY");
        assert_eq!(
            ObjectClassFilter::PrivateKey.token_name(),
            "CKO_PRIVATE_KEY"
        );
        assert_eq!(ObjectClassFilter::SecretKey.token_name(), "CKO_SECRET_KEY");
        assert_eq!(ObjectClassFilter::Data.token_name(), "CKO_DATA");
    }

    #[test]
    fn timeout_conversion_requires_exactly_one_unit() {
        assert_eq!(resolve_timeout_ms(Some(2), None).unwrap(), 2000);
        assert_eq!(resolve_timeout_ms(None, Some(60_000)).unwrap(), 60_000);
        assert_eq!(
            resolve_timeout_ms(None, Some(0)).unwrap(),
            0,
            "zero disables the timeout and is valid"
        );
        assert_eq!(
            resolve_timeout_ms(Some(1), Some(1000)).unwrap_err().code,
            "conflicting_timeout"
        );
        assert_eq!(
            resolve_timeout_ms(None, None).unwrap_err().code,
            "timeout_required"
        );
        assert_eq!(
            resolve_timeout_ms(Some(u64::MAX), None).unwrap_err().code,
            "invalid_timeout"
        );
    }
}
