//! Identities, fingerprints and the two custom certificate verifiers.
//!
//! qsh deliberately does not use a public PKI. Both ends hold a long-lived
//! self-signed ML-DSA-87 certificate:
//!
//! * the client pins the server's public key (`known_hosts`),
//! * the server authorises individual client public keys and maps them to a
//!   local Unix user (`authorized/`).
//!
//! Both directions additionally enforce the certificate's validity window, so
//! an expired certificate stops working on its own.
//!
//! Every connection uses exactly one algorithm per job, and there is no
//! setting that offers anything else:
//!
//! * key exchange: `SecP384r1MLKEM1024` (RFC 10024), a hybrid of ML-KEM-1024
//!   and ECDH on P-384,
//! * signatures (both identities): ML-DSA-87,
//! * record protection: AES-256-GCM with SHA-384.
//!
//! The hybrid keeps recorded traffic secret as long as either half holds:
//! ML-KEM-1024 against a quantum computer, P-384 against a flaw in ML-KEM,
//! which is young. Neither half is ever offered alone. Signatures need no
//! such second half: a forgery has to happen during the handshake, so a later
//! break of ML-DSA does not reach back to past sessions.

use std::fmt::Debug;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::SigningKey;
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

/// A public key fingerprint: SHA-256 over the certificate's
/// `SubjectPublicKeyInfo`. Stable across certificate renewals of the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Compute the fingerprint of a DER-encoded certificate.
    ///
    /// # Errors
    /// Fails if the bytes are not a parseable X.509 certificate.
    pub fn of_cert(der: &[u8]) -> Result<Self> {
        // The key comes from the parser that also checks the handshake
        // signature against it (rustls-webpki, through rustls). Were a second
        // parser to say where the key is, a certificate the two read
        // differently could prove one key and be authorized as another.
        let der = CertificateDer::from(der);
        let cert = as_the_handshake_reads_it(&der)?;
        Ok(Self(Sha256::digest(cert.subject_public_key_info()).into()))
    }

    /// Parse the `sha256:<hex>` textual form.
    ///
    /// # Errors
    /// Fails if the prefix is missing or the digest is not 64 hex characters.
    pub fn parse(s: &str) -> Result<Self> {
        let hex = s
            .strip_prefix("sha256:")
            .ok_or_else(|| anyhow!("fingerprint must start with `sha256:`"))?
            .as_bytes();
        // Work on bytes, not chars: `hex.len() == 64` counts bytes, so slicing
        // the `str` at byte offsets could land inside a multi-byte character
        // and panic before the digits are ever validated.
        if hex.len() != 64 {
            bail!("fingerprint must be 64 hex characters");
        }
        let digit = |b: u8| -> Result<u8> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => bail!("fingerprint contains non-hex characters"),
            }
        };
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            let (Some(&hi), Some(&lo)) = (hex.get(i * 2), hex.get(i * 2 + 1)) else {
                bail!("fingerprint must be 64 hex characters");
            };
            *byte = digit(hi)? << 4 | digit(lo)?;
        }
        Ok(Self(out))
    }
}

/// The certificate as rustls-webpki reads it: the parser of the handshake,
/// and the one that says which key a certificate holds.
fn as_the_handshake_reads_it<'a>(
    der: &'a CertificateDer<'a>,
) -> Result<rustls::server::ParsedCertificate<'a>> {
    rustls::server::ParsedCertificate::try_from(der)
        .map_err(|e| anyhow!("the certificate cannot be used in a handshake: {e}"))
}

/// Decide whether qsh takes a certificate: exactly one DER certificate, with
/// an ML-DSA-87 key, that the handshake's parser reads as well.
///
/// Prefix parsers are unsafe at a trust boundary: accepting a valid prefix
/// while later publishing the entire input would preserve bytes that were
/// never validated.
///
/// Two parsers read a certificate, this one (x509-parser) and the
/// handshake's, and that one is the stricter: an unknown critical extension
/// is enough for it to refuse. Every certificate qsh takes passes through
/// here, so asking both here is what keeps a file from being a certificate
/// to one part of qsh and none to the next. The authorization store once
/// loaded such a file and then failed as a whole on its fingerprint.
fn parse_exact_certificate(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (trailing, cert) =
        X509Certificate::from_der(der).map_err(|e| anyhow!("malformed certificate: {e}"))?;
    if !trailing.is_empty() {
        bail!("malformed certificate: trailing data after DER certificate");
    }
    if !holds_ml_dsa_87(&cert) {
        bail!("the certificate's key is not ML-DSA-87; qsh accepts no other key type");
    }
    as_the_handshake_reads_it(&CertificateDer::from(der))?;
    Ok(cert)
}

/// Whether the certificate's public key is an ML-DSA-87 key (RFC 9881). The
/// handshake enforces this on its own, through the provider; checking it when
/// a certificate is loaded turns a later handshake failure into a clear error
/// at `authorize`, `trust` or start-up.
fn holds_ml_dsa_87(cert: &X509Certificate<'_>) -> bool {
    const ID_ML_DSA_87: x509_parser::der_parser::oid::Oid<'static> =
        x509_parser::der_parser::oid!(2.16.840 .1 .101 .3 .4 .3 .19);
    let algorithm = &cert.public_key().algorithm;
    algorithm.algorithm == ID_ML_DSA_87 && algorithm.parameters.is_none()
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sha256:")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A certificate plus its private key, as held by a client or a server.
#[derive(Debug)]
pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    /// This identity's public key fingerprint.
    ///
    /// # Errors
    /// Fails if the stored certificate cannot be parsed.
    pub fn fingerprint(&self) -> Result<Fingerprint> {
        Fingerprint::of_cert(&self.cert)
    }
}

/// The one signature scheme qsh signs and accepts.
const SIGNATURE_SCHEME: SignatureScheme = SignatureScheme::ML_DSA_87;

/// The one signature algorithm qsh verifies, for certificates and handshakes.
static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_87],
    mapping: &[(SIGNATURE_SCHEME, &[webpki::aws_lc_rs::ML_DSA_87])],
};

/// The TLS provider both ends use: one key exchange, one signature algorithm,
/// and AES-256-GCM. Anything a peer offers outside it fails the handshake.
///
/// AES-128-GCM is listed for QUIC's Initial packets only. Those are protected
/// under keys derived from the connection ID the client sends in clear
/// (RFC 9001, section 5.2): that layer hides nothing and is not negotiable,
/// and rustls refuses to carry QUIC when the suite is missing here. Listing it
/// also puts it in the TLS offer, so [`verify_signature`] refuses a handshake
/// that settled on it.
#[must_use]
pub fn provider() -> CryptoProvider {
    let aws = rustls::crypto::aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024],
        signature_verification_algorithms: SIGNATURE_ALGORITHMS,
        secure_random: aws.secure_random,
        key_provider: &MlDsa87Only,
    }
}

/// Wrap a server TLS configuration for QUIC.
///
/// The server's own order of cipher suites decides, so that a client which
/// lists AES-128-GCM first but has AES-256-GCM too gets the latter, rather
/// than a refusal from [`verify_signature`].
///
/// # Errors
/// Fails if the configuration cannot carry QUIC.
pub fn quic_server_config(
    mut tls: rustls::ServerConfig,
) -> Result<quinn::crypto::rustls::QuicServerConfig> {
    tls.ignore_client_order = true;
    tls.try_into()
        .context("building the QUIC crypto configuration")
}

/// Wrap a client TLS configuration for QUIC.
///
/// # Errors
/// Fails if the configuration cannot carry QUIC.
pub fn quic_client_config(
    tls: rustls::ClientConfig,
) -> Result<quinn::crypto::rustls::QuicClientConfig> {
    tls.try_into()
        .context("building the QUIC crypto configuration")
}

/// Loads only ML-DSA-87 private keys, so a key of any other type is refused
/// when it is loaded rather than used.
#[derive(Debug)]
struct MlDsa87Only;

impl KeyProvider for MlDsa87Only {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> std::result::Result<Arc<dyn SigningKey>, TlsError> {
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)?;
        if key.choose_scheme(&[SIGNATURE_SCHEME]).is_none() {
            return Err(TlsError::General(
                "the private key is not ML-DSA-87; generate a new identity".into(),
            ));
        }
        Ok(key)
    }
}

/// Generate a fresh self-signed ML-DSA-87 identity valid for `days` days.
///
/// Returns `(certificate_pem, private_key_pem)`.
///
/// # Errors
/// Fails if key generation or self-signing fails.
pub fn generate_identity(
    common_name: &str,
    sans: &[String],
    days: u32,
) -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
        .context("generating an ML-DSA-87 key pair")?;

    let mut params =
        rcgen::CertificateParams::new(sans.to_vec()).context("building certificate parameters")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.is_ca = rcgen::IsCa::NoCa;
    params.use_authority_key_identifier_extension = false;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    // The same identity is used for host authentication and for client
    // authentication, depending on which side generated it.
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];

    let now = std::time::SystemTime::now();
    // A little backdating absorbs modest clock skew between the two hosts.
    generate_within(
        params,
        &key,
        now - std::time::Duration::from_secs(3600),
        now + std::time::Duration::from_secs(u64::from(days) * 86_400),
    )
}

/// Self-sign `params` with an explicit validity window.
fn generate_within(
    mut params: rcgen::CertificateParams,
    key: &rcgen::KeyPair,
    not_before: std::time::SystemTime,
    not_after: std::time::SystemTime,
) -> Result<(String, String)> {
    params.not_before = system_time_to_offset(not_before);
    params.not_after = system_time_to_offset(not_after);
    let cert = params
        .self_signed(key)
        .context("self-signing the certificate")?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// A certificate that x509-parser reads and the handshake's parser refuses:
/// it carries a critical extension neither knows. Valid X.509, and nothing
/// qsh writes itself: a file someone copied into place by hand.
///
/// # Errors
/// Fails if key generation or self-signing fails.
#[cfg(test)]
pub(crate) fn generate_certificate_only_one_parser_reads() -> Result<String> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let mut params = rcgen::CertificateParams::new(vec!["qsh-test".to_owned()])?;
    let mut extension =
        rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55555, 1], vec![0x05, 0x00]);
    extension.set_criticality(true);
    params.custom_extensions.push(extension);
    Ok(params.self_signed(&key)?.pem())
}

/// Build an identity whose validity window is entirely in the past or the
/// future, so the checks that reject it can be tested.
///
/// # Errors
/// Fails if key generation or self-signing fails.
#[cfg(test)]
pub(crate) fn generate_identity_outside_validity(expired: bool) -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let params = rcgen::CertificateParams::new(vec!["qsh-test".to_owned()])?;
    let now = std::time::SystemTime::now();
    let day = std::time::Duration::from_secs(86_400);
    if expired {
        generate_within(params, &key, now - day * 3, now - day)
    } else {
        generate_within(params, &key, now + day, now + day * 3)
    }
}

fn system_time_to_offset(t: std::time::SystemTime) -> ::time::OffsetDateTime {
    ::time::OffsetDateTime::from(t)
}

/// Parse the first certificate out of a PEM string.
///
/// # Errors
/// Fails if the PEM is malformed or holds no certificate.
pub fn cert_from_pem(pem: &str) -> Result<CertificateDer<'static>> {
    let cert = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .transpose()
        .context("parsing a PEM certificate")?
        .ok_or_else(|| anyhow!("no certificate found"))?;
    parse_exact_certificate(&cert)?;
    Ok(cert)
}

/// Read a PEM certificate file and return the first certificate in it.
///
/// # Errors
/// Fails if the file cannot be read or holds no certificate.
pub fn load_cert(path: &Path) -> Result<CertificateDer<'static>> {
    let pem = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    // Every section is parsed, not just the first, so a malformed one later in
    // the file is an error rather than something silently ignored.
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("parsing certificates in {}", path.display()))?;
    for cert in &certs {
        parse_exact_certificate(cert)
            .with_context(|| format!("parsing certificate in {}", path.display()))?;
    }
    certs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("{} contains no certificate", path.display()))
}

/// Read a PEM private key file, insisting on owner-only permissions.
///
/// # Errors
/// Fails if the file is group- or world-accessible, cannot be read, or holds
/// no private key.
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "private key {} is group/world accessible (mode {:04o}); run `chmod 600 {}`",
            path.display(),
            mode,
            path.display()
        );
    }
    // Keep the permission check and the read on the same open file. Reopening
    // the pathname could read a replacement whose permissions were not checked.
    let mut pem = Vec::new();
    file.read_to_end(&mut pem)
        .with_context(|| format!("reading {}", path.display()))?;
    PrivateKeyDer::pem_slice_iter(&pem)
        .next()
        .transpose()
        .with_context(|| format!("parsing private key in {}", path.display()))?
        .ok_or_else(|| anyhow!("{} contains no private key", path.display()))
}

/// Load a certificate/key pair from disk.
///
/// # Errors
/// Fails if either file is missing, unreadable, or badly permissioned.
pub fn load_identity(cert_path: &Path, key_path: &Path) -> Result<Identity> {
    Ok(Identity {
        cert: load_cert(cert_path)?,
        key: load_key(key_path)?,
    })
}

/// Write a file that only its owner may read.
///
/// # Errors
/// Fails if the parent directory or the file itself cannot be created.
pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    write_atomically(path, contents, 0o600)
}

/// Write a world-readable file (certificates, configuration).
///
/// # Errors
/// Fails if the parent directory or the file itself cannot be created.
pub fn write_public(path: &Path, contents: &str) -> Result<()> {
    write_atomically(path, contents, 0o644)
}

/// Write only the supplied certificate as a world-readable PEM file.
///
/// Callers that import a certificate must retain the DER they validated and
/// publish that value, rather than reopening the source or copying its PEM
/// text: the source may change or include private keys and unrelated text.
///
/// # Errors
/// Fails if the destination cannot be written.
pub fn write_certificate(path: &Path, cert: &CertificateDer<'_>) -> Result<()> {
    parse_exact_certificate(cert)?;
    let pem = ::pem::encode_config(
        &::pem::Pem::new("CERTIFICATE", cert.as_ref()),
        ::pem::EncodeConfig::new().set_line_ending(::pem::LineEnding::LF),
    );
    write_public(path, &pem)
}

/// Write `contents` to `path` without ever leaving it half-written.
///
/// Truncating the destination in place would let a crash or a short write
/// destroy the only copy of a host key, and would follow a symlink an attacker
/// planted. Instead a fresh temporary file is created in the same directory
/// (`create_new`, so it cannot be an existing symlink), given its final mode
/// before any data reaches it, flushed to disk, and then renamed over the
/// destination — an atomic replacement. The directory is fsynced afterwards so
/// the rename itself survives a power cut.
fn write_atomically(path: &Path, contents: &str, mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} is not a file path", path.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    // A leftover temporary from a previous crash must not block the write.
    let _ = fs::remove_file(&tmp);

    let write = || -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(contents.as_bytes())
            .with_context(|| format!("writing {}", tmp.display()))?;
        // `open` applies the umask to the mode above, which for a private key
        // is the difference between 0600 and whatever the operator's umask
        // happens to leave. Set it explicitly, before anyone can open it by
        // its final name.
        f.set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting the mode of {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("flushing {}", tmp.display()))?;
        Ok(())
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replacing {}", path.display()));
    }
    // Persist the rename itself; failure here is not worth aborting over.
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Reject certificates that are not currently within their validity window.
///
/// # Errors
/// Fails if the certificate cannot be parsed, has expired, or is not yet valid.
pub fn check_validity(der: &[u8], now: UnixTime) -> std::result::Result<(), TlsError> {
    let cert = parse_exact_certificate(der)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let seconds = i64::try_from(now.as_secs())
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let now = ASN1Time::from_timestamp(seconds)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    if now < cert.validity().not_before {
        return Err(TlsError::InvalidCertificate(
            rustls::CertificateError::NotValidYet,
        ));
    }
    if now > cert.validity().not_after {
        return Err(TlsError::InvalidCertificate(
            rustls::CertificateError::Expired,
        ));
    }
    Ok(())
}

/// The signature schemes a verifier advertises: ML-DSA-87 alone.
#[must_use]
pub fn supported_schemes() -> Vec<SignatureScheme> {
    SIGNATURE_ALGORITHMS.supported_schemes()
}

/// The length of what a TLS 1.3 handshake signature covers (RFC 8446, section
/// 4.4.3) when the cipher suite hashes with SHA-384: 64 spaces, a 33-byte
/// context string, a zero byte, and the hash of the handshake so far.
const SIGNED_WITH_SHA384: usize = 64 + 33 + 1 + 48;

/// Check a TLS 1.3 handshake signature, accepting ML-DSA-87 only, in a
/// connection encrypted with AES-256-GCM only.
///
/// rustls does not tell a verifier the cipher suite, but the signed message
/// ends in a hash made with the suite's own hash function. Of the two suites
/// the provider lists, AES-256-GCM hashes with SHA-384 and AES-128-GCM with
/// SHA-256, so the length tells them apart. Both ends always verify a
/// signature of the other, so either one alone stops AES-128-GCM.
///
/// # Errors
/// Fails if the connection is not AES-256-GCM, the scheme is not ML-DSA-87 or
/// the signature does not verify.
pub fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> std::result::Result<HandshakeSignatureValid, TlsError> {
    if message.len() != SIGNED_WITH_SHA384 {
        return Err(TlsError::General(
            "the connection is not encrypted with AES-256-GCM".into(),
        ));
    }
    rustls::crypto::verify_tls13_signature(message, cert, dss, &SIGNATURE_ALGORITHMS)
}

/// Client-side verifier: the server's public key must equal the pinned one.
#[derive(Debug)]
pub struct PinnedServerVerifier {
    expected: Fingerprint,
    /// The key a server offered instead of the pinned one, for the message.
    offered: std::sync::Mutex<Option<Fingerprint>>,
}

impl PinnedServerVerifier {
    #[must_use]
    pub fn new(expected: Fingerprint) -> Arc<Self> {
        Arc::new(Self {
            expected,
            offered: std::sync::Mutex::new(None),
        })
    }

    /// The key a server presented in place of the pinned one, if any did.
    #[must_use]
    pub fn mismatch(&self) -> Option<Fingerprint> {
        *crate::sync::mutex(&self.offered)
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        check_validity(end_entity, now)?;
        let got = Fingerprint::of_cert(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if got != self.expected {
            *crate::sync::mutex(&self.offered) = Some(got);
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(HostKeyMismatch {
                    got,
                    expected: self.expected,
                }))),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        // QUIC mandates TLS 1.3.
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_schemes()
    }
}

/// Error surfaced when the presented host key differs from the pinned one.
#[derive(Debug)]
pub struct HostKeyMismatch {
    pub got: Fingerprint,
    pub expected: Fingerprint,
}

impl std::fmt::Display for HostKeyMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "host key mismatch: expected {}, got {}",
            self.expected, self.got
        )
    }
}

impl std::error::Error for HostKeyMismatch {}

/// Server-side verifier: the client must present a certificate whose public
/// key is listed as authorised. The mapping to a local user is resolved
/// afterwards, from the certificate the handshake exposes.
///
/// The predicate is consulted per handshake rather than baked in at start-up,
/// so revoking a client takes effect on the next connection without a restart.
pub struct AuthorizedClientVerifier {
    is_allowed: Arc<dyn Fn(&Fingerprint) -> bool + Send + Sync>,
}

impl Debug for AuthorizedClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorizedClientVerifier")
    }
}

impl AuthorizedClientVerifier {
    pub fn new(is_allowed: Arc<dyn Fn(&Fingerprint) -> bool + Send + Sync>) -> Arc<Self> {
        Arc::new(Self { is_allowed })
    }
}

impl ClientCertVerifier for AuthorizedClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        check_validity(end_entity, now)?;
        let got = Fingerprint::of_cert(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !(self.is_allowed)(&got) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_schemes()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a failing assertion should panic loudly; that is the point of a test"
)]
mod tests {
    use super::*;

    /// The fingerprint is taken from rustls-webpki's reading of the
    /// certificate. It must be the value x509-parser gave before, or every
    /// existing pin and authorization would stop matching.
    #[test]
    fn fingerprint_covers_the_subject_public_key_info_as_encoded() {
        let (cert_pem, _) = generate_identity("test", &["localhost".into()], 30).unwrap();
        let der = cert_from_pem(&cert_pem).unwrap();
        let parsed = parse_exact_certificate(&der).unwrap();
        assert_eq!(
            Fingerprint::of_cert(&der).unwrap(),
            Fingerprint(Sha256::digest(parsed.public_key().raw).into())
        );
    }

    #[test]
    fn fingerprint_is_stable_and_round_trips() {
        let (cert_pem, _) = generate_identity("test", &["localhost".into()], 30).unwrap();
        let der = cert_from_pem(&cert_pem).unwrap();

        let fp = Fingerprint::of_cert(&der).unwrap();
        assert_eq!(Fingerprint::of_cert(&der).unwrap(), fp);
        assert_eq!(Fingerprint::parse(&fp.to_string()).unwrap(), fp);
        assert!(fp.to_string().starts_with("sha256:"));
    }

    #[test]
    fn distinct_identities_have_distinct_fingerprints() {
        let (a, _) = generate_identity("a", &["a".into()], 30).unwrap();
        let (b, _) = generate_identity("b", &["b".into()], 30).unwrap();
        assert_ne!(
            Fingerprint::of_cert(&cert_from_pem(&a).unwrap()).unwrap(),
            Fingerprint::of_cert(&cert_from_pem(&b).unwrap()).unwrap()
        );
    }

    #[test]
    fn bad_fingerprints_are_rejected() {
        assert!(Fingerprint::parse("deadbeef").is_err());
        assert!(Fingerprint::parse("sha256:xyz").is_err());
        assert!(Fingerprint::parse(&format!("sha256:{}", "z".repeat(64))).is_err());
    }

    #[test]
    fn expired_certificates_are_rejected() {
        let (pem, _) = generate_identity("old", &["localhost".into()], 1).unwrap();
        let der = cert_from_pem(&pem).unwrap();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(check_validity(
            &der,
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(now))
        )
        .is_ok());
        // Two days later the one-day certificate is dead.
        let later = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now + 2 * 86_400));
        assert!(check_validity(&der, later).is_err());
    }

    #[test]
    fn private_keys_are_written_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.key");
        write_private(&path, "secret").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            load_key(&path).is_err(),
            "not a real key, must fail to parse"
        );
    }

    #[test]
    fn writing_a_loaded_certificate_does_not_reopen_its_source() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("submitted.crt");
        let secret = dir.path().join("secret");
        let destination = dir.path().join("authorized.crt");
        let (cert_pem, key_pem) = generate_identity("test", &["localhost".into()], 30).unwrap();
        write_private(
            &source,
            &format!("{cert_pem}{key_pem}\nprivate trailing text\n"),
        )
        .unwrap();
        let cert = load_cert(&source).unwrap();
        let fingerprint = Fingerprint::of_cert(&cert).unwrap();

        // Replace the source after validation, at the boundary where authorize
        // used to reopen it and publish an unrelated file's contents.
        write_private(&secret, "must remain private").unwrap();
        fs::remove_file(&source).unwrap();
        std::os::unix::fs::symlink(&secret, &source).unwrap();
        write_certificate(&destination, &cert).unwrap();

        let written = fs::read_to_string(&destination).unwrap();
        let sections = ::pem::parse_many(&written).unwrap();
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].tag(), "CERTIFICATE");
        assert_eq!(sections[0].contents(), cert.as_ref());
        assert_eq!(written, cert_pem);
        assert_eq!(
            Fingerprint::of_cert(&load_cert(&destination).unwrap()).unwrap(),
            fingerprint
        );
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn certificate_loading_rejects_a_malformed_later_section() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("submitted.crt");
        let (cert_pem, _) = generate_identity("test", &["localhost".into()], 30).unwrap();
        write_public(
            &source,
            &format!("{cert_pem}-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        assert!(load_cert(&source).is_err());
    }

    #[test]
    fn certificate_parsing_rejects_trailing_der_bytes_everywhere() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("submitted.crt");
        let destination = dir.path().join("authorized.crt");
        let (cert_pem, _) = generate_identity("test", &["localhost".into()], 30).unwrap();
        let cert = cert_from_pem(&cert_pem).unwrap();
        let mut bytes = cert.as_ref().to_vec();
        bytes.extend_from_slice(b"unvalidated trailing bytes");
        let tainted = CertificateDer::from(bytes.clone());
        let tainted_pem = ::pem::encode(&::pem::Pem::new("CERTIFICATE", bytes));
        write_public(&source, &tainted_pem).unwrap();

        assert!(load_cert(&source).is_err());
        assert!(Fingerprint::of_cert(&tainted).is_err());
        assert!(write_certificate(&destination, &tainted).is_err());
        assert!(!destination.exists());
        assert!(check_validity(&tainted, UnixTime::now()).is_err());
    }

    /// The two parsers must not disagree about what a certificate is: what
    /// one took and the other refused stopped every reload of the
    /// authorization store (security review 2026-12-03, B1).
    #[test]
    fn a_certificate_the_handshake_cannot_read_is_refused_everywhere() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("submitted.crt");
        let destination = dir.path().join("authorized.crt");
        let pem = generate_certificate_only_one_parser_reads().unwrap();
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        // The premise: valid to one parser, with the right key, and not to
        // the other.
        let (rest, parsed) = X509Certificate::from_der(&der).unwrap();
        assert!(rest.is_empty() && holds_ml_dsa_87(&parsed));
        assert!(Fingerprint::of_cert(&der).is_err());

        write_public(&source, &pem).unwrap();
        let refused = load_cert(&source).unwrap_err();
        let reason = format!("{refused:#}");
        assert!(
            reason.contains(source.to_str().unwrap())
                && reason.contains("cannot be used in a handshake")
                && reason.contains("UnsupportedCriticalExtension"),
            "{reason}"
        );
        assert!(cert_from_pem(&pem).is_err());
        assert!(write_certificate(&destination, &der).is_err());
        assert!(!destination.exists());
        assert!(check_validity(&der, UnixTime::now()).is_err());
    }

    #[test]
    fn group_readable_keys_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.key");
        let (_, key_pem) = generate_identity("x", &["localhost".into()], 30).unwrap();
        write_private(&path, &key_pem).unwrap();
        assert!(load_key(&path).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = load_key(&path).unwrap_err().to_string();
        assert!(err.contains("group/world accessible"), "{err}");
    }

    /// One algorithm per job, and nothing else to negotiate.
    #[test]
    fn the_provider_offers_one_algorithm_per_job() {
        let provider = provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [rustls::NamedGroup::secp384r1MLKEM1024]);
        let suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        // AES-128-GCM is there for QUIC's Initial packets; the test
        // `a_connection_with_aes_128_is_refused` shows no connection uses it.
        assert_eq!(
            suites,
            [
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            ]
        );
        assert_eq!(supported_schemes(), [SignatureScheme::ML_DSA_87]);
        assert_eq!(
            provider.signature_verification_algorithms.all.len(),
            1,
            "certificates verify with ML-DSA-87 only"
        );
    }

    /// An Ed25519 certificate and key, as qsh generated before.
    fn ed25519_identity() -> Identity {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["qsh".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Identity {
            cert: cert.der().clone(),
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    fn ml_dsa_identity() -> Identity {
        let (cert, key) = generate_identity("test", &["qsh".into()], 30).unwrap();
        Identity {
            cert: cert_from_pem(&cert).unwrap(),
            key: PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        }
    }

    #[test]
    fn generated_identities_are_ml_dsa_87() {
        let identity = ml_dsa_identity();
        let key = provider()
            .key_provider
            .load_private_key(identity.key)
            .unwrap();
        assert_eq!(
            key.choose_scheme(&[SIGNATURE_SCHEME]).unwrap().scheme(),
            SIGNATURE_SCHEME
        );
    }

    #[test]
    fn classical_certificates_and_keys_are_refused_on_load() {
        let old = ed25519_identity();
        let pem = ::pem::encode(&::pem::Pem::new("CERTIFICATE", old.cert.to_vec()));
        let err = format!("{:#}", cert_from_pem(&pem).unwrap_err());
        assert!(err.contains("not ML-DSA-87"), "{err}");
        assert!(check_validity(&old.cert, UnixTime::now()).is_err());
        assert!(provider().key_provider.load_private_key(old.key).is_err());
    }

    /// Run one QUIC handshake between the two configurations.
    async fn handshake(
        server: rustls::ServerConfig,
        client: rustls::ClientConfig,
    ) -> (
        std::result::Result<quinn::Connection, quinn::ConnectionError>,
        std::result::Result<quinn::Connection, quinn::ConnectionError>,
    ) {
        let mut server = server;
        let mut client = client;
        server.alpn_protocols = vec![b"qsh-test".to_vec()];
        client.alpn_protocols = vec![b"qsh-test".to_vec()];
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic_server_config(server).unwrap())),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quic_client_config(client).unwrap(),
        )));
        let connect = endpoint
            .connect(server.local_addr().unwrap(), "qsh")
            .unwrap();
        let accept = async { server.accept().await.unwrap().await };
        let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(connect, accept)
        })
        .await
        .unwrap();
        (client, server)
    }

    fn server_config(
        provider: CryptoProvider,
        identity: &Identity,
        client: &Identity,
    ) -> rustls::ServerConfig {
        let client = Fingerprint::of_cert(&client.cert).unwrap();
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(AuthorizedClientVerifier::new(Arc::new(move |fp| {
                *fp == client
            })))
            .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())
            .unwrap()
    }

    fn client_config(
        provider: CryptoProvider,
        identity: &Identity,
        server: &Identity,
    ) -> rustls::ClientConfig {
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(
                Fingerprint::of_cert(&server.cert).unwrap(),
            ))
            .with_client_auth_cert(vec![identity.cert.clone()], identity.key.clone_key())
            .unwrap()
    }

    /// Stock rustls, with everything it would offer but qsh's choices.
    fn stock_provider() -> CryptoProvider {
        rustls::crypto::aws_lc_rs::default_provider()
    }

    #[tokio::test]
    async fn two_qsh_ends_connect() {
        let (server, client) = (ml_dsa_identity(), ml_dsa_identity());
        let (c, s) = handshake(
            server_config(provider(), &server, &client),
            client_config(provider(), &client, &server),
        )
        .await;
        c.unwrap();
        s.unwrap();
    }

    /// Every other key exchange rustls has is refused, by both ends. That
    /// includes each half of the hybrid alone: P-384 and ML-KEM-1024.
    #[tokio::test]
    async fn a_peer_with_another_key_exchange_cannot_connect() {
        use rustls::NamedGroup;

        let (server, client) = (ml_dsa_identity(), ml_dsa_identity());
        let others: Vec<_> = rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
            .iter()
            .copied()
            .filter(|group| group.name() != NamedGroup::secp384r1MLKEM1024)
            .collect();
        for half in [NamedGroup::secp384r1, NamedGroup::MLKEM1024] {
            assert!(others.iter().any(|group| group.name() == half), "{half:?}");
        }

        for group in others {
            let name = group.name();
            // Everything else as qsh wants it, so only the group differs.
            let other = CryptoProvider {
                kx_groups: vec![group],
                ..provider()
            };
            let (c, s) = handshake(
                server_config(provider(), &server, &client),
                client_config(other.clone(), &client, &server),
            )
            .await;
            assert!(c.is_err() && s.is_err(), "a qsh server accepted {name:?}");

            let (c, s) = handshake(
                server_config(other, &server, &client),
                client_config(provider(), &client, &server),
            )
            .await;
            assert!(c.is_err() && s.is_err(), "a qsh client accepted {name:?}");
        }
    }

    /// AES-128-GCM is in the offer (see [`provider`]), and each end on its own
    /// refuses a handshake that settles on it.
    #[tokio::test]
    async fn a_connection_with_aes_128_is_refused() {
        let (server, client) = (ml_dsa_identity(), ml_dsa_identity());
        // Everything else as qsh wants it, so only the cipher suite differs.
        let mut aes_128 = provider();
        aes_128
            .cipher_suites
            .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        assert_eq!(aes_128.cipher_suites.len(), 1);

        // The peers' verifiers accept anything, so the refusal is qsh's.
        let mut lax_client = client_config(aes_128.clone(), &client, &server);
        lax_client
            .dangerous()
            .set_certificate_verifier(Arc::new(AcceptsAnything));
        let (_, s) = handshake(server_config(provider(), &server, &client), lax_client).await;
        let refused = format!("{:?}", s.expect_err("a qsh server accepted AES-128"));
        assert!(refused.contains("AES-256-GCM"), "{refused}");

        let (c, _) = handshake(
            server_config(aes_128, &server, &client),
            client_config(provider(), &client, &server),
        )
        .await;
        let refused = format!("{:?}", c.expect_err("a qsh client accepted AES-128"));
        assert!(refused.contains("AES-256-GCM"), "{refused}");
    }

    /// Connecting at all proves AES-256-GCM: both ends refuse anything else.
    #[tokio::test]
    async fn a_client_that_lists_aes_128_first_gets_aes_256() {
        let (server, client) = (ml_dsa_identity(), ml_dsa_identity());
        let mut reversed = provider();
        reversed.cipher_suites.reverse();
        let (c, s) = handshake(
            server_config(provider(), &server, &client),
            client_config(reversed, &client, &server),
        )
        .await;
        c.unwrap();
        s.unwrap();
    }

    /// A client that checks nothing about its server.
    #[derive(Debug)]
    struct AcceptsAnything;

    impl ServerCertVerifier for AcceptsAnything {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            supported_schemes()
        }
    }

    #[tokio::test]
    async fn a_peer_with_an_ed25519_key_cannot_connect() {
        let (server, client) = (ml_dsa_identity(), ml_dsa_identity());
        let old = ed25519_identity();
        // Everything else as qsh wants it, so only the key type differs.
        let ed25519_end = || CryptoProvider {
            signature_verification_algorithms: stock_provider().signature_verification_algorithms,
            key_provider: stock_provider().key_provider,
            ..provider()
        };

        // An Ed25519 client, even one whose fingerprint the server allows.
        let (c, s) = handshake(
            server_config(provider(), &server, &old),
            client_config(ed25519_end(), &old, &server),
        )
        .await;
        assert!(c.is_err() || s.is_err());
        assert!(s.is_err(), "a qsh server authenticated an Ed25519 client");

        // An Ed25519 server, even one the client has pinned.
        let (c, _) = handshake(
            server_config(ed25519_end(), &old, &client),
            client_config(provider(), &client, &old),
        )
        .await;
        assert!(c.is_err(), "a qsh client accepted an Ed25519 server");
    }
}
