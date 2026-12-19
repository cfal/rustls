//! Opt-in re-encoding of the client's `ClientHello`.

use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt::Debug;

use crate::client::ClientConfig;
use crate::enums::{CertificateCompressionAlgorithm, CipherSuite, HandshakeType, ProtocolVersion};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::ExtensionType;
use crate::{Error, InvalidMessage};

/// Re-encodes a `ClientHello` before it is authenticated, hashed and sent.
///
/// An implementation may reorder and add cipher suites and extensions. Values
/// rustls relies on later must be kept: the result is checked, and the
/// connection fails before anything is sent if they are not.
///
/// A server may use anything it is offered. These are the implementation's
/// responsibility, and fail the handshake if a server selects them:
///
/// - extensions whose acceptance needs a client message rustls does not send, such
///   as ALPS, or changes a message rustls reads, such as delegated credentials;
/// - supported groups, signature schemes and TLS 1.2 cipher suites that the
///   [`CryptoProvider`](crate::crypto::CryptoProvider) or verifier does not support.
///
/// Extensions a server answers in its TLS 1.3 certificate message, such as signed
/// certificate timestamps, are ignored if rustls does not implement them.
///
/// Resumption is disabled while a shaper is configured, because PSK binders cover
/// the encoded hello. A shaper cannot be combined with
/// [`ClientConfig`]'s ECH modes. QUIC connections ignore the shaper.
pub trait ClientHelloShaper: Debug + Send + Sync {
    /// Returns the replacement for `hello`.
    ///
    /// Both `hello` and the result include the handshake header, but not a record
    /// header. `previous` is the first `ClientHello` as sent, when `hello` answers a
    /// `HelloRetryRequest`: RFC 8446 section 4.1.2 limits what may then differ.
    ///
    /// For REALITY connections the session ID is replaced after this returns.
    fn shape(&self, hello: &[u8], previous: Option<&[u8]>) -> Result<Vec<u8>, Error>;
}

/// A checked replacement and the state that depends on it.
pub(super) struct ShapedHello {
    pub(super) bytes: Vec<u8>,
    pub(super) cipher_suites: Vec<CipherSuite>,
    pub(super) extensions: Vec<ExtensionType>,
    pub(super) cert_compression: bool,
}

impl ShapedHello {
    pub(super) fn new(
        config: &ClientConfig,
        shaper: &dyn ClientHelloShaper,
        original: &[u8],
        previous: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let bytes = shaper.shape(original, previous)?;
        let (cipher_suites, extensions, cert_compression) = {
            let before = Hello::read(original).map_err(malformed)?;
            let after = Hello::read(&bytes).map_err(malformed)?;
            let cert_compression = after.check(&before, config)?;
            (
                after
                    .cipher_suites
                    .iter()
                    .map(|suite| CipherSuite::from(*suite))
                    .collect(),
                after
                    .extensions
                    .iter()
                    .map(|(typ, _)| ExtensionType::from(*typ))
                    .collect(),
                cert_compression,
            )
        };
        Ok(Self {
            bytes,
            cipher_suites,
            extensions,
            cert_compression,
        })
    }
}

/// Only as much structure as the checks need. Unlike `ClientHelloPayload`, this
/// keeps unknown extensions and GREASE.
struct Hello<'a> {
    /// Version, random, and session ID.
    prefix: &'a [u8],
    cipher_suites: Vec<u16>,
    compression_methods: &'a [u8],
    extensions: Vec<(u16, &'a [u8])>,
}

impl<'a> Hello<'a> {
    fn read(bytes: &'a [u8]) -> Result<Self, InvalidMessage> {
        let mut r = Reader::init(bytes);
        if HandshakeType::read(&mut r)? != HandshakeType::ClientHello {
            return Err(InvalidMessage::UnexpectedMessage("expected ClientHello"));
        }
        let len = crate::msgs::codec::u24::read(&mut r)?;
        let mut body = r.sub(len.0 as usize)?;
        r.expect_empty("ClientHello")?;

        let session_id_len = usize::from(
            *bytes
                .get(SESSION_ID_LEN_OFFSET)
                .ok_or(InvalidMessage::MissingData("SessionID"))?,
        );
        let mut prefix = body.sub(SESSION_ID_LEN_OFFSET - HEADER_LEN + 1 + session_id_len)?;

        Ok(Self {
            prefix: prefix.rest(),
            cipher_suites: u16_list(sub_u16(&mut body)?)?,
            compression_methods: sub_u8(&mut body)?.rest(),
            extensions: {
                let mut list = sub_u16(&mut body)?;
                body.expect_empty("ClientHello")?;
                let mut extensions: Vec<(u16, &'a [u8])> = Vec::new();
                while list.any_left() {
                    let typ = u16::read(&mut list)?;
                    if extensions
                        .iter()
                        .any(|(t, _)| *t == typ)
                    {
                        return Err(InvalidMessage::DuplicateExtension(typ));
                    }
                    extensions.push((typ, sub_u16(&mut list)?.rest()));
                }
                extensions
            },
        })
    }

    fn extension(&self, typ: ExtensionType) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == u16::from(typ))
            .map(|(_, body)| *body)
    }

    /// Returns whether certificate compression is offered.
    fn check(&self, before: &Self, config: &ClientConfig) -> Result<bool, Error> {
        if self.prefix != before.prefix {
            return Err(changed("version, random or session ID"));
        }
        if self.compression_methods != before.compression_methods {
            return Err(changed("compression methods"));
        }
        for typ in UNCHANGED {
            if self.extension(typ) != before.extension(typ) {
                return Err(changed("extension owned by rustls"));
            }
        }

        // Selecting an unimplemented TLS 1.2 suite fails the handshake later; a
        // TLS 1.3 server must be able to use any suite it was offered.
        if self.cipher_suites.iter().any(|suite| {
            suite >> 8 == 0x13
                && !config
                    .provider
                    .cipher_suites
                    .iter()
                    .any(|s| u16::from(s.suite()) == *suite)
        }) {
            return Err(changed("TLS 1.3 cipher suites"));
        }

        if !self.cipher_suites.iter().any(|suite| {
            config
                .provider
                .cipher_suites
                .iter()
                .any(|s| u16::from(s.suite()) == *suite)
        }) {
            return Err(changed("cipher suites: none is implemented"));
        }
        for typ in REQUIRED {
            if self.extension(typ).is_none() && before.extension(typ).is_some() {
                return Err(changed("extensions: a required one is missing"));
            }
        }

        let versions = self.versions()?;
        if before
            .versions()?
            .iter()
            .any(|version| !versions.contains(version))
        {
            return Err(changed("supported versions"));
        }

        let shares = self.key_shares()?;
        let held = before.key_shares()?;
        if shares.len() != held.len()
            || shares
                .iter()
                .any(|share| !held.contains(share))
        {
            return Err(changed("key shares"));
        }
        let groups = match self.extension(ExtensionType::EllipticCurves) {
            Some(body) => whole(body, sub_u16)
                .and_then(u16_list)
                .map_err(malformed)?,
            None => Vec::new(),
        };
        // RFC 8446 section 4.2.8: shares are in the order of supported groups.
        let mut groups = groups.iter();
        if shares
            .iter()
            .any(|(group, _)| !groups.any(|g| g == group))
        {
            return Err(changed("supported groups"));
        }

        let Some(body) = self.extension(ExtensionType::CompressCertificate) else {
            return Ok(false);
        };
        let offered = whole(body, sub_u8)
            .and_then(u16_list)
            .map_err(malformed)?;
        if offered.iter().any(|algorithm| {
            !config
                .cert_decompressors
                .iter()
                .any(|d| d.algorithm() == CertificateCompressionAlgorithm::from(*algorithm))
        }) {
            return Err(changed("certificate compression algorithms"));
        }
        Ok(!offered.is_empty())
    }

    fn versions(&self) -> Result<Vec<u16>, Error> {
        match self.extension(ExtensionType::SupportedVersions) {
            Some(body) => whole(body, sub_u8)
                .and_then(u16_list)
                .map_err(malformed),
            None => Ok(alloc::vec![u16::from(ProtocolVersion::TLSv1_2)]),
        }
    }

    /// Key shares other than GREASE.
    fn key_shares(&self) -> Result<Vec<(u16, &'a [u8])>, Error> {
        let Some(body) = self.extension(ExtensionType::KeyShare) else {
            return Ok(Vec::new());
        };
        let mut list = whole(body, sub_u16).map_err(malformed)?;
        let mut shares = Vec::new();
        while list.any_left() {
            let group = u16::read(&mut list).map_err(malformed)?;
            let share = sub_u16(&mut list)
                .map_err(malformed)?
                .rest();
            if !is_grease(group) {
                shares.push((group, share));
            }
        }
        Ok(shares)
    }
}

/// Extensions whose content or absence rustls acts on.
const UNCHANGED: [ExtensionType; 10] = [
    ExtensionType::ServerName,
    ExtensionType::ALProtocolNegotiation,
    ExtensionType::ClientCertificateType,
    ExtensionType::ServerCertificateType,
    ExtensionType::PreSharedKey,
    ExtensionType::EarlyData,
    ExtensionType::Cookie,
    ExtensionType::TransportParameters,
    ExtensionType::TransportParametersDraft,
    ExtensionType::TicketRequest,
];

/// Extensions that may be changed but not removed.
const REQUIRED: [ExtensionType; 2] = [
    ExtensionType::ExtendedMasterSecret,
    ExtensionType::SignatureAlgorithms,
];

const HEADER_LEN: usize = 4;
const SESSION_ID_LEN_OFFSET: usize = HEADER_LEN + 2 + 32;

/// RFC 8701 values: both bytes are equal and end in `a`.
fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn sub_u8<'a>(r: &mut Reader<'a>) -> Result<Reader<'a>, InvalidMessage> {
    let len = usize::from(u8::read(r)?);
    r.sub(len)
}

fn sub_u16<'a>(r: &mut Reader<'a>) -> Result<Reader<'a>, InvalidMessage> {
    let len = usize::from(u16::read(r)?);
    r.sub(len)
}

/// Reads one length-prefixed list that fills `body`.
fn whole<'a>(
    body: &'a [u8],
    sub: impl FnOnce(&mut Reader<'a>) -> Result<Reader<'a>, InvalidMessage>,
) -> Result<Reader<'a>, InvalidMessage> {
    let mut r = Reader::init(body);
    let list = sub(&mut r)?;
    r.expect_empty("ClientHello extension")?;
    Ok(list)
}

fn u16_list(mut r: Reader<'_>) -> Result<Vec<u16>, InvalidMessage> {
    let mut values = Vec::new();
    while r.any_left() {
        values.push(u16::read(&mut r)?);
    }
    Ok(values)
}

fn malformed(err: InvalidMessage) -> Error {
    Error::General(alloc::format!("shaped ClientHello is malformed: {err:?}"))
}

fn changed(what: &str) -> Error {
    Error::General("shaped ClientHello has incompatible ".to_string() + what)
}
