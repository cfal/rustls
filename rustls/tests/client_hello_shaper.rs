#![allow(clippy::disallowed_types)]

use std::sync::{Arc, Mutex};

use rustls::client::{ClientHelloShaper, EchStatus, Resumption};
use rustls::compress::{
    CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::ServerName;
use rustls::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, ClientConnection, Error,
    HandshakeKind, ServerConnection,
};
use rustls_test::{
    KeyType, do_handshake, make_client_config_with_versions, make_server_config,
    make_server_config_with_versions,
};

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const GREASE: u16 = 0x3a3a;
const GREASE_ECH: u16 = 0xfe0d;

#[derive(Clone, Debug)]
struct Hello {
    prefix: Vec<u8>,
    suites: Vec<u16>,
    compression: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    fn parse(bytes: &[u8]) -> Self {
        let u16_at = |at: usize| usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        let suites = 39 + usize::from(bytes[38]);
        let compression = suites + 2 + u16_at(suites);
        let mut at = compression + 1 + usize::from(bytes[compression]);
        assert_eq!(at + 2 + u16_at(at), bytes.len());
        at += 2;
        let mut extensions = Vec::new();
        while at < bytes.len() {
            let len = u16_at(at + 2);
            extensions.push((u16_at(at) as u16, bytes[at + 4..at + 4 + len].to_vec()));
            at += 4 + len;
        }
        Self {
            prefix: bytes[4..suites].to_vec(),
            suites: bytes[suites + 2..compression]
                .chunks(2)
                .map(|s| u16::from_be_bytes([s[0], s[1]]))
                .collect(),
            compression: bytes[compression + 1..compression + 1 + usize::from(bytes[compression])]
                .to_vec(),
            extensions,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut body = self.prefix.clone();
        body.extend(((self.suites.len() * 2) as u16).to_be_bytes());
        body.extend(
            self.suites
                .iter()
                .flat_map(|s| s.to_be_bytes()),
        );
        body.push(self.compression.len() as u8);
        body.extend(&self.compression);
        let mut extensions = Vec::new();
        for (typ, value) in &self.extensions {
            extensions.extend(typ.to_be_bytes());
            extensions.extend((value.len() as u16).to_be_bytes());
            extensions.extend(value);
        }
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut out = vec![1];
        out.extend(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend(body);
        out
    }

    fn extension(&mut self, typ: u16) -> &mut Vec<u8> {
        &mut self
            .extensions
            .iter_mut()
            .find(|(t, _)| *t == typ)
            .unwrap()
            .1
    }

    /// Adds a GREASE entry to a two-byte-prefixed list.
    fn prepend(&mut self, typ: u16, entry: &[u8]) {
        let body = self.extension(typ);
        body.splice(2..2, entry.iter().copied());
        let len = (body.len() - 2) as u16;
        body[..2].copy_from_slice(&len.to_be_bytes());
    }
}

/// The kinds of change a browser profile makes.
fn browser_like(hello: &mut Hello) {
    hello.suites.insert(0, GREASE);
    for legacy in [0xc013, 0x009c, 0x002f] {
        hello.suites.push(legacy);
    }
    hello
        .extensions
        .sort_by_key(|(typ, _)| *typ);
    hello.prepend(10, &GREASE.to_be_bytes());
    hello.prepend(51, &[0x3a, 0x3a, 0, 1, 0]);
    let versions = hello.extension(43);
    versions.splice(1..1, GREASE.to_be_bytes());
    versions[0] += 2;
    hello
        .extensions
        .insert(0, (GREASE, vec![]));
    hello.extensions.push((18, vec![]));
    if !hello
        .extensions
        .iter()
        .any(|(t, _)| *t == GREASE_ECH)
    {
        let mut ech = vec![0, 0, 1, 0, 1, 7, 0, 32];
        ech.extend([9; 32]);
        ech.extend([0, 144]);
        ech.extend([8; 144]);
        hello.extensions.push((GREASE_ECH, ech));
    }
    hello.extensions.push((0x4a4a, vec![0]));
}

type Change = fn(&mut Hello);
/// A shaped hello and the previous one it was given.
type Call = (Vec<u8>, Option<Vec<u8>>);

#[derive(Debug)]
struct Shaper {
    change: Change,
    calls: Mutex<Vec<Call>>,
}

impl Shaper {
    fn new(change: Change) -> Arc<Self> {
        Arc::new(Self {
            change,
            calls: Mutex::default(),
        })
    }
}

impl ClientHelloShaper for Shaper {
    fn shape(&self, hello: &[u8], previous: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let mut parsed = Hello::parse(hello);
        assert_eq!(parsed.encode(), hello);
        (self.change)(&mut parsed);
        let shaped = parsed.encode();
        self.calls
            .lock()
            .unwrap()
            .push((shaped.clone(), previous.map(<[u8]>::to_vec)));
        Ok(shaped)
    }
}

fn shaped_config(config: &ClientConfig, shaper: &Arc<Shaper>) -> Arc<ClientConfig> {
    let mut config = config.clone();
    config.client_hello_shaper = Some(shaper.clone());
    Arc::new(config)
}

fn localhost() -> ServerName<'static> {
    "localhost".try_into().unwrap()
}

/// The first handshake message in `wire`, without its record header.
fn first_message(wire: &[u8]) -> &[u8] {
    &wire[5..5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]))]
}

#[test]
fn shaped_hello_is_sent_hashed_and_completes_for_every_suite_and_version() {
    let all = aws_lc_rs::default_provider();
    for suite in all.cipher_suites.iter().copied() {
        for kt in [KeyType::Rsa2048, KeyType::EcdsaP256] {
            if !suite.usable_for_signature_algorithm(match kt {
                KeyType::Rsa2048 => rustls::SignatureAlgorithm::RSA,
                _ => rustls::SignatureAlgorithm::ECDSA,
            }) {
                continue;
            }
            let server_provider = CryptoProvider {
                cipher_suites: vec![suite],
                ..all.clone()
            };
            let client_config = make_client_config_with_versions(kt, rustls::ALL_VERSIONS, &all);
            let shaper = Shaper::new(browser_like);
            let mut client =
                ClientConnection::new(shaped_config(&client_config, &shaper), localhost()).unwrap();
            assert_eq!(client.ech_status(), EchStatus::Grease);
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            let sent = shaper.calls.lock().unwrap()[0]
                .0
                .clone();
            assert_eq!(first_message(&wire), sent);

            let mut server = ServerConnection::new(Arc::new(make_server_config_with_versions(
                kt,
                &[suite.version()],
                &server_provider,
            )))
            .unwrap();
            server
                .read_tls(&mut wire.as_slice())
                .unwrap();
            server.process_new_packets().unwrap();
            do_handshake(&mut client, &mut server);
            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(
                client
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite(),
                suite.suite()
            );
        }
    }
}

#[test]
fn incompatible_changes_fail_before_anything_is_sent() {
    let provider = aws_lc_rs::default_provider();
    let mut config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
    config.alpn_protocols = vec![b"h2".to_vec()];
    // The `brotli` and `zlib` features offer compression by default.
    config.cert_decompressors = vec![];
    let cases: &[(&str, Change)] = &[
        ("version, random", |h| h.prefix[2] ^= 1),
        ("version, random", |h| h.prefix[40] ^= 1),
        ("version, random", |h| h.prefix[0] = 2),
        ("compression methods", |h| h.compression.push(1)),
        ("owned by rustls", |h| *h.extension(0) = vec![0, 0]),
        ("owned by rustls", |h| h.extensions.retain(|e| e.0 != 0)),
        ("owned by rustls", |h| h.extensions.retain(|e| e.0 != 16)),
        ("owned by rustls", |h| h.extensions.push((41, vec![]))),
        ("owned by rustls", |h| h.extensions.push((42, vec![]))),
        ("owned by rustls", |h| {
            h.extensions.push((44, vec![0, 1, 1]))
        }),
        ("TLS 1.3 cipher suites", |h| h.suites.push(0x1304)),
        ("none is implemented", |h| h.suites = vec![GREASE, 0x002f]),
        ("required one is missing", |h| {
            h.extensions.retain(|e| e.0 != 23)
        }),
        ("required one is missing", |h| {
            h.extensions.retain(|e| e.0 != 13)
        }),
        ("supported versions", |h| *h.extension(43) = vec![2, 3, 3]),
        ("supported versions", |h| h.extensions.retain(|e| e.0 != 43)),
        ("key shares", |h| *h.extension(51).last_mut().unwrap() ^= 1),
        ("key shares", |h| h.extensions.retain(|e| e.0 != 51)),
        ("key shares", |h| h.prepend(51, &[0, 24, 0, 1, 4])),
        ("supported groups", |h| h.extensions.retain(|e| e.0 != 10)),
        ("supported groups", |h| *h.extension(10) = vec![0, 2, 0, 29]),
        ("supported groups", |h| {
            h.extension(10)[2..].reverse();
            h.extension(10)[2..]
                .chunks_mut(2)
                .for_each(|group| group.reverse());
        }),
        ("certificate compression", |h| {
            h.extensions.push((27, vec![2, 0, 2]))
        }),
        ("malformed", |h| h.extensions.push((10, vec![]))),
        ("malformed", |h| h.extension(43).push(0)),
        ("malformed", |h| h.extension(51).push(0)),
        ("malformed", |h| h.extension(10).clear()),
    ];
    for (index, (expected, change)) in cases.iter().enumerate() {
        match ClientConnection::new(shaped_config(&config, &Shaper::new(*change)), localhost()) {
            Err(Error::General(message)) => {
                assert!(message.contains(expected), "case {index}: {message}")
            }
            other => panic!("case {index} ({expected}): {other:?}"),
        }
    }
}

#[test]
fn malformed_or_failed_output_is_an_error() {
    #[derive(Debug)]
    struct Output(Result<Vec<u8>, Error>);
    impl ClientHelloShaper for Output {
        fn shape(&self, hello: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>, Error> {
            match &self.0 {
                Ok(bytes) if bytes.is_empty() => Ok(hello[..hello.len() - 1].to_vec()),
                Ok(bytes) if bytes == b"+" => Ok([hello, &[0]].concat()),
                other => other.clone(),
            }
        }
    }
    let provider = aws_lc_rs::default_provider();
    let mut config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
    for output in [
        Ok(vec![]),
        Ok(b"+".to_vec()),
        Ok(vec![1, 0, 0, 0]),
        Ok(vec![2, 0, 0, 0]),
        Ok(vec![1]),
        Err(Error::HandshakeNotComplete),
    ] {
        let expected = output.clone().err();
        config.client_hello_shaper = Some(Arc::new(Output(output)));
        let error = ClientConnection::new(Arc::new(config.clone()), localhost()).unwrap_err();
        match expected {
            Some(expected) => assert_eq!(error, expected),
            None => assert!(matches!(error, Error::General(m) if m.contains("malformed"))),
        }
    }
}

#[test]
fn hello_retry_passes_the_first_hello_and_completes() {
    let provider = aws_lc_rs::default_provider();
    let server_provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::SECP256R1],
        ..provider.clone()
    };
    let shaper = Shaper::new(browser_like);
    let config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
    let mut client = ClientConnection::new(shaped_config(&config, &shaper), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(make_server_config_with_versions(
        KeyType::Rsa2048,
        TLS13,
        &server_provider,
    )))
    .unwrap();
    do_handshake(&mut client, &mut server);
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    let calls = shaper.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, None);
    assert_eq!(calls[1].1.as_ref(), Some(&calls[0].0));
}

#[test]
fn shaping_disables_resumption_and_rejects_ech() {
    let provider = aws_lc_rs::default_provider();
    let server_config = Arc::new(make_server_config(KeyType::Rsa2048, &provider));
    for versions in [TLS13, &[&rustls::version::TLS12][..]] {
        let mut config = make_client_config_with_versions(KeyType::Rsa2048, versions, &provider);
        config.resumption = Resumption::in_memory_sessions(8);
        let handshake = |config: Arc<ClientConfig>| {
            let mut client = ClientConnection::new(config, localhost()).unwrap();
            let mut server = ServerConnection::new(server_config.clone()).unwrap();
            do_handshake(&mut client, &mut server);
            client.handshake_kind().unwrap()
        };
        let plain = Arc::new(config.clone());
        handshake(plain.clone());
        assert_eq!(handshake(plain), HandshakeKind::Resumed);
        assert_ne!(
            handshake(shaped_config(&config, &Shaper::new(|_| ()))),
            HandshakeKind::Resumed
        );
    }

    let suite = aws_lc_rs::hpke::ALL_SUPPORTED_SUITES[0];
    let (public, _) = suite.generate_key_pair().unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_ech(rustls::client::EchMode::Grease(
            rustls::client::EchGreaseConfig::new(suite, public),
        ))
        .unwrap();
    let config = rustls_test::finish_client_config(KeyType::Rsa2048, builder);
    assert!(matches!(
        ClientConnection::new(shaped_config(&config, &Shaper::new(|_| ())), localhost()),
        Err(Error::General(_))
    ));
}

#[test]
fn certificate_compression_follows_the_shaped_hello() {
    const ALGORITHM: CertificateCompressionAlgorithm =
        CertificateCompressionAlgorithm::Unknown(0xfeed);
    #[derive(Debug)]
    struct Identity(Mutex<usize>);
    impl CertCompressor for Identity {
        fn compress(
            &self,
            input: Vec<u8>,
            _: CompressionLevel,
        ) -> Result<Vec<u8>, CompressionFailed> {
            Ok(input)
        }
        fn algorithm(&self) -> CertificateCompressionAlgorithm {
            ALGORITHM
        }
    }
    impl CertDecompressor for Identity {
        fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
            *self.0.lock().unwrap() += 1;
            output.copy_from_slice(input);
            Ok(())
        }
        fn algorithm(&self) -> CertificateCompressionAlgorithm {
            ALGORITHM
        }
    }
    let provider = aws_lc_rs::default_provider();
    for (change, expected) in [
        ((|_| ()) as Change, 1),
        (|h| h.extensions.retain(|e| e.0 != 27), 0),
    ] {
        let identity: &'static Identity = Box::leak(Box::new(Identity(Mutex::new(0))));
        let mut config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
        config.cert_decompressors = vec![identity];
        let mut server_config = make_server_config(KeyType::Rsa2048, &provider);
        server_config.cert_compressors = vec![identity];
        let mut client =
            ClientConnection::new(shaped_config(&config, &Shaper::new(change)), localhost())
                .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        do_handshake(&mut client, &mut server);
        assert_eq!(*identity.0.lock().unwrap(), expected);
    }
}

/// Turns the OCSP response in a server's certificate message into an SCT list, which
/// rustls servers cannot send.
#[derive(Debug)]
struct SctCompression;

impl CertCompressor for SctCompression {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        Ok(input)
    }
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Unknown(0xfeed)
    }
}

impl CertDecompressor for SctCompression {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        output.copy_from_slice(input);
        // Context, list length, then the first certificate and its extensions.
        let cert_len = usize::from(u16::from_be_bytes([input[5], input[6]]));
        let typ = &mut output[7 + cert_len + 2..][..2];
        assert_eq!(typ, [0, 5]);
        typ.copy_from_slice(&[0, 18]);
        Ok(())
    }
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Unknown(0xfeed)
    }
}

#[test]
fn certificate_extensions_are_accepted_only_if_the_shaper_offered_them() {
    let provider = aws_lc_rs::default_provider();
    let mut config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
    config.cert_decompressors = vec![&SctCompression];
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(TLS13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert_with_ocsp(
            KeyType::Rsa2048.get_chain(),
            KeyType::Rsa2048.get_key(),
            vec![1, 2, 3],
        )
        .unwrap();
    server_config.cert_compressors = vec![&SctCompression];
    let server_config = Arc::new(server_config);
    for (config, accepted) in [
        (Arc::new(config.clone()), false),
        (shaped_config(&config, &Shaper::new(|_| ())), false),
        (
            shaped_config(
                &config,
                &Shaper::new(|hello| hello.extensions.push((18, vec![]))),
            ),
            true,
        ),
    ] {
        let mut client = ClientConnection::new(config, localhost()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        rustls_test::transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        rustls_test::transfer(&mut server, &mut client);
        let result = client.process_new_packets();
        match accepted {
            true => {
                result.unwrap();
                assert!(!client.is_handshaking());
            }
            false => assert_eq!(
                result.unwrap_err(),
                rustls::InvalidMessage::UnknownCertificateExtension.into()
            ),
        }
    }
}

#[test]
fn quic_ignores_the_shaper() {
    let provider = aws_lc_rs::default_provider();
    let config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
    let shaper = Shaper::new(|_| panic!("shaper used for QUIC"));
    rustls::quic::ClientConnection::new(
        shaped_config(&config, &shaper),
        rustls::quic::Version::V1,
        localhost(),
        b"params".to_vec(),
    )
    .unwrap();
    assert!(shaper.calls.lock().unwrap().is_empty());
}

#[test]
fn reality_authenticates_the_shaped_hello() {
    #[derive(Debug, Default)]
    struct Seen {
        authenticated: Vec<u8>,
        client: Vec<u8>,
    }
    #[derive(Debug)]
    struct Hooks(Arc<Mutex<Seen>>);
    impl rustls::reality::ClientHooks for Hooks {
        fn start_key_exchange(
            &mut self,
            group: &'static dyn SupportedKxGroup,
        ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            group.start()
        }
        fn session_id(&mut self, hello: &[u8]) -> Result<[u8; 32], Error> {
            self.0.lock().unwrap().authenticated = hello.to_vec();
            Ok([0xa7; 32])
        }
        fn server_hello(&mut self, client: &[u8], _: &[u8]) -> Result<(), Error> {
            self.0.lock().unwrap().client = client.to_vec();
            Ok(())
        }
    }
    let provider = aws_lc_rs::default_provider();
    let config = make_client_config_with_versions(KeyType::Rsa2048, TLS13, &provider);
    let shaper = Shaper::new(browser_like);
    let seen = Arc::new(Mutex::new(Seen::default()));
    let mut client = ClientConnection::new_reality(
        shaped_config(&config, &shaper),
        localhost(),
        Box::new(Hooks(seen.clone())),
    )
    .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let mut expected = shaper.calls.lock().unwrap()[0]
        .0
        .clone();
    assert_eq!(seen.lock().unwrap().authenticated, expected);
    expected[39..71].fill(0xa7);
    assert_eq!(first_message(&wire), expected);

    let mut server =
        ServerConnection::new(Arc::new(make_server_config(KeyType::Rsa2048, &provider))).unwrap();
    server
        .read_tls(&mut wire.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();
    do_handshake(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert_eq!(seen.lock().unwrap().client, expected);
}

#[test]
fn reality_reports_retry_for_a_group_only_the_shaper_offered() {
    #[derive(Debug)]
    struct Hooks;
    impl rustls::reality::ClientHooks for Hooks {
        fn start_key_exchange(
            &mut self,
            group: &'static dyn SupportedKxGroup,
        ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            group.start()
        }
        fn session_id(&mut self, _: &[u8]) -> Result<[u8; 32], Error> {
            Ok([0xa7; 32])
        }
        fn server_hello(&mut self, _: &[u8], _: &[u8]) -> Result<(), Error> {
            unreachable!()
        }
    }
    let all = aws_lc_rs::default_provider();
    let provider = |group| CryptoProvider {
        kx_groups: vec![group],
        ..all.clone()
    };
    let config = make_client_config_with_versions(
        KeyType::Rsa2048,
        TLS13,
        &provider(aws_lc_rs::kx_group::X25519),
    );
    let shaper = Shaper::new(|hello| {
        let groups = hello.extension(10);
        groups.extend([0, 24]);
        groups[1] += 2;
    });
    let mut client = ClientConnection::new_reality(
        shaped_config(&config, &shaper),
        localhost(),
        Box::new(Hooks),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(make_server_config_with_versions(
        KeyType::Rsa2048,
        TLS13,
        &provider(aws_lc_rs::kx_group::SECP384R1),
    )))
    .unwrap();
    rustls_test::transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    rustls_test::transfer(&mut server, &mut client);
    assert_eq!(
        client
            .process_new_packets()
            .unwrap_err(),
        rustls::PeerIncompatible::RealityUnsupported.into()
    );
}

#[test]
fn unimplemented_suite_selected_by_server_is_rejected() {
    let provider = aws_lc_rs::default_provider();
    let config =
        make_client_config_with_versions(KeyType::Rsa2048, rustls::ALL_VERSIONS, &provider);
    let mut client = ClientConnection::new(
        shaped_config(&config, &Shaper::new(browser_like)),
        localhost(),
    )
    .unwrap();
    let mut hello = vec![2, 0, 0, 38, 3, 3];
    hello.extend([5; 32]);
    hello.extend([0]);
    hello.extend(u16::from(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA).to_be_bytes());
    hello.push(0);
    let mut record = vec![22, 3, 3, 0, hello.len() as u8];
    record.extend(hello);
    client
        .read_tls(&mut record.as_slice())
        .unwrap();
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SelectedUnofferedCipherSuite
        ))
    ));
}
