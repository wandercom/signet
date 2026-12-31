//! Exercise the normal relay client and mailbox verifier against loopback peers.

use std::env;
use std::fs::File;
use std::future::Future;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use hyper::Request;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{HandshakeError, SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509NameBuilder, X509};
use signet_passkey::relay::{PollRequest, RelayAuth};
use signet_passkey::{IdentityKeys, SoftwareIdentity};
use signet_passkey_desktop::{DesktopError, RelayClient};
use tokio::io::AsyncReadExt;
use tokio::net::{lookup_host, TcpListener};
use tokio::process::Command;
use tokio::task::JoinSet;
use tokio::time::{self, timeout, Instant};

const IP: &str = "127.0.0.1";
const MOUNT: &str = "/tenant/relay";
const NOW: i64 = 1_700_000_000;
const IO_LIMIT: Duration = Duration::from_secs(5);

struct Cert {
    cert: X509,
    key: PKey<Private>,
}

impl Cert {
    fn issue(name: &str, issuer: Option<&Self>) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut serial = BigNum::new().unwrap();
        serial.rand(128, MsbOption::ONE, false).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        if let Some(ca) = issuer {
            cert.set_issuer_name(ca.cert.subject_name()).unwrap();
            let mut names = SubjectAlternativeName::new();
            if name.parse::<IpAddr>().is_ok() {
                names.ip(name);
            } else {
                names.dns(name);
            }
            let san = names
                .build(&cert.x509v3_context(Some(&ca.cert), None))
                .unwrap();
            cert.append_extension(san).unwrap();
            cert.sign(&ca.key, MessageDigest::sha256()).unwrap();
        } else {
            cert.set_issuer_name(&subject).unwrap();
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
                .unwrap();
            cert.sign(&key, MessageDigest::sha256()).unwrap();
        }
        Self {
            cert: cert.build(),
            key,
        }
    }

    fn server(&self, name: &str) -> Arc<SslAcceptor> {
        let leaf = Self::issue(name, Some(self));
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        tls.set_certificate(&leaf.cert).unwrap();
        tls.set_private_key(&leaf.key).unwrap();
        tls.check_private_key().unwrap();
        Arc::new(tls.build())
    }
}

// Re-exec just this test with a private trust store. No process-global
// mutation, inherited credentials or private key files, even under parallel tests.
async fn isolated_ca(test: &str) -> Option<Cert> {
    const CHILD: &str = "SIGNET_RELAY_TLS_TEST_HOME";
    if let Some(home) = env::var_os(CHILD) {
        let ca = Cert::issue("Loopback test CA", None);
        File::create_new(Path::new(&home).join("ca.pem"))
            .unwrap()
            .write_all(&ca.cert.to_pem().unwrap())
            .unwrap();
        return Some(ca);
    }

    let home = tempfile::tempdir().unwrap();
    let pem = home.path().join("ca.pem");
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env_clear()
        .env(CHILD, home.path())
        .env("HOME", home.path())
        .env("SSL_CERT_FILE", &pem)
        .env("SSL_CERT_DIR", home.path())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let Ok(status) = timeout(Duration::from_secs(30), child.wait()).await else {
        child.kill().await.unwrap();
        panic!("isolated {test} did not finish");
    };
    assert!(status.unwrap().success(), "isolated {test} failed");
    assert!(pem.is_file(), "test filter did not run {test}");
    None
}

async fn endpoint(scheme: &str, host: &str) -> (TcpListener, RelayClient, String) {
    let addresses: Vec<_> = lookup_host((host, 0)).await.unwrap().collect();
    assert!(addresses.iter().all(|addr| addr.ip().is_loopback()));
    let listener = TcpListener::bind(addresses.as_slice()).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let address = format!("{scheme}://{host}:{port}{MOUNT}");
    let client = RelayClient::new(&format!("{address}/")).unwrap();
    assert_eq!(client.address(), address);
    (listener, client, address)
}

// Read HTTP/1 on either the authenticated stream or the loopback HTTP control.
// Reconstruct the entity bytes before verifying the signature.
fn respond(stream: impl Read + Write, chunks: &[&[u8]]) -> Request<Vec<u8>> {
    let mut io = BufReader::new(stream);
    let mut lines = io.by_ref().lines().map(Result::unwrap);
    let first = lines.next().unwrap();
    let mut parts = first.split_ascii_whitespace();
    let mut request = Request::builder()
        .method(parts.next().unwrap())
        .uri(parts.next().unwrap());
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').unwrap();
        request = request.header(name, value.trim());
    }
    let mut request = request.body(Vec::new()).unwrap();
    if let Some(length) = request.headers().get(CONTENT_LENGTH) {
        let length = length.to_str().unwrap().parse().unwrap();
        request.body_mut().resize(length, 0);
        io.read_exact(request.body_mut()).unwrap();
    } else if request.headers().contains_key(TRANSFER_ENCODING) {
        loop {
            let mut line = String::new();
            io.read_line(&mut line).unwrap();
            let size = usize::from_str_radix(line.split(';').next().unwrap().trim(), 16).unwrap();
            if size == 0 {
                break;
            }
            let start = request.body().len();
            request.body_mut().resize(start + size, 0);
            io.read_exact(&mut request.body_mut()[start..]).unwrap();
            io.read_exact(&mut [0; 2]).unwrap();
        }
    }
    let mut reply =
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n".to_vec();
    if let [body] = chunks {
        write!(reply, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        reply.extend_from_slice(body);
    } else {
        reply.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        for chunk in chunks {
            write!(reply, "{:x}\r\n", chunk.len()).unwrap();
            reply.extend_from_slice(chunk);
            reply.extend_from_slice(b"\r\n");
        }
        reply.extend_from_slice(b"0\r\n\r\n");
    }
    io.get_mut().write_all(&reply).unwrap();
    io.get_mut().flush().unwrap();
    request
}

fn blocking(socket: TcpStream) -> TcpStream {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(IO_LIMIT)).unwrap();
    socket.set_write_timeout(Some(IO_LIMIT)).unwrap();
    socket
}

async fn exchange<F, T>(
    listener: &TcpListener,
    call: F,
    serve: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (F::Output, T)
where
    F: Future,
    T: Send + 'static,
{
    let server = async {
        let socket = listener.accept().await.unwrap().0.into_std().unwrap();
        tokio::task::spawn_blocking(move || serve(blocking(socket)))
            .await
            .unwrap()
    };
    timeout(IO_LIMIT, async { tokio::join!(call, server) })
        .await
        .expect("loopback exchange did not complete")
}

fn poll_request() -> PollRequest {
    PollRequest {
        peers: vec![SoftwareIdentity::generate().public().fingerprint()],
        slot: None,
        wait_secs: 0,
        ack: Vec::new(),
    }
}

// The wire path includes the mount exactly once. Signing the mounted path
// or dropping the mount from the audience must fail relay verification.
#[tokio::test]
async fn trusted_https_delivers_signed_poll() {
    let Some(ca) = isolated_ca("trusted_https_delivers_signed_poll").await else {
        return;
    };
    let tls = ca.server(IP);
    let (listener, client, address) = endpoint("https", IP).await;
    let host = listener.local_addr().unwrap().to_string();
    let health_tls = tls.clone();
    let (result, health) = exchange(&listener, client.health(), move |socket| {
        respond(health_tls.accept(socket).unwrap(), &[b"{}"])
    })
    .await;
    result.unwrap();
    assert_eq!(health.method().as_str(), "GET");
    assert_eq!(health.uri().to_string(), format!("{MOUNT}/v1/health"));
    assert_eq!(health.headers()[HOST].to_str().unwrap(), host);

    let identity = SoftwareIdentity::generate();
    let fingerprint = identity.public().fingerprint();
    let route = format!("/v1/mailbox/{fingerprint}/poll");
    let poll = poll_request();
    let call = client.poll(&identity, &poll, NOW);
    let (result, wire) = exchange(&listener, call, move |socket| {
        respond(tls.accept(socket).unwrap(), &[br#"{"messages":[]}"#])
    })
    .await;
    assert!(result.unwrap().messages.is_empty());
    assert_eq!(wire.method().as_str(), "POST");
    assert_eq!(wire.uri().to_string(), format!("{MOUNT}{route}"));
    assert_eq!(wire.headers()[HOST].to_str().unwrap(), host);
    let body: serde_json::Value = serde_json::from_slice(wire.body()).unwrap();
    assert_eq!(body["peers"], serde_json::json!(poll.peers));
    let auth = RelayAuth::from_header(wire.headers()[AUTHORIZATION].to_str().unwrap()).unwrap();
    let caller = auth
        .verify(&[address], wire.method().as_str(), &route, wire.body(), NOW)
        .unwrap();
    assert_eq!(caller.fingerprint, fingerprint);
}

// Catch both a blanket HTTP ban and construction for remote hosts.
#[tokio::test]
async fn http_is_limited_to_loopback() {
    assert!(RelayClient::new("http://192.0.2.1/relay").is_err());
    assert!(RelayClient::new("http://relay.example.invalid/relay").is_err());
    let (listener, client, _) = endpoint("http", IP).await;
    let (result, health) = exchange(&listener, client.health(), |socket| {
        respond(socket, &[b"{}"])
    })
    .await;
    result.unwrap();
    assert_eq!(health.method().as_str(), "GET");
    assert_eq!(health.uri().to_string(), format!("{MOUNT}/v1/health"));
}

// A connect error, an arbitrary disconnect and a cleartext request
// cannot substitute for the peer rejecting our certificate during TLS.
fn expect_certificate_alert(tls: &SslAcceptor, socket: TcpStream) {
    let Err(HandshakeError::Failure(mut failed)) = tls.accept(blocking(socket)) else {
        panic!("unverified peer completed TLS or failed to start the handshake");
    };
    let error = failed.error();
    // OpenSSL reports peer alerts as 1000 + their TLS AlertDescription.
    // bad_certificate (42), certificate_unknown (46), unknown_ca (48).
    let certificate_alert = error.ssl_error().is_some_and(|stack| {
        stack
            .errors()
            .iter()
            .any(|e| matches!(e.reason_code(), 1042 | 1046 | 1048))
    });
    assert!(certificate_alert, "unexpected TLS failure: {error}");
    match failed.get_mut().read(&mut [0]) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        _ => panic!("client did not close cleanly after its fatal alert"),
    }
}

async fn rejected_poll(host: &str, tls: Arc<SslAcceptor>) {
    let (listener, client, _) = endpoint("https", host).await;
    let identity = SoftwareIdentity::generate();
    let poll = poll_request();
    let mut handlers = JoinSet::new();
    let mut observe = |socket| {
        let tls = tls.clone();
        handlers.spawn_blocking(move || expect_certificate_alert(&tls, socket));
    };
    let result = timeout(IO_LIMIT, async {
        let call = client.poll(&identity, &poll, NOW);
        tokio::pin!(call);
        loop {
            tokio::select! {
                result = &mut call => break result,
                next = listener.accept() => observe(next.unwrap().0.into_std().unwrap()),
            }
        }
    })
    .await
    .expect("poll did not finish after certificate rejection");

    // Include retries queued before the call returned, even if the client
    // wrote and closed before the async accept was polled again.
    let listener = listener.into_std().unwrap();
    loop {
        match listener.accept() {
            Ok((socket, _)) => observe(socket),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("checking for a plaintext retry: {e}"),
        }
    }
    assert!(!handlers.is_empty(), "poll never reached the TLS peer");
    while let Some(handler) = handlers.join_next().await {
        handler.unwrap();
    }
    assert!(matches!(result, Err(DesktopError::RelayUnreachable(_))));
}

#[tokio::test]
async fn wrong_server_name_is_rejected_before_http() {
    let Some(ca) = isolated_ca("wrong_server_name_is_rejected_before_http").await else {
        return;
    };
    rejected_poll("localhost", ca.server("other.example.invalid")).await;
    rejected_poll(IP, ca.server("127.0.0.2")).await;
}

#[tokio::test]
async fn untrusted_issuer_is_rejected_before_http() {
    let Some(_trusted) = isolated_ca("untrusted_issuer_is_rejected_before_http").await else {
        return;
    };
    let foreign = Cert::issue("Untrusted test CA", None);
    rejected_poll(IP, foreign.server(IP)).await;
}

// Both entities are valid JSON. A Content-Length-only guard misses
// the extra byte in the final chunk of the second reply.
#[tokio::test]
async fn https_poll_limits_the_collected_body() {
    let Some(ca) = isolated_ca("https_poll_limits_the_collected_body").await else {
        return;
    };
    let tls = ca.server("localhost");
    let (listener, client, _) = endpoint("https", "localhost").await;
    let identity = SoftwareIdentity::generate();
    let poll = poll_request();
    for overflow in [false, true] {
        let tls = tls.clone();
        let call = client.poll(&identity, &poll, NOW);
        let (result, request) = exchange(&listener, call, move |socket| {
            let mut first = br#"{"messages":[]}"#.to_vec();
            first.resize(512 * 1024 - 1, b' ');
            let last: &[u8] = if overflow { b"  " } else { b" " };
            respond(tls.accept(socket).unwrap(), &[&first, last])
        })
        .await;
        if overflow {
            let Err(DesktopError::RelayUnreachable(reason)) = result else {
                panic!("a reply of 512 KiB + 1 must fail as a transport error");
            };
            let auth = request.headers()[AUTHORIZATION].to_str().unwrap();
            assert!(!reason.trim().is_empty());
            assert!(!reason.contains(auth), "error disclosed authorization");
        } else {
            assert!(result.unwrap().messages.is_empty());
        }
    }
}

// A deadline starting after TLS would leave this poll waiting indefinitely.
#[tokio::test]
async fn poll_deadline_includes_the_tls_handshake() {
    let Some(_ca) = isolated_ca("poll_deadline_includes_the_tls_handshake").await else {
        return;
    };
    let (listener, client, _) = endpoint("https", IP).await;
    let identity = SoftwareIdentity::generate();
    let mut poll = poll_request();
    poll.wait_secs = 3;
    let hello = async {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22, "expected a TLS handshake record");
        let length = u16::from_be_bytes([header[3], header[4]]);
        let mut record = vec![0; usize::from(length)];
        peer.read_exact(&mut record).await.unwrap();
        assert_eq!(record.first(), Some(&1), "expected ClientHello");
        peer
    };
    let started = Instant::now();
    let call = client.poll(&identity, &poll, NOW);
    tokio::pin!(call);
    let peer = tokio::select! {
        _ = &mut call => panic!("poll ended before ClientHello"),
        result = timeout(IO_LIMIT, hello) => result.expect("no ClientHello"),
    };
    // Allow virtual time to advance only once the real peer is holding TLS open.
    time::pause();
    let stalled = Instant::now();
    let budget = poll.wait_secs + 15;
    let result = timeout(Duration::from_secs(budget), call)
        .await
        .expect("stalled TLS escaped the poll deadline");
    assert!(matches!(result, Err(DesktopError::RelayUnreachable(_))));
    assert!(!stalled.elapsed().is_zero(), "poll failed without waiting");
    // A fixed 15-second cutoff would discard the requested poll wait.
    assert_eq!(started.elapsed().as_secs(), budget);
    drop(peer);
}
