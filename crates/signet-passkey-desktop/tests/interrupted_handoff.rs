//! A call whose hand-off to the phone is cut off. Once the relay may have the
//! request, the local program must never tell the extension that the call is the
//! browser's: the owner would be asked twice.
//!
//! The relay is real. Between it and the devices stands a wire that can be cut
//! at any point of the exchange.
#[path = "common/phone.rs"]
mod phone;

use phone::{Phone, Scripted};
use serde_json::{json, Value};
use signet_passkey::IdentityKeys;
use signet_passkey_desktop::native::{read_message, write_message, HostReply, HostRequest};
use signet_passkey_desktop::{flow, pair, system_now, Store};
use signet_passkey_relay::{loopback_audiences, serve, RelayConfig};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGIN: &str = "https://login.example.com";

/// Where the wire breaks. The first four are about the computer's message
/// carrying the request, the last two about what follows.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Cut {
    /// It never arrives.
    BeforeTheRelay,
    /// It arrives, and the computer hears nothing.
    BeforeTheReply,
    /// It arrives, and the computer hears half of the reply.
    InTheReply,
    /// It arrives, and the reply makes no sense.
    Garbled,
    /// The relay has it. The computer can't ask for the answer.
    BeforeTheAnswer,
    /// The phone has answered. Half of the answer arrives.
    InTheAnswer,
}

/// The cut, and the path of the mailbox call it is for.
type Plan = Arc<Mutex<Option<(Cut, String)>>>;

/// Read one HTTP message: its head, and as much body as the head announces.
async fn read_http(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    loop {
        let end = message.windows(4).position(|four| four == b"\r\n\r\n");
        if let Some(end) = end {
            let head = String::from_utf8_lossy(&message[..end]).to_ascii_lowercase();
            let body: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |length| length.trim().parse().unwrap());
            if message.len() >= end + 4 + body {
                return Some(message);
            }
        }
        if stream.read_buf(&mut message).await.ok()? == 0 {
            return None;
        }
    }
}

async fn carry(mut device: TcpStream, relay: std::net::SocketAddr, plan: Plan) -> Option<()> {
    let request = read_http(&mut device).await?;
    let line = String::from_utf8_lossy(&request).lines().next()?.to_owned();
    let cut = plan
        .lock()
        .unwrap()
        .as_ref()
        .filter(|(_, path)| line.contains(path.as_str()))
        .map(|(cut, _)| *cut);
    if matches!(cut, Some(Cut::BeforeTheRelay | Cut::BeforeTheAnswer)) {
        return None;
    }
    let mut onward = TcpStream::connect(relay).await.ok()?;
    onward.write_all(&request).await.ok()?;
    let reply = read_http(&mut onward).await?;
    let reply = match cut {
        Some(Cut::BeforeTheReply) => return None,
        Some(Cut::InTheReply | Cut::InTheAnswer) => &reply[..reply.len() - 10],
        Some(Cut::Garbled) => b"HTTP/1.1 202 Accepted\r\ncontent-length: 2\r\n\r\n[]",
        _ => &reply[..],
    };
    device.write_all(reply).await.ok()
}

struct World {
    _dir: tempfile::TempDir,
    store: Store,
    phone: Phone,
    plan: Plan,
}

impl World {
    /// A computer and a phone, paired over a wire that is still whole.
    async fn new() -> Self {
        let wire = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = wire.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = listener.local_addr().unwrap();
        // The devices know the relay by the address of the wire.
        let config = RelayConfig::new(loopback_audiences(address).unwrap());
        tokio::spawn(async move { serve(listener, config).await });
        let plan = Plan::default();
        let cuts = plan.clone();
        tokio::spawn(async move {
            while let Ok((device, _)) = wire.accept().await {
                tokio::spawn(carry(device, relay, cuts.clone()));
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        store
            .init("Computer", &format!("http://{address}"))
            .unwrap();
        let started = pair::start(&store, system_now()).unwrap();
        let mut phone = Phone::new("Phone");
        let code = phone.pair(&started.ticket, system_now()).await.unwrap();
        let answered = started.wait(&system_now).await.unwrap().unwrap();
        answered.confirm(&store, &code).unwrap();
        Self {
            _dir: dir,
            store,
            phone,
            plan,
        }
    }

    fn cut(&self, cut: Cut) {
        let computer = self.store.identity().unwrap().public().fingerprint();
        let path = match cut {
            Cut::BeforeTheAnswer | Cut::InTheAnswer => format!("{computer}/poll"),
            _ => format!("{}/messages", self.phone.fingerprint()),
        };
        *self.plan.lock().unwrap() = Some((cut, path));
    }
}

fn message() -> Value {
    json!({
        "v": 1, "id": "call", "type": "create", "origin": ORIGIN,
        "options": {
            "rp": { "id": "example.com", "name": "Example" },
            "user": { "id": "AQ", "name": "ada", "displayName": "Ada" },
            "challenge": "Y2hhbGxlbmdl",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        },
    })
}

#[tokio::test]
async fn a_request_cut_off_on_its_way_never_goes_back_to_the_browser() {
    for cut in [
        Cut::BeforeTheRelay,
        Cut::BeforeTheReply,
        Cut::InTheReply,
        Cut::Garbled,
    ] {
        let mut world = World::new().await;
        world.cut(cut);
        let request: HostRequest = serde_json::from_value(message()).unwrap();
        let mut earlier = Vec::new();
        let mut progress = |reply: &HostReply| earlier.push(reply.clone());
        let reply = flow::handle(&world.store, request, &system_now, &mut progress).await;
        assert!(
            matches!(&reply, HostReply::Error { name, .. } if name == "NotAllowedError"),
            "{cut:?}: {reply:?}"
        );
        assert!(earlier.is_empty(), "{cut:?}: {earlier:?}");
        // The computer can't tell these apart. In all but one the phone asks.
        let mut owner = Scripted::always(true);
        let _ = world.phone.serve_once(&mut owner, 0, &system_now).await;
        let asked = usize::from(cut != Cut::BeforeTheRelay);
        assert_eq!(owner.shown.len(), asked, "{cut:?}");
    }
}

#[tokio::test]
async fn an_answer_that_is_lost_never_sends_the_call_back_to_the_browser() {
    for cut in [Cut::BeforeTheAnswer, Cut::InTheAnswer] {
        let mut world = World::new().await;
        let request: HostRequest = serde_json::from_value(message()).unwrap();
        // Time runs out once the phone has answered.
        let skip = AtomicI64::new(0);
        let clock = || system_now() + skip.load(Ordering::SeqCst);
        let (sent, was_sent) = tokio::sync::oneshot::channel();
        let mut sent = Some(sent);
        let (store, phone, plan) = (&world.store, &mut world.phone, &world.plan);
        let computer = store.identity().unwrap().public().fingerprint();
        let mut progress = |reply: &HostReply| {
            assert!(matches!(reply, HostReply::Pending { .. }), "{reply:?}");
            *plan.lock().unwrap() = Some((cut, format!("{computer}/poll")));
            sent.take().unwrap().send(()).unwrap();
        };
        let answer = async {
            was_sent.await.unwrap();
            let mut owner = Scripted::always(true);
            assert_eq!(phone.serve_once(&mut owner, 0, &system_now).await, Ok(1));
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            skip.store(300, Ordering::SeqCst);
            owner.shown.len()
        };
        let (reply, asked) =
            tokio::join!(flow::handle(store, request, &clock, &mut progress), answer);
        assert_eq!(asked, 1, "{cut:?}");
        assert!(
            matches!(&reply, HostReply::Error { name, .. } if name == "NotAllowedError"),
            "{cut:?}: {reply:?}"
        );
    }
}

/// Run the program as the browser does, and return every reply it gave until it
/// ended. `after` sees each one as it comes, and may end the program.
async fn host(
    store: &Store,
    input: Vec<u8>,
    after: impl Fn(&Value, &mut std::process::Child) + Send + 'static,
) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet-passkey"))
        .arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
        .env_clear()
        .env("SIGNET_PASSKEY_DIR", store.dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let mut replies = Vec::new();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), &input).unwrap();
        let mut output = child.stdout.take().unwrap();
        while let Ok(Some(reply)) = read_message(&mut output) {
            replies.push(serde_json::from_slice(&reply).unwrap());
            after(replies.last().unwrap(), &mut child);
        }
        child.wait().unwrap();
        replies
    })
    .await
    .unwrap()
}

// What the extension sees on the connection itself.
#[tokio::test]
async fn the_program_says_a_call_is_the_browsers_only_before_it_sends_anything() {
    let mut world = World::new().await;
    let results = |replies: &[Value]| -> Vec<String> {
        let result = |reply: &Value| reply["result"].as_str().unwrap().to_owned();
        replies.iter().map(result).collect()
    };
    let framed = |message: &Value| {
        let mut wire = Vec::new();
        write_message(&mut wire, message).unwrap();
        wire
    };

    // A request it can't read goes nowhere, and it says so.
    let replies = host(&world.store, framed(&json!({ "v": 1 })), |_, _| {}).await;
    assert_eq!(results(&replies), ["native"]);

    // Killed, or told that nobody waits any more, while the phone is asked: no
    // answer follows, and that is no statement about where the request is.
    for kill in [true, false] {
        let replies = host(&world.store, framed(&message()), move |_, child| {
            if kill {
                child.kill().unwrap();
            } else {
                drop(child.stdin.take());
            }
        })
        .await;
        assert_eq!(results(&replies), ["pending"], "killed: {kill}");
    }

    // The relay took the request and its reply was lost.
    world.cut(Cut::BeforeTheReply);
    let replies = host(&world.store, framed(&message()), |_, _| {}).await;
    assert_eq!(results(&replies), ["error"]);
    assert_eq!(replies[0]["name"], "NotAllowedError");

    let mut owner = Scripted::always(true);
    let _ = world.phone.serve_once(&mut owner, 0, &system_now).await;
    assert_eq!(owner.shown.len(), 3, "the phone had all three");
}
