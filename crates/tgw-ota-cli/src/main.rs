use std::env;
use std::fmt::Write as _;
use std::fs;
use std::process;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use tgw2_proto::{
    AckStatus, CommandGuard, CommandOpcode, CommandPayload, Frame, FramePayload, OtaErrorCode,
    OtaState, StreamFramer, TlvEntry, TlvList, TlvValue, CH_POWER_WATTS, CH_RELAY_0,
    CH_TEMPERATURE_C, DEFAULT_COMMAND_PSK, FLAG_CALIBRATED, OTA_FLAG_REQUIRE_CONFIRM,
};
use tgw_hub::{home_assistant_discovery, serve_hub, AutomationRule, HubState, RuleOp};
use tgw_ota_core::{sign_ota_offer, FlashStorage, InMemoryAbFlash, OtaNodeManager, Slot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn from_hex_exact<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if clean.len() != N * 2 {
        return Err(format!(
            "expected {} hex chars ({} bytes), got {}",
            N * 2,
            N,
            clean.len()
        ));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex byte at {}: {e}", i * 2))?;
    }
    Ok(out)
}

fn parse_u32(raw: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u32 '{raw}': {e}"))
    } else {
        raw.parse::<u32>()
            .map_err(|e| format!("invalid u32 '{raw}': {e}"))
    }
}

fn print_help() {
    println!(
        "tgw-ota-cli — Ed25519 OTA signing tool & TGW2 live attack/rollback simulator\n\
         \n\
         SUBCOMMANDS:\n\
         \tkeygen\n\
         \tsign --key <64-hex> --version <u32> --hw-rev <u16> --image <path> [--out <package>]\n\
         \tha-discovery [--uid <hex>] [--name <label>]\n\
         \tsimulate\n\
         \t-h, --help"
    );
}

fn cmd_keygen() -> Result<(), String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("entropy error: {e}"))?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    println!("signing_key_hex={}", to_hex(&sk.to_bytes()));
    println!("verifying_key_hex={}", to_hex(&vk.to_bytes()));
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let mut key_hex: Option<String> = None;
    let mut version: Option<u32> = None;
    let mut hw_rev: u16 = 1;
    let mut image_path: Option<String> = None;
    let mut out_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                key_hex = args.get(i).cloned();
            }
            "--version" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--version requires value".to_string())?;
                version = Some(parse_u32(v)?);
            }
            "--hw-rev" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--hw-rev requires value".to_string())?;
                hw_rev = v
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --hw-rev: {e}"))?;
            }
            "--image" => {
                i += 1;
                image_path = args.get(i).cloned();
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).cloned();
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }

    let seed = from_hex_exact::<32>(&key_hex.ok_or("--key is required")?)?;
    let ver = version.ok_or("--version is required")?;
    let path = image_path.ok_or("--image is required")?;
    let fw = fs::read(&path).map_err(|e| format!("failed reading {path}: {e}"))?;

    let sk = SigningKey::from_bytes(&seed);
    let offer = sign_ota_offer(&sk, ver, hw_rev, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw);
    let mut buf = [0u8; tgw2_proto::OTA_OFFER_PAYLOAD_LEN];
    offer
        .encode_into(&mut buf)
        .map_err(|e| format!("encode error: {e}"))?;

    println!("version_code={}", offer.version_code);
    println!("image_size={}", offer.image_size);
    println!("sha256={}", to_hex(&offer.sha256));
    println!("ed25519_sig={}", to_hex(&offer.ed25519_sig));
    println!("manifest_112b_hex={}", to_hex(&buf));

    if let Some(out) = out_path {
        let package = build_ota_package(&offer, &fw)?;
        fs::write(&out, &package).map_err(|e| format!("failed writing {out}: {e}"))?;
        println!("package={out} ({} bytes)", package.len());
    }
    Ok(())
}

/// Magic bytes that start an OTA package for `POST /api/devices/{pid}/ota` on the gateway.
const OTA_PACKAGE_MAGIC: [u8; 8] = *b"TGWPKG01";

/// Builds an OTA package: `TGWPKG01 || OtaOffer frame (137 B) || firmware image`.
///
/// The gateway relays the offer and the image in chunks; the node verifies the Ed25519
/// signature and the SHA-256, so the package needs no other protection.
fn build_ota_package(offer: &tgw2_proto::OtaOfferPayload, fw: &[u8]) -> Result<Vec<u8>, String> {
    let frame = Frame::ota_offer(0, 1, 0, *offer);
    let mut header = vec![0u8; frame.wire_len()];
    let len = frame
        .encode_to_slice(&mut header)
        .map_err(|e| format!("encode error: {e}"))?;
    let mut package = Vec::with_capacity(OTA_PACKAGE_MAGIC.len() + len + fw.len());
    package.extend_from_slice(&OTA_PACKAGE_MAGIC);
    package.extend_from_slice(&header[..len]);
    package.extend_from_slice(fw);
    Ok(package)
}

fn cmd_ha_discovery(args: &[String]) -> Result<(), String> {
    let mut uid = 0x3200_0001u32;
    let mut name = "Living Room Node".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--uid" => {
                i += 1;
                let v = args.get(i).ok_or("--uid requires value")?;
                uid = parse_u32(v)?;
            }
            "--name" => {
                i += 1;
                name = args.get(i).cloned().ok_or("--name requires value")?;
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }
    for (topic, payload) in home_assistant_discovery(uid, &name) {
        println!("topic={topic}");
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    }
    Ok(())
}

async fn send_frame(stream: &mut TcpStream, frame: &Frame) -> Result<(), String> {
    let mut tx = [0u8; 512];
    let len = frame
        .encode_to_slice(&mut tx)
        .map_err(|e| format!("encode error: {e}"))?;
    stream
        .write_all(&tx[..len])
        .await
        .map_err(|e| format!("tcp write failed: {e}"))
}

async fn read_next_frame(
    stream: &mut TcpStream,
    framer: &mut StreamFramer<1024>,
) -> Result<Frame, String> {
    let mut rx = [0u8; 512];
    loop {
        if let Some(res) = framer.next_frame() {
            return res.map_err(|e| format!("frame decode error: {e}"));
        }
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut rx))
            .await
            .map_err(|_| "tcp read timeout".to_string())?
            .map_err(|e| format!("tcp read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF".to_string());
        }
        let _ = framer.push(&rx[..n]);
    }
}

async fn receive_ota_until_staged(
    stream: &mut TcpStream,
    framer: &mut StreamFramer<1024>,
    ota: &mut OtaNodeManager<InMemoryAbFlash<4096>>,
    uid: u32,
    seq: &mut u32,
) -> Result<(), String> {
    loop {
        let f = read_next_frame(stream, framer).await?;
        let st = match f.payload {
            FramePayload::OtaOffer(offer) => ota.handle_offer(&offer),
            FramePayload::OtaChunk(chunk) => ota.handle_chunk(&chunk),
            FramePayload::Ack { .. } => continue,
            other => return Err(format!("unexpected OTA frame: {other:?}")),
        };
        send_frame(stream, &Frame::ota_status(uid, *seq, 0, st)).await?;
        *seq += 1;
        if st.state == OtaState::VerifiedPendingReboot {
            return Ok(());
        }
    }
}

async fn simulate_control_and_attacks(
    stream: &mut TcpStream,
    framer: &mut StreamFramer<1024>,
    cmd_guard: &mut CommandGuard,
    uid: u32,
) -> Result<(), String> {
    let mut relay_0 = false;
    let mut tlv = TlvList::new();
    tlv.push(TlvEntry::new(CH_TEMPERATURE_C, TlvValue::F32(28.5)))
        .map_err(|e| e.to_string())?;
    tlv.push(TlvEntry::new(CH_POWER_WATTS, TlvValue::U16(420)))
        .map_err(|e| e.to_string())?;
    tlv.push(TlvEntry::new(CH_RELAY_0, TlvValue::Bool(relay_0)))
        .map_err(|e| e.to_string())?;
    send_frame(
        stream,
        &Frame::tlv_telemetry(uid, 1, 1_733_600_000_000, FLAG_CALIBRATED, tlv),
    )
    .await?;

    let mut got_ack = false;
    let mut got_cmd = false;
    while !got_ack || !got_cmd {
        let f = read_next_frame(stream, framer).await?;
        match f.payload {
            FramePayload::Ack { acked_seq, status } => {
                println!("[1] Hub ACKed TLV seq={acked_seq} status={status:?}");
                got_ack = true;
            }
            FramePayload::Command(cmd) => {
                assert!(cmd_guard.verify_and_accept(uid, &cmd, DEFAULT_COMMAND_PSK));
                if cmd.opcode == CommandOpcode::SetRelay && cmd.target == 0 {
                    relay_0 = cmd.param_i32 != 0;
                }
                println!(
                    "[1] Node verified HMAC-SHA256 Command {:?}(target={}, val={}, nonce={}) -> relay_0={}",
                    cmd.opcode, cmd.target, cmd.param_i32, cmd.cmd_nonce, relay_0
                );
                send_frame(stream, &Frame::ack(uid, cmd.cmd_nonce, AckStatus::Ok)).await?;
                got_cmd = true;
            }
            other => return Err(format!("unexpected frame: {other:?}")),
        }
    }
    assert!(relay_0);

    let replay_cmd =
        CommandPayload::new_signed(uid, 1, CommandOpcode::SetRelay, 0, 0, DEFAULT_COMMAND_PSK);
    assert!(!cmd_guard.verify_and_accept(uid, &replay_cmd, DEFAULT_COMMAND_PSK));
    let mut forged_cmd =
        CommandPayload::new_signed(uid, 2, CommandOpcode::SetRelay, 0, 0, DEFAULT_COMMAND_PSK);
    forged_cmd.param_i32 = 999;
    assert!(!cmd_guard.verify_and_accept(uid, &forged_cmd, DEFAULT_COMMAND_PSK));
    println!("[2] Attack check PASSED: replayed nonce=1 and tampered HMAC rejected");
    Ok(())
}

async fn run_simulation() -> Result<(), String> {
    println!("=== TGW2 Control Plane + Ed25519 A/B OTA Simulator ===");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let state = HubState::default();
    state
        .add_rule(AutomationRule {
            name: "Auto Fan On (>26.0C)".to_string(),
            channel_id: CH_TEMPERATURE_C,
            op: RuleOp::Gt,
            threshold: 26.0,
            action_opcode: CommandOpcode::SetRelay,
            action_target: 0,
            action_value: 1,
        })
        .await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let hub_state = state.clone();
    let hub_task = tokio::spawn(async move {
        serve_hub(listener, hub_state, shutdown_rx).await;
    });

    let uid = 0x3200_0001u32;
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let vk = sk.verifying_key();
    let mut flash = InMemoryAbFlash::<4096>::new();
    let _ = flash.write_slot(Slot::A, 0, b"v1.0.0-factory-image");
    let mut ota = OtaNodeManager::new(flash, vk, 1, Slot::A, 100);
    let mut cmd_guard = CommandGuard::new();

    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let mut framer = StreamFramer::<1024>::new();

    // 1 & 2. Dynamic TLV telemetry -> rule-triggered HMAC Command + replay/tamper rejection
    simulate_control_and_attacks(&mut stream, &mut framer, &mut cmd_guard, uid).await?;

    // 3. Valid Ed25519 A/B OTA upgrade v1.0.0 (100) -> v2.0.0 (200) over TCP
    let fw_v2 = vec![0xA5u8; 600];
    let offer_v2 = sign_ota_offer(&sk, 200, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw_v2);
    state.push_ota_rollout(uid, offer_v2, &fw_v2).await?;

    let mut seq = 2u32;
    receive_ota_until_staged(&mut stream, &mut framer, &mut ota, uid, &mut seq).await?;

    let st_trial = ota.reboot_into_trial();
    assert_eq!(st_trial.state, OtaState::PendingTrial);
    assert_eq!(ota.active_slot(), Slot::B);
    let st_conf = ota.confirm_boot();
    assert_eq!(st_conf.state, OtaState::Confirmed);
    println!(
        "[3] Ed25519 A/B OTA PASSED: active_slot={:?} version={} state={:?}",
        ota.active_slot(),
        ota.active_version(),
        ota.state()
    );

    // 4. Reject tampered Ed25519 signature & valid-signed downgrade (v1.0.0 = 100)
    let mut bad_sig_offer = sign_ota_offer(&sk, 300, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw_v2);
    bad_sig_offer.ed25519_sig[10] ^= 0x55;
    let st_bad = ota.handle_offer(&bad_sig_offer);
    assert_eq!(st_bad.error_code, OtaErrorCode::BadSignature);

    let downgrade_offer = sign_ota_offer(&sk, 100, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw_v2);
    let st_down = ota.handle_offer(&downgrade_offer);
    assert_eq!(st_down.error_code, OtaErrorCode::RollbackBlocked);
    println!("[4] OTA Security PASSED: forged Ed25519 sig & downgrade v100 blocked");

    // 5. Faulty v2.1.0 (210) firmware crashes before confirm -> automatic watchdog rollback to v200!
    let faulty_fw = vec![0xEEu8; 320];
    let offer_v210 = sign_ota_offer(&sk, 210, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &faulty_fw);
    state.push_ota_rollout(uid, offer_v210, &faulty_fw).await?;
    receive_ota_until_staged(&mut stream, &mut framer, &mut ota, uid, &mut seq).await?;
    assert_eq!(ota.reboot_into_trial().state, OtaState::PendingTrial);
    assert_eq!(ota.active_slot(), Slot::A);
    assert_eq!(ota.active_version(), 210);

    let st_rb = ota.trigger_watchdog_rollback();
    assert_eq!(st_rb.state, OtaState::RolledBack);
    assert_eq!(st_rb.error_code, OtaErrorCode::WatchdogRollback);
    assert_eq!(ota.active_slot(), Slot::B);
    assert_eq!(ota.active_version(), 200);
    println!(
        "[5] Watchdog A/B Rollback PASSED: recovered slot={:?} version={}",
        ota.active_slot(),
        ota.active_version()
    );

    let _ = shutdown_tx.send(true);
    drop(stream);
    let _ = hub_task.await;
    println!("=== ALL 5 END-TO-END SECURITY & CONTROL CHECKS PASSED ===");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }

    let res = match args[0].as_str() {
        "keygen" => cmd_keygen(),
        "sign" => cmd_sign(&args[1..]),
        "ha-discovery" => cmd_ha_discovery(&args[1..]),
        "simulate" => {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(run_simulation())
        }
        other => Err(format!("unknown subcommand '{other}'")),
    };

    if let Err(err) = res {
        eprintln!("error: {err}");
        process::exit(1);
    }
}
