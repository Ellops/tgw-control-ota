# `tgw-control-ota` — `TGW2` Bidirectional Control Plane & Ed25519 Signed A/B OTA

Fuses **`TGW1` v2** (dynamic TLV sensor/actuator channels + HMAC-SHA256 authenticated downlink commands) with a **`#![no_std]` Ed25519-signed A/B flash OTA engine** featuring monotonic anti-rollback protection and automatic watchdog recovery.

Designed to drop seamlessly into [`Ellops/telemetry-node-esp32`](https://github.com/Ellops/telemetry-node-esp32) and [`Ellops/telemetry-gateway`](https://github.com/Ellops/telemetry-gateway).

---

## Architecture

```mermaid
flowchart LR
    NODE["Embedded Node (#![no_std])<br/>ESP32-C3 / Simulator"] -->|"0x05 TlvTelemetry (temp, watts, relay)"| HUB["tgw-hub (Tokio)<br/>RulesEngine + OTA Orchestrator"]
    HUB -->|"0x06 Command (HMAC-SHA256 + Nonce)"| GUARD["CommandGuard<br/>Constant-Time + Anti-Replay"]
    HUB -->|"0x07 OtaOffer (Ed25519) + 0x08 OtaChunk"| OTA["tgw-ota-core (#![no_std])<br/>Ed25519 + SHA-256 + Slot A/B"]
    OTA -->|"0x09 OtaStatus (Trial / Confirm / Rollback)"| HUB
    HUB -->|"MQTT Discovery JSON"| HA["Home Assistant"]
```

---

## Workspace Crates

| Crate | `no_std` | Responsibility |
| :--- | :--- | :--- |
| **`tgw2-proto`** | Yes (`forbid(unsafe_code)`) | Pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, `TlvList`, `CommandGuard`, `OtaOffer`/`OtaChunk`/`OtaStatus`, `StreamFramer` |
| **`tgw-ota-core`** | Yes (`forbid(unsafe_code)`) | `ed25519-dalek` strict signature check, hardware revision & monotonic anti-rollback guard, `FlashStorage` A/B swap & watchdog rollback |
| **`tgw-hub`** | `std` (`Tokio`) | Async TCP node registry, deterministic automation `RulesEngine`, chunked OTA rollout driver, Home Assistant MQTT Discovery JSON |
| **`tgw-ota-cli`** | `std` | `keygen`, `sign`, `ha-discovery`, and live TCP `simulate` proving attacks & automatic A/B rollback |

---

## Quickstart

```bash
# Format, lint, and run all workspace tests
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace

# Run the live loopback TCP security, actuation & A/B OTA rollback simulator
cargo run -p tgw-ota-cli -- simulate

# Generate Ed25519 firmware signing keys & sign an image
cargo run -p tgw-ota-cli -- keygen
# Write a TGWPKG01 package (signed OtaOffer frame + image) that telemetry-gateway relays to a device
cargo run -p tgw-ota-cli -- sign --key <signing-key-hex> --version 2 --hw-rev 1 --image firmware.bin --out firmware-v2.tgwpkg
cargo run -p tgw-ota-cli -- ha-discovery --uid 0x32000001 --name "Living Room"
```

---

## License

Released under the [MIT License](LICENSE).
