//! Async Tokio bidirectional `TGW2` control hub, home-automation rules engine,
//! Home Assistant MQTT Discovery generator, and chunked Ed25519 OTA orchestrator.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use serde::Serialize;
use tgw2_proto::{
    AckStatus, CommandOpcode, CommandPayload, Frame, FramePayload, OtaChunkPayload,
    OtaOfferPayload, OtaStatusPayload, StreamFramer, TlvValue, CH_CURRENT_A, CH_POWER_WATTS,
    CH_RELAY_0, CH_TEMPERATURE_C, DEFAULT_COMMAND_PSK, MAX_OTA_CHUNK_DATA,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOp {
    Gt,
    Lt,
    Eq,
}

#[derive(Debug, Clone)]
pub struct AutomationRule {
    pub name: String,
    pub channel_id: u8,
    pub op: RuleOp,
    pub threshold: f64,
    pub action_opcode: CommandOpcode,
    pub action_target: u8,
    pub action_value: i32,
}

impl AutomationRule {
    #[must_use]
    pub fn matches(&self, val: TlvValue) -> bool {
        let v = val.as_f64();
        match self.op {
            RuleOp::Gt => v > self.threshold,
            RuleOp::Lt => v < self.threshold,
            RuleOp::Eq => (v - self.threshold).abs() < 1e-6,
        }
    }
}

#[derive(Debug, Default)]
pub struct RulesEngine {
    rules: Vec<AutomationRule>,
}

impl RulesEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_rule(&mut self, rule: AutomationRule) {
        self.rules.push(rule);
    }

    #[must_use]
    pub fn evaluate(&self, tlv: &tgw2_proto::TlvList) -> Vec<&AutomationRule> {
        let mut triggered = Vec::new();
        for rule in &self.rules {
            if let Some(val) = tlv.find(rule.channel_id) {
                if rule.matches(val) {
                    triggered.push(rule);
                }
            }
        }
        triggered
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HaDeviceInfo {
    pub identifiers: [String; 1],
    pub name: String,
    pub model: String,
    pub manufacturer: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HaSensorConfig {
    pub name: String,
    pub unique_id: String,
    pub state_topic: String,
    pub value_template: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_of_measurement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
    pub device: HaDeviceInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct HaSwitchConfig {
    pub name: String,
    pub unique_id: String,
    pub state_topic: String,
    pub command_topic: String,
    pub value_template: String,
    pub payload_on: String,
    pub payload_off: String,
    pub device: HaDeviceInfo,
}

/// Generates Home Assistant MQTT Discovery topic + JSON config entries for a node.
#[must_use]
pub fn home_assistant_discovery(
    device_uid: u32,
    node_name: &str,
) -> Vec<(String, serde_json::Value)> {
    let uid_hex = format!("{device_uid:08x}");
    let dev = HaDeviceInfo {
        identifiers: [format!("tgw2_{uid_hex}")],
        name: node_name.to_string(),
        model: "ESP32-C3 / TGW2 Node".to_string(),
        manufacturer: "Ellops".to_string(),
    };

    let state_topic = format!("tgw2/{uid_hex}/state");
    let cmd_topic = format!("tgw2/{uid_hex}/relay0/set");

    let temp_cfg = HaSensorConfig {
        name: format!("{node_name} Temperature"),
        unique_id: format!("tgw2_{uid_hex}_temp"),
        state_topic: state_topic.clone(),
        value_template: "{{ value_json.temperature_c }}".to_string(),
        unit_of_measurement: Some("°C".to_string()),
        device_class: Some("temperature".to_string()),
        device: dev.clone(),
    };

    let power_cfg = HaSensorConfig {
        name: format!("{node_name} Power"),
        unique_id: format!("tgw2_{uid_hex}_power"),
        state_topic: state_topic.clone(),
        value_template: "{{ value_json.power_watts }}".to_string(),
        unit_of_measurement: Some("W".to_string()),
        device_class: Some("power".to_string()),
        device: dev.clone(),
    };

    let current_cfg = HaSensorConfig {
        name: format!("{node_name} Current"),
        unique_id: format!("tgw2_{uid_hex}_current"),
        state_topic: state_topic.clone(),
        value_template: "{{ value_json.current_a }}".to_string(),
        unit_of_measurement: Some("A".to_string()),
        device_class: Some("current".to_string()),
        device: dev.clone(),
    };

    let relay_cfg = HaSwitchConfig {
        name: format!("{node_name} Relay 0"),
        unique_id: format!("tgw2_{uid_hex}_relay0"),
        state_topic,
        command_topic: cmd_topic,
        value_template: "{{ 'ON' if value_json.relay_0 else 'OFF' }}".to_string(),
        payload_on: "ON".to_string(),
        payload_off: "OFF".to_string(),
        device: dev,
    };

    vec![
        (
            format!("homeassistant/sensor/tgw2_{uid_hex}_temp/config"),
            serde_json::to_value(temp_cfg).unwrap_or_default(),
        ),
        (
            format!("homeassistant/sensor/tgw2_{uid_hex}_power/config"),
            serde_json::to_value(power_cfg).unwrap_or_default(),
        ),
        (
            format!("homeassistant/sensor/tgw2_{uid_hex}_current/config"),
            serde_json::to_value(current_cfg).unwrap_or_default(),
        ),
        (
            format!("homeassistant/switch/tgw2_{uid_hex}_relay0/config"),
            serde_json::to_value(relay_cfg).unwrap_or_default(),
        ),
    ]
}

#[derive(Debug)]
struct NodeSlot {
    tx: mpsc::Sender<Frame>,
    next_nonce: AtomicU32,
    latest_channels: RwLock<HashMap<u8, f64>>,
    latest_ota: RwLock<Option<OtaStatusPayload>>,
    acks_received: AtomicU32,
}

#[derive(Clone)]
pub struct HubState {
    nodes: Arc<RwLock<HashMap<u32, Arc<NodeSlot>>>>,
    rules: Arc<RwLock<RulesEngine>>,
    psk: Vec<u8>,
}

impl Default for HubState {
    fn default() -> Self {
        Self::new(DEFAULT_COMMAND_PSK.to_vec())
    }
}

impl HubState {
    #[must_use]
    pub fn new(psk: Vec<u8>) -> Self {
        Self {
            nodes: Arc::new(RwLock::new(HashMap::new())),
            rules: Arc::new(RwLock::new(RulesEngine::new())),
            psk,
        }
    }

    pub async fn add_rule(&self, rule: AutomationRule) {
        self.rules.write().await.add_rule(rule);
    }

    pub async fn register_node(&self, device_uid: u32, tx: mpsc::Sender<Frame>) {
        let mut map = self.nodes.write().await;
        if let Some(existing) = map.get(&device_uid) {
            let next = existing.next_nonce.load(Ordering::Relaxed);
            let acks = existing.acks_received.load(Ordering::Relaxed);
            map.insert(
                device_uid,
                Arc::new(NodeSlot {
                    tx,
                    next_nonce: AtomicU32::new(next),
                    latest_channels: RwLock::new(HashMap::new()),
                    latest_ota: RwLock::new(None),
                    acks_received: AtomicU32::new(acks),
                }),
            );
        } else {
            map.insert(
                device_uid,
                Arc::new(NodeSlot {
                    tx,
                    next_nonce: AtomicU32::new(1),
                    latest_channels: RwLock::new(HashMap::new()),
                    latest_ota: RwLock::new(None),
                    acks_received: AtomicU32::new(0),
                }),
            );
        }
    }

    pub async fn unregister_node(&self, device_uid: u32) {
        self.nodes.write().await.remove(&device_uid);
    }

    pub async fn send_signed_command(
        &self,
        device_uid: u32,
        opcode: CommandOpcode,
        target: u8,
        param_i32: i32,
    ) -> Result<u32, String> {
        let slot = self
            .nodes
            .read()
            .await
            .get(&device_uid)
            .cloned()
            .ok_or_else(|| format!("device 0x{device_uid:08x} is offline"))?;

        let nonce = slot.next_nonce.fetch_add(1, Ordering::Relaxed);
        let cmd =
            CommandPayload::new_signed(device_uid, nonce, opcode, target, param_i32, &self.psk);
        let frame = Frame::command(device_uid, nonce, 0, cmd);
        slot.tx
            .send(frame)
            .await
            .map_err(|_| format!("device 0x{device_uid:08x} channel closed"))?;
        Ok(nonce)
    }

    pub async fn push_ota_rollout(
        &self,
        device_uid: u32,
        offer: OtaOfferPayload,
        firmware_bytes: &[u8],
    ) -> Result<(), String> {
        let slot = self
            .nodes
            .read()
            .await
            .get(&device_uid)
            .cloned()
            .ok_or_else(|| format!("device 0x{device_uid:08x} is offline"))?;

        slot.tx
            .send(Frame::ota_offer(device_uid, 1, 0, offer))
            .await
            .map_err(|_| "failed to queue OtaOffer".to_string())?;

        let chunk_sz = usize::from(offer.chunk_size).clamp(1, MAX_OTA_CHUNK_DATA);
        let mut seq = 2u32;
        let mut offset = 0usize;
        while offset < firmware_bytes.len() {
            let end = (offset + chunk_sz).min(firmware_bytes.len());
            let chunk = OtaChunkPayload::from_slice(
                offer.version_code,
                u32::try_from(offset).unwrap_or(u32::MAX),
                &firmware_bytes[offset..end],
            )
            .map_err(|e| format!("chunk build error: {e}"))?;
            slot.tx
                .send(Frame::ota_chunk(device_uid, seq, 0, chunk))
                .await
                .map_err(|_| "failed to queue OtaChunk".to_string())?;
            seq += 1;
            offset = end;
        }
        Ok(())
    }

    pub async fn latest_ota_status(&self, device_uid: u32) -> Option<OtaStatusPayload> {
        let slot = self.nodes.read().await.get(&device_uid).cloned()?;
        let guard = slot.latest_ota.read().await;
        *guard
    }

    pub async fn latest_channels(&self, device_uid: u32) -> Option<HashMap<u8, f64>> {
        let slot = self.nodes.read().await.get(&device_uid).cloned()?;
        let guard = slot.latest_channels.read().await;
        Some(guard.clone())
    }

    pub async fn ack_count(&self, device_uid: u32) -> u32 {
        self.nodes
            .read()
            .await
            .get(&device_uid)
            .map_or(0, |s| s.acks_received.load(Ordering::Relaxed))
    }

    async fn handle_frame(&self, frame: &Frame, conn_tx: &mpsc::Sender<Frame>) -> Option<Frame> {
        if frame.device_uid != 0 {
            let needs_reg = !self.nodes.read().await.contains_key(&frame.device_uid);
            if needs_reg {
                self.register_node(frame.device_uid, conn_tx.clone()).await;
            }
        }

        match &frame.payload {
            FramePayload::Telemetry(s) => {
                if let Some(slot) = self.nodes.read().await.get(&frame.device_uid).cloned() {
                    let mut ch = slot.latest_channels.write().await;
                    ch.insert(CH_TEMPERATURE_C, f64::from(s.temperature_c));
                    ch.insert(CH_CURRENT_A, f64::from(s.current_a));
                }
                Some(Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok))
            }
            FramePayload::Heartbeat { .. } => {
                Some(Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok))
            }
            FramePayload::TlvTelemetry(tlv) => {
                if let Some(slot) = self.nodes.read().await.get(&frame.device_uid).cloned() {
                    let mut ch = slot.latest_channels.write().await;
                    for entry in tlv.as_slice() {
                        ch.insert(entry.channel_id, entry.value.as_f64());
                    }
                }
                let triggered: Vec<(CommandOpcode, u8, i32)> = {
                    let engine = self.rules.read().await;
                    engine
                        .evaluate(tlv)
                        .into_iter()
                        .map(|r| (r.action_opcode, r.action_target, r.action_value))
                        .collect()
                };
                for (op, target, val) in triggered {
                    let _ = self
                        .send_signed_command(frame.device_uid, op, target, val)
                        .await;
                }
                Some(Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok))
            }
            FramePayload::OtaStatus(st) => {
                if let Some(slot) = self.nodes.read().await.get(&frame.device_uid).cloned() {
                    *slot.latest_ota.write().await = Some(*st);
                }
                Some(Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok))
            }
            FramePayload::Ack { .. } => {
                if let Some(slot) = self.nodes.read().await.get(&frame.device_uid).cloned() {
                    slot.acks_received.fetch_add(1, Ordering::Relaxed);
                }
                None
            }
            FramePayload::Nack { .. }
            | FramePayload::Command(_)
            | FramePayload::OtaOffer(_)
            | FramePayload::OtaChunk(_) => None,
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: HubState,
    mut shutdown: watch::Receiver<bool>,
) {
    let (down_tx, mut down_rx) = mpsc::channel::<Frame>(64);
    let mut framer = StreamFramer::<1024>::new();
    let mut rx_buf = [0u8; 512];
    let mut tx_buf = [0u8; 512];
    let mut active_uid: Option<u32> = None;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(down_frame) = down_rx.recv() => {
                if let Ok(len) = down_frame.encode_to_slice(&mut tx_buf) {
                    if stream.write_all(&tx_buf[..len]).await.is_err() {
                        break;
                    }
                }
            }
            read_res = stream.read(&mut rx_buf) => {
                let n = match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let _ = framer.push(&rx_buf[..n]);
                while let Some(res) = framer.next_frame() {
                    if let Ok(frame) = res {
                        if active_uid.is_none() && frame.device_uid != 0 {
                            active_uid = Some(frame.device_uid);
                        }
                        if let Some(reply) = state.handle_frame(&frame, &down_tx).await {
                            if let Ok(len) = reply.encode_to_slice(&mut tx_buf) {
                                if stream.write_all(&tx_buf[..len]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    } else {
                        let nack = Frame::nack(0, 0, AckStatus::Malformed);
                        if let Ok(len) = nack.encode_to_slice(&mut tx_buf) {
                            let _ = stream.write_all(&tx_buf[..len]).await;
                        }
                    }
                }
            }
        }
    }

    if let Some(uid) = active_uid {
        state.unregister_node(uid).await;
    }
}

/// Runs the async `TGW2` TCP control & OTA hub until `shutdown` signals `true`.
pub async fn serve_hub(
    listener: TcpListener,
    state: HubState,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = state.clone();
                        let sd = shutdown.clone();
                        tokio::spawn(async move {
                            handle_connection(stream, st, sd).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

/// Convenience helper returning sample Home Assistant channel defaults for tests.
#[must_use]
pub const fn default_home_channels() -> [u8; 3] {
    [CH_TEMPERATURE_C, CH_POWER_WATTS, CH_RELAY_0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tgw2_proto::{TlvEntry, TlvList};

    #[test]
    fn rules_engine_triggers_on_high_temp() {
        let mut engine = RulesEngine::new();
        engine.add_rule(AutomationRule {
            name: "Cooler Fan On".to_string(),
            channel_id: CH_TEMPERATURE_C,
            op: RuleOp::Gt,
            threshold: 26.0,
            action_opcode: CommandOpcode::SetRelay,
            action_target: 0,
            action_value: 1,
        });

        let mut tlv = TlvList::new();
        tlv.push(TlvEntry::new(CH_TEMPERATURE_C, TlvValue::F32(28.5)))
            .unwrap();
        let hits = engine.evaluate(&tlv);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].action_opcode, CommandOpcode::SetRelay);
        assert_eq!(hits[0].action_value, 1);
    }

    #[test]
    fn generates_home_assistant_discovery_configs() {
        let items = home_assistant_discovery(0x3200_0001, "Living Room");
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].0, "homeassistant/sensor/tgw2_32000001_temp/config");
        assert_eq!(
            items[3].0,
            "homeassistant/switch/tgw2_32000001_relay0/config"
        );
    }
}
