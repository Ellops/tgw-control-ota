#![no_std]

//! `#![no_std]` cryptographic A/B firmware OTA manager for `TGW2`.
//!
//! Enforces:
//! - **Ed25519** signature verification over domain-separated `b"TGW-OTA-V1" || manifest`
//! - **Monotonic anti-rollback** (`offer.version_code > active_version`)
//! - **Hardware revision matching** (`offer.hw_rev == node.hw_rev`)
//! - **Streaming SHA-256** verification into the inactive flash slot (`Slot A` <-> `Slot B`)
//! - **Brick-proof A/B boot state machine** (`PendingTrial` -> `Confirmed` or automatic `WatchdogRollback`)

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tgw2_proto::{
    crypto::Sha256, OtaChunkPayload, OtaErrorCode, OtaOfferPayload, OtaState, OtaStatusPayload,
    OTA_FLAG_REQUIRE_CONFIRM,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashError {
    InvalidSlotOrRange,
    WriteFailed,
}

/// Hardware abstraction over dual-bank A/B flash partitions.
pub trait FlashStorage {
    fn slot_capacity(&self) -> usize;
    fn erase_slot(&mut self, slot: Slot) -> Result<(), FlashError>;
    fn write_slot(&mut self, slot: Slot, offset: usize, data: &[u8]) -> Result<(), FlashError>;
    fn read_slot(&self, slot: Slot, offset: usize, out: &mut [u8]) -> Result<(), FlashError>;
}

/// Deterministic in-memory A/B flash simulator for `#![no_std]` tests and host demos.
#[derive(Debug, Clone)]
pub struct InMemoryAbFlash<const SLOT_SIZE: usize> {
    slot_a: [u8; SLOT_SIZE],
    slot_b: [u8; SLOT_SIZE],
    written_len_a: usize,
    written_len_b: usize,
}

impl<const SLOT_SIZE: usize> Default for InMemoryAbFlash<SLOT_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOT_SIZE: usize> InMemoryAbFlash<SLOT_SIZE> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slot_a: [0xFFu8; SLOT_SIZE],
            slot_b: [0xFFu8; SLOT_SIZE],
            written_len_a: 0,
            written_len_b: 0,
        }
    }

    #[must_use]
    pub fn slot_bytes(&self, slot: Slot) -> &[u8] {
        match slot {
            Slot::A => &self.slot_a[..self.written_len_a],
            Slot::B => &self.slot_b[..self.written_len_b],
        }
    }
}

impl<const SLOT_SIZE: usize> FlashStorage for InMemoryAbFlash<SLOT_SIZE> {
    fn slot_capacity(&self) -> usize {
        SLOT_SIZE
    }

    fn erase_slot(&mut self, slot: Slot) -> Result<(), FlashError> {
        match slot {
            Slot::A => {
                self.slot_a.fill(0xFF);
                self.written_len_a = 0;
            }
            Slot::B => {
                self.slot_b.fill(0xFF);
                self.written_len_b = 0;
            }
        }
        Ok(())
    }

    fn write_slot(&mut self, slot: Slot, offset: usize, data: &[u8]) -> Result<(), FlashError> {
        let end = offset
            .checked_add(data.len())
            .ok_or(FlashError::InvalidSlotOrRange)?;
        if end > SLOT_SIZE {
            return Err(FlashError::InvalidSlotOrRange);
        }
        match slot {
            Slot::A => {
                self.slot_a[offset..end].copy_from_slice(data);
                self.written_len_a = self.written_len_a.max(end);
            }
            Slot::B => {
                self.slot_b[offset..end].copy_from_slice(data);
                self.written_len_b = self.written_len_b.max(end);
            }
        }
        Ok(())
    }

    fn read_slot(&self, slot: Slot, offset: usize, out: &mut [u8]) -> Result<(), FlashError> {
        let end = offset
            .checked_add(out.len())
            .ok_or(FlashError::InvalidSlotOrRange)?;
        if end > SLOT_SIZE {
            return Err(FlashError::InvalidSlotOrRange);
        }
        let src = match slot {
            Slot::A => &self.slot_a[offset..end],
            Slot::B => &self.slot_b[offset..end],
        };
        out.copy_from_slice(src);
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct ActiveDownload {
    version_code: u32,
    image_size: u32,
    expected_sha256: [u8; 32],
    target_slot: Slot,
    bytes_received: u32,
    require_confirm: bool,
    hasher: Sha256,
}

/// Cryptographic A/B OTA state machine running on an embedded node.
pub struct OtaNodeManager<F: FlashStorage> {
    flash: F,
    verifying_key: VerifyingKey,
    hw_rev: u16,
    active_slot: Slot,
    active_version: u32,
    rollback_slot: Option<Slot>,
    rollback_version: u32,
    state: OtaState,
    last_error: OtaErrorCode,
    download: Option<ActiveDownload>,
    staged_version: u32,
    staged_require_confirm: bool,
}

impl<F: FlashStorage> OtaNodeManager<F> {
    #[must_use]
    pub fn new(
        flash: F,
        verifying_key: VerifyingKey,
        hw_rev: u16,
        initial_slot: Slot,
        initial_version: u32,
    ) -> Self {
        Self {
            flash,
            verifying_key,
            hw_rev,
            active_slot: initial_slot,
            active_version: initial_version,
            rollback_slot: None,
            rollback_version: initial_version,
            state: OtaState::Idle,
            last_error: OtaErrorCode::None,
            download: None,
            staged_version: 0,
            staged_require_confirm: true,
        }
    }

    #[must_use]
    pub const fn active_slot(&self) -> Slot {
        self.active_slot
    }

    #[must_use]
    pub const fn active_version(&self) -> u32 {
        self.active_version
    }

    #[must_use]
    pub const fn state(&self) -> OtaState {
        self.state
    }

    #[must_use]
    pub const fn last_error(&self) -> OtaErrorCode {
        self.last_error
    }

    #[must_use]
    pub const fn flash(&self) -> &F {
        &self.flash
    }

    #[must_use]
    pub fn status(&self) -> OtaStatusPayload {
        let (ver, rx) = if let Some(dl) = &self.download {
            (dl.version_code, dl.bytes_received)
        } else {
            let v = match self.state {
                OtaState::VerifiedPendingReboot => self.staged_version,
                _ => self.active_version,
            };
            (v, 0)
        };
        OtaStatusPayload {
            version_code: ver,
            state: self.state,
            error_code: self.last_error,
            bytes_received: rx,
        }
    }

    fn reject(&mut self, version_code: u32, error: OtaErrorCode) -> OtaStatusPayload {
        self.download = None;
        self.state = OtaState::Rejected;
        self.last_error = error;
        OtaStatusPayload {
            version_code,
            state: self.state,
            error_code: error,
            bytes_received: 0,
        }
    }

    /// Validates an `OtaOffer` (Ed25519 signature, hardware rev, anti-rollback floor, slot size),
    /// erases the inactive flash bank, and enters `Downloading`.
    pub fn handle_offer(&mut self, offer: &OtaOfferPayload) -> OtaStatusPayload {
        let msg = offer.signed_message();
        let sig = Signature::from_bytes(&offer.ed25519_sig);
        if self.verifying_key.verify_strict(&msg, &sig).is_err() {
            return self.reject(offer.version_code, OtaErrorCode::BadSignature);
        }

        if offer.hw_rev != self.hw_rev {
            return self.reject(offer.version_code, OtaErrorCode::HardwareMismatch);
        }

        let min_allowed = self.active_version.max(self.rollback_version);
        if offer.version_code <= min_allowed {
            return self.reject(offer.version_code, OtaErrorCode::RollbackBlocked);
        }

        if offer.image_size == 0 || (offer.image_size as usize) > self.flash.slot_capacity() {
            return self.reject(offer.version_code, OtaErrorCode::ImageTooLarge);
        }

        let target_slot = self.active_slot.other();
        if self.flash.erase_slot(target_slot).is_err() {
            return self.reject(offer.version_code, OtaErrorCode::FlashError);
        }

        self.download = Some(ActiveDownload {
            version_code: offer.version_code,
            image_size: offer.image_size,
            expected_sha256: offer.sha256,
            target_slot,
            bytes_received: 0,
            require_confirm: (offer.flags & OTA_FLAG_REQUIRE_CONFIRM) != 0,
            hasher: Sha256::new(),
        });
        self.state = OtaState::Downloading;
        self.last_error = OtaErrorCode::None;

        self.status()
    }

    /// Writes a sequential firmware chunk to the inactive flash bank and updates incremental SHA-256.
    pub fn handle_chunk(&mut self, chunk: &OtaChunkPayload) -> OtaStatusPayload {
        let Some(mut dl) = self.download.take() else {
            return self.reject(chunk.version_code, OtaErrorCode::BadOffset);
        };

        if chunk.version_code != dl.version_code || chunk.offset != dl.bytes_received {
            return self.reject(chunk.version_code, OtaErrorCode::BadOffset);
        }

        let slice = chunk.data_slice();
        let next_end = dl.bytes_received.saturating_add(u32::from(chunk.len));
        if slice.is_empty() || next_end > dl.image_size {
            return self.reject(chunk.version_code, OtaErrorCode::BadOffset);
        }

        if self
            .flash
            .write_slot(dl.target_slot, dl.bytes_received as usize, slice)
            .is_err()
        {
            return self.reject(chunk.version_code, OtaErrorCode::FlashError);
        }

        dl.hasher.update(slice);
        dl.bytes_received = next_end;

        if dl.bytes_received == dl.image_size {
            let digest = dl.hasher.finalize();
            if !tgw2_proto::crypto::ct_eq_32(&digest, &dl.expected_sha256) {
                return self.reject(dl.version_code, OtaErrorCode::HashMismatch);
            }
            self.staged_version = dl.version_code;
            self.staged_require_confirm = dl.require_confirm;
            self.state = OtaState::VerifiedPendingReboot;
            self.last_error = OtaErrorCode::None;
            OtaStatusPayload {
                version_code: dl.version_code,
                state: self.state,
                error_code: OtaErrorCode::None,
                bytes_received: dl.image_size,
            }
        } else {
            let status = OtaStatusPayload {
                version_code: dl.version_code,
                state: OtaState::Downloading,
                error_code: OtaErrorCode::None,
                bytes_received: dl.bytes_received,
            };
            self.download = Some(dl);
            status
        }
    }

    /// Simulates rebooting from the verified staged inactive bank into `PendingTrial` (or `Confirmed`).
    pub fn reboot_into_trial(&mut self) -> OtaStatusPayload {
        if self.state != OtaState::VerifiedPendingReboot {
            return self.status();
        }

        self.rollback_slot = Some(self.active_slot);
        self.rollback_version = self.active_version;
        self.active_slot = self.active_slot.other();
        self.active_version = self.staged_version;

        if self.staged_require_confirm {
            self.state = OtaState::PendingTrial;
        } else {
            self.rollback_slot = None;
            self.rollback_version = self.active_version;
            self.state = OtaState::Confirmed;
        }
        self.last_error = OtaErrorCode::None;
        self.status()
    }

    /// Marks the currently running trial image as healthy, permanently ratcheting the anti-rollback floor.
    pub fn confirm_boot(&mut self) -> OtaStatusPayload {
        if self.state == OtaState::PendingTrial {
            self.rollback_slot = None;
            self.rollback_version = self.active_version;
            self.state = OtaState::Confirmed;
            self.last_error = OtaErrorCode::None;
        }
        self.status()
    }

    /// Simulates an unconfirmed trial boot crash / watchdog reset and automatically restores the prior bank.
    pub fn trigger_watchdog_rollback(&mut self) -> OtaStatusPayload {
        if self.state == OtaState::PendingTrial {
            if let Some(prev_slot) = self.rollback_slot.take() {
                self.active_slot = prev_slot;
                self.active_version = self.rollback_version;
                self.state = OtaState::RolledBack;
                self.last_error = OtaErrorCode::WatchdogRollback;
            }
        }
        self.status()
    }
}

/// Builds and Ed25519-signs an `OtaOfferPayload` for `firmware_bytes`.
#[must_use]
pub fn sign_ota_offer(
    signing_key: &SigningKey,
    version_code: u32,
    hw_rev: u16,
    chunk_size: u16,
    flags: u32,
    firmware_bytes: &[u8],
) -> OtaOfferPayload {
    let sha256 = Sha256::digest(firmware_bytes);
    let mut offer = OtaOfferPayload {
        version_code,
        image_size: u32::try_from(firmware_bytes.len()).unwrap_or(u32::MAX),
        chunk_size,
        hw_rev,
        flags,
        sha256,
        ed25519_sig: [0u8; 64],
    };
    let msg = offer.signed_message();
    let sig = signing_key.sign(&msg);
    offer.ed25519_sig = sig.to_bytes();
    offer
}

#[cfg(test)]
mod tests {
    use super::*;
    use tgw2_proto::MAX_OTA_CHUNK_DATA;

    fn dev_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    fn apply_chunks<F: FlashStorage>(
        mgr: &mut OtaNodeManager<F>,
        version: u32,
        image: &[u8],
    ) -> OtaStatusPayload {
        let mut status = mgr.status();
        let mut offset = 0usize;
        while offset < image.len() {
            let end = (offset + MAX_OTA_CHUNK_DATA).min(image.len());
            let chunk = OtaChunkPayload::from_slice(
                version,
                u32::try_from(offset).unwrap(),
                &image[offset..end],
            )
            .unwrap();
            status = mgr.handle_chunk(&chunk);
            offset = end;
        }
        status
    }

    #[test]
    fn valid_ed25519_ab_upgrade_and_confirm() {
        let sk = dev_signing_key();
        let vk = sk.verifying_key();
        let mut flash = InMemoryAbFlash::<4096>::new();
        flash.write_slot(Slot::A, 0, b"v1.0.0-image").unwrap();

        let mut mgr = OtaNodeManager::new(flash, vk, 1, Slot::A, 100);
        let fw_v2 = [0xA5u8; 600];
        let offer = sign_ota_offer(&sk, 200, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw_v2);

        let st = mgr.handle_offer(&offer);
        assert_eq!(st.state, OtaState::Downloading);

        let st = apply_chunks(&mut mgr, 200, &fw_v2);
        assert_eq!(st.state, OtaState::VerifiedPendingReboot);
        assert_eq!(st.bytes_received, 600);

        let st = mgr.reboot_into_trial();
        assert_eq!(st.state, OtaState::PendingTrial);
        assert_eq!(mgr.active_slot(), Slot::B);
        assert_eq!(mgr.active_version(), 200);

        let st = mgr.confirm_boot();
        assert_eq!(st.state, OtaState::Confirmed);
        assert_eq!(mgr.flash().slot_bytes(Slot::B), &fw_v2);
    }

    #[test]
    fn rejects_forged_signature_rollback_and_hw_mismatch() {
        let sk = dev_signing_key();
        let vk = sk.verifying_key();
        let flash = InMemoryAbFlash::<4096>::new();
        let mut mgr = OtaNodeManager::new(flash, vk, 1, Slot::A, 200);

        let fw = [0x11u8; 300];
        // 1. Tampered signature
        let mut bad_sig = sign_ota_offer(&sk, 300, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw);
        bad_sig.ed25519_sig[0] ^= 0x01;
        let st = mgr.handle_offer(&bad_sig);
        assert_eq!(st.state, OtaState::Rejected);
        assert_eq!(st.error_code, OtaErrorCode::BadSignature);

        // 2. Valid signature but hardware revision mismatch
        let bad_hw = sign_ota_offer(&sk, 300, 99, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw);
        let st = mgr.handle_offer(&bad_hw);
        assert_eq!(st.state, OtaState::Rejected);
        assert_eq!(st.error_code, OtaErrorCode::HardwareMismatch);

        // 3. Valid signature but downgrade/equal version blocked (anti-rollback)
        let downgrade = sign_ota_offer(&sk, 200, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw);
        let st = mgr.handle_offer(&downgrade);
        assert_eq!(st.state, OtaState::Rejected);
        assert_eq!(st.error_code, OtaErrorCode::RollbackBlocked);
    }

    #[test]
    fn rejects_corrupted_chunk_sha256() {
        let sk = dev_signing_key();
        let vk = sk.verifying_key();
        let flash = InMemoryAbFlash::<4096>::new();
        let mut mgr = OtaNodeManager::new(flash, vk, 1, Slot::A, 100);

        let fw = [0x55u8; 300];
        let offer = sign_ota_offer(&sk, 200, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &fw);
        assert_eq!(mgr.handle_offer(&offer).state, OtaState::Downloading);

        let mut tampered_fw = fw;
        tampered_fw[290] ^= 0xFF;
        let st = apply_chunks(&mut mgr, 200, &tampered_fw);
        assert_eq!(st.state, OtaState::Rejected);
        assert_eq!(st.error_code, OtaErrorCode::HashMismatch);
        assert_eq!(mgr.active_slot(), Slot::A);
        assert_eq!(mgr.active_version(), 100);
    }

    #[test]
    fn watchdog_automatically_rolls_back_bricked_trial_firmware() {
        let sk = dev_signing_key();
        let vk = sk.verifying_key();
        let mut flash = InMemoryAbFlash::<4096>::new();
        flash.write_slot(Slot::A, 0, b"good-v200").unwrap();

        let mut mgr = OtaNodeManager::new(flash, vk, 1, Slot::A, 200);
        let bad_fw = [0xEEu8; 300];
        let offer = sign_ota_offer(&sk, 210, 1, 256, OTA_FLAG_REQUIRE_CONFIRM, &bad_fw);
        assert_eq!(mgr.handle_offer(&offer).state, OtaState::Downloading);
        assert_eq!(
            apply_chunks(&mut mgr, 210, &bad_fw).state,
            OtaState::VerifiedPendingReboot
        );

        let st = mgr.reboot_into_trial();
        assert_eq!(st.state, OtaState::PendingTrial);
        assert_eq!(mgr.active_slot(), Slot::B);
        assert_eq!(mgr.active_version(), 210);

        // Trial firmware crashes before calling confirm_boot() -> watchdog restores Slot A v200
        let st = mgr.trigger_watchdog_rollback();
        assert_eq!(st.state, OtaState::RolledBack);
        assert_eq!(st.error_code, OtaErrorCode::WatchdogRollback);
        assert_eq!(mgr.active_slot(), Slot::A);
        assert_eq!(mgr.active_version(), 200);
    }
}
