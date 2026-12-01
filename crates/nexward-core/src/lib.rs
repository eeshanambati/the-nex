//! NexWard: a silent SOS for everyday wearables (ring, bracelet, clothing tag).
//!
//! Most of this crate is a local simulation: radios, relays, the responder and the GNSS fix are
//! in-memory models. The exception is `link`: a real, encrypted silent alert to one paired
//! computer on the same local network (UDP), on only while the person turns sending or receiving
//! on. Nothing here contacts emergency services, police or any dispatcher, and nothing works with
//! a real ring, bracelet or Bluetooth device.

pub mod camera_taps;
pub mod console;
pub mod device;
pub mod disguise;
pub mod ephemeral_crypto;
pub mod link;
pub mod mesh_relay;
pub mod scenario;
pub mod tap_classifier;
