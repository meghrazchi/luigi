//! Actions a guest serves to the host for other guests (ADR-0068 d).
//!
//! The model guest of a local-model run serves `serve_model_completion`: the host passes it one
//! brokered chat request of a fixture guest and gets the model's reply back.

pub mod model_completion;
