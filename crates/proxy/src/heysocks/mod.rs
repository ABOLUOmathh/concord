//! HeySocks `xhttp` xstream: key material and framing, after mihomo
//! `transport/heysocks/xhttp`.
#![cfg_attr(
    not(test),
    allow(dead_code, reason = "the dial and UDP paths that use these land next")
)]

mod frame;
mod material;
