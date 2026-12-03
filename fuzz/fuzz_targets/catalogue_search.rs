//! Compare ranked windows and count slices with a full catalogue scan (D425).
// SPDX-License-Identifier: AGPL-3.0-only
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| infraternal_search::replay(bytes));
