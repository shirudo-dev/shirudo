// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What every service builds on and none owns: the HTTPS server with
//! its per-source limit, the ClickHouse client, the command runner, the
//! options and start of a service's program, the clock, and the
//! readers of files of a capped size, hex, names, strict JSON and TPM
//! names.

pub(crate) mod cache;
pub mod clickhouse;
pub mod clock;
pub mod command;
pub mod file;
pub mod hex;
pub(crate) mod limit;
pub mod names;
pub mod options;
pub mod server;
pub(crate) mod strict;
pub mod tpm;
