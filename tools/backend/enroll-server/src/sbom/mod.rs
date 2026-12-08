// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo SBOM service: operators and image pipelines store the
//! CycloneDX SBOM of an image for their tenant, read back what the
//! backend knows of the image and the findings of its newest scan, and
//! remove an image. The service writes the store through
//! jobs/sbom-put and jobs/sbom-delete and reads the tables
//! jobs/sbom-scan loads. It scans nothing itself.

pub mod jobs;
pub mod names;
pub mod policy;
pub mod proto;
pub mod service;
pub mod store;
