// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo SBOM service: operators and image pipelines store the
//! CycloneDX SBOM of an image for their tenant, read back what the
//! backend knows of the image and the findings of its newest scan, and
//! remove an image. The service writes the store through
//! jobs/sbom-put and jobs/sbom-delete and reads the tables
//! jobs/sbom-scan loads. It scans nothing itself.

mod jobs;
mod names;
mod policy;
mod proto;
mod service;
mod store;

pub use jobs::Jobs;
pub use names::{
    FINDING_NAME_MAX, FindingPlace, Key, built_at, built_at_text, is_root, is_segment, is_sha256,
    percent_decode, percent_encode,
};
pub use policy::{JOBS_MAX, PATH_MAX, POLICY_MAX, Policy, is_store};
pub use proto::{
    IMAGE_SCHEMA, Image, LIST_FINDINGS_MAX, LIST_IMAGES_MAX, SBOM_BYTES_MAX, State, Takes, asked,
};
pub use service::{OperatorApi, Service};
pub use store::{
    DELETE_IMAGE, GET_IMAGE, LIST_FINDINGS, LIST_IMAGES, PUT_PENDING, SBOM_FORMAT, Store,
};
