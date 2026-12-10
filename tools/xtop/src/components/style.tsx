// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import { Text } from "ink";
import { NO_TENANT, type NodeStatus } from "../lib/fleet.ts";
import type { FindingStatus, ImageState } from "../lib/sbom.ts";
import type { ShieldStatus } from "../lib/shields.ts";
import type { Column } from "./DataTable.tsx";

export const STATUS_STYLE: Record<NodeStatus, { icon: string; color: string }> = {
  unhealthy: { icon: "✗", color: "red" },
  stale: { icon: "○", color: "gray" },
  healthy: { icon: "●", color: "green" },
};

export const SHIELD_STATUS_COLOR: Record<ShieldStatus, string> = {
  pending: "yellow",
  deployed: "green",
  withdrawn: "gray",
};

export const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: "red",
  HIGH: "red",
  MEDIUM: "yellow",
  LOW: "gray",
};

export function SeverityText({ severity }: { severity: string }) {
  if (!severity) return <Text dimColor>—</Text>;
  return (
    <Text color={SEVERITY_COLOR[severity.toUpperCase()]} bold={severity.toUpperCase() === "CRITICAL"}>
      {severity.toLowerCase()}
    </Text>
  );
}

export const FINDING_STATUS_STYLE: Record<FindingStatus, { label: string; color: string }> = {
  no_shield: { label: "no shield", color: "red" },
  partial: { label: "partial", color: "yellow" },
  pending: { label: "pending", color: "yellow" },
  shielded: { label: "shielded", color: "green" },
};

export const IMAGE_STATE_COLOR: Record<ImageState, string> = {
  ok: "green",
  missing: "red",
  hash_mismatch: "red",
  parse_error: "red",
  unsupported_format: "red",
  pending: "yellow",
  no_sbom: "yellow",
};

export function TenantText({ tenant }: { tenant: string }) {
  return tenant ? <Text color="blue">{tenant}</Text> : <Text dimColor>{NO_TENANT}</Text>;
}

/** The TENANT column of a table whose rows are each one tenant's. */
export function tenantColumn<T extends { tenant: string }>(): Column<T> {
  return {
    id: "tenant",
    title: "TENANT",
    width: 12,
    defaultDir: "asc",
    sortKey: (r) => r.tenant,
    render: (r) => <TenantText tenant={r.tenant} />,
  };
}
