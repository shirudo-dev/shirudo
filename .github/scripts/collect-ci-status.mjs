// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import {appendFile, writeFile} from "node:fs/promises";
import {api, now, windowSeconds, getRuns, getExternal, workflowResults, commitRuns}
  from "../../Documentation/_extra/contribute/testing/ci-status-data.mjs";

const token = process.env.GH_TOKEN;
if (!token || process.argv.length !== 3) {
  throw new Error("Usage: GH_TOKEN=… node .github/scripts/collect-ci-status.mjs <output>");
}

async function getGitHub(path) {
  const response = await fetch(api + path, {
    headers: {Accept:"application/vnd.github+json", Authorization:"Bearer " + token},
    signal: AbortSignal.timeout(20_000)
  });
  if (!response.ok) throw new Error(path + " returned HTTP " + response.status);
  return response.json();
}

const end = now();
if (process.env.GITHUB_ACTIONS === "true") {
  const {artifacts} = await getGitHub("/actions/artifacts?name=ci-status&per_page=1");
  const latest = artifacts[0];
  const runId = latest?.workflow_run?.id;
  if (!latest?.expired && runId && Date.parse(latest.created_at) > (end - 600) * 1000) {
    const run = await getGitHub("/actions/runs/" + runId);
    if (run.path === ".github/workflows/main-status.yml" &&
        run.head_branch === "main" && run.event === "workflow_run") {
      process.exit(0);
    }
  }
}

const actions = workflowResults(await getRuns(end - windowSeconds, end, getGitHub));
const external = {};
const commits = [...commitRuns(actions).values()].sort((a,b) => b.time - a.time);
for (const {sha} of commits) {
  external[sha] = {};
  for (const kind of ["status", "check-runs"]) {
    external[sha][kind] = await getExternal(sha, kind, getGitHub);
  }
}
await writeFile(process.argv[2], JSON.stringify({generated_at:end, actions, external}) + "\n");
if (process.env.GITHUB_OUTPUT) {
  await appendFile(process.env.GITHUB_OUTPUT, "generated=true\n");
}
