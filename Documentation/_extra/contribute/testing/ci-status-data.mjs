// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

export const repository = "https://github.com/shirudo-dev/shirudo";
export const api = "https://api.github.com/repos/shirudo-dev/shirudo";
export const windowSeconds = 24 * 3600;
export const now = () => Math.floor(Date.now() / 1000);
export const date = unix => new Date(unix * 1000);

async function getPage(start, end, page, getGitHub) {
  const query = new URLSearchParams({
    branch:"main",
    created:[start,end].map(t => date(t).toISOString().replace(".000Z","Z")).join(".."),
    per_page:"100", page:String(page)
  });
  const body = await getGitHub("/actions/runs?" + query);
  if (!Array.isArray(body.workflow_runs) || !Number.isInteger(body.total_count)) {
    throw new Error("GitHub returned an incomplete workflow response.");
  }
  return body;
}

export async function getRuns(start, end, getGitHub, canSplit = true) {
  const first = await getPage(start, end, 1, getGitHub);
  const runs = first.workflow_runs;
  if (first.total_count < 1000) {
    for (let page = 2; page <= Math.ceil(first.total_count / 100); page++) {
      runs.push(...(await getPage(start, end, page, getGitHub)).workflow_runs);
    }
    if (runs.length === first.total_count && new Set(runs.map(run => run.id)).size === runs.length) return runs;
  }
  if (!canSplit || start === end) throw new Error("GitHub results changed during refresh.");
  const middle = Math.floor((start + end) / 2);
  const earlier = await getRuns(start, middle, getGitHub, false);
  const later = await getRuns(middle + 1, end, getGitHub, false);
  return earlier.concat(later);
}

function actionResult(run) {
  return {
    id: run.id, time: Math.floor(Date.parse(run.created_at) / 1000),
    group: "action:" + run.workflow_id, name: run.name, sha: run.head_sha,
    subject: run.head_commit?.message?.split("\n")[0] ?? "",
    pushed: run.event === "push", attempt: run.run_attempt,
    state: run.conclusion ?? run.status
  };
}

function resultUrl(url, sha) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:") return parsed.href;
  } catch {
    // Some checks have no details URL.
  }
  return repository + "/commit/" + sha + "/checks";
}

export async function getExternal(sha, kind, getGitHub) {
  const path = "/commits/" + sha + "/" + kind;
  const results = [];
  const contexts = new Set();
  let total = 0;
  for (let page = 1; page === 1 || (page - 1) * 100 < total; page++) {
    const body = await getGitHub(path + "?per_page=100&page=" + page);
    const checks = kind === "status" ? body.statuses : body.check_runs;
    if (!Array.isArray(checks) || !Number.isInteger(body.total_count)) {
      throw new Error("GitHub returned an incomplete check response.");
    }
    total = body.total_count;
    for (const check of checks) {
      if (check.app?.slug === "github-actions") continue;
      const name = check.context ?? check.name;
      const group = kind + ":" + (check.app?.slug ?? "") + ":" + name;
      if (kind === "status" && contexts.has(group)) continue;
      contexts.add(group);
      results.push({
        id: check.id, group, name, sha,
        time: Math.floor(Date.parse(check.created_at ?? check.started_at ?? check.completed_at) / 1000),
        state: check.state ?? check.conclusion ?? check.status,
        url: resultUrl(check.target_url ?? check.details_url ?? check.html_url, sha)
      });
    }
  }
  return {checkedAt: now(), results};
}

export function workflowResults(runs) {
  return runs.filter(run => run.head_branch === "main" &&
    Number.isInteger(run.repository?.id) && run.head_repository?.id === run.repository.id &&
    typeof run.event === "string" && !run.event.startsWith("pull_request") &&
    run.path?.startsWith(".github/workflows/") &&
    /^[a-f0-9]{40}$/.test(run.head_sha)).map(actionResult);
}

export function commitRuns(actions) {
  const first = new Map();
  for (const run of actions) {
    const previous = first.get(run.sha);
    if (!previous || (run.pushed === previous.pushed ? run.time < previous.time : run.pushed)) {
      first.set(run.sha, run);
    }
  }
  return first;
}
