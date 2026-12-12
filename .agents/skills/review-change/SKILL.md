---
name: review-change
description: Reviews a shirudo pull request or local changes. Records the base and head, traces effects through callers and consumers outside the diff, runs a focused check, and reports findings and gaps in verification. Use when asked to review a change.
---

# Review a change

Read the linked issue, pull request description or commit message for
the intended behavior. Record the base and head. For a local review,
also state which staged or working tree changes you examined.

## Follow the changed behavior

Read [coding](../coding/SKILL.md) before reviewing C. Trace each changed
behavior from its entry point to the callers and outputs that rely on
it. Use `git grep -n` to find uses of changed names across the code,
tests, `Documentation/` and `.agents/skills/`. For example, a change to
the `shirudo.node_status` view can affect `tools/xtop/sql/nodes.sql`
and the Nodes view that uses its results.

Check that each commit updates the pages, skills and proofs affected by
its changes. See [docs](../docs/SKILL.md) and [proofs](../proofs/SKILL.md).

Pick the behavior whose breakage would matter most. Use
[testing](../testing/SKILL.md) to find and run the smallest existing
check that exercises it. Use [pre-submit](../pre-submit/SKILL.md) when
asked to run the series checks.

For a change to a trust boundary or a control in the threat model,
follow [security-audit](../security-audit/SKILL.md). Record the security
review as pending if its model or effort requirements are unmet.

## Report what you found

List findings in order of impact. For each one, cite the file and line,
the condition that triggers the problem, and what the caller or user
would observe. Give the command and result for each check you ran. Say
which affected behaviors you could not verify and why.

Say when you found no actionable issue. Return the review to the
requester. Edit files or post a review only when asked.
