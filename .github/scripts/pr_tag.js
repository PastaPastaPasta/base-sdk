/*!
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 */

// @ts-check

const { BASE_BRANCH, getPullDetail, listOpenPulls } = require("./util");

const STALE_DAYS = 60;

/** @enum {string} */
const Labels = {
  BEHIND: "status:behind",
  HALT_CI: "tag:halt-ci",
  NEEDS_REBASE: "status:needs-rebase",
  STALE: "status:stale",
};

// Repository roles allowed to halt a pull request's runs.
const MAINTAINER_ROLES = ["admin", "maintain"];

// A pull request owns runs from these events, never manual or scheduled ones.
const PR_EVENTS = ["pull_request", "push"];

/**
 * Syncs the status labels of every open pull request into `develop`.
 *
 * @param {{ github: import("@actions/github").getOctokit, context: import("@actions/github").context }} params
 */
async function tag({ github, context }) {
  const { owner, repo } = context.repo;
  const pulls = await listOpenPulls({ github, owner, repo });
  const now = new Date();

  for (const pr of pulls) {
    const labels = pr.labels.map((l) => l.name);
    const issue = { owner, repo, issue_number: pr.number };
    // Adds or removes a label so its presence matches `want`.
    const sync = async (name, want) => {
      if (want === labels.includes(name)) {
        return;
      }
      // A label removed by hand after the listing is already gone.
      await (want
        ? github.rest.issues.addLabels({ ...issue, labels: [name] })
        : github.rest.issues.removeLabel({ ...issue, name }).catch((error) => {
            if (error.status !== 404) {
              throw error;
            }
          }));
      console.log(`PR #${pr.number}: ${want ? "tagged" : "removed"} ${name}`);
    };

    const { data: head } = await github.rest.repos.getCommit({ owner, repo, ref: pr.head.sha });
    const idleDays = (now - new Date(head.commit.committer.date)) / (1000 * 60 * 60 * 24);
    await sync(Labels.STALE, idleDays >= STALE_DAYS);

    const detail = await getPullDetail({ github, owner, repo, prNumber: pr.number });

    if (detail.mergeable_state === "unknown") {
      continue;
    }

    const hasConflicts = detail.mergeable_state === "dirty";
    await sync(Labels.NEEDS_REBASE, hasConflicts);

    // Only a clean pull request is compared, as a conflict needs a rebase.
    let isBehind = false;
    if (!hasConflicts) {
      const { data: comparison } = await github.rest.repos.compareCommitsWithBasehead({
        owner,
        repo,
        basehead: `${BASE_BRANCH}...${pr.head.sha}`,
        per_page: 1,
      });
      isBehind = comparison.behind_by > 0;
    }
    await sync(Labels.BEHIND, isBehind);
  }
}

// The relay names its run `PR #<number> <action> <label>`.
const RELAY_LABELED_RE = /^PR #(\d+) labeled (\S+)$/;

// A run created later than this matches no plausible event, avoid event replay.
const RELAY_WINDOW_MS = 5 * 60 * 1000;

/**
 * Cancels the unfinished runs of the revision a maintainer applied the halt
 * label to, as relayed by the `PR events` run.
 *
 * @param {{ github: any, context: import("@actions/github").context, core: any }} params
 */
async function halt({ github, context, core }) {
  const { owner, repo } = context.repo;
  const run = context.payload.workflow_run;
  const match = RELAY_LABELED_RE.exec(run.display_title);
  if (!match || match[2] !== Labels.HALT_CI) {
    return;
  }
  const { data: pr } = await github.rest.pulls.get({ owner, repo, pull_number: Number(match[1]) });
  // A pull request can rewrite the relay and its run name. GitHub sets the
  // head repository of the run, so a run cannot reach another fork's runs.
  const headRepo = run.head_repository?.full_name;
  if (!headRepo || pr.head.repo?.full_name !== headRepo) {
    core.notice(`PR #${pr.number} has another head repository than the relay, so no runs are cancelled`);
    return;
  }
  // Removing the label before its relay run is handled withdraws the request.
  if (!pr.labels.some((l) => l.name === Labels.HALT_CI)) {
    core.notice(`PR #${pr.number} no longer carries ${Labels.HALT_CI}, so it is ignored`);
    return;
  }
  const relayedAt = new Date(run.created_at).getTime();
  await haltPull({ github, owner, repo, pr, headRepo, headSha: run.head_sha, relayedAt, core });
}

/**
 * Cancels the runs of *headSha* if a maintainer applied the halt label to
 * *pr* just before *relayedAt*.
 *
 * @param {{ github: any, owner: string, repo: string, pr: any, headRepo: string, headSha: string, relayedAt: number, core: any }} params
 */
async function haltPull({ github, owner, repo, pr, headRepo, headSha, relayedAt, core }) {
  // A `workflow_run` payload carries no label actor, so the issue events name
  // who applied the label.
  const timeline = await github.paginate(github.rest.issues.listEvents, {
    owner,
    repo,
    issue_number: pr.number,
    per_page: 100,
  });
  const labeled = timeline.filter((e) => e.event === "labeled" && e.label?.name === Labels.HALT_CI);
  // The label event behind this relay run is the last one before the run.
  const index = labeled.findLastIndex((e) => new Date(e.created_at).getTime() <= relayedAt);
  const applied = labeled[index];
  if (!applied || relayedAt - new Date(applied.created_at).getTime() > RELAY_WINDOW_MS) {
    core.notice(`PR #${pr.number}: no ${Labels.HALT_CI} was applied just before the relay, so it is ignored`);
    return;
  }

  // Clearing the label lets a maintainer apply it again to halt later pushes.
  // A later application has its own relay run, which clears the label.
  if (index === labeled.length - 1) {
    await github.rest.issues
      .removeLabel({ owner, repo, issue_number: pr.number, name: Labels.HALT_CI })
      .catch((error) => {
        if (error.status !== 404) {
          throw error;
        }
      });
  }

  const login = applied?.actor?.login;
  if (!login) {
    core.notice(`PR #${pr.number}: no one applied ${Labels.HALT_CI}, so it is ignored`);
    return;
  }
  // An account outside the repository has no permission level.
  const role = await github.rest.repos
    .getCollaboratorPermissionLevel({ owner, repo, username: login })
    .then(({ data }) => data.role_name)
    .catch((error) => {
      if (error.status !== 404) {
        throw error;
      }
      return null;
    });
  if (!MAINTAINER_ROLES.includes(role)) {
    core.notice(`${login} is not a maintainer, so ${Labels.HALT_CI} is ignored`);
    return;
  }

  // A protected branch's pushes belong to the branch, not to its pull requests.
  let events = PR_EVENTS;
  if (headRepo === `${owner}/${repo}`) {
    const { data: branch } = await github.rest.repos.getBranch({ owner, repo, branch: pr.head.ref });
    if (branch.protected) {
      events = ["pull_request"];
    }
  }

  const runs = await github.paginate(github.rest.actions.listWorkflowRunsForRepo, {
    owner,
    repo,
    branch: pr.head.ref,
    head_sha: headSha,
    per_page: 100,
  });
  for (const run of runs) {
    // Another pull request can share the commit, so match the repository.
    const owned = events.includes(run.event) && run.head_repository?.full_name === headRepo;
    if (run.status === "completed" || !owned) {
      continue;
    }
    try {
      await github.rest.actions.cancelWorkflowRun({ owner, repo, run_id: run.id });
      core.info(`PR #${pr.number}: cancelled ${run.name} (run ${run.id})`);
    } catch (error) {
      // A run that finished after it was listed refuses cancellation.
      if (error.status !== 409) {
        throw error;
      }
    }
  }
}

module.exports = { tag, halt };
