// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! tree-server-store -- make one change or one lookup the way the tree
//! service does once it has checked a call, for
//! tools/backend/test/tree-server.sh, which runs it against a real
//! ClickHouse. It is a test program and is not installed.
//!
//!   tree-server-store assignment <ak_name> <tenant_token>
//!   tree-server-store <tenant> <operator> put-tree <tree_id> <endpoint> <reference>
//!   tree-server-store <tenant> <operator> add-tree <tree_id> <endpoint> <reference>
//!   tree-server-store <tenant> <operator> put-group <group> <tree_id>
//!   tree-server-store <tenant> <operator> put-node <ak_name> <group>
//!   tree-server-store <tenant> <operator> delete-tree|delete-group|delete-node <name>
//!   tree-server-store <tenant> <operator> trees|groups|nodes [<after>]
//!   tree-server-store <tenant> <operator> trees-under <endpoint-prefix> [<after>]
//!   tree-server-store <tenant> <operator> put-machine <ek_name> <node_id> <max>
//!   tree-server-store <tenant> <operator> delete-machine <ek_name>
//!   tree-server-store <tenant> <operator> machines [<after>]
//!   tree-server-store <tenant> <operator> put-aws-account <account> <role> <regions> <image_ids> <tags> <max>
//!   tree-server-store <tenant> <operator> delete-aws-account <account>
//!   tree-server-store <tenant> <operator> aws-accounts [<after>]
//!   tree-server-store <tenant> <operator> mint-token
//!   tree-server-store <tenant> <operator> token|retire-token <token_sha256>
//!   tree-server-store <tenant> <operator> tokens [<after>]
//!   tree-server-store login <sub> <operator> [<connector_id> <user_id> <max_tenants>]
//!
//!   CLICKHOUSE_URL  the HTTP interface of the test's ClickHouse.
//!
//! A put prints `put`, or `unchanged` when the row already holds what
//! is put; add-tree puts a tree only where the tenant has none of that
//! name. A delete prints `deleted`. A change the store does not make
//! prints why: `missing`, `in use`, `not enrolled`, `elsewhere`, `too
//! many`, `too many machines`, `too many aws accounts`, `in the policy`,
//! `full` or `taken`. put-aws-account takes its regions and AMI IDs
//! separated by commas, `-` for no AMI, and its tags as a JSON object.
//! login prints `made`
//! when it made the account's tenant and `known` otherwise, then the
//! account's tenants with its role in each; without a connector it
//! makes none. A list prints one line per row and `more`
//! when rows follow, and `assignment` prints `assigned` with the tree
//! or `unassigned`. mint-token prints `minted`, the digest and the
//! token, which no other run can print again; token prints the row of
//! a digest and retire-token `retired`. Exit status: 0; 1 when
//! ClickHouse fails; 2 for wrong usage.

use std::process::ExitCode;

use enroll_server::clickhouse::{ChError, ClickHouse, Page};
use enroll_server::operator::jwt::{Caller, Federated, Identity};
use enroll_server::operator::names::tenant_of;
use enroll_server::policy::token_sha256;
use enroll_server::tree::proto::{
    AwsAccount, Group, LIST_MAX, Machine, Node, Query, TenantToken, Tree,
};
use enroll_server::tree::store::{Failure, Signup, Store};

const USAGE: &str =
    "usage: CLICKHOUSE_URL=<url> tree-server-store assignment <ak_name> <tenant_token>
       CLICKHOUSE_URL=<url> tree-server-store <tenant> <operator> <change> <argument>...
       CLICKHOUSE_URL=<url> tree-server-store login <sub> <operator> [<connector_id> <user_id> <max_tenants>]";

/// What a run prints, or None for a command line that is not one.
type Outcome = Option<Result<String, ChError>>;

fn changed(result: Result<bool, Failure>) -> Result<String, ChError> {
    refused(result.map(|changed| if changed { "put" } else { "unchanged" }.to_string()))
}

fn refused(result: Result<String, Failure>) -> Result<String, ChError> {
    match result {
        Ok(text) => Ok(text),
        Err(Failure::Missing) => Ok("missing".into()),
        Err(Failure::InUse) => Ok("in use".into()),
        Err(Failure::NotEnrolled) => Ok("not enrolled".into()),
        Err(Failure::Elsewhere) => Ok("elsewhere".into()),
        Err(Failure::TooMany) => Ok("too many".into()),
        Err(Failure::TooManyMachines) => Ok("too many machines".into()),
        Err(Failure::TooManyAwsAccounts) => Ok("too many aws accounts".into()),
        Err(Failure::InPolicy) => Ok("in the policy".into()),
        Err(Failure::Full) => Ok("full".into()),
        Err(Failure::Taken) => Ok("taken".into()),
        Err(Failure::Unavailable(e)) => Err(e),
    }
}

fn token_line(token: &TenantToken) -> String {
    let line = format!(
        "{} {} {}",
        token.token_sha256,
        token.source.as_str(),
        token.put_by
    );
    line.trim_end().to_string()
}

fn listed<T>(page: Result<Page<T>, ChError>, line: fn(&T) -> String) -> Result<String, ChError> {
    let page = page?;
    let mut lines: Vec<String> = page.items.iter().map(line).collect();
    if page.more {
        lines.push("more".into());
    }
    Ok(lines.join("\n"))
}

async fn login(store: &Store, sub: &str, operator: &str, account: &[&str]) -> Outcome {
    let who = Identity {
        sub: sub.into(),
        operator: operator.into(),
        tenant: None,
        federated: None,
        expires: 0,
    };
    let (account, tenant, max_tenants) = match account {
        [] => (None, None, 0),
        [connector_id, user_id, max] => (
            Some(Federated {
                connector_id: connector_id.to_string(),
                user_id: user_id.to_string(),
            }),
            Some(tenant_of(connector_id, user_id)?),
            max.parse().ok()?,
        ),
        _ => return None,
    };
    let signup = account
        .as_ref()
        .zip(tenant.as_deref())
        .map(|(account, tenant)| Signup {
            account,
            tenant,
            max_tenants,
        });
    let answer = store.login(&who, signup.as_ref()).await;
    Some(refused(answer.map(|(tenants, made)| {
        let mut lines = vec![if made { "made" } else { "known" }.to_string()];
        lines.extend(tenants.iter().map(|m| format!("{} {}", m.tenant, m.role)));
        lines.join("\n")
    })))
}

async fn run(store: &Store, args: &[String]) -> Outcome {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["assignment", ak_name, token] = args[..] {
        let query = Query {
            ak_name: ak_name.to_string(),
            token_sha256: token_sha256(token),
        };
        return Some(store.assignment(&query).await.map(|tree| match tree {
            Some(tree) => format!(
                "assigned {} {} {}",
                tree.tree_id, tree.endpoint, tree.reference
            ),
            None => "unassigned".into(),
        }));
    }
    if let ["login", sub, operator, ref account @ ..] = args[..] {
        return login(store, sub, operator, account).await;
    }
    let [tenant, operator, rest @ ..] = &args[..] else {
        return None;
    };
    let caller = Caller {
        tenant: tenant.to_string(),
        operator: operator.to_string(),
        expires: 0,
    };
    Some(match *rest {
        [
            verb @ ("put-tree" | "add-tree"),
            tree_id,
            endpoint,
            reference,
        ] => {
            let tree = Tree {
                tree_id: tree_id.into(),
                endpoint: endpoint.into(),
                reference: reference.into(),
            };
            changed(match verb {
                "put-tree" => store.put_tree(&caller, &tree).await,
                _ => store.add_tree(&caller, &tree).await,
            })
        }
        ["put-group", name, tree_id] => {
            let group = Group {
                name: name.into(),
                tree_id: tree_id.into(),
            };
            changed(store.put_group(&caller, &group).await)
        }
        ["put-node", ak_name, group] => {
            let node = Node {
                ak_name: ak_name.into(),
                group: group.into(),
            };
            changed(store.put_node(&caller, &node).await)
        }
        ["delete-tree", name] => {
            let deleted = store.delete_tree(&caller, name).await;
            refused(deleted.map(|_| "deleted".into()))
        }
        ["delete-group", name] => {
            let deleted = store.delete_group(&caller, name).await;
            refused(deleted.map(|_| "deleted".into()))
        }
        ["delete-node", name] => {
            let deleted = store.delete_node(&caller, name).await;
            refused(deleted.map(|_| "deleted".into()))
        }
        ["trees", ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(store.trees(tenant, after, None).await, |tree| {
                format!("{} {} {}", tree.tree_id, tree.endpoint, tree.reference)
            })
        }
        ["trees-under", under, ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(
                store.trees_under(tenant, under, after, None).await,
                |tree| format!("{} {} {}", tree.tree_id, tree.endpoint, tree.reference),
            )
        }
        ["groups", ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(store.groups(tenant, after, None).await, |group| {
                format!("{} {}", group.name, group.tree_id)
            })
        }
        ["put-machine", ek_name, node_id, max] => {
            let machine = Machine {
                ek_name: ek_name.into(),
                node_id: node_id.into(),
            };
            changed(
                store
                    .put_machine(&caller, &machine, max.parse().ok()?)
                    .await,
            )
        }
        ["delete-machine", name] => {
            let deleted = store.delete_machine(&caller, name).await;
            refused(deleted.map(|_| "deleted".into()))
        }
        ["machines", ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(store.machines(tenant, after, None).await, |machine| {
                format!("{} {}", machine.ek_name, machine.node_id)
            })
        }
        ["put-aws-account", account, role, regions, images, tags, max] => {
            let list = |text: &str| -> Vec<String> {
                text.split(',')
                    .filter(|item| !item.is_empty() && *item != "-")
                    .map(String::from)
                    .collect()
            };
            let record = AwsAccount {
                account: account.into(),
                role: role.into(),
                regions: list(regions),
                image_ids: list(images),
                require_tags: serde_json::from_str(tags).ok()?,
            };
            changed(
                store
                    .put_aws_account(&caller, &record, max.parse().ok()?)
                    .await,
            )
        }
        ["delete-aws-account", name] => {
            let deleted = store.delete_aws_account(&caller, name).await;
            refused(deleted.map(|_| "deleted".into()))
        }
        ["aws-accounts", ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(store.aws_accounts(tenant, after, None).await, |record| {
                format!(
                    "{} {} {} {} {}",
                    record.account,
                    record.role,
                    record.regions.join(","),
                    record.image_ids.join(","),
                    serde_json::to_string(&record.require_tags).unwrap_or_default()
                )
            })
        }
        ["mint-token"] => refused(
            store
                .mint_token(&caller)
                .await
                .map(|minted| format!("minted {} {}", minted.entry.token_sha256, *minted.token)),
        ),
        ["token", digest] => store.token(tenant, digest).await.map(|token| match token {
            Some(token) => token_line(&token),
            None => "missing".into(),
        }),
        ["retire-token", digest] => {
            let retired = store.retire_token(&caller, digest).await;
            refused(retired.map(|_| "retired".into()))
        }
        ["tokens", ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(store.tokens(tenant, after, None).await, token_line)
        }
        ["nodes", ref after @ ..] if after.len() <= 1 => {
            let after = after.first().copied().unwrap_or_default();
            listed(store.nodes(tenant, after, None).await, |node| {
                format!("{} {}", node.ak_name, node.group)
            })
        }
        _ => return None,
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(url) = std::env::var("CLICKHOUSE_URL") else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let store = match ClickHouse::new(&url, None, None, None) {
        Ok(clickhouse) => Store::new(clickhouse, LIST_MAX),
        Err(why) => {
            eprintln!("tree-server-store: {why}");
            return ExitCode::from(2);
        }
    };
    match run(&store, &args).await {
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Some(Ok(text)) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Some(Err(e)) => {
            eprintln!("tree-server-store: {e}");
            ExitCode::FAILURE
        }
    }
}
