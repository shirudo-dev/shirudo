// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the tree service keeps in ClickHouse: it reads and inserts
//! into shirudo.trees, shirudo.deploy_groups and shirudo.node_groups,
//! inserts into shirudo.tree_changes and reads shirudo.enrollments and
//! shirudo.tenant_tokens. It needs no other grant.
//!
//! A row is replaced by a newer one of its name and never updated. A
//! delete puts the row again with `removed` set. Every statement is
//! fixed text, and a value goes in as a query parameter or as a
//! JSONEachRow row.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::jwt::Caller;
use super::names;
use super::proto::{Group, LIST_MAX, Node, Query, Tree};
use crate::clickhouse::{ChError, ClickHouse};
use crate::tpm;

/// The tree a node follows: its group's tree, in the tenant the key is
/// bound in, which has to be the tenant it enrolled into and the tenant
/// of the token it sent.
pub const ASSIGNMENT: &str = "SELECT g.tree_id AS tree_id, t.endpoint AS endpoint, \
     t.reference AS reference \
     FROM (SELECT tenant, deploy_group FROM shirudo.node_groups FINAL \
     WHERE ak_name = {name:String} AND removed = 0) AS n \
     INNER JOIN (SELECT tenant FROM shirudo.enrollments FINAL \
     WHERE ak_name = {name:String}) AS e ON e.tenant = n.tenant \
     INNER JOIN (SELECT tenant FROM shirudo.tenant_tokens FINAL \
     WHERE token_sha256 = {token:String} AND removed = 0) AS k ON k.tenant = n.tenant \
     INNER JOIN (SELECT tenant, name, tree_id FROM shirudo.deploy_groups FINAL \
     WHERE removed = 0) AS g ON g.tenant = n.tenant AND g.name = n.deploy_group \
     INNER JOIN (SELECT tenant, tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE removed = 0) AS t ON t.tenant = g.tenant AND t.tree_id = g.tree_id \
     FORMAT JSONEachRow";

pub const GET_TREE: &str = "SELECT tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE tenant = {tenant:String} AND tree_id = {name:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_TREES: &str = "SELECT tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND tree_id > {after:String} \
     ORDER BY tree_id LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// The tenant's trees whose endpoint starts as `under` does.
pub const LIST_TREES_UNDER: &str = "SELECT tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND tree_id > {after:String} \
     AND startsWith(endpoint, {under:String}) \
     ORDER BY tree_id LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// A group of the tenant that names the tree, if any.
pub const TREE_USED: &str = "SELECT name FROM shirudo.deploy_groups FINAL \
     WHERE tenant = {tenant:String} AND tree_id = {name:String} AND removed = 0 \
     LIMIT 1 FORMAT JSONEachRow";

/// Each put is later than the row it replaces, whatever the clock did
/// in between, as jobs/labels-put orders its puts.
pub const PUT_TREE: &str = "INSERT INTO shirudo.trees \
     (tenant, tree_id, endpoint, reference, removed, put_by, put_at) \
     SELECT {tenant:String}, {name:String}, {endpoint:String}, {reference:String}, \
     {removed:UInt8}, {by:String}, greatest(now64(3), (SELECT max(put_at) FROM shirudo.trees \
     WHERE tenant = {tenant:String} AND tree_id = {name:String}) + toIntervalMillisecond(1))";

pub const GET_GROUP: &str = "SELECT name, tree_id FROM shirudo.deploy_groups FINAL \
     WHERE tenant = {tenant:String} AND name = {name:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_GROUPS: &str = "SELECT name, tree_id FROM shirudo.deploy_groups FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND name > {after:String} \
     ORDER BY name LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// A node of the tenant that is in the group, if any.
pub const GROUP_USED: &str = "SELECT ak_name FROM shirudo.node_groups FINAL \
     WHERE tenant = {tenant:String} AND deploy_group = {name:String} AND removed = 0 \
     LIMIT 1 FORMAT JSONEachRow";

pub const PUT_GROUP: &str = "INSERT INTO shirudo.deploy_groups \
     (tenant, name, tree_id, removed, put_by, put_at) \
     SELECT {tenant:String}, {name:String}, {tree_id:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.deploy_groups \
     WHERE tenant = {tenant:String} AND name = {name:String}) + toIntervalMillisecond(1))";

/// The tenant a key enrolled into, if it did.
pub const ENROLLED_IN: &str = "SELECT tenant FROM shirudo.enrollments FINAL \
     WHERE ak_name = {name:String} FORMAT JSONEachRow";

/// A key's binding in whichever tenant holds it: the table has one row
/// per key.
pub const GET_NODE: &str = "SELECT ak_name, tenant, deploy_group FROM shirudo.node_groups FINAL \
     WHERE ak_name = {name:String} AND removed = 0 FORMAT JSONEachRow";

pub const LIST_NODES: &str = "SELECT ak_name, tenant, deploy_group FROM shirudo.node_groups FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND ak_name > {after:String} \
     ORDER BY ak_name LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const PUT_NODE: &str = "INSERT INTO shirudo.node_groups \
     (ak_name, tenant, deploy_group, removed, put_by, put_at) \
     SELECT {name:String}, {tenant:String}, {group:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.node_groups \
     WHERE ak_name = {name:String}) + toIntervalMillisecond(1))";

pub const LOG_CHANGE: &str = "INSERT INTO shirudo.tree_changes \
     (tenant, operator, action, subject, value) FORMAT JSONEachRow";

/// Why a change was not made.
#[derive(Debug)]
pub enum Failure {
    /// The row, or the tree or group it must name, is not in the
    /// caller's tenant.
    Missing,
    /// A group names the tree, or a node is in the group.
    InUse,
    /// The key did not enroll into the caller's tenant.
    NotEnrolled,
    /// The tenant has a tree of that name at another endpoint or
    /// reference, and the caller asked not to replace one.
    Elsewhere,
    Unavailable(ChError),
}

impl From<ChError> for Failure {
    fn from(e: ChError) -> Failure {
        Failure::Unavailable(e)
    }
}

/// One reply's worth of a list. `more` says that the tenant has rows
/// after the last of `items`.
#[derive(Debug, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub more: bool,
}

#[derive(Deserialize)]
struct TreeRow {
    tree_id: String,
    endpoint: String,
    reference: String,
}

#[derive(Deserialize)]
struct GroupRow {
    name: String,
    tree_id: String,
}

#[derive(Deserialize)]
struct NodeRow {
    ak_name: String,
    tenant: String,
    deploy_group: String,
}

#[derive(Serialize)]
struct ChangeRow<'a> {
    tenant: &'a str,
    operator: &'a str,
    action: &'static str,
    subject: &'a str,
    value: String,
}

#[derive(Serialize)]
struct TreeValue<'a> {
    endpoint: &'a str,
    reference: &'a str,
}

#[derive(Serialize)]
struct GroupValue<'a> {
    tree_id: &'a str,
}

#[derive(Serialize)]
struct NodeValue<'a> {
    group: &'a str,
}

pub(crate) fn parse_rows<T: DeserializeOwned>(table: &str, text: &str) -> Result<Vec<T>, ChError> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .map_err(|e| ChError(format!("unreadable row of shirudo.{table}: {e}")))
        })
        .collect()
}

/// A stored value is held to its form again when it is read. A row
/// someone wrote past the service is an error, never an answer.
pub(crate) fn not_ours(table: &str) -> ChError {
    ChError(format!(
        "shirudo.{table} holds a row the service did not write"
    ))
}

impl TryFrom<TreeRow> for Tree {
    type Error = ChError;

    fn try_from(row: TreeRow) -> Result<Tree, ChError> {
        if !names::is_tree_id(&row.tree_id)
            || !names::is_endpoint(&row.endpoint)
            || !names::is_reference(&row.reference)
        {
            return Err(not_ours("trees"));
        }
        Ok(Tree {
            tree_id: row.tree_id,
            endpoint: row.endpoint,
            reference: row.reference,
        })
    }
}

impl TryFrom<GroupRow> for Group {
    type Error = ChError;

    fn try_from(row: GroupRow) -> Result<Group, ChError> {
        if !names::is_name(&row.name) || !names::is_tree_id(&row.tree_id) {
            return Err(not_ours("deploy_groups"));
        }
        Ok(Group {
            name: row.name,
            tree_id: row.tree_id,
        })
    }
}

/// A node's binding with the tenant that holds its key.
struct Bound {
    tenant: String,
    node: Node,
}

impl TryFrom<NodeRow> for Bound {
    type Error = ChError;

    fn try_from(row: NodeRow) -> Result<Bound, ChError> {
        if !tpm::is_name(&row.ak_name)
            || !names::is_name(&row.tenant)
            || !names::is_name(&row.deploy_group)
        {
            return Err(not_ours("node_groups"));
        }
        Ok(Bound {
            tenant: row.tenant,
            node: Node {
                ak_name: row.ak_name,
                group: row.deploy_group,
            },
        })
    }
}

#[derive(Deserialize)]
struct EnrolledRow {
    tenant: String,
}

impl TryFrom<EnrolledRow> for String {
    type Error = ChError;

    fn try_from(row: EnrolledRow) -> Result<String, ChError> {
        if !names::is_name(&row.tenant) {
            return Err(not_ours("enrollments"));
        }
        Ok(row.tenant)
    }
}

/// The one row a name has, if any. The tables are ordered by the names
/// the statements ask for, so FINAL leaves at most one.
pub(crate) fn at_most_one<T>(table: &str, mut rows: Vec<T>) -> Result<Option<T>, ChError> {
    if rows.len() > 1 {
        return Err(ChError(format!(
            "shirudo.{table} holds two rows for one name"
        )));
    }
    Ok(rows.pop())
}

fn page<T>(mut items: Vec<T>) -> Page<T> {
    let more = items.len() > LIST_MAX;
    items.truncate(LIST_MAX);
    Page { items, more }
}

pub struct Store {
    clickhouse: ClickHouse,
    /// One change checks and writes at a time, so that two calls cannot
    /// both read "not bound elsewhere" or "not in use" and then write.
    /// This holds for one instance of the service, which is what v1
    /// runs.
    changing: Mutex<()>,
}

impl Store {
    pub fn new(clickhouse: ClickHouse) -> Store {
        Store {
            clickhouse,
            changing: Mutex::new(()),
        }
    }

    async fn select<R, T>(
        &self,
        table: &str,
        query: &str,
        params: &[(&str, &str)],
    ) -> Result<Vec<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        let text = self.clickhouse.post(query, params, Vec::new()).await?;
        parse_rows::<R>(table, &text)?
            .into_iter()
            .map(T::try_from)
            .collect()
    }

    async fn list<R, T>(
        &self,
        table: &str,
        query: &str,
        tenant: &str,
        after: &str,
    ) -> Result<Page<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        // One more than a reply holds, to know whether more follow.
        let limit = (LIST_MAX + 1).to_string();
        let params = [("tenant", tenant), ("after", after), ("limit", &limit)];
        Ok(page(self.select::<R, T>(table, query, &params).await?))
    }

    /// True when the query returns a row.
    async fn any(&self, query: &str, tenant: &str, name: &str) -> Result<bool, ChError> {
        let params = [("tenant", tenant), ("name", name)];
        let text = self.clickhouse.post(query, &params, Vec::new()).await?;
        Ok(text.lines().any(|line| !line.is_empty()))
    }

    /// Appends the change to shirudo.tree_changes. It goes in before
    /// the row it is about: a change that then fails leaves its line
    /// behind and is logged again when it is made again, and no row
    /// changes without a line.
    async fn log(
        &self,
        caller: &Caller,
        action: &'static str,
        subject: &str,
        value: String,
    ) -> Result<(), ChError> {
        let row = ChangeRow {
            tenant: &caller.tenant,
            operator: &caller.operator,
            action,
            subject,
            value,
        };
        self.clickhouse.insert(LOG_CHANGE, &row).await
    }

    async fn write_tree(&self, caller: &Caller, tree: &Tree, removed: bool) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("name", &tree.tree_id),
            ("endpoint", &tree.endpoint),
            ("reference", &tree.reference),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_TREE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    async fn write_group(
        &self,
        caller: &Caller,
        group: &Group,
        removed: bool,
    ) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("name", &group.name),
            ("tree_id", &group.tree_id),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_GROUP, &params, Vec::new())
            .await
            .map(|_| ())
    }

    async fn write_node(&self, caller: &Caller, node: &Node, removed: bool) -> Result<(), ChError> {
        let params = [
            ("name", node.ak_name.as_str()),
            ("tenant", &caller.tenant),
            ("group", &node.group),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_NODE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    /// The tree the node with this key follows, if it is bound.
    /// The tree of the node a query names, when the query's token is
    /// one of the tenant the node enrolled into.
    pub async fn assignment(&self, query: &Query) -> Result<Option<Tree>, ChError> {
        let params = [
            ("name", query.ak_name.as_str()),
            ("token", query.token_sha256.as_str()),
        ];
        let rows = self
            .select::<TreeRow, Tree>("trees", ASSIGNMENT, &params)
            .await?;
        at_most_one("node_groups", rows)
    }

    pub async fn tree(&self, tenant: &str, tree_id: &str) -> Result<Option<Tree>, ChError> {
        let params = [("tenant", tenant), ("name", tree_id)];
        let rows = self
            .select::<TreeRow, Tree>("trees", GET_TREE, &params)
            .await?;
        at_most_one("trees", rows)
    }

    /// The tenant's trees after the name `after`, in the order of
    /// their names.
    pub async fn trees(&self, tenant: &str, after: &str) -> Result<Page<Tree>, ChError> {
        self.list::<TreeRow, Tree>("trees", LIST_TREES, tenant, after)
            .await
    }

    /// The tenant's trees after the name `after` whose endpoint starts
    /// as `under` does, in the order of their names.
    pub async fn trees_under(
        &self,
        tenant: &str,
        under: &str,
        after: &str,
    ) -> Result<Page<Tree>, ChError> {
        let limit = (LIST_MAX + 1).to_string();
        let params = [
            ("tenant", tenant),
            ("after", after),
            ("under", under),
            ("limit", &limit),
        ];
        let rows = self.select::<TreeRow, Tree>("trees", LIST_TREES_UNDER, &params);
        Ok(page(rows.await?))
    }

    /// Writes a tree in place of the one the tenant has under that
    /// name, or only where it has none when `replace` is false.
    async fn set_tree(&self, caller: &Caller, tree: &Tree, replace: bool) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        match self.tree(&caller.tenant, &tree.tree_id).await? {
            Some(held) if held == *tree => return Ok(false),
            Some(_) if !replace => return Err(Failure::Elsewhere),
            _ => {}
        }
        let value = TreeValue {
            endpoint: &tree.endpoint,
            reference: &tree.reference,
        };
        self.log(caller, "tree.put", &tree.tree_id, json_of(&value)?)
            .await?;
        self.write_tree(caller, tree, false).await?;
        Ok(true)
    }

    /// Puts a tree. False when the tenant's tree of that name already
    /// holds these values, and nothing was written.
    pub async fn put_tree(&self, caller: &Caller, tree: &Tree) -> Result<bool, Failure> {
        self.set_tree(caller, tree, true).await
    }

    /// Puts a tree where the tenant has none of that name. False when
    /// it has this very tree. A tree of that name at another endpoint
    /// or reference stays, and the call is refused.
    pub async fn add_tree(&self, caller: &Caller, tree: &Tree) -> Result<bool, Failure> {
        self.set_tree(caller, tree, false).await
    }

    /// Deletes a tree no group names and returns what it was.
    pub async fn delete_tree(&self, caller: &Caller, tree_id: &str) -> Result<Tree, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(tree) = self.tree(&caller.tenant, tree_id).await? else {
            return Err(Failure::Missing);
        };
        if self.any(TREE_USED, &caller.tenant, tree_id).await? {
            return Err(Failure::InUse);
        }
        self.log(caller, "tree.delete", tree_id, String::new())
            .await?;
        self.write_tree(caller, &tree, true).await?;
        Ok(tree)
    }

    pub async fn group(&self, tenant: &str, name: &str) -> Result<Option<Group>, ChError> {
        let params = [("tenant", tenant), ("name", name)];
        let rows = self
            .select::<GroupRow, Group>("deploy_groups", GET_GROUP, &params)
            .await?;
        at_most_one("deploy_groups", rows)
    }

    pub async fn groups(&self, tenant: &str, after: &str) -> Result<Page<Group>, ChError> {
        self.list::<GroupRow, Group>("deploy_groups", LIST_GROUPS, tenant, after)
            .await
    }

    /// Puts a group, whose tree the tenant must have. False when the
    /// tenant's group of that name is on that tree already.
    pub async fn put_group(&self, caller: &Caller, group: &Group) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        if self.tree(&caller.tenant, &group.tree_id).await?.is_none() {
            return Err(Failure::Missing);
        }
        if self.group(&caller.tenant, &group.name).await?.as_ref() == Some(group) {
            return Ok(false);
        }
        let value = GroupValue {
            tree_id: &group.tree_id,
        };
        self.log(caller, "group.put", &group.name, json_of(&value)?)
            .await?;
        self.write_group(caller, group, false).await?;
        Ok(true)
    }

    /// Deletes a group no node is in and returns what it was.
    pub async fn delete_group(&self, caller: &Caller, name: &str) -> Result<Group, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(group) = self.group(&caller.tenant, name).await? else {
            return Err(Failure::Missing);
        };
        if self.any(GROUP_USED, &caller.tenant, name).await? {
            return Err(Failure::InUse);
        }
        self.log(caller, "group.delete", name, String::new())
            .await?;
        self.write_group(caller, &group, true).await?;
        Ok(group)
    }

    /// A key's binding, whichever tenant holds it.
    async fn bound(&self, ak_name: &str) -> Result<Option<Bound>, ChError> {
        let rows = self
            .select::<NodeRow, Bound>("node_groups", GET_NODE, &[("name", ak_name)])
            .await?;
        at_most_one("node_groups", rows)
    }

    /// A node's binding, when the tenant holds its key.
    pub async fn node(&self, tenant: &str, ak_name: &str) -> Result<Option<Node>, ChError> {
        Ok(self
            .bound(ak_name)
            .await?
            .filter(|bound| bound.tenant == tenant)
            .map(|bound| bound.node))
    }

    pub async fn nodes(&self, tenant: &str, after: &str) -> Result<Page<Node>, ChError> {
        let page = self
            .list::<NodeRow, Bound>("node_groups", LIST_NODES, tenant, after)
            .await?;
        Ok(Page {
            items: page.items.into_iter().map(|bound| bound.node).collect(),
            more: page.more,
        })
    }

    /// The tenant a key enrolled into, if it did.
    async fn enrolled_in(&self, ak_name: &str) -> Result<Option<String>, ChError> {
        let rows = self
            .select::<EnrolledRow, String>("enrollments", ENROLLED_IN, &[("name", ak_name)])
            .await?;
        at_most_one("enrollments", rows)
    }

    /// Binds a node to a group the tenant has. Only a key that enrolled
    /// into the tenant is its to bind. False when the node is in the
    /// group already.
    pub async fn put_node(&self, caller: &Caller, node: &Node) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        if self.group(&caller.tenant, &node.group).await?.is_none() {
            return Err(Failure::Missing);
        }
        if self.enrolled_in(&node.ak_name).await?.as_deref() != Some(caller.tenant.as_str()) {
            return Err(Failure::NotEnrolled);
        }
        if self.node(&caller.tenant, &node.ak_name).await?.as_ref() == Some(node) {
            return Ok(false);
        }
        let value = NodeValue { group: &node.group };
        self.log(caller, "node.put", &node.ak_name, json_of(&value)?)
            .await?;
        self.write_node(caller, node, false).await?;
        Ok(true)
    }

    /// Unbinds a node of the tenant and returns what its binding was.
    pub async fn delete_node(&self, caller: &Caller, ak_name: &str) -> Result<Node, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(node) = self.node(&caller.tenant, ak_name).await? else {
            return Err(Failure::Missing);
        };
        self.log(caller, "node.delete", ak_name, String::new())
            .await?;
        self.write_node(caller, &node, true).await?;
        Ok(node)
    }
}

pub(crate) fn json_of<T: Serialize>(value: &T) -> Result<String, ChError> {
    serde_json::to_string(value).map_err(|e| ChError(format!("cannot write a value: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_is_held_to_its_form_again() {
        let rows: Vec<TreeRow> = parse_rows(
            "trees",
            concat!(
                r#"{"tree_id":"fleet-base","endpoint":"oci:\/\/registry.example.com\/fleet","reference":"stable"}"#,
                "\n\n",
                r#"{"tree_id":"fleet-base","endpoint":"https://registry.example.com/fleet","reference":"stable"}"#,
                "\n"
            ),
        )
        .unwrap();
        let mut trees = rows.into_iter().map(Tree::try_from);
        // ClickHouse writes a slash with a backslash before it.
        assert_eq!(
            trees.next().unwrap().unwrap().endpoint,
            "oci://registry.example.com/fleet"
        );
        let refused = trees.next().unwrap().unwrap_err();
        assert!(refused.0.contains("did not write"), "{refused}");

        assert!(parse_rows::<TreeRow>("trees", "{\n").is_err());
        assert!(parse_rows::<GroupRow>("deploy_groups", r#"{"name":"prod"}"#).is_err());
        let group = GroupRow {
            name: "Prod".into(),
            tree_id: "fleet-base".into(),
        };
        assert!(Group::try_from(group).is_err());
        let node = NodeRow {
            ak_name: "000b".into(),
            tenant: "acme".into(),
            deploy_group: "prod".into(),
        };
        assert!(Bound::try_from(node).is_err());
    }

    #[test]
    fn a_page_is_cut_at_its_cap() {
        let whole = page((0..LIST_MAX).collect::<Vec<_>>());
        assert_eq!((whole.items.len(), whole.more), (LIST_MAX, false));
        let cut = page((0..=LIST_MAX).collect::<Vec<_>>());
        assert_eq!((cut.items.len(), cut.more), (LIST_MAX, true));
        assert_eq!(cut.items.last(), Some(&(LIST_MAX - 1)));
        assert_eq!(page(Vec::<u8>::new()).items.len(), 0);
    }

    #[test]
    fn one_row_per_name() {
        assert_eq!(at_most_one("trees", Vec::<u8>::new()).unwrap(), None);
        assert_eq!(at_most_one("trees", vec![7]).unwrap(), Some(7));
        assert!(at_most_one("trees", vec![7, 8]).is_err());
    }

    /// Every statement names its values as parameters only.
    #[test]
    fn no_statement_takes_a_value_in_its_text() {
        for statement in [
            ASSIGNMENT,
            GET_TREE,
            LIST_TREES,
            TREE_USED,
            PUT_TREE,
            GET_GROUP,
            LIST_GROUPS,
            GROUP_USED,
            PUT_GROUP,
            ENROLLED_IN,
            GET_NODE,
            LIST_NODES,
            PUT_NODE,
            LOG_CHANGE,
        ] {
            assert!(!statement.contains('\''), "{statement}");
            assert!(!statement.contains("  "), "{statement}");
        }
    }
}
