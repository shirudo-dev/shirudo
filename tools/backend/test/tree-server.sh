#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# tree-server: the tree service keeps trees, deployment groups and node
# bindings per tenant. A group needs its tree and a node its group; the
# same put again changes nothing; a newer put replaces the row; a tree
# with a group and a group with a node are not deleted; a key is bound
# only in the tenant it enrolled into, and read or unbound by no other,
# even once that tenant lets go of it; a node is told its tree only
# with the token of that tenant; a tree is added where the tenant has none of its
# name and refused where it has one elsewhere, and a list is held to
# the trees under one endpoint; a list is cut at 256 rows and goes on
# after a name; a value keeps its characters on its way through a query
# parameter; and a row put past the service that a node would refuse is
# an error, never an answer. The crate's test program tree-server-store
# does what the service does once it has checked a call, over
# ClickHouse's HTTP interface.
#
#   TREE_SERVER_STORE  that program. Default: the one cargo built in
#                      enroll-server/target/debug.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
store=${TREE_SERVER_STORE:-$test/../enroll-server/target/debug/tree-server-store}

[ -x "$store" ] || {
	echo 'tree-server-store is not built; run cargo build in tools/backend/enroll-server'
	exit 77
}
[ -n "${CLICKHOUSE_URL:-}" ] || {
	echo 'CLICKHOUSE_URL does not name the HTTP interface'
	exit 77
}

a=000b$(printf '%064d' 0 | tr 0 a)
b=000b$(printf '%064d' 0 | tr 0 b)
c=000b$(printf '%064d' 0 | tr 0 c)
registry=oci://registry.example.com
acme_token=token-of-acme-0123456789abcdef
umbrella_token=token-of-umbrella-0123456789abcdef

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

acme()
{
	"$store" acme alice "$@"
}

umbrella()
{
	"$store" umbrella bob "$@"
}

# The first, the 256th and the last line of a list of the 300 groups
# the setup put, and how many lines it has.
ends()
{
	"$store" bulk carol groups "$@" | sed -n '1p;256p;$p'
}

lines()
{
	"$store" bulk carol groups "$@" | wc -l
}

run 'a group without its tree' acme put-group prod fleet-base
run 'a tree' acme put-tree fleet-base "$registry/acme/fleet-base" v1
run 'the tree again' acme put-tree fleet-base "$registry/acme/fleet-base" v1
run 'the tree at another reference' acme put-tree fleet-base "$registry/acme/fleet-base" stable
run 'a group' acme put-group prod fleet-base
run 'a node without its group' acme put-node "$a" canary
run 'a node' acme put-node "$a" prod
run 'the node again' acme put-node "$a" prod
run 'its assignment' "$store" assignment "$a" "$acme_token"
run 'its assignment for the token of another tenant' "$store" assignment "$a" "$umbrella_token"
run 'its assignment for a token of no tenant' "$store" assignment "$a" token-of-nobody-0123456789abcdef
run 'the assignment of an unknown key' "$store" assignment "$c" "$acme_token"

run 'a tree of the same name in another tenant' umbrella put-tree fleet-base "$registry/umbrella/fleet-base" stable
run 'a group on a tree of another tenant' umbrella put-group prod fleet-canary
run 'its group' umbrella put-group prod fleet-base
run 'a key of another tenant' umbrella put-node "$a" prod
run 'a key that enrolled nowhere' acme put-node "$c" prod
run 'unbinding it' umbrella delete-node "$a"
run 'a key of its own' umbrella put-node "$b" prod
run 'the first assignment still' "$store" assignment "$a" "$acme_token"

run 'a tree a group names' acme delete-tree fleet-base
run 'a group a node is in' acme delete-group prod
run 'the trees of acme' acme trees
run 'the groups of acme' acme groups
run 'the nodes of acme' acme nodes
run 'the nodes of umbrella' umbrella nodes

run 'the holder lets go' acme delete-node "$a"
run 'unbound' "$store" assignment "$a" "$acme_token"
run 'the other tenant binds it' umbrella put-node "$a" prod
run 'still unbound' "$store" assignment "$a" "$acme_token"
run 'the nodes of acme now' acme nodes
run 'the nodes of umbrella now' umbrella nodes
run 'the group, now empty' acme delete-group prod
run 'the tree, now free' acme delete-tree fleet-base
run 'the tree once more' acme delete-tree fleet-base
run 'the trees of acme now' acme trees

# A tree is added only where the tenant has none of that name, and a
# list can be held to the trees under one place in the registry.
run 'a tree added' acme add-tree fleet-edge "$registry/acme/trees/fleet-edge" stable
run 'added again' acme add-tree fleet-edge "$registry/acme/trees/fleet-edge" stable
run 'added at another reference' acme add-tree fleet-edge "$registry/acme/trees/fleet-edge" v2
run 'added at another endpoint' acme add-tree fleet-edge "$registry/acme/elsewhere/fleet-edge" stable
run 'a second tree there' acme add-tree fleet-core "$registry/acme/trees/fleet-core" stable
run 'a tree beside them' acme put-tree fleet-hand "$registry/acme/trees-by-hand/fleet-hand" stable
run 'the trees under one place' acme trees-under "$registry/acme/trees/"
run 'the rest of them' acme trees-under "$registry/acme/trees/" fleet-core
run 'the trees under another' acme trees-under "$registry/acme/trees-by-hand/"
run 'none of another tenant there' umbrella trees-under "$registry/acme/trees/"
run 'a deleted tree' acme delete-tree fleet-core
run 'the trees under the place now' acme trees-under "$registry/acme/trees/"
run 'added once more, elsewhere' acme add-tree fleet-core "$registry/acme/elsewhere/fleet-core" stable

# One list holds 256 rows and says that more follow.
run 'a list that is cut' ends
run 'its lines' lines
run 'the rest of it' ends g255
run 'its lines' lines g255

# A name with the characters a query parameter escapes.
run 'an operator with a quote' "$store" acme "o'brien \\ é" put-tree fleet-quote "$registry/acme/quote" v1

# A row put past the service, with an endpoint a node would refuse.
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.trees (tenant, tree_id, endpoint, reference, put_by)
	VALUES ('umbrella', 'fleet-base', 'https://registry.example.com/fleet-base', 'stable', 'by hand')"
run 'a row the service did not write' "$store" assignment "$b" "$umbrella_token"
run 'read by its tenant' umbrella trees

run 'no argument' "$store"
