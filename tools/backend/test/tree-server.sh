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
# an error, never an answer. A token made for an operator is stored by
# its digest and gets its tenant's node the assignment the policy's
# token gets, until it is retired; another tenant neither reads nor
# retires it; a token of the policy is read and listed and not retired;
# a tenant has 16 at once; and a row nobody could have made is an error.
# The crate's test program tree-server-store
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
# The name of a P-384 endorsement key, a SHA-384.
p=000c$(printf '%096d' 0 | tr 0 d)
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

# mint <command>...: make a token as that tenant's operator and keep its
# digest and the token, which no two runs share, in digest and token.
# Prints their lengths in their place.
mint()
{
	out=$("$@" mint-token) || return 1
	case "$out" in
	'minted '*) ;;
	*)
		printf '%s\n' "$out"
		return 0 ;;
	esac
	out=${out#minted }
	digest=${out%% *}
	token=${out#* }
	printf 'minted %d %d\n' "${#digest}" "${#token}"
}

# named <command>...: what the command prints, in the order of its
# lines, with the digests the test made under the names it has for them.
named()
{
	"$@" 2>&1 | sed "s/$first/<first>/; s/$second/<second>/; s/$theirs/<theirs>/" | sort
}

# 17 mints for a tenant that may have 16 tokens, counted by what they
# print. The digest of the last one made stays in digest.
mints()
{
	n=0 made=0 refused=0
	while [ "$n" -lt 17 ]; do
		out=$("$store" capped carol mint-token) || return 1
		case "$out" in
		'minted '*)
			out=${out#minted }
			digest=${out%% *}
			made=$((made + 1)) ;;
		'too many') refused=$((refused + 1)) ;;
		esac
		n=$((n + 1))
	done
	printf 'minted %d, too many %d\n' "$made" "$refused"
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

# Tokens made for operators. Node a is bound in acme and enrolled there.
digest= token=
policy_digest=$(printf '%s' "$acme_token" | sha256sum | cut -d ' ' -f 1)
run 'a token for an operator' mint acme
first=$digest first_token=$token
run 'a second one' mint acme
second=$digest
run 'one for another tenant' mint umbrella
theirs=$digest their_token=$token
run 'the assignment for the new token' "$store" assignment "$a" "$first_token"
run 'and for the token of another tenant' "$store" assignment "$a" "$their_token"
run 'the token read back' named acme token "$first"
run 'the token of the policy read back' acme token "$policy_digest"
run 'the tokens of acme' named acme tokens
run 'the tokens after the last digest there is' acme tokens "$(printf '%064d' 0 | tr 0 f)"
run 'read by another tenant' umbrella token "$first"
run 'retired by another tenant' umbrella retire-token "$first"
run 'a token of the policy retired' acme retire-token "$policy_digest"
run 'a digest nobody has retired' acme retire-token "$(printf '%064d' 0)"
run 'the token retired' acme retire-token "$first"
run 'retired again' acme retire-token "$first"
run 'read once retired' acme token "$first"
run 'the assignment for the retired token' "$store" assignment "$a" "$first_token"
run 'the assignment for the token of the policy' "$store" assignment "$a" "$acme_token"
run 'the tokens of acme now' named acme tokens
run '17 tokens for one tenant' mints
run 'one of them retired' "$store" capped carol retire-token "$digest"
run 'and one more made' mint "$store" capped carol
run 'and no other' mint "$store" capped carol
# A row put past the service: an operator's token that names nobody.
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.tenant_tokens (token_sha256, tenant, source)
	VALUES (repeat('9', 64), 'byhand', 'operator')"
run 'a token row the service did not write' "$store" byhand dave tokens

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

# The first login of an account makes its tenant, once, and the
# service makes two tenants here and no third.
run 'a first login' "$store" login sub-erin erin@example.com github 1001 2
run 'the same account again' "$store" login sub-erin erin@example.com github 1001 2
run 'an account that gets no tenant' "$store" login sub-frank frank@example.com
run 'a second account' "$store" login sub-grace "o'grady \\ é" github 1002 2
run 'a third, past what the service makes' "$store" login sub-heidi heidi@example.com github 1003 2
run 'a tenant made for another account' "$store" login sub-ivan ivan@example.com github 1001 3

# A tenant claims a machine by its endorsement key, two of them at most
# here. A claim is its tenant's own: another tenant claims the same key
# and gives it up without a change to the first.
run 'a machine claimed' "$store" acme alice put-machine "$a" rack3-node07 2
run 'the same claim again' "$store" acme alice put-machine "$a" rack3-node07 2
run 'under another node ID' "$store" acme bob put-machine "$a" "o'neil \\ é" 2
run 'by another tenant' "$store" umbrella carol put-machine "$a" theirs 2
run 'a second machine' "$store" acme alice put-machine "$p" rack3-node08 2
run 'a third, past what the tenant may claim' "$store" acme alice put-machine "$c" rack3-node09 2
run 'the machines of the tenant' "$store" acme alice machines
run 'those after the first' "$store" acme alice machines "$a"
run 'the machines of another tenant' "$store" umbrella carol machines
run 'a machine given up by another tenant' "$store" umbrella carol delete-machine "$a"
run 'a machine given up' "$store" acme alice delete-machine "$p"
run 'given up again' "$store" acme alice delete-machine "$p"
run 'claimed by the other tenant' "$store" umbrella carol put-machine "$p" theirs 2
run 'and by the first again' "$store" acme alice put-machine "$p" rack3-node08 2
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.tenant_machines (ek_name, tenant, node_id, put_by)
	VALUES ('$c', 'acme', '', 'by hand')"
run 'a machine row the service did not write' "$store" acme alice put-machine "$c" rack3-node09 2

# A tenant registers an AWS account with the role the enrollment
# service assumes in it, two accounts at most here. Another tenant
# registers the same account without a change to the first.
tags='{"shirudo":"o'"'"'neil \\ é","env":"prod"}'
run 'an account registered' "$store" acme alice put-aws-account 111122223333 shirudo-enroll us-east-1,eu-west-1 - '{}' 2
run 'the same again' "$store" acme alice put-aws-account 111122223333 shirudo-enroll us-east-1,eu-west-1 - '{}' 2
run 'with images and tags' "$store" acme bob put-aws-account 111122223333 shirudo-enroll us-east-1 ami-0123456789abcdef0,ami-00000000 "$tags" 2
run 'by another tenant' "$store" umbrella carol put-aws-account 111122223333 theirs us-west-2 - '{}' 2
run 'a second account' "$store" acme alice put-aws-account 444455556666 Role+=,.@_- ap-south-1 - '{}' 2
run 'a third, past what the tenant may register' "$store" acme alice put-aws-account 777788889999 shirudo-enroll us-east-1 - '{}' 2
run 'the accounts of the tenant' "$store" acme alice aws-accounts
run 'those after the first' "$store" acme alice aws-accounts 111122223333
run 'the accounts of another tenant' "$store" umbrella carol aws-accounts
run 'an account taken away by another tenant' "$store" umbrella carol delete-aws-account 111122223333
run 'an account taken away' "$store" acme alice delete-aws-account 444455556666
run 'taken away again' "$store" acme alice delete-aws-account 444455556666
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.tenant_aws_accounts (account, tenant, role, regions, put_by)
	VALUES ('777788889999', 'acme', 'a role', ['us-east-1'], 'by hand')"
run 'an account row the service did not write' "$store" acme alice put-aws-account 777788889999 shirudo-enroll us-east-1 - '{}' 2

run 'no argument' "$store"
