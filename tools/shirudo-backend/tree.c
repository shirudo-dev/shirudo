// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend tree`, `group`, `node`, `build`, `machine` and
 * `aws-account`: the
 * operator API of the tree service, which says which upatch tree a node
 * follows, which builds of shirudo a tenant's nodes may run and which
 * machines a tenant claims.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>

#include "backend.h"
#include "call.h"
#include "util/help.h"
#include "util/json.h"
#include "util/log.h"
#include "util/options.h"

/* A record's members a put takes, each from the option of its index. */
#define RECORD_MEMBERS	2

enum record_verb {
	RECORD_PUT,
	RECORD_GET,
	RECORD_DELETE,
	RECORD_LIST,
	RECORD_VERBS,
};

/* One kind of record of the tree service and the commands on it. */
struct record_kind {
	const char		*command;	/* "backend tree" */
	const char		*collection;
	const char		*schema;
	const char		*what;
	const struct opt_spec	*put_opts;
	size_t			n_put_opts;
	const char		*members[RECORD_MEMBERS];
	bool			optional_members;
	/* The put of a kind whose record is more than text members. */
	int			(*put)(int argc, const char **argv);
	const struct help	*help;
	const struct help	*verb_help[RECORD_VERBS];
	const char		*verb_command[RECORD_VERBS];
};

static const struct help_item record_verbs[] = {
	{ "put", "store a record, in place of the one of that name" },
	{ "get", "print a record" },
	{ "delete", "delete a record and print it" },
	{ "list", "print the tenant's records in the order of their names" },
};

static const struct help_section record_sections[] = {
	HELP_ITEMS("subcommands:", record_verbs),
};

static const struct opt_spec named_opts[] = { CALL_OPTS };
static const struct opt_spec list_opts[] = { CALL_LIST_OPTS };

static const struct help_section named_sections[] = {
	HELP_OPTIONS("options:", named_opts),
};

static const struct help_section list_sections[] = {
	HELP_OPTIONS("options:", list_opts),
};

#define TREE_SERVICE	"--service https://trees.example.com:8445 \\\n" \
			"      --token-file operator.token"

/* ----- tree ------------------------------------------------------ */

static const struct opt_spec tree_put_opts[] = {
	CALL_OPTS,
	[CALL_OPTS_END] = { "--endpoint", 0, 0, "<oci-url>",
		"the repository the tree is published in, oci://<host>/<repository>" },
	[CALL_OPTS_END + 1] = { "--reference", 0, 0, "<ref>",
		"the tag or sha256:<digest> a node fetches" },
};

static const struct help_section tree_put_sections[] = {
	HELP_OPTIONS("options:", tree_put_opts),
};

static const struct help tree_help = {
	.usage	    = "shirudo backend tree <put|get|delete|list> [options]",
	.summary    = "The trees the tree service knows for the tenant of the "
		      "token: where\neach is published and which tag or "
		      "digest a node fetches.",
	.sections   = record_sections,
	.n_sections = ARRAY_SIZE(record_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tree list " TREE_SERVICE "\n",
};

static const struct help tree_put_help = {
	.usage	    = "shirudo backend tree put <tree-id> --endpoint <oci-url> "
		      "--reference <ref>\n"
		      "                            --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Store where a tree is published: PUT /v1/trees/<tree-id>. "
		      "Prints the\nrecord as the service stored it.",
	.sections   = tree_put_sections,
	.n_sections = ARRAY_SIZE(tree_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tree put fleet-base \\\n"
		      "      --endpoint oci://registry.example.com/shirudo/fleet-base \\\n"
		      "      --reference stable " TREE_SERVICE "\n",
};

static const struct help tree_get_help = {
	.usage	    = "shirudo backend tree get <tree-id> --service <url> "
		      "--token-file <path>\n"
		      "                            [--ca <path>]",
	.summary    = "Print the record of a tree: GET /v1/trees/<tree-id>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tree get fleet-base " TREE_SERVICE "\n",
};

static const struct help tree_delete_help = {
	.usage	    = "shirudo backend tree delete <tree-id> --service <url> "
		      "--token-file <path>\n"
		      "                               [--ca <path>]",
	.summary    = "Delete the record of a tree and print it: DELETE "
		      "/v1/trees/<tree-id>.\nThe service refuses a tree a "
		      "group names, with status 409.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tree delete fleet-base " TREE_SERVICE "\n",
};

static const struct help tree_list_help = {
	.usage	    = "shirudo backend tree list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                          [--after <name>] [--limit <n>]",
	.summary    = "Print the tenant's trees: GET /v1/trees. An answer "
		      "that does not hold\nthem all has a \"next\" member, "
		      "the name to pass to --after for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tree list " TREE_SERVICE "\n"
		      "  shirudo backend tree list --after fleet-base --limit 20 \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct record_kind tree_kind = {
	.command      = "backend tree",
	.collection   = "/v1/trees",
	.schema	      = "shirudo.tree.record/1",
	.what	      = "<tree-id>",
	.put_opts     = tree_put_opts,
	.n_put_opts   = ARRAY_SIZE(tree_put_opts),
	.members      = { "endpoint", "reference" },
	.help	      = &tree_help,
	.verb_help    = { &tree_put_help, &tree_get_help, &tree_delete_help,
			  &tree_list_help },
	.verb_command = { "backend tree put", "backend tree get",
			  "backend tree delete", "backend tree list" },
};

/* ----- group ----------------------------------------------------- */

static const struct opt_spec group_put_opts[] = {
	CALL_OPTS,
	[CALL_OPTS_END] = { "--tree", 0, 0, "<tree-id>",
		"the tree the nodes of the group follow" },
};

static const struct help_section group_put_sections[] = {
	HELP_OPTIONS("options:", group_put_opts),
};

static const struct help group_help = {
	.usage	    = "shirudo backend group <put|get|delete|list> [options]",
	.summary    = "The groups of nodes the tree service knows for the "
		      "tenant of the\ntoken, each with the tree its nodes "
		      "follow.",
	.sections   = record_sections,
	.n_sections = ARRAY_SIZE(record_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend group list " TREE_SERVICE "\n",
};

static const struct help group_put_help = {
	.usage	    = "shirudo backend group put <group> --tree <tree-id> "
		      "--service <url>\n"
		      "                          --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Name the tree the nodes of a group follow: PUT "
		      "/v1/groups/<group>.\nPrints the group as the service "
		      "stored it. The tree is one the tenant\nhas a record "
		      "of; for another the service answers status 404.",
	.sections   = group_put_sections,
	.n_sections = ARRAY_SIZE(group_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend group put prod --tree fleet-base \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help group_get_help = {
	.usage	    = "shirudo backend group get <group> --service <url> "
		      "--token-file <path>\n"
		      "                          [--ca <path>]",
	.summary    = "Print a group: GET /v1/groups/<group>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend group get prod " TREE_SERVICE "\n",
};

static const struct help group_delete_help = {
	.usage	    = "shirudo backend group delete <group> --service <url> "
		      "--token-file <path>\n"
		      "                             [--ca <path>]",
	.summary    = "Delete a group and print it: DELETE /v1/groups/<group>. "
		      "The service\nrefuses a group a node is in, with "
		      "status 409.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend group delete prod " TREE_SERVICE "\n",
};

static const struct help group_list_help = {
	.usage	    = "shirudo backend group list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                           [--after <name>] [--limit <n>]",
	.summary    = "Print the tenant's groups: GET /v1/groups. An answer "
		      "that does not\nhold them all has a \"next\" member, "
		      "the name to pass to --after for\nthe rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend group list " TREE_SERVICE "\n",
};

static const struct record_kind group_kind = {
	.command      = "backend group",
	.collection   = "/v1/groups",
	.schema	      = "shirudo.tree.group/1",
	.what	      = "<group>",
	.put_opts     = group_put_opts,
	.n_put_opts   = ARRAY_SIZE(group_put_opts),
	.members      = { "tree_id" },
	.help	      = &group_help,
	.verb_help    = { &group_put_help, &group_get_help, &group_delete_help,
			  &group_list_help },
	.verb_command = { "backend group put", "backend group get",
			  "backend group delete", "backend group list" },
};

/* ----- node ------------------------------------------------------ */

static const struct opt_spec node_put_opts[] = {
	CALL_OPTS,
	[CALL_OPTS_END] = { "--group", 0, 0, "<group>",
		"the group the node is in" },
};

static const struct help_section node_put_sections[] = {
	HELP_OPTIONS("options:", node_put_opts),
};

static const struct help node_help = {
	.usage	    = "shirudo backend node <put|get|delete|list> [options]",
	.summary    = "The nodes the tree service has bound to a group for "
		      "the tenant of\nthe token. A node is named by its "
		      "attestation key, 000b and 64 hex\ndigits, as "
		      "`shirudo attest enroll` prints it.",
	.sections   = record_sections,
	.n_sections = ARRAY_SIZE(record_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend node list " TREE_SERVICE "\n",
};

static const struct help node_put_help = {
	.usage	    = "shirudo backend node put <ak-name> --group <group> "
		      "--service <url>\n"
		      "                         --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Put a node in a group, whose tree it then follows: PUT\n"
		      "/v1/nodes/<ak-name>. Prints the node as the service "
		      "stored it. The\nservice binds only a key that "
		      "enrolled into the tenant, to a group\nthe tenant "
		      "has; otherwise it answers status 404.",
	.sections   = node_put_sections,
	.n_sections = ARRAY_SIZE(node_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend node put <ak-name> --group prod \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help node_get_help = {
	.usage	    = "shirudo backend node get <ak-name> --service <url> "
		      "--token-file <path>\n"
		      "                         [--ca <path>]",
	.summary    = "Print how a node's key enrolled and the group it is in:\n"
		      "GET /v1/nodes/<ak-name>. A key that enrolled into the "
		      "tenant and is\n"
		      "in no group has the group null.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend node get <ak-name> " TREE_SERVICE "\n",
};

static const struct help node_delete_help = {
	.usage	    = "shirudo backend node delete <ak-name> --service <url> "
		      "--token-file <path>\n"
		      "                            [--ca <path>]",
	.summary    = "Take a node out of its group and print what it was "
		      "bound to: DELETE\n/v1/nodes/<ak-name>. The node then "
		      "follows no tree.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend node delete <ak-name> " TREE_SERVICE "\n",
};

static const struct help node_list_help = {
	.usage	    = "shirudo backend node list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                          [--after <name>] [--limit <n>]",
	.summary    = "Print the tenant's nodes: GET /v1/nodes. An answer "
		      "that does not hold\nthem all has a \"next\" member, "
		      "the name to pass to --after for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend node list --limit 100 " TREE_SERVICE "\n",
};

static const struct record_kind node_kind = {
	.command      = "backend node",
	.collection   = "/v1/nodes",
	.schema	      = "shirudo.tree.node/1",
	.what	      = "<ak-name>",
	.put_opts     = node_put_opts,
	.n_put_opts   = ARRAY_SIZE(node_put_opts),
	.members      = { "group" },
	.help	      = &node_help,
	.verb_help    = { &node_put_help, &node_get_help, &node_delete_help,
			  &node_list_help },
	.verb_command = { "backend node put", "backend node get",
			  "backend node delete", "backend node list" },
};

/* ----- build ----------------------------------------------------- */

static const struct opt_spec build_put_opts[] = {
	CALL_OPTS,
	[CALL_OPTS_END] = { "--note", 0, 0, "<text>",
		"what the build is, at most 256 bytes: a release, a ticket" },
};

static const struct help_section build_put_sections[] = {
	HELP_OPTIONS("options:", build_put_opts),
};

static const struct help build_help = {
	.usage	    = "shirudo backend build <put|get|delete|list> [options]",
	.summary    = "The builds of shirudo the nodes of the token's tenant "
		      "may run. A build\nis named by its version_id, 64 hex "
		      "digits, as `shirudo version\n--version-id` prints it. "
		      "The backend reports a node that runs any other\n"
		      "build as unhealthy.",
	.sections   = record_sections,
	.n_sections = ARRAY_SIZE(record_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend build list " TREE_SERVICE "\n",
};

static const struct help build_put_help = {
	.usage	    = "shirudo backend build put <version-id> [--note <text>] "
		      "--service <url>\n"
		      "                          --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Allow a build to the tenant's nodes: PUT "
		      "/v1/builds/<version-id>.\nPrints the build as the "
		      "service stored it. A put of a build the\ntenant "
		      "allows already replaces its note.",
	.sections   = build_put_sections,
	.n_sections = ARRAY_SIZE(build_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend build put <version-id> "
		      "--note 'shirudo 2026.11' \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help build_get_help = {
	.usage	    = "shirudo backend build get <version-id> --service <url> "
		      "--token-file <path>\n"
		      "                          [--ca <path>]",
	.summary    = "Print a build the tenant allows: GET "
		      "/v1/builds/<version-id>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend build get <version-id> " TREE_SERVICE "\n",
};

static const struct help build_delete_help = {
	.usage	    = "shirudo backend build delete <version-id> "
		      "--service <url>\n"
		      "                             --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Stop allowing a build to the tenant's nodes and "
		      "print it: DELETE\n/v1/builds/<version-id>. A node "
		      "that still runs it is then reported\nas unhealthy.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend build delete <version-id> "
		      TREE_SERVICE "\n",
};

static const struct help build_list_help = {
	.usage	    = "shirudo backend build list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                           [--after <name>] [--limit <n>]",
	.summary    = "Print the builds the tenant allows: GET /v1/builds. "
		      "An answer that\ndoes not hold them all has a "
		      "\"next\" member, the version_id to pass\nto --after "
		      "for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend build list " TREE_SERVICE "\n",
};

static const struct record_kind build_kind = {
	.command      = "backend build",
	.collection   = "/v1/builds",
	.schema	      = "shirudo.tree.build/1",
	.what	      = "<version-id>",
	.put_opts     = build_put_opts,
	.n_put_opts   = ARRAY_SIZE(build_put_opts),
	.members      = { "note" },
	.optional_members = true,
	.help	      = &build_help,
	.verb_help    = { &build_put_help, &build_get_help, &build_delete_help,
			  &build_list_help },
	.verb_command = { "backend build put", "backend build get",
			  "backend build delete", "backend build list" },
};

/* ----- machine --------------------------------------------------- */

static const struct opt_spec machine_put_opts[] = {
	CALL_OPTS,
	[CALL_OPTS_END] = { "--node-id", 0, 0, "<name>",
		"what you call the machine, at most 255 bytes" },
};

static const struct help_section machine_put_sections[] = {
	HELP_OPTIONS("options:", machine_put_opts),
};

static const struct help machine_help = {
	.usage	    = "shirudo backend machine <put|get|delete|list> [options]",
	.summary    = "The machines the tenant of the token claims. A machine "
		      "is named by the\nname of its TPM's endorsement key, "
		      "000c and 96 hex digits, or 000b and 64\nfor an RSA "
		      "key. What another tenant claims is neither shown nor "
		      "changed.",
	.sections   = record_sections,
	.n_sections = ARRAY_SIZE(record_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend machine list " TREE_SERVICE "\n",
};

static const struct help machine_put_help = {
	.usage	    = "shirudo backend machine put <ek-name> --node-id <name> "
		      "--service <url>\n"
		      "                            --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Claim a machine for the tenant: PUT "
		      "/v1/machines/<ek-name>. Prints the\nmachine as the "
		      "service stored it. A put of a machine the tenant "
		      "claims\nalready replaces its node ID. What another "
		      "tenant claims is neither shown\nnor changed.",
	.sections   = machine_put_sections,
	.n_sections = ARRAY_SIZE(machine_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend machine put <ek-name> "
		      "--node-id rack3-node07 \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help machine_get_help = {
	.usage	    = "shirudo backend machine get <ek-name> --service <url> "
		      "--token-file <path>\n"
		      "                            [--ca <path>]",
	.summary    = "Print a machine the tenant claims: GET "
		      "/v1/machines/<ek-name>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend machine get <ek-name> " TREE_SERVICE "\n",
};

static const struct help machine_delete_help = {
	.usage	    = "shirudo backend machine delete <ek-name> "
		      "--service <url>\n"
		      "                               --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Give up a machine and print what the claim was: "
		      "DELETE\n/v1/machines/<ek-name>. A node that enrolled "
		      "stays enrolled.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend machine delete <ek-name> "
		      TREE_SERVICE "\n",
};

static const struct help machine_list_help = {
	.usage	    = "shirudo backend machine list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                             [--after <name>] "
		      "[--limit <n>]",
	.summary    = "Print the machines the tenant claims: GET "
		      "/v1/machines. An answer that\ndoes not hold them all "
		      "has a \"next\" member, the name to pass to --after\n"
		      "for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend machine list " TREE_SERVICE "\n",
};

static const struct record_kind machine_kind = {
	.command      = "backend machine",
	.collection   = "/v1/machines",
	.schema	      = "shirudo.tree.machine/1",
	.what	      = "<ek-name>",
	.put_opts     = machine_put_opts,
	.n_put_opts   = ARRAY_SIZE(machine_put_opts),
	.members      = { "node_id" },
	.help	      = &machine_help,
	.verb_help    = { &machine_put_help, &machine_get_help,
			  &machine_delete_help, &machine_list_help },
	.verb_command = { "backend machine put", "backend machine get",
			  "backend machine delete", "backend machine list" },
};

/* ----- aws-account ----------------------------------------------- */

/* What the service takes of each at most, and the longest key of a tag. */
#define AWS_REGIONS_MAX		16
#define AWS_IMAGES_MAX		32
#define AWS_TAGS_MAX		8
#define AWS_TAG_KEY_MAX		128

enum aws_account_opt {
	AWS_ROLE = CALL_OPTS_END,
	AWS_REGION,
	AWS_IMAGE_ID,
	AWS_TAG,
};

static const struct opt_spec aws_account_put_opts[] = {
	CALL_OPTS,
	[AWS_ROLE] = { "--role", 0, 0, "<name>",
		"the name of the IAM role the enrollment service assumes, not its ARN" },
	[AWS_REGION] = { "--region", 0, OPT_REPEAT, "<region>",
		"a region to look for an instance in; once for each, in order, at most 16" },
	[AWS_IMAGE_ID] = { "--image-id", 0, OPT_REPEAT, "<ami-id>",
		"an AMI an instance may run; once for each, at most 32, none for any" },
	[AWS_TAG] = { "--tag", 0, OPT_REPEAT, "<key>=<value>",
		"a tag an instance must carry; once for each, at most 8" },
};

static const struct help_section aws_account_put_sections[] = {
	HELP_OPTIONS("options:", aws_account_put_opts),
};

static const struct help aws_account_help = {
	.usage	    = "shirudo backend aws-account <put|get|delete|list> "
		      "[options]",
	.summary    = "The AWS accounts the tenant of the token registers, "
		      "each with the role\nthe enrollment service assumes in "
		      "it to enroll the account's instances.\nWhat another "
		      "tenant registers is neither shown nor changed.",
	.sections   = record_sections,
	.n_sections = ARRAY_SIZE(record_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend aws-account list " TREE_SERVICE "\n",
};

static const struct help aws_account_put_help = {
	.usage	    = "shirudo backend aws-account put <account-id> "
		      "--role <name>\n"
		      "                                   --region <region>... "
		      "[--image-id <ami-id>]...\n"
		      "                                   "
		      "[--tag <key>=<value>]... --service <url>\n"
		      "                                   --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Register an AWS account for the tenant: PUT "
		      "/v1/aws-accounts/<account-id>.\nPrints the account as "
		      "the service stored it, with the \"principal\" and "
		      "the\n\"external_id\" the role's trust policy must "
		      "name. A put of an account the\ntenant registers "
		      "already replaces what it says. An instance of the\n"
		      "account enrolls when it carries a tenant token of the "
		      "tenant, runs one of\nthe AMIs and carries every tag.",
	.sections   = aws_account_put_sections,
	.n_sections = ARRAY_SIZE(aws_account_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend aws-account put 111122223333 "
		      "--role shirudo-enroll \\\n"
		      "      --region us-east-1 --region eu-west-1 "
		      "--tag shirudo=enroll \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help aws_account_get_help = {
	.usage	    = "shirudo backend aws-account get <account-id> "
		      "--service <url>\n"
		      "                                   --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Print an AWS account the tenant registers: GET "
		      "/v1/aws-accounts/<account-id>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend aws-account get 111122223333 \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help aws_account_delete_help = {
	.usage	    = "shirudo backend aws-account delete <account-id> "
		      "--service <url>\n"
		      "                                      "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Take an AWS account from the tenant and print what it "
		      "registered: DELETE\n/v1/aws-accounts/<account-id>. An "
		      "instance that enrolled stays enrolled.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend aws-account delete 111122223333 \\\n"
		      "      " TREE_SERVICE "\n",
};

static const struct help aws_account_list_help = {
	.usage	    = "shirudo backend aws-account list --service <url> "
		      "--token-file <path>\n"
		      "                                 [--ca <path>] "
		      "[--after <name>] [--limit <n>]",
	.summary    = "Print the AWS accounts the tenant registers: GET "
		      "/v1/aws-accounts. An\nanswer that does not hold them "
		      "all has a \"next\" member, the account to\npass to "
		      "--after for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend aws-account list " TREE_SERVICE "\n",
};

/* What `aws-account put` was given besides where to call. */
struct aws_account_record {
	const char		*role;
	struct call_values	regions;
	struct call_values	images;
	struct call_values	tags;
};

/* The tags, each a <key>=<value>, as the object the service takes. */
static int aws_tags_emit(struct json_emit *e, const struct call_values *tags)
{
	char key[AWS_TAG_KEY_MAX + 1];
	const char *tag, *equals;
	size_t i, len;

	if (!tags->n)
		return 0;
	json_obj_open_key(e, "require_tags");
	for (i = 0; i < tags->n; i++) {
		tag = tags->value[i];
		equals = strchr(tag, '=');
		len = equals ? (size_t)(equals - tag) : 0;
		if (!len || len > AWS_TAG_KEY_MAX)
			return -EINVAL;
		memcpy(key, tag, len);
		key[len] = '\0';
		json_kv_string(e, key, equals + 1);
	}
	json_obj_close(e);
	return 0;
}

static int aws_account_body(const struct aws_account_record *record,
			    char *body, size_t size, size_t *len)
{
	struct json_emit e = { .buf = body, .cap = size };
	int ret;

	json_obj_open(&e);
	json_kv_string(&e, "schema", "shirudo.tree.aws-account/1");
	json_kv_string(&e, "role", record->role);
	call_values_emit(&e, "regions", &record->regions);
	call_values_emit(&e, "image_ids", &record->images);
	ret = aws_tags_emit(&e, &record->tags);
	json_obj_close(&e);
	*len = e.len;
	return ret ? ret : e.err;
}

static bool aws_account_put_option(const struct opt_parser *p, int opt,
				   struct aws_account_record *record)
{
	switch (opt) {
	case AWS_ROLE:
		record->role = p->value;
		return true;
	case AWS_REGION:
		return call_values_add(p, &record->regions, AWS_REGIONS_MAX);
	case AWS_IMAGE_ID:
		return call_values_add(p, &record->images, AWS_IMAGES_MAX);
	default:
		return call_values_add(p, &record->tags, AWS_TAGS_MAX);
	}
}

static int aws_account_put(int argc, const char **argv)
{
	struct call_request request = { .method = "PUT" };
	struct aws_account_record record = {};
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	char body[CALL_BODY_MAX];
	const char *name = NULL;
	struct opt_parser p;
	int opt, ret;

	opt_init(&p, "backend aws-account put", aws_account_put_opts,
		 ARRAY_SIZE(aws_account_put_opts), &aws_account_put_help,
		 argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !name) {
			name = p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one <account-id>");
		if (opt < 0)
			return EXIT_USAGE;
		if (!call_option(&service, &p, opt) &&
		    !aws_account_put_option(&p, opt, &record))
			return EXIT_USAGE;
	}
	if (!name) {
		opt_usage(&p, "takes an <account-id>");
		return EXIT_USAGE;
	}
	if (!record.role || !record.regions.n) {
		opt_usage(&p, "takes --role <name> and at least one --region <region>");
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, "/v1/aws-accounts", "<account-id>", name))
		return EXIT_USAGE;
	ret = aws_account_body(&record, body, sizeof(body), &request.len);
	if (ret == -EINVAL) {
		opt_usage(&p, "--tag takes <key>=<value> with a key of 1 to %d bytes",
			  AWS_TAG_KEY_MAX);
		return EXIT_USAGE;
	}
	if (ret) {
		opt_usage(&p, "the values do not fit a record of the service");
		return EXIT_USAGE;
	}
	request.path = path;
	request.body = body;
	return call_run(&p, &service, &request);
}

static const struct record_kind aws_account_kind = {
	.command      = "backend aws-account",
	.collection   = "/v1/aws-accounts",
	.what	      = "<account-id>",
	.put_opts     = aws_account_put_opts,
	.n_put_opts   = ARRAY_SIZE(aws_account_put_opts),
	.put	      = aws_account_put,
	.help	      = &aws_account_help,
	.verb_help    = { &aws_account_put_help, &aws_account_get_help,
			  &aws_account_delete_help, &aws_account_list_help },
	.verb_command = { "backend aws-account put",
			  "backend aws-account get",
			  "backend aws-account delete",
			  "backend aws-account list" },
};

/* ----- the commands ---------------------------------------------- */

/* The record a put sends: the schema and one member for each option. */
static int record_body(const struct record_kind *kind, const char **values,
		       char *body, size_t size, size_t *len)
{
	struct json_emit e = { .buf = body, .cap = size };
	size_t i;

	json_obj_open(&e);
	json_kv_string(&e, "schema", kind->schema);
	for (i = 0; i < RECORD_MEMBERS && kind->members[i]; i++) {
		if (values[i])
			json_kv_string(&e, kind->members[i], values[i]);
	}
	json_obj_close(&e);
	*len = e.len;
	return e.err;
}

static int record_put(const struct record_kind *kind, int argc,
		      const char **argv)
{
	const char *values[RECORD_MEMBERS] = {};
	struct call_request request = { .method = "PUT" };
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	char body[CALL_BODY_MAX];
	const char *name = NULL;
	struct opt_parser p;
	size_t i;
	int opt;

	opt_init(&p, kind->verb_command[RECORD_PUT], kind->put_opts,
		 kind->n_put_opts, kind->verb_help[RECORD_PUT], argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !name) {
			name = p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one %s", kind->what);
		if (opt < 0)
			return EXIT_USAGE;
		if (!call_option(&service, &p, opt))
			values[opt - CALL_OPTS_END] = p.value;
	}
	if (!name) {
		opt_usage(&p, "takes a %s", kind->what);
		return EXIT_USAGE;
	}
	for (i = 0; i < RECORD_MEMBERS && kind->members[i]; i++) {
		if (values[i] || kind->optional_members)
			continue;
		opt_usage(&p, "takes %s %s",
			  kind->put_opts[CALL_OPTS_END + i].name,
			  kind->put_opts[CALL_OPTS_END + i].metavar);
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, kind->collection, kind->what, name))
		return EXIT_USAGE;
	if (record_body(kind, values, body, sizeof(body), &request.len)) {
		opt_usage(&p, "the values do not fit a record of the service");
		return EXIT_USAGE;
	}
	request.path = path;
	request.body = body;
	return call_run(&p, &service, &request);
}

/* argv[0] is the kind's own name and argv[1] the verb. */
static int record_command(const struct record_kind *kind, int argc,
			  const char **argv)
{
	struct call_words words = {
		.collection = kind->collection,
		.what = kind->what,
	};
	enum record_verb verb;
	const char *sub;

	if (argc < 2) {
		print_help(kind->help);
		return EXIT_USAGE;
	}
	if (is_help(argv[1])) {
		print_help(kind->help);
		return 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(record_verbs, ARRAY_SIZE(record_verbs));
		return 0;
	}
	sub = resolve_subcommand(kind->command, argv[1], record_verbs,
				 ARRAY_SIZE(record_verbs));
	if (!sub)
		return EXIT_USAGE;
	for (verb = RECORD_PUT; strcmp(sub, record_verbs[verb].name); verb++)
		;
	argc -= 2;
	argv += 2;
	words.command = kind->verb_command[verb];
	words.help = kind->verb_help[verb];
	switch (verb) {
	case RECORD_PUT:
		if (kind->put)
			return kind->put(argc, argv);
		return record_put(kind, argc, argv);
	case RECORD_LIST:
		return call_list(&words, argc, argv);
	case RECORD_DELETE:
		words.method = "DELETE";
		return call_named(&words, argc, argv);
	default:
		words.method = "GET";
		return call_named(&words, argc, argv);
	}
}

int backend_tree(int argc, const char **argv)
{
	return record_command(&tree_kind, argc, argv);
}

int backend_group(int argc, const char **argv)
{
	return record_command(&group_kind, argc, argv);
}

int backend_node(int argc, const char **argv)
{
	return record_command(&node_kind, argc, argv);
}

int backend_build(int argc, const char **argv)
{
	return record_command(&build_kind, argc, argv);
}

int backend_machine(int argc, const char **argv)
{
	return record_command(&machine_kind, argc, argv);
}

int backend_aws_account(int argc, const char **argv)
{
	return record_command(&aws_account_kind, argc, argv);
}
