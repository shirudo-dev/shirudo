#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=${TEST_VM_STACK_DIR:-$REPO/build/test-vm/stack}
owner=$(stat -c '%u:%g' "$REPO")
checkout=$(printf '%s' "$REPO" | sha256sum | cut -c1-16)
TLS_DIR=${TEST_VM_STACK_PRIVATE_DIR:-/tmp/shirudo-stack-$checkout}/tls
TLS_DIR=$(realpath -m "$TLS_DIR")
STACK_NAME=shirudo-dev
REGISTRY=127.0.0.1:15444
COLLECTOR=127.0.0.1:14319
CLICKHOUSE=127.0.0.1:18124
# The backend's services, which run on the host: what a node enrolls
# with and asks for its tree, and what an operator calls of the tree,
# upatch and SBOM service.
ENROLL_SERVICE=127.0.0.1:14446
TREE_NODES=127.0.0.1:14447
TREE_SERVICE=127.0.0.1:14448
UPATCH_SERVICE=127.0.0.1:14449
SBOM_SERVICE=127.0.0.1:14450
ISSUER=shirudo-dev
# With STACK_DEX=1 the services take the tokens of a Dex of the stack
# instead, and make the tenant of whoever logs in. GITHUB_DEX=1 is
# STACK_DEX=1 with GitHub accounts in place of the one Dex knows.
[ "${GITHUB_DEX:-0}" != 1 ] || STACK_DEX=1
DEX=127.0.0.1:15556
DEX_ISSUER=https://$DEX/dex
DEX_CLIENT=shirudo
DEX_USER=dev@example.com
PRIVATE=$(dirname "$TLS_DIR")
ISSUER_KEY=$PRIVATE/issuer.pem
# The tenant token of the stack's VMs and the config image that carries
# it, which anyone who reads reads the token from.
TENANT_TOKEN=$PRIVATE/tenant-token
STACK_CONFIG=$PRIVATE/config/config-local-stack
CRATE=$REPO/tools/backend/servers
. "$REPO/testing/vm/stack-lib.sh"
mkdir -p "$W"
if [ "$(id -u)" = 0 ]; then
	touch "$W/.lock"
	chown "$owner" "$W" "$W/.lock"
fi
exec 9>"$W/.lock"
flock 9
case "$TLS_DIR/" in "$REPO/"*) echo 'stack private keys must be outside the checkout' >&2; exit 1 ;; esac
SERVICES=$W/services
command=${1:?usage: stack.sh prepare|oci|telemetry|services|enroll-service|env|down|enroll|sbom|shields|xtop|vm}
shift
prepare()
{
	stack_prepare
	if [ "$(id -u)" = 0 ]; then
		chown "$owner" "$(dirname "$TLS_DIR")" "$TLS_DIR" \
			"$TLS_DIR/server.pem" "$TLS_DIR/server.key" "$W/ca.pem" "$W/out"
	fi
}

quoted()
{
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# What a shell needs to run the guides' commands against the stack, in a
# file it sources: make cannot set a variable in the shell that ran it.
write_env()
{
	cat >"$W/env.tmp" <<-EOF
	export PATH=$(quoted "$REPO:$REPO/tools/shirudo-build:$REPO/tools/shirudo-backend"):"\$PATH"
	KEYS=$(quoted "${TEST_VM_HOST_PRIVATE_DIR:?}/operator-keys/keys")
	export BPM_OCI_CA_FILE=$(quoted "$W/ca.pem")
	TREE=oci://$REGISTRY/acme/trees/local-tree
	export CLICKHOUSE_CLIENT='docker exec -i $STACK_NAME-clickhouse clickhouse-client'
	ISSUER_KEY=$(quoted "$ISSUER_KEY")
	TREE_SERVICE=https://$TREE_SERVICE
	UPATCH_SERVICE=https://$UPATCH_SERVICE
	SBOM_SERVICE=https://$SBOM_SERVICE
	EOF
	[ "$(id -u)" != 0 ] || chown "$owner" "$W/env.tmp"
	mv -- "$W/env.tmp" "$W/env"
}

# Whether the service $1 that an earlier run started still runs.
service_runs()
{
	[ -s "$SERVICES/$1.pid" ] &&
		kill -0 "$(cat "$SERVICES/$1.pid")" 2>/dev/null
}

# Start the service $1 with the policy $SERVICES/$1.json and the options
# after the address $2, where it answers /healthz, unless it runs. It
# logs to $SERVICES/$1.log, in a session of its own, so that the
# terminal that started the stack does not end it, and without this
# script's lock, which it would hold for as long as it runs.
service_start()
{
	name=$1 address=$2
	shift 2
	service_runs "$name" && return 0
	setsid "$CRATE/target/release/$name" --cert="$TLS_DIR/server.pem" \
		--key="$TLS_DIR/server.key" --policy="$SERVICES/$name.json" \
		--clickhouse="http://$CLICKHOUSE" "$@" \
		>>"$SERVICES/$name.log" 2>&1 9>&- </dev/null &
	printf '%s\n' "$!" >"$SERVICES/$name.pid"
	# The services take TLS 1.3 with a hybrid ML-KEM key exchange only.
	stack_wait_https --tlsv1.3 --curves X25519MLKEM768 \
		"https://$address/healthz" && service_runs "$name" ||
		{ tail -n 5 "$SERVICES/$name.log" >&2
		  echo "$name did not start: $SERVICES/$name.log" >&2; return 1; }
}

service_stop()
{
	service_runs "$1" || return 0
	pid=$(cat "$SERVICES/$1.pid")
	kill "$pid" 2>/dev/null || :
	while kill -0 "$pid" 2>/dev/null; do
		sleep 0.1
	done
}

# Whether the stack's services take Dex's tokens.
with_dex()
{
	[ -e "$SERVICES/dex.yaml" ]
}

# What a service takes for a token: one the stack's issuer signed for
# it, or with Dex one Dex signed for its client, whose tenant is the
# one shirudo.tenant_members gives the account.
tokens_policy()
{
	if with_dex; then
		printf '"tokens": {"issuer": "%s", "audience": "%s", "keys_url": "%s/keys", "keys_ca_file": "%s", "operator_claim": "email", "tenant_from": "members"}' \
			"$DEX_ISSUER" "$DEX_CLIENT" "$DEX_ISSUER" "$W/ca.pem"
	else
		printf '"tokens": {"issuer": "%s", "audience": "%s", "keys_file": "%s"}' \
			"$ISSUER" "$1" "$SERVICES/keys.json"
	fi
}

# The policy of the service $1 from standard input. A service reads its
# policy once, so one whose policy changed stops here and starts again
# below.
policy_put()
{
	cat >"$SERVICES/$1.json.tmp"
	if cmp -s "$SERVICES/$1.json.tmp" "$SERVICES/$1.json"; then
		rm -f "$SERVICES/$1.json.tmp"
		return 0
	fi
	service_stop "$1"
	mv "$SERVICES/$1.json.tmp" "$SERVICES/$1.json"
}

# Dex on $DEX with the stack's certificate, for STACK_DEX=1: it signs
# ES256, takes the device flow from the public client $DEX_CLIENT and
# knows one account, $DEX_USER with the password "password", in place
# of a connector to GitHub. It keeps its keys in memory, so one that
# starts again signs with new keys. A service refuses the first token
# under a key it has not fetched, so the services stop here and start
# again below. Without STACK_DEX=1 a Dex of an earlier run goes.
#
# With GITHUB_DEX=1 it connects GitHub instead of knowing an account,
# as the OAuth App whose client ID and secret GITHUB_CLIENT_ID and
# GITHUB_CLIENT_SECRET hold and whose redirect URI is $DEX_ISSUER/callback.
# Dex reads the two from its environment: the file names the variables
# and a digest, so that other credentials start another Dex, and the
# secret is in no file.
stack_dex()
{
	if [ "${STACK_DEX:-0}" != 1 ]; then
		docker rm -fv "$STACK_NAME-dex" >/dev/null 2>&1 || :
		rm -f "$SERVICES/dex.yaml"
		return 0
	fi
	if [ "${GITHUB_DEX:-0}" = 1 ]; then
		[ -n "${GITHUB_CLIENT_ID:-}" ] && [ -n "${GITHUB_CLIENT_SECRET:-}" ] ||
			{ echo "GITHUB_DEX=1 needs GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, of a GitHub OAuth App whose redirect URI is $DEX_ISSUER/callback" >&2
			  return 1; }
		export GITHUB_CLIENT_ID GITHUB_CLIENT_SECRET
		dex_accounts=$(cat <<-EOF
		# credentials $(printf '%s:%s' "$GITHUB_CLIENT_ID" "$GITHUB_CLIENT_SECRET" | sha256sum | cut -d ' ' -f 1)
		connectors:
		  - type: github
		    id: github
		    name: GitHub
		    config:
		      clientID: \$GITHUB_CLIENT_ID
		      clientSecret: \$GITHUB_CLIENT_SECRET
		      redirectURI: $DEX_ISSUER/callback
		EOF
		)
		set -- -e GITHUB_CLIENT_ID -e GITHUB_CLIENT_SECRET
	else
		# The hash is Dex's own example, of "password".
		dex_accounts=$(cat <<-EOF
		enablePasswordDB: true
		staticPasswords:
		  - email: $DEX_USER
		    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
		    username: dev
		    userID: 08a8684b-db88-4b73-90a9-3cd1661f5466
		EOF
		)
		set --
	fi
	cat >"$SERVICES/dex.yaml.tmp" <<-EOF
	issuer: $DEX_ISSUER
	storage:
	  type: memory
	web:
	  https: 0.0.0.0:5556
	  tlsCert: /certs/server.pem
	  tlsKey: /certs/server.key
	signer:
	  type: local
	  config:
	    algorithm: ES256
	    keysRotationPeriod: 6h
	expiry:
	  idTokens: 1h
	oauth2:
	  skipApprovalScreen: true
	staticClients:
	  - id: $DEX_CLIENT
	    name: shirudo
	    public: true
	    redirectURIs:
	      - /dex/device/callback
	$dex_accounts
	EOF
	if ! cmp -s "$SERVICES/dex.yaml.tmp" "$SERVICES/dex.yaml"; then
		docker rm -fv "$STACK_NAME-dex" >/dev/null 2>&1 || :
	fi
	mv "$SERVICES/dex.yaml.tmp" "$SERVICES/dex.yaml"
	if [ "$(docker container inspect -f '{{.State.Running}}' "$STACK_NAME-dex" 2>/dev/null)" != true ]; then
		for service in tree-server upatch-server sbom-server; do
			service_stop "$service"
		done
	fi
	stack_run "$STACK_NAME-dex" "$@" -p "$DEX:5556" -v "$TLS_DIR:/certs:ro" \
		-v "$SERVICES/dex.yaml:/etc/dex/stack.yaml:ro" \
		"$DEX_IMAGE" dex serve /etc/dex/stack.yaml
	stack_wait_https --tlsv1.3 --curves X25519MLKEM768 "$DEX_ISSUER/keys" ||
		{ docker logs --tail 5 "$STACK_NAME-dex" >&2
		  echo 'Dex did not start' >&2; return 1; }
}

# The tree, upatch and SBOM service of tools/backend/servers, for
# the one tenant acme, which the test VMs enroll into. The upatch
# service signs with the operator key of the bundle make vm builds, and
# the SBOM service keeps its SBOMs where make vm-sbom does. With
# STACK_DEX=1 there is no acme: the tree service makes a tenant for an
# account at its first login, and the upatch service that tenant's key.
services()
{
	shirudo=${SHIRUDO:-$REPO/shirudo}
	export SHIRUDO_BACKEND="${SHIRUDO_BACKEND:-$REPO/tools/shirudo-backend/shirudo-backend}"
	[ -x "$shirudo" ] && [ -x "$SHIRUDO_BACKEND" ] ||
		{ echo "no $shirudo or $SHIRUDO_BACKEND: run make and make shirudo-backend" >&2; exit 1; }
	[ "$(docker container inspect -f '{{.State.Running}}' "$STACK_NAME-clickhouse" 2>/dev/null)" = true ] ||
		{ echo 'the stack has no ClickHouse: run make telemetry' >&2; exit 1; }
	if ! command -v cargo >/dev/null 2>&1; then
		echo 'no cargo to build the services: run .github/scripts/install-rust.sh, then make services' >&2
		return 0
	fi
	(cd "$CRATE" && cargo build --release --locked --bin enroll-server \
		--bin tree-server --bin upatch-server --bin sbom-server) >&2
	mkdir -p "$SERVICES" "$W/sbom"
	[ -s "$ISSUER_KEY" ] || "$shirudo" backend issuer init --key "$ISSUER_KEY" >/dev/null
	"$shirudo" backend issuer jwks --key "$ISSUER_KEY" >"$SERVICES/keys.json"
	stack_dex
	if with_dex; then
		install -d -m 0700 "$PRIVATE/upatch-keys"
		tree_provision=', "provision": {"enabled": true}'
		upatch_tenants="\"provision\": {\"keys_root\": \"$PRIVATE/upatch-keys\", \"namespace_root\": \"tenants\"}"
	else
		tree_provision=
		upatch_tenants="\"tenants\": {\"acme\": {\"namespace\": \"acme\", \"keys_dir\": \"${TEST_VM_HOST_PRIVATE_DIR:?}/operator-keys/keys\"}}"
	fi
	policy_put tree-server <<-EOF
	{"assignment_ttl_s": 10, $(tokens_policy shirudo-tree)$tree_provision}
	EOF
	policy_put upatch-server <<-EOF
	{$(tokens_policy shirudo-upatch), "registry": "$REGISTRY",
	 $upatch_tenants}
	EOF
	policy_put sbom-server <<-EOF
	{$(tokens_policy shirudo-sbom), "store": "file://$W/sbom",
	 "jobs_dir": "$REPO/tools/backend/jobs"}
	EOF
	if [ "$(id -u)" = 0 ]; then
		chown -R "$owner" "$SERVICES" "$W/sbom" "$ISSUER_KEY"
		! with_dex || chown "$owner" "$PRIVATE/upatch-keys"
	fi
	service_start tree-server "$TREE_SERVICE" --listen="$TREE_NODES" \
		--admin-listen="$TREE_SERVICE"
	# The upatch service runs shirudo, and the SBOM service the
	# backend's jobs, which run the ClickHouse client.
	export SHIRUDO="$shirudo"
	export SHIRUDO_BUILD="${SHIRUDO_BUILD:-$REPO/tools/shirudo-build/shirudo-build}"
	export CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-clickhouse clickhouse-client"
	service_start upatch-server "$UPATCH_SERVICE" \
		--listen="$UPATCH_SERVICE" --registry-ca="$W/ca.pem"
	service_start sbom-server "$SBOM_SERVICE" --listen="$SBOM_SERVICE"
	enroll_service
	printf 'Services: tree https://%s, upatch https://%s, SBOM https://%s\n' \
		"$TREE_SERVICE" "$UPATCH_SERVICE" "$SBOM_SERVICE"
	if with_dex; then
		if [ "${GITHUB_DEX:-0}" = 1 ]; then
			dex_account='with a GitHub account'
		else
			dex_account="as $DEX_USER, password \"password\""
		fi
		printf 'Log in %s: shirudo backend login --client-id %s --issuer %s --scope "openid email profile federated:id offline_access" --tree "$TREE_SERVICE" --upatch "$UPATCH_SERVICE" --sbom "$SBOM_SERVICE" --ca "$BPM_OCI_CA_FILE" --issuer-ca "$BPM_OCI_CA_FILE"\n' \
			"$dex_account" "$DEX_CLIENT" "$DEX_ISSUER"
		return 0
	fi
	printf 'Log in: shirudo backend login --key "$ISSUER_KEY" --issuer %s --tenant acme --operator "$USER" --tree "$TREE_SERVICE" --upatch "$UPATCH_SERVICE" --sbom "$SBOM_SERVICE" --ca "$BPM_OCI_CA_FILE"\n' \
		"$ISSUER"
}

# `shirudo backend` as the stack itself, in a session of its own: the
# user's is theirs.
stack_backend()
{
	SHIRUDO_BACKEND_SESSION="$PRIVATE/session.json" \
	SHIRUDO_BACKEND="${SHIRUDO_BACKEND:-$REPO/tools/shirudo-backend/shirudo-backend}" \
		"${SHIRUDO:-$REPO/shirudo}" backend "$@"
}

# Log in to the tree service as an operator of acme.
stack_login()
{
	stack_backend login --key "$ISSUER_KEY" --issuer "$ISSUER" \
		--tenant acme --operator stack \
		--tree "https://$TREE_SERVICE" --ca "$W/ca.pem" >/dev/null
}

# acme claims the machines of the enroll.json files given, as its
# operator would with `shirudo backend machine put`, under the node ID
# the builder of each vTPM recorded. Without the tree service, or with
# Dex, which the stack cannot log in to, nothing claims them and the
# VMs do not enroll themselves.
stack_claims()
{
	if ! service_runs tree-server || with_dex; then
		echo 'no tree service that takes the stack as an operator of acme: the VMs are not claimed and do not enroll themselves' >&2
		return 0
	fi
	stack_login
	python3 -c '
import json, sys
for path in sys.argv[1:]:
    for node in json.load(open(path))["nodes"]:
        print(node["ek_name"], node["node_id"])' "$@" |
	while read -r ek_name node_id; do
		stack_backend machine put "$ek_name" --node-id "$node_id" \
			>/dev/null || exit 1
	done
}

# The enrollment service of tools/backend/servers, with the tpm
# provider, for the test VMs of the checkout: a VM whose config names
# it enrolls its attestation key itself, by credential activation, as
# make vm-enroll enrolls it from the builder's records. The service
# enrolls a machine its tenant claims, so acme claims each VM from what
# the builder of its vTPM recorded, the endorsement key in enroll.json,
# and the policy names only the authorities of the vTPMs' certificates,
# from each ek-ca.pem. Only a VM that make vm booted for the stack,
# which leaves stack-enroll in its directory, is claimed, not the nodes
# of an end-to-end run. Without a VM there is no authority to name and
# no service runs. The token a VM sends is the one the tree service
# made, which the service finds in shirudo.tenant_tokens.
enroll_service()
{
	[ -x "$CRATE/target/release/enroll-server" ] && [ -d "$SERVICES" ] ||
		return 0
	vms=${TEST_VM_WORK_DIR:-$REPO/build/test-vm}/vms
	: >"$SERVICES/ek-ca.pem.tmp"
	set --
	for vm in "$vms"/*/; do
		[ -e "$vm/stack-enroll" ] && [ -s "$vm/enroll.json" ] &&
			[ -s "$vm/ek-ca.pem" ] || continue
		cat "$vm/ek-ca.pem" >>"$SERVICES/ek-ca.pem.tmp"
		set -- "$@" "$vm/enroll.json"
	done
	if [ $# -eq 0 ]; then
		rm -f "$SERVICES/ek-ca.pem.tmp"
		service_stop enroll-server
		return 0
	fi
	stack_claims "$@"
	# Every guest reaches the host from one address, so the limit for
	# one address is out of the way.
	cat >"$SERVICES/enroll-server.json.tmp" <<-EOF
	{"expect": {"allow_runtime_events": true, "require_initrd": true},
	 "limits": {"per_ip_burst": 100, "per_ip_per_minute": 600, "commands": 4},
	 "tpm": {"ek_ca": "$SERVICES/ek-ca.pem"},
	 "tenants": {}}
	EOF
	if service_runs enroll-server &&
	   cmp -s "$SERVICES/enroll-server.json.tmp" "$SERVICES/enroll-server.json" &&
	   cmp -s "$SERVICES/ek-ca.pem.tmp" "$SERVICES/ek-ca.pem"; then
		rm -f "$SERVICES/enroll-server.json.tmp" "$SERVICES/ek-ca.pem.tmp"
		return 0
	fi
	service_stop enroll-server
	mv "$SERVICES/enroll-server.json.tmp" "$SERVICES/enroll-server.json"
	mv "$SERVICES/ek-ca.pem.tmp" "$SERVICES/ek-ca.pem"
	SHIRUDO=${SHIRUDO:-$REPO/shirudo}
	export SHIRUDO
	service_start enroll-server "$ENROLL_SERVICE" --listen="$ENROLL_SERVICE"
	printf 'Enrollment service: https://%s, VMs acme claims: %s\n' \
		"$ENROLL_SERVICE" "$#"
}

# The config image of the stack's VMs, built once for a stack: the
# bundle's config-local-stack with the stack's tree service as its
# upatch tree and a tenant token of acme, which the tree service makes
# as it does for any operator. A VM with it follows the tree of the
# group an operator puts it in. Without the stack's services, or with a
# bundle or a host that cannot build the image, the VMs keep the
# bundle's image and its fixed tree.
stack_config()
{
	source=${TEST_VM_HOST_BUNDLE:-}/verity/config-local-stack.source
	keys=${TEST_VM_HOST_PRIVATE_DIR:-}/config-keys/keys
	builder=${SHIRUDO_BUILD:-$REPO/tools/shirudo-build/shirudo-build}
	service_runs tree-server ||
		{ echo 'no tree service: the VM follows the fixed tree of its bundle (make services)' >&2; return 0; }
	! with_dex ||
		{ echo 'the services take the tokens of Dex, which the stack cannot log in to: the VM follows the fixed tree of its bundle' >&2; return 0; }
	[ -d "$source" ] && [ -s "$keys/signing_key.pem" ] && [ -x "$builder" ] &&
		command -v veritysetup >/dev/null 2>&1 &&
		command -v mkfs.ext4 >/dev/null 2>&1 ||
		{ echo 'cannot build a config image here: the VM follows the fixed tree of its bundle' >&2; return 0; }
	if [ ! -s "$TENANT_TOKEN" ] || [ ! -s "$STACK_CONFIG.p7s" ] ||
	   [ ! -e "$PRIVATE/config/enroll" ] ||
	   [ "$keys/cert.der" -nt "$STACK_CONFIG.p7s" ]; then
		rm -rf -- "$TENANT_TOKEN" "$PRIVATE/config"
		install -d -m 0700 "$PRIVATE/config"
		stack_login
		printf '$ shirudo backend tenant token --output %s\n' "$TENANT_TOKEN"
		stack_backend tenant token --output "$TENANT_TOKEN"
		root=$PRIVATE/config/root
		cp -R "$source" "$root"
		install -m 0600 "$TENANT_TOKEN" "$root/etc/shirudo/tenant-token"
		install -m 0644 "$W/ca.pem" "$root/etc/shirudo/stack-ca.pem"
		printf '%s\n' "endpoint = shirudo://10.0.2.2:${TREE_NODES##*:}" \
			'ca_file = /etc/shirudo/stack-ca.pem' \
			>"$root/etc/shirudo/bpm/upatch-tree.conf"
		printf '%s\n' 'tenant.token_file = /etc/shirudo/tenant-token' \
			"enroll.url = https://10.0.2.2:${ENROLL_SERVICE##*:}" \
			'enroll.provider = tpm' \
			'enroll.ca_file = /etc/shirudo/stack-ca.pem' \
			>>"$root/etc/shirudo/shirudo.conf"
		"$REPO/tools/gen-image/shirudo-gen-image" --source "$root" \
			--output "$STACK_CONFIG" --keys-dir "$keys" \
			--builder "$builder" >"$PRIVATE/config/build.log" 2>&1 ||
			{ cat "$PRIVATE/config/build.log" >&2
			  echo 'cannot build the config image of the stack' >&2; exit 1; }
		rm -rf -- "$root"
		: >"$PRIVATE/config/enroll"
		printf 'Config image: the enrollment service at https://10.0.2.2:%s and the tree service at https://10.0.2.2:%s, with a tenant token of acme\n' \
			"${ENROLL_SERVICE##*:}" "${TREE_NODES##*:}"
	fi
	export TEST_VM_STACK_CONFIG="$STACK_CONFIG"
}

case "$command" in
prepare) prepare ;;
enroll-service) enroll_service ;;
services) prepare; write_env; services ;;
env) prepare; write_env; printf 'Shell: . %s/env\n' "$W" ;;
oci) prepare; write_env; stack_oci; printf 'OCI: oci://%s (CA: %s/ca.pem)\n' "$REGISTRY" "$W" ;;
telemetry)
	prepare
	write_env
	checker=$REPO/tools/quote-check/shirudo-quote-check
	if [ -x "$checker" ]; then
		stack_telemetry "$REPO/testing/vm/otelcol-stack.yaml" \
			"$REPO/tools/backend" "$checker"
		printf 'OTLP: https://%s; ClickHouse with the backend: http://%s\n' \
			"$COLLECTOR" "$CLICKHOUSE"
	else
		stack_telemetry
		printf 'OTLP: https://%s; ClickHouse: http://%s\n' "$COLLECTOR" "$CLICKHOUSE"
		printf '%s\n' 'no backend: make quote-check, make stack-down, then make telemetry' >&2
	fi
	;;
down)
	case "$W/:$TLS_DIR/" in
	//:* | *://) echo 'refusing to remove a stack at /' >&2; exit 1 ;;
	esac
	for service in enroll-server tree-server upatch-server sbom-server; do
		service_stop "$service"
	done
	docker rm -fv "$STACK_NAME-dex" >/dev/null 2>&1 || :
	stack_down
	# The keys go first, so that nothing below leaves them behind.
	rm -rf -- "$TLS_DIR" "$ISSUER_KEY" "$TENANT_TOKEN" \
		"$PRIVATE/session.json" "$PRIVATE/config" "$PRIVATE/upatch-keys"
	rmdir -- "$(dirname "$TLS_DIR")" 2>/dev/null || :
	# What the containers wrote may be theirs, not ours to remove: only
	# then does a container remove it, before the stack's directory goes.
	if ! rm -rf -- "$W" 2>/dev/null; then
		docker run --rm -v "$W:/stack" --entrypoint sh "$CLICKHOUSE_IMAGE" \
			-c 'rm -rf /stack/clickhouse /stack/registry /stack/out' &&
			rm -rf -- "$W" ||
			{ echo "removed the stack and its CA, but cannot remove the data under $W" >&2; exit 1; }
	fi
	printf 'removed the stack, its data and its CA: %s\n' "$W"
	;;
enroll)
	# Shown before they run, so that a demo shows what each step is: the
	# keys the builder made, then the builds the VMs boot.
	file=$(realpath --relative-to="$REPO" "${1:?usage: stack.sh enroll <enroll.json> [<version_id>...]}")
	shift
	[ "$(docker container inspect -f '{{.State.Running}}' "$STACK_NAME-clickhouse" 2>/dev/null)" = true ] ||
		{ echo 'the local stack is not up: run make stack-up' >&2; exit 1; }
	cd "$REPO"
	client="docker exec -i $STACK_NAME-clickhouse clickhouse-client"
	printf '$ cat %s\n' "$file"
	cat "$file"
	printf "\$ CLICKHOUSE_CLIENT='%s' tools/backend/jobs/enroll-put %s\n" "$client" "$file"
	CLICKHOUSE_CLIENT=$client tools/backend/jobs/enroll-put "$file"
	[ $# -gt 0 ] || exit 0
	printf "\$ CLICKHOUSE_CLIENT='%s' tools/put-shirudo-build --note 'test-vm build' %s\n" "$client" "$*"
	CLICKHOUSE_CLIENT=$client tools/put-shirudo-build --note 'test-vm build' "$@"
	;;
sbom)
	# Shown before they run, as for enroll: each image's SBOM into the
	# store, then the scan that loads what Trivy finds in them, then a
	# refresh of node_vulns, which would show them only at its next
	# scheduled one, up to 5 minutes later. The images are those of the
	# tenant SBOM_TENANT, of no tenant without it, and the nodes of that
	# tenant alone read their findings.
	tenant=${SBOM_TENANT:--}
	[ $# -gt 0 ] && [ $(($# % 3)) -eq 0 ] ||
		{ echo 'usage: stack.sh sbom (<image_id> <image_version> <sbom>)...' >&2; exit 2; }
	[ "$(docker container inspect -f '{{.State.Running}}' "$STACK_NAME-clickhouse" 2>/dev/null)" = true ] ||
		{ echo 'the local stack is not up: run make stack-up' >&2; exit 1; }
	mkdir -p "$W/sbom"
	cd "$REPO"
	client="docker exec -i $STACK_NAME-clickhouse clickhouse-client"
	store=file://$(realpath --relative-to="$REPO" "$W/sbom")
	while [ $# -gt 0 ]; do
		sbom=$(realpath --relative-to="$REPO" "$3")
		printf '$ tools/backend/jobs/sbom-put --store %s --tenant %s --image-id %s --image-version %s %s\n' \
			"$store" "$tenant" "$1" "$2" "$sbom"
		CLICKHOUSE_CLIENT=$client tools/backend/jobs/sbom-put --store "$store" \
			--tenant "$tenant" --image-id "$1" --image-version "$2" "$sbom"
		shift 3
	done
	printf "\$ CLICKHOUSE_CLIENT='%s' tools/backend/jobs/sbom-scan --store %s\n" "$client" "$store"
	CLICKHOUSE_CLIENT=$client tools/backend/jobs/sbom-scan --store "$store"
	refresh='SYSTEM REFRESH VIEW shirudo.node_vulns_mv; SYSTEM WAIT VIEW shirudo.node_vulns_mv'
	printf "\$ %s --query '%s'\n" "$client" "$refresh"
	$client --query "$refresh" </dev/null
	;;
shields)
	# Shown before they run, as for enroll: every shield of upatches/
	# pushed to the stack's registry, at a version of its own for each
	# run, as bpm push takes a version once, then the catalog of what was
	# pushed loaded into the backend, where xtop lists the shields as
	# available. The index of the namespace is started on the first run.
	# The arguments name Beefiles and directories of them, every shield
	# under upatches/ when there are none.
	keys=${TEST_VM_HOST_PRIVATE_DIR:?}/operator-keys/keys
	[ -s "$keys/signing_key.pem" ] ||
		{ echo "no operator keys in $keys: run make vm first" >&2; exit 1; }
	for name in registry clickhouse; do
		[ "$(docker container inspect -f '{{.State.Running}}' "$STACK_NAME-$name" 2>/dev/null)" = true ] ||
			{ echo 'the local stack is not up: run make stack-up' >&2; exit 1; }
	done
	stack_clickhouse_client "$STACK_NAME-clickhouse" --query \
		"SELECT name FROM system.databases WHERE name = 'shirudo'" </dev/null | grep -q . ||
		{ echo 'the stack has no backend: make quote-check, make stack-down, then make telemetry' >&2; exit 1; }
	stack_clickhouse_client "$STACK_NAME-clickhouse" --query \
		'EXISTS TABLE shirudo.shield_catalog' </dev/null | grep -qx 1 ||
		{ echo 'the backend has no shirudo.shield_catalog: run make telemetry, which loads its schema' >&2; exit 1; }
	for shield; do
		[ -e "$shield" ] || { echo "no Beefile or directory $shield" >&2; exit 1; }
		set -- "$@" "$(realpath "$shield")"
		shift
	done
	export SHIRUDO="${SHIRUDO:-$REPO/shirudo}"
	export SHIRUDO_BUILD="${SHIRUDO_BUILD:-$REPO/tools/shirudo-build/shirudo-build}"
	[ -x "$SHIRUDO" ] && [ -x "$SHIRUDO_BUILD" ] ||
		{ echo "no $SHIRUDO or $SHIRUDO_BUILD: run make and make shirudo-build" >&2; exit 1; }
	cd "$REPO"
	export BPM_OCI_CA_FILE="$W/ca.pem"
	client="docker exec -i $STACK_NAME-clickhouse clickhouse-client"
	catalog=$(realpath --relative-to="$REPO" "$W/shields.json")
	# A package's member paths must fit in 99 bytes, which a long version
	# breaks, so the version counts the runs. The count is kept beside the
	# registry and goes with it, and is taken before the push, so that a
	# run that fails part way never reuses the version it pushed.
	run=$(($(cat "$W/shields-run" 2>/dev/null || echo 0) + 1))
	printf '%d\n' "$run" >"$W/shields-run"
	new_index=
	curl -sf --cacert "$W/ca.pem" -o /dev/null \
		-H 'Accept: application/vnd.oci.image.manifest.v1+json' \
		"https://$REGISTRY/v2/shields/bpm-index/manifests/stable" ||
		new_index=--new-index
	# shellcheck disable=SC2086 # --new-index or nothing
	set -- --version "1.0.$run" --keys-dir "$keys" --catalog "$catalog" \
		$new_index "oci://$REGISTRY/shields" "$@"
	printf '$ tools/put-shields %s\n' "$*"
	tools/put-shields "$@"
	printf "\$ CLICKHOUSE_CLIENT='%s' tools/backend/jobs/shields-put %s\n" "$client" "$catalog"
	CLICKHOUSE_CLIENT=$client tools/backend/jobs/shields-put "$catalog"
	;;
vm)
	prepare
	stack_config
	export TEST_VM_LOCAL_STACK=1
	export TEST_VM_MAP_EXPORT_CA="$W/ca.pem" TEST_VM_OCI_CA="$W/ca.pem"
	export TEST_VM_MAP_EXPORT_ENDPOINT=https://10.0.2.2:14319
	export TEST_VM_MAP_EXPORT_INSECURE=false
	flock -u 9
	exec 9>&-
	exec "$@"
	;;
xtop)
	# Not under the lock: xtop runs until it is quit, while make vm-enroll
	# and the others still have to get it.
	flock -u 9
	exec 9>&-
	# With the operator keys of a bundle from make vm, xtop runs the
	# commands that create a tree itself, against the stack.
	keys=${TEST_VM_HOST_PRIVATE_DIR:-}/operator-keys/keys
	if [ -s "$keys/signing_key.pem" ]; then
		export XTOP_KEYS_DIR="$keys" XTOP_TREE_INGEST="$REPO/tools/backend/jobs/tree-ingest"
		export SHIRUDO="${SHIRUDO:-$REPO/shirudo}"
		export SHIRUDO_BUILD="${SHIRUDO_BUILD:-$REPO/tools/shirudo-build/shirudo-build}"
		export BPM_OCI_CA_FILE="$W/ca.pem"
		export CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-clickhouse clickhouse-client"
	fi
	CLICKHOUSE_URL=${CLICKHOUSE_URL:-http://$CLICKHOUSE/} exec "$REPO/tools/xtop/dist/xtop"
	;;
*) echo "unknown stack command: $command" >&2; exit 2 ;;
esac
