#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Generate sandbox_policy of ci-sandbox as a raw BTF variable value.

The rules of each sandbox come from the input, the policy bit of each
sandbox and of each secret from the [[upatches.policy]] table of the
Beefile that has its name.
"""

import argparse
import ipaddress
from pathlib import Path
import re
import struct
import tomllib

SANDBOX_MAX = 32
NET_MAX = 128
UNIX_MAX = 32
# The kernel keeps a bound path with its NUL in the 108 bytes of sun_path.
PATH_MAX = 107
PATH_BYTES = 112
PORT_MAX = 65535
ENV_MAX = 32
# "<NAME>=" fills the 64 bytes the object compares.
ENV_NAME_MAX = 63
ENV_BYTES = 64
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The dynamic loader and bash run code that these variables name, and
# bash defines a function for each variable whose name starts with
# BASH_FUNC_, so no program gets one beside a listed variable.
LOADER_VARIABLES = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV")
LOADER_PREFIXES = ("BASH_FUNC_",)
SANDBOX_KEYS = {"network", "unix", "secrets", "environment"}
NETWORK_KEYS = {"to", "ports"}
MAPPED_V4 = ipaddress.ip_network("::ffff:0:0/96")


def strings(value, where):
	if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
		raise ValueError(f"{where}: expected an array of strings")
	return value


def policy_bits(beefile):
	"""The bit of every policy ID the Beefile declares."""
	with beefile.open("rb") as stream:
		upatches = tomllib.load(stream).get("upatches", [])
	bits = {}
	for upatch in upatches:
		for policy in upatch.get("policy", []):
			name, bit = policy.get("id"), policy.get("bit")
			# shirudo reads a bit as hexadecimal, TOML reads it as
			# decimal without 0x: only a one-hot value is the same bit
			# to both.
			if not isinstance(bit, int) or bit <= 0 or bit & (bit - 1) or bit >> 64:
				raise ValueError(f"{beefile}: policy {name}: write the bit as "
						 "one-hot hexadecimal with 0x")
			if bits.setdefault(name, bit) != bit:
				raise ValueError(f"{beefile}: policy {name} has two bits")
	return bits


def network(text, where):
	try:
		net = ipaddress.ip_network(text, strict=False)
	except ValueError as error:
		raise ValueError(f"{where}: {error}") from error
	if net.version == 4:
		address = int(MAPPED_V4.network_address) | int(net.network_address)
		net = ipaddress.ip_network((address, 96 + net.prefixlen))
	return net.network_address.packed, net.netmask.packed


def networks(names, sets, where):
	nets = []
	for name in strings(names, where):
		if name.startswith("@"):
			if name[1:] not in sets:
				raise ValueError(f"{where}: no [networks] entry {name[1:]}")
			members = strings(sets[name[1:]], f"networks.{name[1:]}")
		else:
			members = [name]
		nets.extend(network(member, where) for member in members)
	if not nets:
		raise ValueError(f"{where}: names no network")
	return nets


def port_range(value, where):
	"""A port, or "<first>-<last>"."""
	if isinstance(value, int) and not isinstance(value, bool):
		first = last = value
	elif isinstance(value, str) and value.count("-") == 1:
		try:
			first, last = (int(port) for port in value.split("-"))
		except ValueError as error:
			raise ValueError(f"{where}: {value!r} is not a port range") from error
	else:
		raise ValueError(f"{where}: {value!r} is neither a port nor a "
				 "\"<first>-<last>\" range")
	if not 0 <= first <= last <= PORT_MAX:
		raise ValueError(f"{where}: {value!r} is no port or range within "
				 f"0 to {PORT_MAX}")
	return first, last


def peer_rules(entries, sets, where):
	"""(address, mask, first port, last port) of every network rule."""
	if not isinstance(entries, list):
		raise ValueError(f"{where}: expected an array of tables")
	rules = []
	for index, entry in enumerate(entries):
		here = f"{where}[{index}]"
		if not isinstance(entry, dict):
			raise ValueError(f"{here}: expected a table with to and ports")
		unknown = set(entry) - NETWORK_KEYS
		if unknown:
			raise ValueError(f"{here}: unknown key {sorted(unknown)[0]}")
		if "to" not in entry:
			raise ValueError(f"{here}: has no to")
		ports = entry.get("ports", [f"0-{PORT_MAX}"])
		if not isinstance(ports, list) or not ports:
			raise ValueError(f"{here}.ports: expected an array of ports")
		ranges = [port_range(port, f"{here}.ports") for port in ports]
		for address, mask in networks(entry["to"], sets, f"{here}.to"):
			rules.extend((address, mask, first, last)
				     for first, last in ranges)
	return rules


def unix_peer(text, where):
	"""sun_path as the kernel keeps it for the address a server bound."""
	raw = text.encode()
	if b"\0" in raw or len(raw) < 2 or len(raw) > PATH_MAX:
		raise ValueError(f"{where}: {text!r} is not a socket address of "
				 f"2 to {PATH_MAX} bytes")
	if raw.startswith(b"@"):
		return b"\0" + raw[1:]
	if not raw.startswith(b"/"):
		raise ValueError(f"{where}: {text!r} is neither an absolute path nor "
				 "an abstract address that starts with @")
	return raw + b"\0"


def environment(table, bits, where):
	"""(name, policy bits of the programs bound to it) of each variable."""
	if not isinstance(table, dict):
		raise ValueError(f"{where}: expected a table of variable names")
	variables = []
	for name, programs in table.items():
		here = f"{where}.{name}"
		if not ENV_NAME.fullmatch(name) or len(name) > ENV_NAME_MAX:
			raise ValueError(f"{here}: a variable name is a letter or an "
					 "underscore, then letters, digits and underscores, "
					 f"at most {ENV_NAME_MAX} bytes")
		if name in LOADER_VARIABLES or name.startswith(LOADER_PREFIXES):
			raise ValueError(f"{here}: no program gets {name} beside a "
					 "listed variable")
		labels = 0
		for program in strings(programs, here):
			if program not in bits:
				raise ValueError(f"{here}: the Beefile has no policy "
						 f"{program}")
			labels |= bits[program]
		variables.append((name, labels))
	return variables


def read_policy(path, bits):
	with path.open("rb") as stream:
		config = tomllib.load(stream)
	unknown = set(config) - {"networks", "sandbox"}
	if unknown:
		raise ValueError(f"{path}: unknown table {sorted(unknown)[0]}")
	sets = config.get("networks", {})
	policy = {"sandboxes": 0, "net_enforced": 0, "unix_enforced": 0,
		  "env_enforced": 0, "secret": [], "net": {}, "unix": {},
		  "env": {}, "loaders": {}}
	for name, sandbox in config.get("sandbox", {}).items():
		where = f"{path}: sandbox.{name}"
		if name not in bits:
			raise ValueError(f"{where}: the Beefile has no policy {name}")
		unknown = set(sandbox) - SANDBOX_KEYS
		if unknown:
			raise ValueError(f"{where}: unknown key {sorted(unknown)[0]}")
		bit = bits[name]
		policy["sandboxes"] |= bit
		if "network" in sandbox:
			policy["net_enforced"] |= bit
			for rule in peer_rules(sandbox["network"], sets, f"{where}.network"):
				policy["net"][rule] = policy["net"].get(rule, 0) | bit
		if "unix" in sandbox:
			policy["unix_enforced"] |= bit
			for peer in strings(sandbox["unix"], f"{where}.unix"):
				rule = unix_peer(peer, f"{where}.unix")
				policy["unix"][rule] = policy["unix"].get(rule, 0) | bit
		labels = 0
		for secret in strings(sandbox.get("secrets", []), f"{where}.secrets"):
			if secret not in bits:
				raise ValueError(f"{where}.secrets: the Beefile has no "
						 f"policy {secret}")
			# Its tasks could then not open the files that start them.
			if secret == name:
				raise ValueError(f"{where}.secrets: a sandbox cannot name "
						 "its own files as secrets")
			labels |= bits[secret]
		if labels:
			policy["secret"].append((bit, labels))
		variables = environment(sandbox.get("environment", {}), bits,
					f"{where}.environment")
		if variables:
			policy["env_enforced"] |= bit
			for name, labels in variables:
				rule = ((name + "=").encode(), labels)
				policy["env"][rule] = policy["env"].get(rule, 0) | bit
			for text in ([name + "=" for name in LOADER_VARIABLES] +
				     list(LOADER_PREFIXES)):
				rule = text.encode()
				policy["loaders"][rule] = policy["loaders"].get(rule, 0) | bit
	return policy


def table(entries, limit, size, what):
	if len(entries) > limit:
		raise ValueError(f"{len(entries)} {what}; the object holds {limit}")
	return b"".join(entries).ljust(limit * size, b"\0")


def env_rule(text, sandboxes, programs):
	"""A name or prefix as the object compares it, zero-padded, and the
	mask of its bytes.
	"""
	return struct.pack(f"<QQ{ENV_BYTES}s{ENV_BYTES}s", sandboxes, programs,
			   text, b"\xff" * len(text))


def encode(policy):
	"""struct sandbox_policy of ci-sandbox.bpf.c, little-endian."""
	secrets = [struct.pack("<QQ", bit, labels) for bit, labels in policy["secret"]]
	nets = [struct.pack("<Q16s16sHH4x", sandboxes, address, mask, first, last)
		for (address, mask, first, last), sandboxes
		in sorted(policy["net"].items())]
	peers = [struct.pack(f"<QI4x{PATH_BYTES}s", sandboxes, len(path), path)
		 for path, sandboxes in sorted(policy["unix"].items())]
	envs = [env_rule(text, sandboxes, programs)
		for (text, programs), sandboxes in sorted(policy["env"].items())]
	env_loaders = 0
	for text, sandboxes in policy["loaders"].items():
		env_loaders |= 1 << len(envs)
		envs.append(env_rule(text, sandboxes, 0))
	secret_enforced = 0
	for bit, _labels in policy["secret"]:
		secret_enforced |= bit
	env_rules = table(envs, ENV_MAX, 16 + 2 * ENV_BYTES,
			  "environment variables and prefixes")
	header = struct.pack("<QQQQQQIIII", policy["sandboxes"],
			     policy["net_enforced"], policy["unix_enforced"],
			     secret_enforced, policy["env_enforced"], env_loaders,
			     len(secrets), len(nets), len(peers), len(envs))
	return (header + table(secrets, SANDBOX_MAX, 16, "sandboxes with secrets") +
		table(nets, NET_MAX, 48, "network and port rules") +
		table(peers, UNIX_MAX, 16 + PATH_BYTES, "Unix socket addresses") +
		env_rules)


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--input", required=True, type=Path)
	parser.add_argument("--symbol", required=True)
	parser.add_argument("--output", required=True, type=Path)
	parser.add_argument("--beefile", type=Path, default=Path("Beefile"))
	args = parser.parse_args()
	try:
		if args.symbol != "sandbox_policy":
			raise ValueError(f"unsupported symbol: {args.symbol}")
		policy = read_policy(args.input, policy_bits(args.beefile))
		args.output.write_bytes(encode(policy))
	except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
		parser.error(str(error))
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
