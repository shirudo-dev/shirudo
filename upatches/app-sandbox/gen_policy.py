#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Generate sandbox_policy or sandbox_files of app-sandbox as a raw BTF
variable value.

The input names the policies, each a bit and the files that carry it,
and the rules of the sandbox of each.
"""

import argparse
import ipaddress
from pathlib import Path
import struct
import tomllib

SANDBOX_MAX = 32
NET_MAX = 128
FIM_MAX = 64
GLOB_MAX = 32
FILE_MAX = 64
PATH_MAX = 255
OPS = {"create": 0x1, "rename": 0x2, "write": 0x4}
POLICY_KEYS = {"bit", "paths"}
SANDBOX_KEYS = {"exec", "network", "deny"}
MAPPED_V4 = ipaddress.ip_network("::ffff:0:0/96")


def strings(value, where):
	if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
		raise ValueError(f"{where}: expected an array of strings")
	return value


def label_path(path, where):
	"""A path as a target takes it in a label of an attach plan."""
	raw = path.encode()
	directory, _, name = raw.rpartition(b"/")
	if (not raw.startswith(b"/") or not name or b"\0" in raw or
	    len(raw) > PATH_MAX or b"*" in directory or b"?" in directory):
		raise ValueError(f"{where}: {path!r} is not an absolute path of at most "
				 f"{PATH_MAX} bytes with a file name, which alone may "
				 "hold '*' and '?'")
	return raw


def read_policies(config, path):
	"""The bit and the paths of every policy the input declares, by name."""
	policies, names = {}, {}
	for name, policy in config.get("policy", {}).items():
		where = f"{path}: policy.{name}"
		unknown = set(policy) - POLICY_KEYS
		if unknown:
			raise ValueError(f"{where}: unknown key {sorted(unknown)[0]}")
		bit = policy.get("bit")
		if not isinstance(bit, int) or bit <= 0 or bit & (bit - 1) or bit >> 64:
			raise ValueError(f"{where}: bit is not one of the 64 bits, as 0x1, "
					 "0x2 or 0x4")
		if names.setdefault(bit, name) != name:
			raise ValueError(f"{where}: policy {names[bit]} has the same bit")
		paths = [label_path(member, f"{where}.paths")
			 for member in strings(policy.get("paths"), f"{where}.paths")]
		if not paths or len(set(paths)) != len(paths):
			raise ValueError(f"{where}.paths: expected one path or more, "
					 "each once")
		policies[name] = (bit, paths)
	return policies


def network_rule(text, where):
	try:
		network = ipaddress.ip_network(text, strict=False)
	except ValueError as error:
		raise ValueError(f"{where}: {error}") from error
	if network.version == 4:
		address = int(MAPPED_V4.network_address) | int(network.network_address)
		network = ipaddress.ip_network((address, 96 + network.prefixlen))
	return network.network_address.packed, network.netmask.packed


def networks(names, sets, where):
	rules = []
	for name in strings(names, where):
		if name.startswith("@"):
			if name[1:] not in sets:
				raise ValueError(f"{where}: no [networks] entry {name[1:]}")
			members = strings(sets[name[1:]], f"networks.{name[1:]}")
		else:
			members = [name]
		rules.extend(network_rule(member, where) for member in members)
	return rules


def glob_rule(pattern, where):
	raw = pattern.encode()
	if not raw or b"/" in raw or b"\0" in raw or raw.count(b"*") > 1:
		raise ValueError(f"{where}: {pattern!r} is not a file name with at "
				 "most one '*'")
	prefix, star, suffix = raw.partition(b"*")
	if len(prefix) > GLOB_MAX or len(suffix) > GLOB_MAX:
		raise ValueError(f"{where}: {pattern!r} has more than {GLOB_MAX} "
				 "bytes on one side of its '*'")
	return prefix, suffix, bool(star)


def read_config(path):
	with path.open("rb") as stream:
		config = tomllib.load(stream)
	unknown = set(config) - {"networks", "policy", "sandbox"}
	if unknown:
		raise ValueError(f"{path}: unknown table {sorted(unknown)[0]}")
	return config


def read_policy(config, path):
	bits = {name: bit for name, (bit, _) in read_policies(config, path).items()}
	sets = config.get("networks", {})
	policy = {"sandboxes": 0, "exec_enforced": 0, "net_enforced": 0,
		  "exec": [], "net": {}, "fim": {}}
	for name, sandbox in config.get("sandbox", {}).items():
		where = f"{path}: sandbox.{name}"
		if name not in bits:
			raise ValueError(f"{where}: there is no policy {name}")
		unknown = set(sandbox) - SANDBOX_KEYS
		if unknown:
			raise ValueError(f"{where}: unknown key {sorted(unknown)[0]}")
		bit = bits[name]
		policy["sandboxes"] |= bit
		if "exec" in sandbox:
			allowed = bit
			for other in strings(sandbox["exec"], f"{where}.exec"):
				if other not in bits:
					raise ValueError(f"{where}.exec: there is no policy "
							 f"{other}")
				allowed |= bits[other]
			policy["exec_enforced"] |= bit
			policy["exec"].append((bit, allowed))
		if "network" in sandbox:
			policy["net_enforced"] |= bit
			for rule in networks(sandbox["network"], sets, f"{where}.network"):
				policy["net"][rule] = policy["net"].get(rule, 0) | bit
		deny = sandbox.get("deny", {})
		unknown = set(deny) - set(OPS)
		if unknown:
			raise ValueError(f"{where}.deny: unknown key {sorted(unknown)[0]}")
		for op, patterns in deny.items():
			for pattern in strings(patterns, f"{where}.deny.{op}"):
				rule = glob_rule(pattern, f"{where}.deny.{op}")
				sandboxes, ops = policy["fim"].get(rule, (0, 0))
				policy["fim"][rule] = (sandboxes | bit, ops | OPS[op])
	return policy


def table(entries, limit, size, what):
	if len(entries) > limit:
		raise ValueError(f"{len(entries)} {what}; the object holds {limit}")
	return b"".join(entries).ljust(limit * size, b"\0")


def encode(policy):
	"""struct sandbox_policy of app-sandbox.bpf.c, little-endian."""
	execs = [struct.pack("<QQ", bit, allowed) for bit, allowed in policy["exec"]]
	nets = [struct.pack("<Q16s16s", sandboxes, address, mask)
		for (address, mask), sandboxes in sorted(policy["net"].items())]
	fims = [struct.pack(f"<QBBBB4x{GLOB_MAX}s{GLOB_MAX}s", sandboxes, ops,
			    len(prefix), len(suffix), wildcard, prefix, suffix)
		for (prefix, suffix, wildcard), (sandboxes, ops)
		in sorted(policy["fim"].items())]
	header = struct.pack("<QQQIII4x", policy["sandboxes"],
			     policy["exec_enforced"], policy["net_enforced"],
			     len(execs), len(nets), len(fims))
	return (header + table(execs, SANDBOX_MAX, 16, "sandboxes with exec rules") +
		table(nets, NET_MAX, 40, "networks") +
		table(fims, FIM_MAX, 80, "file name patterns"))


def encode_files(policies):
	"""struct sandbox_files of app-sandbox.bpf.c, little-endian."""
	files = [struct.pack(f"<Q{PATH_MAX + 1}s", bit, path)
		 for bit, paths in sorted(policies.values()) for path in paths]
	return (struct.pack("<I4x", len(files)) +
		table(files, FILE_MAX, 8 + PATH_MAX + 1, "paths"))


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--input", required=True, type=Path)
	parser.add_argument("--symbol", required=True)
	parser.add_argument("--output", required=True, type=Path)
	args = parser.parse_args()
	try:
		config = read_config(args.input)
		if args.symbol == "sandbox_policy":
			value = encode(read_policy(config, args.input))
		elif args.symbol == "sandbox_files":
			value = encode_files(read_policies(config, args.input))
		else:
			raise ValueError(f"unsupported symbol: {args.symbol}")
		args.output.write_bytes(value)
	except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
		parser.error(str(error))
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
