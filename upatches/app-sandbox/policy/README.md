# app-sandbox-policy

The `app-sandbox-policy` package installs the `app-sandbox-policy`
upatch, the rules of the sandboxes of the `app-sandbox` upatch: what a
task in each sandbox executes, where it connects and which files it
does not write. It is a config upatch without programs. Its load puts
the rules in slot 0 of the `sandbox_slots` map of `app-sandbox`, and
its unload empties the slot, after which its sandboxes are restricted
only by the rules other slots hold for them.
A target loads it only while `app-sandbox` is loaded and signed by the
same key, and keeps `app-sandbox` loaded while it is.
`../README.md` describes the sandboxes and how to publish both.

## Write the rules

`sandbox.toml` names the bit of each policy, as the `Beefile` of
`app-sandbox` declares it, and gives the rules of the sandbox of that
name:

```toml
[policies]
apache = 0x1
apache-helpers = 0x4

[networks]
localnet = ["127.0.0.0/8", "10.0.0.0/8", "::1/128"]

[sandbox.apache]
exec = ["apache-helpers"]
network = ["@localnet", "192.0.2.10/32"]

[sandbox.apache.deny]
create = ["*.php"]
rename = ["*.php"]
write = ["*.php"]
```

| Key | Without it | With it |
|---|---|---|
| `exec` | The task executes anything. | It executes only files labeled with its own policy or with one of the policy IDs listed, each a policy of `[policies]`. `exec = []` allows its own files alone. |
| `network` | The task connects anywhere. | It connects and sends only to the networks listed, IPv4 or IPv6 in CIDR form, or `@<name>` for a list of `[networks]`. An IPv4 network also covers its IPv4-mapped IPv6 form. It creates no raw and no packet socket. `network = []` allows no IP peer. |
| `deny.create` | | It creates no file, directory, device, symbolic link or hard link with a matching name. |
| `deny.rename` | | It renames no file from or to a matching name. |
| `deny.write` | | It opens no file with a matching name for writing and does not truncate one. |

A pattern is matched against the last component of the path. It is the
name itself, or holds one `*` for any run of bytes, and `?` for any one
byte, with at most 32 bytes on each side of the `*`.

A script is executed with its interpreter, and the kernel asks for
both: a sandbox with `exec` runs a script only when the script and its
interpreter are each labeled with a policy the sandbox allows.

The rules hold up to 32 sandboxes with `exec`, 128 networks and 64
patterns.

## Build

`gen_policy.py` turns `sandbox.toml` into the `sandbox_policy` variable
of the upatch when `shirudo bpm build` runs. It fails the build for a
sandbox without a bit in `[policies]`, a bit that is not one-hot or
that the `Beefile` of `app-sandbox` in the directory above gives
another policy or none, a sandbox it restricts with a bit outside 0x1
to 0x80, the bits of slot 0, a network or a pattern it cannot read and a
table it does not know. Read back what a build holds with:

```sh
shirudo bpm info data app-sandbox-policy-<version>.bee upatches/app-sandbox-policy.upatch
```

`--rodata-input sandbox=<file>` builds with other rules, and `shirudo
bpm config update` signs new rules into a package already built,
without compiling it again. That update runs `gen_policy.py` in the
package, where the `Beefile` of `app-sandbox` is not: it checks the
form of the bits, not that the programs label them.
