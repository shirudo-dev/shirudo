# Field names

The names of the fields that more than one command shows, in text, in a
table and in JSON. A field gets one row; a command that shows it uses
the row's names. The last column lists the spellings the tree also
carries for the same field, which a change copies nowhere and a change
to that command brings in line.

- [Upatches](#upatches)
- [Certificates and keys](#certificates-and-keys)
- [Measurement](#measurement)
- [Packages](#packages)
- [Results](#results)

## Upatches

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Name of the upatch | `Name:` | NAME | `name` | `upatch info`, `upatch list`, `upatch get`, `upatch plan`, `upatch replay`, `status` | |
| Name under the signature | `Name:` under `Signed sections:` | | `signed_name` | `upatch info` | |
| Load or unload | `Type:` | TYPE | `type`, `load` or `unload` | `upatch info`, `upatch list` | `LOAD`, `UNLOAD-directive` in `upatch info` text |
| Payload kind | `Payload type:` | KIND, as TYPE is taken | `payload_type`, `bpf` or `java` | `upatch info`, `upatch list` | |
| Payload digest | `Payload sha256:` | PAYLOAD | `payload_sha256` | `upatch info`, `upatch get`, `upatch list`, `upatch plan`, `upatch replay` | |
| Payload an unload names | `Unload payload:` | | `unload_payload_sha256` | `upatch info` | |
| Path of the file | `Path:` | | `path` | `upatch info`, `upatch replay`, `keys` | `File:` in `upatch info` |
| Path of an attach recording | `Recording:` | | `recording` | `upatch replay` | |
| Size of the file | `File size:` | | `file_size` | `upatch info` | |
| Whether it is loaded | `Loaded:` | LOADED | `loaded` | `upatch list` | |
| Whether it is archived | `Archived:` | | `archived` | `upatch list` | |
| Where a program attaches | `Location:` | LOCATION | `location` | `upatch get`, `status` | |
| Runs the kernel skipped | `Missed runs:` | MISSED | `missed_runs` | `upatch get`, `status` | |
| Kernel program ID | `Program ID:` | | `program_id` | `upatch get` | `prog_id` in `upatch get` JSON |
| Function of a program, with its ELF section | `Program:`, the section in parentheses | | `name` and `section` in a program object | `upatch info` | |
| Function of an attach script that returns the body of its log record | `Export:`, `none` without one | | `export` in the attach script object, `null` without one | `upatch info` | |
| Names of the upatches whose tcx programs a tcx program runs before | `Runs before:`, a line for each | | `runs_before` in a program object, an array | `upatch info` | |
| Names of the upatches whose tcx programs a tcx program runs after | `Runs after:`, a line for each | | `runs_after` in a program object, an array | `upatch info` | |
| Upatch a map belongs to | `Upatch:` | UPATCH | `upatch` | `upatch map` | `Name:` in the map dump, whose JSON `name` is the map |
| Name of a map | `Map:` | MAP | `name` in a map object | `upatch map`, `upatch get` | |
| Capacity of a map | `Max entries:` | MAX ENTRIES | `max_entries` | `upatch map` | ENTRIES with `max=<n>` cells in the map list |
| Program a link of a plan names | | PROGRAM | `program` | an attach plan, `upatch plan`, the eventlog, `status` eventlog, `upatch get` | `program=<name>` in the DETAIL cell of `status` |
| Signed section of that program | | SECTION | `section` in a link object | `upatch get`, `upatch plan`, `upatch replay` | |
| What a plan asks for when a device refuses a link, or a path holds no file of a link's build | | ON REFUSAL | `on_refusal`, `fail` or `skip` | an attach plan, `upatch plan`, `upatch replay` | |
| Links of a plan on devices | `Links (<n>):` | | `links`, an array of link objects | `upatch plan`, `upatch replay` | |
| Links of a plan into files | `Uprobe links (<n>):`, only for a upatch with a uprobe program by plan | | `uprobe_links`, an array of link objects, always there | `upatch plan`, `upatch replay` | |
| Path of the file a link goes into | | FILE, the last column but REASON | `file` | an attach plan, `upatch plan`, `upatch replay`, `upatch get`, the link table of a keepalive | `?` and `null` for a link no plan names |
| GNU build ID a link's file must have | | BUILD ID | `build_id`, lower-case hex of all its bytes | an attach plan, `upatch plan`, `upatch replay`, `upatch get`, the link table of a keepalive | `?` and `null` for a link no plan names |
| File offset of a link's probe | | OFFSET | `offset`, a number | an attach plan, `upatch plan`, `upatch replay`, `upatch get`, the link table of a keepalive | an OFFSET cell is hex, `0x35920`; `offset 0x<n>` in messages |
| Cookie of a link | | COOKIE | `cookie`, a number | an attach plan, `upatch plan`, `upatch replay`, `upatch get`, the link table of a keepalive | a COOKIE cell is hex, `0x0` |
| Bytes a link expects at its offset | | | `expect`, lower-case hex, `null` without them | an attach plan (a string), `upatch plan`, `upatch replay` | |
| Map entries of a plan | `Map entries (<n>):` | MAP, KEY, VALUE | `map_entries`, an array of objects with `map`, and `key` and `value` in hex | `upatch plan`, `upatch replay` | a KEY or VALUE cell shows 32 bytes and `..` |
| Maps a plan owns | `Owned maps (<n>):` | | `owned_maps`, an array of names | `upatch plan`, `upatch replay` | |
| Policy labels of a plan | `Policy labels (<n>):` | PATH, BIT | `policy_labels`, an array of objects with `path` and `bit`, a number | an attach plan (`labels`), `upatch plan`, `upatch replay` | a BIT cell is hex, `0x4`; `<n> files lack a policy bit of its plan` in the DETAIL cell of `status` |
| Index of a device | | IFINDEX | `ifindex` | an attach plan, `upatch plan`, the eventlog, `status` eventlog, `upatch get` | `ifindex=<n>` in the DETAIL cell of `status`, `(ifindex %u)` in messages |
| Name of a device | | DEVICE | `device` | the eventlog, `status` eventlog, `upatch get` | `device=<name>` in the DETAIL cell of `status` |
| Device links of a upatch | `Device links (<n>):` | | `links`, an array of link objects | `upatch get` | `null` with the reason in `links_error` when they cannot be read |
| Links of a upatch into files | `Uprobe links (<n>):` | | `uprobe_links`, an array of link objects | `upatch get`, the link table of a keepalive | `null` with `links` in `upatch get`; left out of a link table without one |
| State of a link | | STATE | `state`: `attached`, `pending`, `refused`, `skipped`, `unplanned` or `away`; a link into a file is never `refused` or `away` | `upatch get` | |
| Place of an attached tcx link in the chain of its device, from 1 | | POSITION | `position` | `upatch get` | |
| Why a link is not attached | | REASON | `reason` | `upatch get` | for a device link the words `status` gives under `PlansApplied` |

## Certificates and keys

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| SHA-256 of the certificate's SPKI | `Fingerprint:` | FINGERPRINT | `fingerprint` | `keys`, `status`, `bpm key fingerprint`, `bpm key list`, `keys vouch`, `keys revoke` | `SPKI fingerprint:` and `spki_fingerprint` in `keys` cert and signing key; `spki_sha256_fingerprint` in the package format |
| SHA-256 of the certificate's DER | `Certificate sha256:` | | `cert_sha256` | `keys`, `status`, `init`, `keys revoke`, eventlog | `Fingerprint:` and `fingerprint` in `keys` cert; `sha256` in `keys` trusted set and `status` |
| Subject | `Subject:` | | `subject` | `keys`, `status` | |
| Issuer | `Issuer:` | | `issuer` | `keys` | |
| Key algorithm | `Algorithm:` | | `algorithm` | `keys`, `status` | `Public key:` in `keys` cert |
| Start of validity | `Not before:` | | `not_before` | `keys`, `status` | `Issued:` in `keys`, `issued` in `status` text |
| Keyring serial | `Serial:` | | `serial` | `keys`, `status` | `keyring_serial` in a `status` section |
| Serial `init` froze | `Frozen serial:` | | `frozen_serial` | `keys`, `status` | `serial_pinned`, `keyring_serial_pinned` in `status` |
| Key in a keyring | `Serial:`, `Description:` | SERIAL, DESCRIPTION | `serial`, `description` | `keys`, `status` | `key_serial`, `key_description` in `status`; `serial=` cells in `keys` text |

## Measurement

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Digest of the enrolled set | `Set digest:` | | `set_digest` | `attest predict`, `init`, `status` eventlog | `set_sha256` in the keepalive |
| Value of the measurement register | `Chain:` | | `chain` | `status`, `--expect-chain` | `tpm.chain_after` in the operation report, `register.value` in evidence, `register %s` in messages |
| Register after `init` | `Register at boot:` | | `register_at_boot` | `attest predict` | text `register_at_boot:` |
| Digest of an event | `Digest:` | DIGEST | `digest` | `status` eventlog | |
| Name of the register's NV index | `NV name:` | | `nv_name` | `status` | `Register name:` in `status` text |
| Root hash of the active config | `Root hash:` | | `root_hash` | `image status`, `status` | `Config root hash:` in `image status`; `config_root` in the keepalive |
| TPM resets so far | `Reset count:` | | `reset_count` | `image status`, `status` | `TPM reset count:` in `image status` |

## Packages

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Package name | `Name:` | NAME | `name` | `bpm list` | |
| Package version | `Version:` | VERSION | `version` | `bpm list` | |
| Where it came from | `Source:` | SOURCE | `source` | `bpm list` | |
| Manifest digest of a package | | | `manifest_digest` | `bpm tree show`, the signed index | the options `--package-digest` and `--base-digest` take it |

## Results

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Outcome of a check | `OK`, `FAIL`, `NOTE` marks | | `result`, `ok`, `fail` or `note` | `attest verify`, `attest challenge`, `init --check-only` | `ok` as a boolean in `init --check-only` |
| Outcome of the whole run | `verdict:` | | `verdict`, `ok` or `fail` | `attest verify`, `attest challenge` | `N of M passed` in `init --check-only` |
| Verdict on the host | `Status:` | | `status` | `status` | `verdict` in the keepalive |
| State of a condition | | STATUS | `status`, `OK`, `WARN` or `ALERT` | `status` | |
| Outcome of an operation | | | `result`, `ok` or `failed` | `--report` of `upatch load`, `unload`, `reconcile` | none in the `bpm tree sync` report |
| Failure category | | | `category` | `--report` of `upatch load`, `unload`, `reconcile`, the eventlog, `status` eventlog | `category=<word>` in the DETAIL cell of `status`, `(category: %s)` in messages |
| Format version | | | `schema` | every JSON document | missing in `image status` |
