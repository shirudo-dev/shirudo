#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t0008 -- .github/scripts/check-docs.sh: the options of a console
# example on every line of its command, under each name of the binary
# and of a generator, and none of another program's, the options of a
# command page against its parser, with a name taken from a help, a
# program's section and a script's subcommand, the whole of each field
# of a threat's fact box, a hook by its section, the programs and
# counters no threat names, the source files a proof reads or the
# coverage page lists as read by none, and a figure against its TikZ
# source, on a throwaway repository, and the tree itself.

cd "$(dirname "$0")/.."
. ./test-lib.sh
command -v git >/dev/null 2>&1 || test_skip_all "git not installed"
ROOT=$(cd .. && pwd)
S=$ROOT/.github/scripts/check-docs.sh
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
R=$W/repo
TM=Documentation/security/threat-model.rst
CLI=Documentation/reference/cli
COV=Documentation/contribute/testing/proof-coverage.rst

# A file with the given lines, each argument one line.
put() {
	f=$R/$1
	shift
	mkdir -p "$(dirname "$f")"
	printf '%s\n' "$@" >"$f"
}

# A tree the check passes: one fact box whose fields continue on a second
# line, two harnesses, one of which reads its file through a header.
good() {
	rm -rf "$R" && mkdir -p "$R" && git init -q "$R" &&
	put shirudo.c 'int main(void) { return 0; }' &&
	put builtin-upatch.c 'static const char *option = "--json";' &&
	put tools/shirudo-build/build.c 'int build;' &&
	put tools/gen-image/gen '#!/bin/sh' &&
	put tools/gen-initrd/gen '#!/bin/sh' &&
	put util/tamper.c 'static const struct point points[] = {' \
		'	[0] = { "Good", 1 },' '};' &&
	put util/integrity.c 'static const struct point points[] = {' \
		'	[0] = { "Kept", 1 },' '};' &&
	put util/read.c 'int read_one;' &&
	put util/chained.c 'int chained;' &&
	put util/unread.c 'int unread;' &&
	put bpf/guard.c 'SEC("lsm/file_open")' 'SEC("lsm.s/inode_setattr")' &&
	put bpf/lib/guard.h 'struct guard;' &&
	put testing/functional/build/t1001-one.sh '#!/bin/sh' &&
	put testing/proofs/cbmc/proofs.list 'first --unwind 1' 'second --unwind 1' &&
	put testing/proofs/cbmc/first.c '#include "proof.h"' \
		'#include "../../../util/read.c"' &&
	put testing/proofs/cbmc/model.h '#include "../../../util/chained.c"' &&
	put testing/proofs/cbmc/second.c '#include "proof.h"' '#include "model.h"' &&
	put testing/proofs/lean4/Shirudo/Model.lean 'theorem model : True := trivial' &&
	put Documentation/security/tamper-counters.rst '``Good``' &&
	put Documentation/security/integrity-counters.rst '``Kept``' &&
	put "$TM" ':Enforced at: ``lsm/file_open``,' \
		'   ``lsm.s/inode_setattr``' \
		':Counters: none for a first attempt,' \
		'   ``Good``, ``Kept``' \
		':Tests: ``t1001``' \
		':Proofs: ``first``,' \
		'   ``second``' &&
	put "$COV" '   * - ``first``' '   * - ``second``' \
		'   * - ``Shirudo.Model``' '' \
		'Files without a proof' '---------------------' '' \
		'   * - :src:`shirudo.c`, :src:`builtin-upatch.c`,' \
		'       :src:`tools/shirudo-build/build.c`,' \
		'       :src:`util/integrity.c`, :src:`util/tamper.c`,' \
		'       :src:`util/unread.c`' '' \
		'Not covered yet' '---------------'
}

check() {
	(cd "$R" && git add -A && sh "$S") >"$W/out" 2>"$W/err"
}

# The check fails and says so.
refuses() {
	! check && grep -qF "$1" "$W/err"
}

test_expect_success 'a tree whose fields continue on a second line passes' '
	good && check
'

# A page whose console block holds the given lines.
console() {
	put Documentation/start/run.rst '.. code-block:: console' '' "$@"
}

test_expect_success 'an option on a continuation line of a command is checked' '
	good && console "   \$ shirudo status \\" "       --json" &&
	check &&
	good && console "   \$ shirudo status \\" "       --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \\  " "       --bogus" &&
	refuses "no parser accepts --bogus"
'

test_expect_success 'only the lines of a shirudo command are checked' '
	good && console "   \$ shirudo status --json" "   --bogus" &&
	check &&
	good && console "   \$ make --bogus \\" "       --bogus" &&
	check &&
	good && console "   \$ make \\" "   \$ shirudo status --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \\" "   \$ make --bogus" &&
	check &&
	good && console "   \$ shirudo status \\" "" "   --bogus" &&
	check
'

q="'"

test_expect_success 'what a command hands to another program is not checked' '
	good && console "   \$ shirudo status --json \\" "       | jq --arg k v" &&
	check &&
	good && console "   \$ shirudo status && ls --color; ls --all" &&
	check &&
	good && console "   \$ shirudo status & ls --color" &&
	check &&
	good && console "   \$ shirudo status --json # --bogus" &&
	check &&
	good && console "   \$ shirudo status > \"\$(mktemp --tmpdir)\"" &&
	check &&
	good && console "   \$ shirudo status | grep -c \"\$(hostname)\" --color" &&
	check &&
	good && console "   \$ shirudo status | jq -r $q.a | select(.b)$q --arg k v" &&
	check
'

test_expect_success 'a quote hides a pipe, a list and a comment, and a redirect is none' '
	good && console "   \$ shirudo status \"a|b\" --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \"a; b\" --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \"a #b\" --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status ${q}a | b$q --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status $q--bogus$q \"--json\"" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status | jq $q--bogus$q" &&
	check &&
	good && console "   \$ shirudo status \`ls | wc -l\` --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status 2>&1 --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status <&3 --bogus" &&
	refuses "no parser accepts --bogus"
'

test_expect_success 'a placeholder hides a pipe, a list and a parenthesis' '
	good && console "   \$ shirudo status <a|b> --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status <a;b> <c&d> <e(f)> --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status <in | jq --arg k v >out" &&
	check
'

test_expect_success 'a shirudo command behind another is checked' '
	good && console "   \$ shirudo status | shirudo status --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ ls || shirudo status --bogus" &&
	check &&
	good && console "   \$ shirudo status || shirudo status --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \"\$(shirudo status --bogus | jq -r .a)\"" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \"\$(ls | jq --arg k v)\" --bogus" &&
	refuses "no parser accepts --bogus"
'

test_expect_success 'a command that ends inside a substitution goes on' '
	good && console "   \$ shirudo status \\" \
		"       \"\$(shirudo status --json |" \
		"          jq --arg k v)\" \\" "       --json" &&
	check &&
	good && console "   \$ shirudo status \\" \
		"       \"\$(shirudo status --json |" \
		"          jq --arg k v)\" \\" "       --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudo status \"\$(ls" "   \$ make --bogus" &&
	check
'

test_expect_success 'the binary is checked under its other names and a path' '
	good && console "   target# /usr/local/bin/shirudo status --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   target# shirudo-runtime status --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ ./shirudo-target status --bogus" &&
	refuses "no parser accepts --bogus" &&
	good && console "   \$ shirudoctl --bogus" "   \$ myshirudo --bogus" &&
	check &&
	good && console "   \$ SHIRUDO=build/shirudo make --bogus" &&
	check
'

test_expect_success 'a generator is checked against its script' '
	good && put tools/gen-initrd/gen "case \$1 in" "--kver) ;;" "esac" &&
	console "   target# shirudo-gen-initrd \\" "       --kver 7.4" \
		"   operator\$ /usr/libexec/shirudo/shirudo-gen-image --kver 7.4" &&
	check &&
	console "   target# shirudo-gen-initrd \\" "       --kverr 7.4" &&
	refuses "no parser accepts --kverr" &&
	console "   operator\$ tools/gen-image/shirudo-gen-image --bogus" &&
	refuses "no parser accepts --bogus"
'

# A tree with two command pages, a command that builds its name and so
# takes it from its help, and a program a page describes in a section
# titled with its name.
commands() {
	good &&
	put builtin-upatch.c 'static const char *option = "--json";' \
		'static const struct opt_spec list_opts[] = {' \
		'	[0] = { "--json", 0, 0, NULL, "x" },' '};' \
		'static const struct opt_spec op_opts[] = {' \
		'	[0] = { "--report", 0, 0, "<path>", "x" },' '};' \
		'static const struct help_section op_sections[] = {' \
		'	HELP_OPTIONS("options:", op_opts),' '};' \
		'static const struct help load_help = {' \
		'	.usage    = "shirudo upatch load [--report <path>] <file>",' \
		'	.sections = op_sections,' '};' \
		'	OPT_INIT(&p, "upatch list", list_opts, NULL, argc, argv, 1);' \
		'	OPT_INIT(&p, command, op_opts, help, argc, argv, 1);' &&
	put tools/gen-image/shirudo-gen-thing '#!/bin/sh' \
		'usage: shirudo-gen-thing --kver <version>' \
		'case $1 in' '--kver) ;;' '-h|--help) ;;' 'esac' &&
	put "$CLI/upatch-list.rst" 'shirudo upatch list' '===================' \
		'' 'Usage' '-----' '' '.. code-block:: none' '' \
		'   shirudo upatch list [--json]' '' 'Options' '-------' '' \
		'.. list-table::' '' '   * - ``--json``' '     - The JSON form.' &&
	put "$CLI/upatch-load.rst" 'shirudo upatch load' '===================' \
		'' 'Usage' '-----' '' '.. code-block:: none' '' \
		'   shirudo upatch load [--report <path>] <file>' &&
	put "$CLI/gen.rst" 'Generators' '==========' '' 'shirudo-gen-thing' \
		'-----------------' '' '.. code-block:: none' '' \
		'   shirudo-gen-thing --kver <version>'
}

test_expect_success 'a command page lists the options its parser takes' '
	commands && check &&
	commands && sed -i "s/ \[--json\]//; s/\`\`--json/\`\`--all/" \
		"$R/$CLI/upatch-list.rst" &&
	refuses "upatch list takes --json, which neither the usage nor an option table lists" &&
	grep -qF "lists --all, which none of upatch list parses" "$W/err"
'

test_expect_success 'a command that builds its name takes it from its help' '
	commands && sed -i "s/\"--report\"/\"--reportx\"/" "$R/builtin-upatch.c" &&
	refuses "upatch load takes --reportx, which neither the usage nor an option table lists" &&
	grep -qF "lists --report, which none of upatch load parses" "$W/err" &&
	commands && sed -i "/HELP_OPTIONS/d" "$R/builtin-upatch.c" &&
	refuses "builtin-upatch.c: line 15 builds the name of its command, and no help lists its option table"
'

test_expect_success 'a program is checked in the section titled with its name' '
	commands && sed -i "s/^--kver) ;;/&\n--kmod) ;;/" \
		"$R/tools/gen-image/shirudo-gen-thing" &&
	refuses "shirudo-gen-thing takes --kmod, which neither the usage nor an option table lists" &&
	commands && sed -i "s/--kver <version>\$/& --bogus/" "$R/$CLI/gen.rst" &&
	refuses "lists --bogus, which none of shirudo-gen-thing parses"
'

test_expect_success 'a script parses the subcommand its usage names' '
	commands && put tools/gen-image/shirudo-gen-other "#!/bin/sh" \
		"usage: shirudo image build <img> [--salt <hex>]" \
		"case \$1 in" "--salt) ;;" "esac" &&
	refuses "no page gives the usage of image build" &&
	grep -qF "no page gives the usage of shirudo-gen-other" "$W/err"
'

test_expect_success 'a command is held to its own page and needs one' '
	commands && put "$CLI/upatch.rst" "shirudo upatch" "==============" "" \
		"Usage" "-----" "" ".. code-block:: none" "" "   shirudo upatch list" &&
	check &&
	commands && rm "$R/$CLI/upatch-list.rst" &&
	refuses "no page gives the usage of upatch list"
'

test_expect_success 'a hook on a continuation line is checked, by its section' '
	good && sed -i "s|lsm.s/inode_setattr|lsm.s/inode_setattrx|" "$R/$TM" &&
	refuses "no BPF program has the section lsm.s/inode_setattrx" &&
	good && sed -i "s|lsm.s/inode_setattr|lsm/inode_setattr|" "$R/$TM" &&
	refuses "no BPF program has the section lsm/inode_setattr"
'

test_expect_success 'a counter and a proof on a continuation line are checked' '
	good && sed -i "s|\`\`Good\`\`|\`\`Goodx\`\`|" "$R/$TM" &&
	refuses "no counter is named Goodx" &&
	good && sed -i "s|\`\`second\`\`|\`\`secondx\`\`|" "$R/$TM" &&
	refuses "no proof is named secondx"
'

test_expect_success 'an integrity counter needs its entry and a fact box' '
	good && put Documentation/security/integrity-counters.rst "none" &&
	refuses "no entry for the counter Kept" &&
	good && sed -i "s|, \`\`Kept\`\`||" "$R/$TM" &&
	refuses "no threat names the counter Kept"
'

test_expect_success 'every program and every counter stands in a fact box' '
	good && put bpf/guard.c "SEC(\"lsm/file_open\")" \
		"SEC(\"lsm.s/inode_setattr\")" "SEC(\"lsm/task_kill\")" &&
	refuses "no threat names the program lsm/task_kill" &&
	good && put util/tamper.c "static const struct point points[] = {" \
		"	[0] = { \"Good\", 1 }," "	[1] = { \"Other\", 1 }," "};" &&
	put Documentation/security/tamper-counters.rst "\`\`Good\`\`" "\`\`Other\`\`" &&
	refuses "no threat names the counter Other"
'

test_expect_success 'a source file is read by a proof or listed as read by none' '
	good && put util/new.c "int new_file;" &&
	refuses "no proof reads util/new.c and no line says why" &&
	good && put testing/proofs/cbmc/second.c "#include \"proof.h\"" &&
	refuses "no proof reads util/chained.c and no line says why"
'

test_expect_success 'the list names only source files no proof reads' '
	good && sed -i "s|:src:\`util/unread.c\`|:src:\`util/unread.c\`, :src:\`util/read.c\`|" "$R/$COV" &&
	refuses "a proof reads util/read.c, which the page lists as read by none" &&
	good && sed -i "s|:src:\`util/unread.c\`|:src:\`util/gone.c\`|" "$R/$COV" &&
	refuses "no source file is named util/gone.c" &&
	grep -qF "no proof reads util/unread.c and no line says why" "$W/err"
'

# The hash build.py records in the SVG of the figure $1, from the copy of
# build.py and the style in the throwaway tree.
figure_stamp() {
	(cd "$R" && python3 - "$1" <<'EOF'
import sys
from pathlib import Path
sys.path.insert(0, "Documentation/figures")
import build
print(build.digest(Path("Documentation/figures") / (sys.argv[1] + ".tex")))
EOF
	)
}

# A tree with one figure, f, whose SVG records the hash of its source.
with_figure() {
	good && mkdir -p "$R/Documentation/figures" &&
	cp "$ROOT/Documentation/figures/build.py" \
		"$ROOT/Documentation/figures/shirudo-figure.sty" \
		"$R/Documentation/figures/" &&
	put Documentation/figures/f.tex "% f" &&
	put Documentation/images/f.svg \
		"<svg><!-- Documentation/figures/f.tex, sha256 $(figure_stamp f) --></svg>"
}

test_expect_success 'a figure is what its TikZ source makes, and has one' '
	with_figure && check &&
	put Documentation/figures/f.tex "% f, changed" &&
	refuses "images/f.svg is not what figures/f.tex makes" &&
	with_figure && put Documentation/images/g.svg "<svg></svg>" &&
	refuses "images/g.svg has no source figures/g.tex"
'

test_expect_success 'the tree itself passes' '
	(cd "$ROOT" && sh "$S") >"$W/out" 2>"$W/err"
'

test_done
