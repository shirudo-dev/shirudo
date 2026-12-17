#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/check-docs.sh -- check Documentation/ against the tree:
# every option a console example passes to shirudo or to one of its
# generators exists in a parser, the usage and option tables of each
# command page list the options its parser takes and no other, every
# command that takes an option has such a page, every failure category
# the code emits, every tamper and integrity counter and every proof has
# its entry in the reference, every hook, counter, test, proof and unit
# a page names exists, every LSM program and counter stands in the fact
# box of a threat, every source file is read by a proof or listed as
# read by none, and every figure is what its TikZ source makes.
#
#   .github/scripts/check-docs.sh
#
# Runs from anywhere inside the checkout.

set -eu

cd "$(git rev-parse --show-toplevel)"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Loops on the right of a pipe run in subshells, so findings go to a file.
report() {
	printf '%s: %s\n' "$1" "$2" >>"$work/errors"
	if [ -n "${GITHUB_ACTIONS:-}" ]; then
		printf '::error file=%s::%s\n' "$1" "$2"
	fi
	printf '%s: %s\n' "$1" "$2" >&2
}

find Documentation -name '*.rst' -not -path 'Documentation/output*' \
	-not -path 'Documentation/contribute/code/coding-style.rst' | sort >"$work/pages"

# The options of the command lines in console blocks, by page. A command
# line ending in a backslash is joined to the next, as the shell does,
# and so is one with blanks after the backslash, which a reader pastes
# all the same, and one that ends inside a quote or a substitution or
# after a pipe. Only a command is joined: a backslash that ends any
# other line of a page would take the prompt of the next one with it,
# and a command ends at the next prompt or blank line whatever it ends
# in, as that one starts another. What a command hands to another
# program, after a pipe, in a list or in a substitution, is not
# shirudo's, and neither is a comment; a quote hides all of these, and
# so does a placeholder such as <a|b>. shirudo is the binary under each
# name it is installed as, with or without a path, and the image and
# initrd generators, whose scripts are among the parsers below. A path
# holds no =: NAME=dir/shirudo sets a variable for another command.
shirudo='([^ \t=]*/)?shirudo(-runtime|-target|-gen-[a-z]+)?( |$)'
while IFS= read -r page; do
	awk -v prompt="^[ \t]+(operator[$]|target#|[$]|#) $shirudo" \
	    -v first="^[ \t]*$shirudo" '
	# What of a command line shirudo runs, and in unfinished whether
	# the line ends where the shell would read on. keep[d] says whether
	# the command at nesting depth d is shirudo, quoted[d] whether it
	# stands in double quotes there, and closing[d] what ends the depth.
	function shirudo_only(line,    c, d, from, i, len, next_c, prev_c,
			      start, text) {
		sub(/^[ \t]+[a-z]*[$#] /, "", line)
		len = length(line)
		d = 0
		quoted[0] = 0
		closing[0] = ""
		start = 1
		for (i = 1; i <= len; i++) {
			c = substr(line, i, 1)
			next_c = substr(line, i + 1, 1)
			prev_c = i > 1 ? substr(line, i - 1, 1) : " "
			if (start) {
				keep[d] = substr(line, i) ~ first
				start = 0
			}
			if (c == "\\") {
				i++
			} else if (c == "\047" && !quoted[d]) {
				from = ++i
				while (i <= len && substr(line, i, 1) != "\047")
					i++
				if (i > len) {
					unfinished = 1
					return text
				}
				if (keep[d])
					text = text substr(line, from, i - from)
			} else if (c == "\"") {
				quoted[d] = !quoted[d]
			} else if (d && !quoted[d] && c == closing[d]) {
				d--
				text = text " "
			} else if (c == "$" && next_c == "(" || c == "`" ||
				   c == "(" && !quoted[d]) {
				if (c == "$")
					i++
				d++
				closing[d] = c == "`" ? "`" : ")"
				quoted[d] = 0
				start = 1
				text = text " "
			} else if (quoted[d]) {
				if (keep[d])
					text = text c
			} else if (match(substr(line, i), /^<[^ \t\n<>]+>/)) {
				if (keep[d])
					text = text substr(line, i, RLENGTH)
				i += RLENGTH - 1
			} else if (c == "#" && prev_c ~ /[ \t\n]/) {
				while (i < len && next_c != "\n") {
					i++
					next_c = substr(line, i + 1, 1)
				}
			} else if (c == "|" || c == ";" || c == "\n" ||
				   c == "&" && prev_c !~ /[<>]/ && next_c != ">") {
				if (next_c == c && c != ";")
					i++
				start = 1
				text = text " "
			} else if (keep[d]) {
				text = text c
			}
		}
		unfinished = d || quoted[0] || line ~ /(\||&&)[ \t]*$/
		return text
	}
	function finish() {
		print shirudo_only(command)
		command = ""
		joined = 0
	}
	joined && /^[ \t]*$|^[ \t]+(operator\$|target#|\$|#) / { finish() }
	!joined && $0 !~ prompt { next }
	{
		continued = sub(/\\[ \t]*$/, "")
		command = command $0
		if (!continued) {
			shirudo_only(command)
			if (unfinished)
				command = command "\n"
		}
		joined = continued || unfinished
		if (!joined)
			finish()
	}
	END { if (joined) finish() }' "$page" |
		grep -oE -- '--[a-z0-9][a-z0-9-]*' | sort -u |
		sed "s|^|$page |"
done <"$work/pages" >"$work/options"

cat shirudo.c builtin-*.c tools/shirudo-build/*.c tools/gen-image/* \
	tools/gen-initrd/* >"$work/parsers"
while read -r page option; do
	grep -qF -- "\"$option" "$work/parsers" ||
		grep -qE -- "(^|[^a-z0-9-])$option([^a-z0-9-]|\$)" \
			tools/gen-image/* tools/gen-initrd/* ||
		report "$page" "no parser accepts $option"
done <"$work/options"

# The options each command parses, one "<command>\t<option>" line each
# and "<command>\t" for every command. An OPT_INIT() or opt_init() call
# names the command and its opt_spec table. A call that builds the name
# takes it from the usage of each help whose sections list that table,
# and one whose table no help lists is reported.
awk '
	function command_of(text,    n, w, i, out) {
		n = split(text, w, /[ \t]+/)
		for (i = 2; i <= n && w[i] ~ /^[a-z][a-z-]*$/; i++)
			out = out (out == "" ? "" : " ") w[i]
		return out
	}
	function help_table(line,    t) {
		if (!match(line, /HELP_OPTIONS\([^,]*, *[A-Za-z_0-9]+/))
			return ""
		t = substr(line, RSTART, RLENGTH)
		sub(/.*, */, "", t)
		return " " file ":" t
	}
	FNR == 1 { file = FILENAME }
	/^static const struct opt_spec [A-Za-z_0-9]+\[\] = \{/ {
		table = $5
		sub(/\[\]$/, "", table)
		table = file ":" table
		in_table = 1
		next
	}
	in_table && /^\};/ { in_table = 0; next }
	in_table {
		line = $0
		while (match(line, /"--[a-z0-9][a-z0-9-]*"/)) {
			opts[table] = opts[table] " " \
				substr(line, RSTART + 1, RLENGTH - 2)
			line = substr(line, RSTART + RLENGTH)
		}
		next
	}
	/^static const struct help_section [A-Za-z_0-9]+\[\] = \{/ {
		sections = $5
		sub(/\[\]$/, "", sections)
		sections = file ":" sections
		in_sections = 1
		next
	}
	in_sections && /^\};/ { in_sections = 0; next }
	in_sections { listed[sections] = listed[sections] help_table($0); next }
	/^static const struct help [A-Za-z_0-9]+ = \{/ {
		help = file ":" $5
		in_help = 1
		next
	}
	in_help && /^\};/ { in_help = 0; next }
	in_help {
		if (match($0, /\.usage *= *"shirudo [^"\\]*/)) {
			text = substr($0, RSTART, RLENGTH)
			sub(/^[^"]*"/, "", text)
			usage[help] = command_of(text)
		}
		if (match($0, /\.sections *= *[A-Za-z_0-9]+,/)) {
			sections = substr($0, RSTART, RLENGTH - 1)
			sub(/.*= */, "", sections)
			names[help] = file ":" sections
		}
		listed[help] = listed[help] help_table($0)
		next
	}
	match($0, /(OPT_INIT|opt_init)\(&?[a-z_]+, *"[a-z -]+", *[A-Za-z_0-9]+/) {
		call = substr($0, RSTART, RLENGTH)
		sub(/^[^"]*"/, "", call)
		command = call
		sub(/".*/, "", command)
		sub(/^[^,]*, */, "", call)
		uses[command] = call == "NULL" ? "" : file ":" call
		next
	}
	match($0, /(OPT_INIT|opt_init)\(&?[a-z_]+, *[a-z_]+, *[A-Za-z_0-9]+/) {
		call = substr($0, RSTART, RLENGTH)
		sub(/^.*, */, "", call)
		if (call != "NULL")
			built[file ":" call] = file ":" FNR
	}
	END {
		for (help in usage) {
			tables = listed[help] listed[names[help]] " "
			for (table in built) {
				if (usage[help] == "" || !index(tables, " " table " "))
					continue
				uses[usage[help]] = table
				found[table] = 1
			}
		}
		for (table in built)
			if (!found[table])
				printf "?\t%s\n", built[table]
		for (command in uses) {
			printf "%s\t\n", command
			n = split(opts[uses[command]], list, " ")
			for (i = 1; i <= n; i++)
				printf "%s\t%s\n", command, list[i]
		}
	}' shirudo.c builtin-*.c tools/shirudo-build/*.c >"$work/commands"
grep '^?	' "$work/commands" | cut -f2 | while IFS= read -r call; do
	report "${call%:*}" "line ${call##*:} builds the name of its command, and no help lists its option table"
done

# A generator script parses its options in a case statement. Each one
# whose usage line names shirudo is a program, which a page describes in
# a section titled with its name, and the parser of the subcommand its
# usage names, as shirudo-gen-verity is of image build.
for script in tools/gen-image/* tools/gen-initrd/*; do
	grep -q '^usage: shirudo' "$script" || continue
	program=${script##*/}
	printf '%s\n' "$program" >>"$work/programs"
	subcommand=$(awk '/^usage: shirudo / {
		n = split($0, w, /[ \t]+/)
		for (i = 3; i <= n && w[i] ~ /^[a-z][a-z-]*$/; i++)
			out = out (out == "" ? "" : " ") w[i]
		print out
		exit
	}' "$script")
	grep -oE '^[[:space:]]*(-[a-zA-Z][|])?--[a-z0-9][a-z0-9-]*([|]-[a-zA-Z])?[)]' "$script" |
		grep -oE -- '--[a-z0-9][a-z0-9-]*' >"$work/script_options" || :
	for command in "$program" "$subcommand"; do
		[ -n "$command" ] || continue
		printf '%s\t\n' "$command"
		sed "s|^|$command	|" "$work/script_options"
	done
done >>"$work/commands"
touch "$work/programs"
grep -vE '^[?]	|	--(help|list-opts|list-cmds)$' "$work/commands" |
	sort -u >"$work/parsed"

# What a command page, or the section of a program on it, says of
# options: "cmd <command>" for each command its usage names, and "listed
# <option>" for each option of the usage and of the first column of an
# option table. The usage is the code of the section Usage, the first
# code block of a program's section, and a block of shirudo-build lines
# anywhere.
page_options() {
	awk -v only="$2" '
	function command_of(line,    n, w, i, out) {
		sub(/^[ \t]+/, "", line)
		n = split(line, w, /[ \t]+/)
		if (w[1] == "shirudo" || w[1] == "shirudo-build") {
			for (i = 2; i <= n && w[i] ~ /^[a-z][a-z-]*$/; i++)
				out = out (out == "" ? "" : " ") w[i]
			return out
		}
		return w[1] ~ /^shirudo-gen-/ ? w[1] : ""
	}
	function listed(line) {
		while (match(line, /--[a-z0-9][a-z0-9-]*/)) {
			print "listed", substr(line, RSTART, RLENGTH)
			line = substr(line, RSTART + RLENGTH)
		}
	}
	function take(line,    usage) {
		if (only != "" && section != only)
			return
		if (line ~ /^\.\. code-block::/) {
			block = 1
			blocks++
			helper = ""
			return
		}
		if (block && line !~ /^[ \t]/ && line != "")
			block = 0
		if (block && helper == "" && line != "")
			helper = line ~ /^   shirudo-build / ? "yes" : "no"
		usage = only == "" ? section == "Usage" : blocks == 1
		if (block && (usage || helper == "yes")) {
			if (line ~ /^   [^ ]/ && command_of(line) != "")
				print "cmd", command_of(line)
			listed(line)
		}
		if (line ~ /^ +\* - / && (only != "" || section ~ /[Oo]ptions$/))
			listed(line)
	}
	have && /^[-~=^]+$/ && length($0) >= length(buf) && buf ~ /^[^ \t]/ {
		section = buf
		have = 0
		block = 0
		blocks = 0
		next
	}
	{
		if (have)
			take(buf)
		buf = $0
		have = 1
	}
	END { if (have) take(buf) }' "$1"
}

# The command of a page titled "shirudo <command>" is held to that page
# alone, not to an overview page whose usage names it too.
for page in Documentation/reference/cli/*.rst; do
	[ -f "$page" ] || continue
	awk 'NR > 1 && /^=+$/ { print prev; exit } { prev = $0 }' "$page" |
		sed -n "s|^shirudo \\(.*\\)\$|\\1	$page|p"
done >"$work/titles"

# Every option a command of the page parses stands in its usage or an
# option table, and they list no option that none of them parses.
check_page_options() {
	page_options "$1" "$2" >"$work/page"
	sed -n 's/^cmd //p' "$work/page" | sort -u | while IFS= read -r command; do
		owner=$(awk -F '\t' -v c="$command" '$1 == c { print $2 }' "$work/titles")
		[ -z "$owner" ] || [ "$owner" = "$1" ] || continue
		# A usage line may go on with a word that is no subcommand.
		while [ -n "$command" ] &&
		      ! grep -q "^$command	" "$work/parsed"; do
			case $command in
			*' '*) command=${command% *} ;;
			*) command= ;;
			esac
		done
		[ -z "$command" ] || printf '%s\n' "$command"
	done | sort -u >"$work/page_commands"
	[ -s "$work/page_commands" ] || return 0
	: >"$work/page_parsed"
	while IFS= read -r command; do
		awk -F '\t' -v c="$command" '$1 == c && $2 != ""' "$work/parsed" |
			cut -f2 | tee -a "$work/page_parsed" |
			while IFS= read -r option; do
			grep -qxF "listed $option" "$work/page" ||
				report "$1" "$command takes $option, which neither the usage nor an option table lists"
		done
	done <"$work/page_commands"
	commands=$(sed 's/^/, /' "$work/page_commands" | tr -d '\n')
	sed -n 's/^listed //p' "$work/page" | sort -u | while IFS= read -r option; do
		case $option in
		--help|--list-opts|--list-cmds) continue ;;
		esac
		grep -qxF -- "$option" "$work/page_parsed" ||
			report "$1" "lists $option, which none of ${commands#, } parses"
	done
}
for page in Documentation/reference/cli/*.rst; do
	[ -f "$page" ] || continue
	check_page_options "$page" ""
	while IFS= read -r program; do
		check_page_options "$page" "$program"
	done <"$work/programs"
done

# Every command that takes an option has a page whose usage names it.
for page in Documentation/reference/cli/*.rst; do
	[ -f "$page" ] || continue
	page_options "$page" ""
	while IFS= read -r program; do
		page_options "$page" "$program"
	done <"$work/programs"
done | sed -n 's/^cmd //p' | sort -u >"$work/documented"
grep -E '	--' "$work/parsed" | cut -f1 | sort -u | while IFS= read -r command; do
	grep -qxF "$command" "$work/documented" ||
		report Documentation/reference/cli "no page gives the usage of $command"
done

# Every failure category the code emits has an entry.
categories=Documentation/reference/failure-categories.rst
{
	grep -ohE 'rep_fail\([^,]+, "[a-z_]+", "[a-z_]+"' builtin-*.c util/*.c |
		sed -E 's/.*"([a-z_]+)"$/\1/'
	grep -ohE '(cat|category) = "[a-z_]+"' builtin-*.c util/*.c |
		sed -E 's/.*"([a-z_]+)"$/\1/'
	sed -n '/^static const char \*cat_from_load_errno/,/^}/p' builtin-upatch.c |
		grep -oE 'return "[a-z_]+"' | sed -E 's/.*"([a-z_]+)"$/\1/'
} | sort -u >"$work/categories"
while IFS= read -r category; do
	grep -qF "\`\`$category\`\`" "$categories" ||
		report "$categories" "no entry for the emitted category $category"
done <"$work/categories"

# Every tamper and integrity counter has an entry on its page, and a
# page names no other.
counter_names() {
	grep -oE '= \{ "[A-Za-z]+",' "$1" | sed -E 's/.*"([A-Za-z]+)".*/\1/' |
		sort -u
}
counter_names util/tamper.c >"$work/tamper_counters"
counter_names util/integrity.c >"$work/integrity_counters"
sort -u "$work/tamper_counters" "$work/integrity_counters" >"$work/counters"
for kind in tamper integrity; do
	counters=Documentation/security/$kind-counters.rst
	while IFS= read -r counter; do
		grep -qF "\`\`$counter\`\`" "$counters" ||
			report "$counters" "no entry for the counter $counter"
	done <"$work/${kind}_counters"
done

# A field of a fact box, with the lines that continue it, as one line.
field() {
	awk -v name=":$1:" '
		index($0, name) == 1 { on = 1; printf "%s", $0; next }
		on && /^[ \t]+[^ \t]/ { printf " %s", $0; next }
		on { print ""; on = 0 }
		END { if (on) print "" }' "$2"
}

# The hooks and counters a threat fact box names exist. A hook is named
# by its section, which says whether the program is sleepable.
grep -ohE 'SEC\("lsm(\.s)?/[a-z_]+"\)' bpf/*.c bpf/lib/*.h |
	sed -E 's/SEC\("(.*)"\)/\1/' | sort -u >"$work/hooks"
while IFS= read -r page; do
	field 'Enforced at' "$page" | grep -oE '``lsm(\.s)?/[a-z_]+``' |
		tr -d '`' | sort -u | while IFS= read -r hook; do
		grep -qxF "$hook" "$work/hooks" ||
			report "$page" "no BPF program has the section $hook"
	done
	field Counters "$page" | grep -oE '``[A-Za-z]+``' |
		tr -d '`' | sort -u | while IFS= read -r counter; do
		grep -qx "$counter" "$work/counters" ||
			report "$page" "no counter is named $counter"
	done
done <"$work/pages"

# Every LSM program and every counter stands in the fact box of some
# threat. A page without one is no error of the loop.
threats=Documentation/security/threat-model.rst
while IFS= read -r page; do
	field 'Enforced at' "$page" | grep -oE '``lsm(\.s)?/[a-z_]+``' || :
done <"$work/pages" | tr -d '`' | sort -u >"$work/named_hooks"
while IFS= read -r hook; do
	grep -qxF "$hook" "$work/named_hooks" ||
		report "$threats" "no threat names the program $hook"
done <"$work/hooks"
while IFS= read -r page; do
	field Counters "$page" | grep -oE '``[A-Za-z]+``' || :
done <"$work/pages" | tr -d '`' | sort -u >"$work/named_counters"
while IFS= read -r counter; do
	grep -qx "$counter" "$work/named_counters" ||
		report "$threats" "no threat names the counter $counter"
done <"$work/counters"

# Every test id a page names exists under testing/.
find testing -name 't[0-9][0-9][0-9][0-9]-*' | sed -E 's|.*/(t[0-9]{4}).*|\1|' |
	sort -u >"$work/tests"
while IFS= read -r page; do
	grep -oE '``t[0-9]{4}[a-z0-9-]*``' "$page" | tr -d '`' | cut -c1-5 |
		sort -u | while IFS= read -r test; do
		grep -qx "$test" "$work/tests" ||
			report "$page" "no test is numbered $test"
	done
done <"$work/pages"

# Every proof has a row on the coverage page, and a fact box names only
# proofs that exist.
coverage=Documentation/contribute/testing/proof-coverage.rst
grep -v '^[[:space:]]*\(#\|$\)' testing/proofs/cbmc/proofs.list |
	awk '{ print $1 }' >"$work/proofs"
for model in testing/proofs/lean4/Shirudo/*.lean; do
	model=${model##*/}
	printf 'Shirudo.%s\n' "${model%.lean}"
done >>"$work/proofs"
while IFS= read -r proof; do
	grep -qF "* - \`\`$proof\`\`" "$coverage" ||
		report "$coverage" "no row for the proof $proof"
done <"$work/proofs"
while IFS= read -r page; do
	field Proofs "$page" | grep -oE '``[A-Za-z0-9.-]+``' | tr -d '`' |
		sort -u | while IFS= read -r proof; do
		grep -qx "$proof" "$work/proofs" ||
			report "$page" "no proof is named $proof"
	done
done <"$work/pages"

# The tree files a harness includes, through another harness too.
harness_reads() {
	grep -oE '^#include "[^"]+"' "$1" | sed -E 's/^#include "(.*)"$/\1/' |
		while IFS= read -r inc; do
		case $inc in
		../../../*) printf '%s\n' "${inc#../../../}" ;;
		proof.h) ;;
		*)
			[ ! -e "testing/proofs/cbmc/$inc" ] ||
				harness_reads "testing/proofs/cbmc/$inc"
			;;
		esac
	done
}

# Every source file is read by a harness or listed on the coverage page
# as read by none, and no file is both.
for harness in testing/proofs/cbmc/*.c; do
	harness_reads "$harness"
done | sort -u >"$work/read"
sed -n '/^Files without a proof$/,/^Not covered yet$/p' "$coverage" |
	grep -oE ':src:`[^`]+\.c`' | sed -E 's/:src:`(.*)`/\1/' |
	sort -u >"$work/unread"
git ls-files 'util/*.c' 'builtin-*.c' shirudo.c 'tools/shirudo-build/*.c' |
	sort >"$work/sources"
while IFS= read -r source; do
	grep -qxF "$source" "$work/read" || grep -qxF "$source" "$work/unread" ||
		report "$coverage" "no proof reads $source and no line says why"
done <"$work/sources"
while IFS= read -r source; do
	grep -qxF "$source" "$work/sources" ||
		report "$coverage" "no source file is named $source"
	! grep -qxF "$source" "$work/read" ||
		report "$coverage" "a proof reads $source, which the page lists as read by none"
done <"$work/unread"

# Every unit a page names exists under systemd/.
while IFS= read -r page; do
	grep -oE 'shirudo(-[a-z0-9]+)*\.(service|timer)' "$page" | sort -u |
		while IFS= read -r unit; do
		[ -e "systemd/$unit" ] || [ -e "systemd/$unit.in" ] ||
			report "$page" "no unit is named $unit"
	done
done <"$work/pages"

# Every figure of Documentation/images/ is what its TikZ source makes,
# which build.py tells from the hash it recorded, without TeX. A tree
# without the script has no figures to check.
if [ -f Documentation/figures/build.py ] &&
   ! python3 Documentation/figures/build.py --check 2>"$work/figures"; then
	while IFS= read -r line; do
		report Documentation/figures "${line#figures: }"
	done <"$work/figures"
fi

printf 'docs: %s pages checked\n' "$(wc -l <"$work/pages")"
[ ! -s "$work/errors" ]
