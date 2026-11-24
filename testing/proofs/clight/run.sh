#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu

if [ "$#" -ne 1 ]; then
	printf 'usage: %s CLEAN_EXPORT_DIR\n' "$0" >&2
	exit 2
fi

clight_dir=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$clight_dir/../../.." && pwd)
models="$repo/testing/proofs/lean4"
clight_lib=$(cd "$1/.lake/build/lib/lean" && pwd)
scratch=$(mktemp -d "${SHIRUDO_CLIGHT_TMPDIR:-${TMPDIR:-/tmp}}/shirudo-clight.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

cd "$scratch"
mkdir -p sources Shirudo
(
	cd sources
	python3 "$clight_dir/extract.py" "$repo"
	if ! sha256sum --check --quiet "$clight_dir/sources.sha256"; then
		printf 'Clight source slices differ from the recorded export inputs\n' >&2
		exit 1
	fi
)

export LEAN_PATH="$clight_lib:$scratch"
for model in Hex Chain Number SemVer Events Measured TreeOverlap PinName ArchivePath JsonString \
	EventlogRecord AttestReplay; do
	lean --root="$models" -DwarningAsError=true \
		-o "Shirudo/$model.olean" "$models/Shirudo/$model.lean"
done

compile() {
	group=$1
	shift
	for module do
		lean --root="$clight_dir/$group" -DwarningAsError=true \
			-o "$module.olean" "$clight_dir/$group/$module.lean"
	done
}

compile generated archive_paths chain_history chain_upatch hex_encoder \
	json_reader MeasuredGenerated NumberWithShim pin_codec release_prefix \
	upatch_name utf8 FoldGenerated TagGenerated \
	hex_decode eventlog_member eventlog_types semver_compare attest_record attest_checks
compile generated attest_derived
compile generated prerelease_compare
compile generated semver_parse
compile generated attest_replay
compile generated eventlog_line
compile . Refinement RefinementSupport CStringSupport BufferSupport \
	ByteStoreSupport CallContextSupport TerminationSupport OverflowProof
compile hex HexRefinement HexTotal
compile eventlog MemberProof SetEntryProof RecordNames RecordParse \
	LineModel LineSetup LineContracts LineProof
compile attest RecordCapacity EpochProof DerivedProof RecordCommit RecordInit \
	RecordInitSlot RecordDerived
compile semver SemVerFallback PrereleaseProof SemVerParseSupport SemVerStep SemVerIdentifiers
compile utf8 Utf8Refinement
compile name NameRefinement
compile pin PinRun PinExec PinMemory PinDecode PinEncodeExec PinEncode
compile archive ArchiveSupport ArchiveMath ArchiveFlow ArchiveScan ArchiveRel \
	ArchiveMemberFlow ArchiveMember ArchiveTotal
compile release ReleaseProof
compile measured MeasuredLookup MeasuredEventScan MeasuredLayout \
	MeasuredEventBranches MeasuredUnload MeasuredCopies MeasuredEventMemory \
	MeasuredLoadFinish MeasuredEventResult MeasuredLoadResult MeasuredRefinement
compile number NumberRefinement NumberDigit NumberOperations NumberArithmetic \
	NumberValidation NumberCalculation NumberParser NumberEntry
compile semver SemVerNumber SemVerCore SemVerParts SemVerSuffix \
	SemVerParseRefinement SemVerReject
compile chain FoldProof TagProof
compile attest ReplaySupport ReplayMemory ReplayLoop ReplayProof InitDigestProof
compile history HistoryAll
compile upatch-event UpatchEventRefinement
compile json JsonEmitProof JsonNibbleProof JsonHex4Proof JsonUtf8EmitProof \
	JsonReaderProof JsonRawProof JsonBufferProof JsonLoopProof JsonEscapeProof \
	JsonUnicodeProof JsonSurrogateProof JsonFourProof JsonEscapeComposition \
	JsonUnicodeComposition JsonUnicodeFirst JsonUnicodePair JsonStringRefinement \
	JsonCompleteProof
compile hex HexDecodeEntry HexMaxProof

bin=$(lean --print-prefix)/bin
"$bin/leanchecker" -v HexTotal HexDecodeEntry HexMaxProof MemberProof SetEntryProof RecordNames RecordParse \
	LineModel LineSetup LineContracts LineProof \
	Utf8Refinement NameRefinement PinEncode \
	PinDecode ArchiveTotal ReleaseProof MeasuredRefinement MeasuredLookup \
	NumberParser NumberEntry FoldProof TagProof HistoryAll UpatchEventRefinement \
	JsonCompleteProof SemVerFallback PrereleaseProof SemVerIdentifiers SemVerReject \
	DerivedProof RecordCapacity EpochProof ReplayProof InitDigestProof \
	RecordCommit RecordInit RecordInitSlot RecordDerived
printf 'proofs: 33 Clight refinement cases replayed by the Lean kernel\n'
