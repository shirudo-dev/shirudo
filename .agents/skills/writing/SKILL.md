---
name: writing
description: "Writes and edits shirudo's prose so that it reads like an engineer wrote it for another engineer: pages, commit messages, code comments, program messages and help, skills and pull request text. Covers saying the point instead of building up to it, letting the content set the shape, plain words and verbs, grammar and punctuation, numbers and units, plain formatting, leaving out talk about the text itself, the tree's wording rules, what a rewrite never touches, and a grep over the changed lines. Use whenever writing or reviewing prose in shirudo, and before a page, a commit message, a comment or a help text is handed over."
---

# Writing

The reader is an engineer who reads a text once, often in the middle of
a task. Every sentence states something that reader does not know yet.
A first draft drifts toward the most common phrasing, and the patterns
below are where that drift shows: they make a text longer, vaguer and
easy to recognize as generated. Fix the sentence, not the word: when a
pattern turns up, say the point plainly, and rewrite the paragraph if a
sentence stays awkward.

`Documentation/contribute/documentation/writing-docs.rst` is the style
guide of the pages, and the `docs`, `commits`, `user-experience` and
`coding` skills say what each kind of text needs. This skill is the
prose they share.

## Write, then check

1. Collect the facts first: what changed, what was run and on what,
   what it printed. Draft from those, and from a text of the same kind
   in the tree, never from adjectives.
2. Write the point first: the fact, the decision or the change, then
   only the reasoning the reader lacks.
3. Delete the opening and closing lines that only lead in or sum up,
   then read the draft for the patterns below, the first groups first.
4. Rewrite what they mark. Keep every fact, name, number, version,
   command, path, link and quoted line exactly as it was. A draft that
   is mostly filler is rewritten from the facts, not polished.
5. Run the greps of "Check" on the changed lines, then judge each hit
   in a separate pass, and reread the changed paragraphs as their
   reader would. The text is done when every sentence carries a fact
   and every hit left has a reason.

## Claim only what holds

- Say what was done and checked, on what, and what was not. "All tests
  pass", "fully backward compatible" or a ticked box stand only for a
  run that happened: write "the unit and functional tiers pass on
  x86-64; the VM families did not run".
- State a reason only when it is known. A "why" read off the diff is a
  guess: find it in the code, the history or the report, or say what is
  still unclear.
- A sentence that would fit any project ("improves maintainability and
  robustness", "makes the code cleaner") states no fact about the
  change. Name the effect: which bug no longer happens, which call got
  cheaper, by how much.
- Use the precise term where one exists, and the mechanism where the
  reader needs it: "the verifier rejects the program", not "the kernel
  may not accept it". A warning names the behavior ("the load fails
  with `EPERM`"), never "may lead to unexpected behavior".
- Keep a qualifier a claim depends on: the kernel, the architecture,
  the configuration, the bound a proof covers. A claim made general
  beyond what was checked is wrong, however confident it reads.

## Say it

- A contrast against a claim nobody made ("not just a loader, but a
  platform", "this is not about speed, it is about trust") adds weight
  without adding a fact. State what the thing is. Keep a "not" only
  where it corrects a belief the reader is likely to hold.
- An announcement of the point ("here is what you need to know", "it is
  worth noting that", "importantly", "note that") goes; start with the
  point.
- A last line that restates its paragraph, and a closing "in short" or
  "overall" over what was just said, go.
- A saying that dresses an ordinary point as an insight ("at its core",
  "the real question is", "the key idea", "a register is only as good
  as its writers") goes; state the point, or the reason the next
  sentence already gives.
- A one-line verdict that closes a point ("proves nothing", "is worth
  nothing", "a refused attempt is an attempt", "X does not; Y does")
  sounds final but leaves the reader to work out what it rules out. Say
  what the reader cannot rely on, or what the thing does not show:
  "a keepalive that reports `ok` does not show that the target is
  healthy". A plain statement of scope stays, with its object named:
  "without an endpoint it sends no telemetry".
- Every noun names something the reader can point to, and every verb
  has an actor that can act. A first draft puts placeholders there that
  give the clause a final-sounding end: a quantifier as the object
  ("signs nothing", "before it changes anything", "and none of the
  services"), an event as the actor ("the first refusal ends the
  call"), an abstraction for a role ("the target's side of each
  exchange"), a set given by what it is not or by "whatever", an aside
  that hides its rule ("in a fixed order"), a bare "one" or "another",
  and "this is what" pointing back. Ask of each noun "which one?" and of
  each verb "who does it?", and where the sentence cannot answer, name
  it. The rules below give the rewrite for each form.
- A clause that ends on a verb with "nothing" as its object ("signs
  nothing", "changes nothing", "fails and writes nothing") reads as
  generated, and "nothing" leaves the reader to work out what is not
  done, and whether the thing cannot do it or did not do it this time.
  Name the object, or say "cannot" with the reason: "the EK vouches for
  the AK and signs nothing" becomes "the EK cannot sign, because it is a
  decryption key"; "the run fails and writes nothing" becomes "the run
  fails and writes no file"; "a key that is no point of the curve
  verifies nothing" becomes "with a key that is not a point on the
  curve, no signature verifies".
- A party or a set given only by what it is not ("ships the target's
  side of each exchange and none of the services", "the commands that
  no timer runs") or by "whatever" ("your automation is whatever you
  reach your machines with") leaves the reader to work out its members
  and who provides the rest. Name them with their plain terms: "the
  target package holds the client of each connection; you provide the
  registry, both services and the backend"; "your automation runs
  `shirudo image update` and `shirudo attest` on each target, because no
  timer on the target does these steps". "Whatever" stays where it
  means "regardless of": "exits 0 whatever the verdict".
- An answer to an objection nobody raised, often left over from an
  earlier draft, goes.
- Two thoughts joined by a colon reveal ("the fix arrives only when a
  machine boots a kernel that carries it: days or weeks later") become
  two plain sentences.
- A sentence that strings a step, a short aside and a closing clause in
  which an event acts ("the kernel calls every LSM that has a function
  for it, in a fixed order, and the first refusal ends the call") hides
  who does what. The aside leaves open what sets the order, and the
  closing clause leaves open who stops and what the caller gets. Write
  each step as a sentence with its actor, and replace the aside with
  what it stands for: "The kernel calls every LSM that has a function
  for the hook, in the order of the boot's LSM list. When one returns an
  error, the kernel returns that error from the hook and calls none of
  the LSMs after it." An event as the subject of any action goes the
  same way: "a failure ends the command" becomes "if the call fails,
  shirudo exits with status 1".

## Let the content set the shape

- A list has as many items as there are. Three is not a default, and
  neither is a lesson after the examples.
- Sentences in a row do not open the same way.
- Prose has no dashes as connectors, `--` or an em dash: use a comma, a
  period or parentheses. Options, commands and code keep theirs.
- One hedge where the uncertainty is real, with what it depends on
  ("on a kernel without the patch"); otherwise state it. "May
  potentially" and "could possibly" are two hedges for one doubt.
- Name the actor: "the kernel verifies the signature", not "the
  signature is verified".
- Short sentences with one idea each, in short paragraphs, but not a
  run of them all the same length: two steps of one thought join with
  "because", "so" or "but". Break a long block with a list only where
  the reader scans it.
- A paragraph makes one point. A block that makes several is split
  where the point changes, and a sentence that lists more than a
  handful of items becomes a list.
- A how-to talks to its reader, "run", "you"; a rewrite that turns it
  into an impersonal summary loses that.

## Plain words

- Use the plain verb: "is", "has", "does", not "serves as", "acts as",
  "functions as", "features", "offers" or "boasts".
- Keep the action in the verb: "verifies", not "performs the
  verification of"; "decides", not "makes a decision on".
- Leave out the words that mark generated text when they are used for
  weight, in any form ("delves", "showcasing"): "delve", "underscore",
  "showcase", "intricate", "meticulous", "commendable", "notably",
  "additionally", "enhance", "insights", "nuanced", "leverage",
  "robust", "seamless", "comprehensive", "crucial", "pivotal", "vital",
  "landscape", "ecosystem", "testament", "foster", "empower",
  "streamline", "elevate", "unlock", "holistic", "journey", "realm". A
  technical sense stays: a CBMC harness, a mutex unlock. A synonym in
  its place leaves the sentence without a fact; rewrite the sentence so
  it states its fact.
- Do not inflate: an ordinary fact is not "a key part of", "plays a
  crucial role in" or "a significant step toward" anything.
- A figure where a claim belongs ("root keeps the moment", "rides
  inside", "launders the lie", "papers over", "on the word of") becomes
  the claim: "root can apply any directive at any time". A term of the
  field, such as race window or trust anchor, stays.
- Name who can act, not whose it is: "root can edit the log", not "the
  log is root's to edit".
- "Of its own" goes ("a VM of its own", "in a mount namespace of its
  own"): write the fact, "a separate VM", "in a new mount namespace".
  Drop "own" where it only adds weight, and keep it where it marks a
  contrast: "its own tenant's tree", not another tenant's.
- Name the noun again where a bare "another", "one" or "the other"
  would stand for it at the end of a phrase: "reads like an engineer
  wrote it for another engineer", not "reads as an engineer wrote it
  for another"; "fails with another credential", not "fails with
  another".
- A participle tail that only adds weight (", ensuring that ...",
  ", highlighting ...", ", reflecting ...") becomes a separate sentence
  with an actor, or goes.
- Say the relation: "associated with", "related to", "in terms of" and
  "with respect to" hide it.
- Name the source or leave the claim out: "it is widely known" and
  "experts agree" name no source the reader can check.
- No marketing: "powerful", "blazing fast", "elegant", "best-in-class".
  A security claim names its mechanism and its limit, never "secure",
  "tamper-proof" or "guarantees" alone.
- One term for one concept, as the glossary defines it. A synonym for
  variety makes the reader wonder whether a second thing is meant.
- Leave out filler: "simply", "just", "easily", "obviously", "please",
  "in order to" (write "to").

## Grammar and punctuation

- "Only" goes right before what it limits: "the TPM answers only when
  the key is in it", not "only answers when".
- A reason takes "because". "Since" also means "from the time that",
  and "as" mostly means "in the way that" in these texts. A contrast
  where "while" could mean "at the same time" takes "whereas".
- "That" without commas picks the thing out; ", which" adds a fact
  about it, and a "which" about a whole action takes the comma too.
  Keep a clause next to the noun it belongs to.
- An opening participle or infinitive belongs to the subject: "When
  the kernel boots with it, the keyring starts open", not "Booted with
  it, the keyring starts open".
- "A" or "an" goes by sound, before a literal too: "a ``upatch_load``
  event", "an LSM".
- No comma before the last "and" or "or" of a list, unless the last
  item contains an "and" or the items are clauses: "the tamper and
  integrity counters, and every upatch's links". Items that hold commas
  are separated by semicolons.
- A comma follows an opening "if", "when", "once" or "because" clause.
  An appositive takes commas: "Copy Fail (CVE-2026-31431), a
  vulnerability in". A compound modifier before its noun takes a hyphen:
  "kernel-based example", "open-source project".
- A colon follows a complete sentence, which "It checks:" and "one
  of:" are not. Name what follows, or let the list finish the sentence.

## Numbers and units

- KiB, MiB and GiB for powers of two, KB, MB and GB for powers of ten,
  with a space before the unit: "4 KiB", "86 GB".
- Four digits stay bare, five or more take commas: 4096, 1,048,576. A
  value the reader types, a setting's default for one, is a literal.
- A numeral before a unit, time included: "5 seconds", "every 5
  minutes", but "every minute", never "every 1 minute". Write "432
  million" and "600,000", not "432M" or "600k", and "about", not "~".
- No numeral at the start of a sentence. "%" follows its numeral
  without a space, "0.71%", and the noun is "percentage".
- A measured number says how it was measured and gives the spread, with
  no more digits than the measurement supports.
- A less familiar abbreviation is spelled out at its first use on the
  page that owns the term and on the start pages; the glossary lists
  them all.
- A product name is written as the product writes it: GCC, clang,
  Docker, Podman, tpm2-tss, systemd.

## Plain formatting

- No bold or italics for emphasis in the tree's text, and no bold label
  at the head of every list item: a list item starts with its point, a
  set of labeled values is a table.
- Headings in sentence case that name what the section holds, never one
  written for effect, never "Topic: detail", never a leading "The".
- The first sentence under a heading does not repeat the heading.
- No template sections in a commit message or another short text
  ("Summary", "Changes", "Testing"): paragraphs in the order the
  `commits` skill gives.
- No emojis, arrows, check marks or decorative rules, and no symbol in
  place of a word: "about", not "≈"; "passes", not "✅"; "to", not "→".

## Nothing about the text itself

- Write about the subject, not about the text, the change or the
  writing of it. A page describes what exists, never what it replaced
  or that something is "new" or "now"; history goes in the commit
  message. A rule that a fix brought in is stated as it holds, with
  what it prevents, never as the story of the bug. A commit message
  describes the code, never "this patch" or "in this commit we". An
  opening line that says what a reference page lists is fine;
  describing the layout the reader can see is not.
- No chat leftovers in the tree: no "great question", "I hope this
  helps", "let me know", "certainly" and no question to the reader at
  the end.
- No placeholder and no guess: a value you could not check is checked
  or left out, never filled in with a plausible one.

## The tree's rules

- "shirudo", "upatch" and "upatches" are always lowercase, at the start
  of a sentence or a heading too: write them lowercase there or
  rephrase, never capitalize. A word all in capitals, such as the table
  header UPATCH, is the one exception. "a upatch", never "an upatch".
- American English: initialize, behavior, license, enroll, labeled,
  modeled, toward, forward; "proved" after "is" or "was", "proven" only
  before a noun. The tree writes afterwards, userspace, file system,
  pre-flight, non-zero, re-run, key pair, host name, file name and
  lowercase, and "at run time" for the phase, because "runtime" names
  shirudo's runtime.
- No extra "the" before a generic noun: "for kernel and userspace
  applications", not "for the kernel and userspace applications";
  "bugs that remain", not "the bugs that remain".
- shirudo protects its own assets; the protection of a device or a
  workload comes from upatches. Never write that shirudo protects a
  machine.
- Never name an outside project, company or person as the model a text
  follows.

## What a rewrite never touches

Code, inline literals, commands, options, paths, URLs, link targets,
frontmatter, test and function names, and quoted program output, which
keeps its words even where they break these rules. A rewrite keeps
every fact, number, version and claim. It never drops a specific detail
to read smoother, and never adds one that was not checked.

Over-correction is a failure too: a text stripped of its qualifiers,
its specifics or the reader's "you" reads smoother and says less. One
pattern alone does not make a text generated, people write "crucial"
too, and no detector or score decides whether a text is done.

## Check

Read every hit of this grep on the lines a change adds; a hit is a
question, not a verdict:

```sh
added() { git diff -U0 "$@" | grep '^+[^+]'; }
added | grep -n -i -E \
	"\b(delve|underscor|showcas|intricate|meticulous|commendable|notably|additionally|enhanc|insights?\b|nuanced|leverag|robust|seamless|comprehensive|crucial|pivotal|vital|landscape|ecosystem|testament|foster|empower|streamlin|elevat|holistic|journey|realm)|serves as|acts as|functions as|performs the|worth noting|importantly|note that|in order to|\b(simply|just|easily|obviously|please)\b|, (ensuring|highlighting|reflecting|underscoring)| -- | — |\bnot (just|only)\b|in short|overall,|all tests pass|unexpected behavior|\ban ``?upatch"
added | grep -n -i -E \
	"(proves?|says|shows|tells|gains|worth) nothing|only (as good|as useful|worth as much) as|[a-z]'s to [a-z]+\b|\b(rides|launder|papers? over|on the word of|earns? its|keeps the moment)|\bof (its|their|your) own\b|\b(for|with|to|of|than) (another|the other)[.,:;)]|, in an? (fixed|given|set|certain|specific|defined|known) (order|way|manner),|\b(refusal|failure|error|mismatch|denial|miss) (ends|stops|decides|settles|aborts|wins)\b|\b[a-z]{2,}(s|ed) nothing\b|\bdo(es)? nothing\b|\bis whatever\b|\band none of the [a-z]+[.,;]|[a-z]s that no [a-z]+ (runs|starts|does|takes)\b|'s side of (each|every|the)\b|\b(load|change|write|check|send|read|sign|verify|do)(s|es)? (anything|everything)\b|\b(nothing|none) else\b|\bnone of (it|them)[.,;]|\b(this|that) is (what|why)\b"
added | grep -n -i -E \
	"\bonly [a-z]+s? (when|if|by|for)\b|, (since|as (it|they|the|a|an|no|this|that)) |\b(towards|labelled|modelled|signalled|nonzero|nonempty|preflight|rerun|keypair|hostnames|filenames|user space|at runtime)\b|\b(is|are|was|be) proven\b|[0-9] ?(KB|MB|GB|kB)\b|\b[0-9]+[kM] |~ ?[0-9]|[0-9] %|\bevery 1 [a-z]"
added | awk '/^\+(=+|-+|~+)$/ && p ~ / [A-Z][a-z]/ {print p} {p = $0}'
added | grep -n -E '\bShirudo|\bUpatch|^\+(Summary|Changes|Testing):?$'
added | grep -n -P '[^\x00-\x7F]'
```

The second grep finds verdicts, sayings, figures, possession in place of
an actor, "of its own", a bare "another", an aside that leaves its
meaning open, an event that acts, a verb with "nothing" as its object
and a set given by what it is not, the third the grammar,
spelling and units of the sections above; a manner "as" or a decimal
size is a fair hit. The `awk` line prints a page heading in title case;
a proper name such as Linux trips it too. The last grep finds every byte
outside ASCII: a name or a quoted string keeps its letters, a symbol
becomes a word. For a commit message, pipe `git log -1 --format=%B` into
the same greps in place of `added`. Then read the text once more as its
reader: whether a sentence is needed is a judgment the grep cannot make.
