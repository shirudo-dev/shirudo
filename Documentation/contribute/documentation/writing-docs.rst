..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: shirudo contributors

Writing docs
============

These rules keep the documentation accurate, consistent and easy to
read. They apply to every page under ``Documentation/``. When the code
and a page disagree, the code is right and the page is a bug.

Readers
-------

Every page serves one of four readers. State which one in the page
metadata, and write for that reader.

Operators
    DevOps and SecOps engineers who deploy, run and troubleshoot targets.
    They are often in the middle of a task or an incident, and they scan.

upatch authors
    Engineers who turn a kernel fix or an observation into a signed
    upatch and ship it as a package.

shirudo contributors
    Developers who change shirudo itself, its tests and its build.

Kernel developers and security reviewers
    Readers who need to understand the design, the kernel interfaces it
    relies on and the threat model well enough to judge them.

Page types
----------

Each page has exactly one type. Do not mix types on one page; link to
the other page instead.

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Type
     - Purpose and voice
   * - Tutorial
     - Teaches by doing, from a clean start to a working result. Second
       person, numbered steps, a short explanation of what each step
       achieved.
   * - How-to
     - Gets one task done. Second person and imperative mood. Before you
       begin, numbered steps with one action each, a verify step, next
       steps.
   * - Explanation
     - Builds understanding of a concept, a mechanism or a design
       decision. Explanatory prose: the problem, why the obvious approach
       fails, the mechanism, its limits. "We" means the design.
   * - Reference
     - States facts to look up: commands, options, formats, settings,
       events, errors. Tables and exact syntax, no narrative.

Operator pages, procedures, troubleshooting, the CLI reference and the
cheat sheet are written as how-to or reference pages. Concepts, internals
and design rationale are explanation pages.

Explanation pages
~~~~~~~~~~~~~~~~~

Explain one thing at a time, in short paragraphs that each carry one
idea and open with it. Walk the reader from the problem to the mechanism:
what goes wrong without it, why the first approach that comes to mind
does not work, what the mechanism does, and where it stops. Number figures
and refer to them from the text. Put asides in footnotes. This is the
documentation of an infrastructure project, not a textbook: no quizzes,
no epigraphs, no exercises.

Threat model entries
~~~~~~~~~~~~~~~~~~~~

Each threat is an explanation followed by a fact box, a field list with
the ``facts`` class:

.. code-block:: rst

   .. rst-class:: facts

   :Adversary: :ref:`ADV-B <tm-adv-b>`, root on the target without the
      signing key
   :Enforced at: ``lsm/bpf``, ``lsm/inode_unlink``, ``lsm/sb_umount``
   :Refusal: ``EACCES`` from the denied system call
   :Counters: ``BpfCommand``, ``PinUnlink``, ``BpffsUmount``
   :Tests: ``t6106``, ``t6107``, ``t6120``
   :Proofs: ``upatch-header``, ``Shirudo.Chain``
   :Residual: :ref:`R3 <tm-r3>`

Name only hooks, counters, tests and proofs that exist, a hook by the
section of its program, ``lsm/`` or ``lsm.s/``, a proof by its name in
:src:`testing/proofs/cbmc/proofs.list` or its Lean 4 module, and add
``:Proofs:`` only where a proof covers the check the threat rests on.
Every LSM program of :src:`bpf/` stands in the ``:Enforced at:`` field
of some threat, and a program that refuses no operation stands after the
programs that refuse, with what it does. Every tamper counter stands in
a ``:Counters:`` field. ``make -C Documentation check`` verifies all of
this against the tree.

Every entry of the threat model has a label, ``tm-`` followed by its ID
in lowercase, such as ``tm-r17`` or ``tm-adv-b``. Cite an entry on any
page by its ID, linked to that label: ``:ref:`R17 <tm-r17>```. The
build fails on a link to an entry that no longer exists.

Page metadata
-------------

Every page starts with the SPDX comment and two metadata fields, before
the title. The theme shows them as one line under the title.

.. code-block:: rst

   ..
      SPDX-License-Identifier: BSD-2-Clause
      Copyright (c) 2026 Authors of shirudo

   :page-type: How-to
   :audience: Operators

   Respond to a tampered target
   ============================

Use ``Tutorial``, ``How-to``, ``Explanation`` or ``Reference`` for
``:page-type:``. Index pages of a section carry no metadata.

Titles and headings
-------------------

- Write titles and headings in sentence case: "Boot integration", not
  "Boot Integration".
- Do not start a title with "The", and do not use the "Topic: detail"
  form. Write "Signed loader path", not "The signed-loader path", and
  "Seal labels and task marks", not "The seal: labels and task marks".
- Name how-to pages with a verb and an object: "Rotate a signing key".
  Name explanation and reference pages with a noun phrase.
- Do not number headings. The navigation gives the order.
- Use ``=`` under the page title, ``-`` for sections and ``~`` for
  subsections. Split a page rather than going deeper.
- The title of a page and its entry in the navigation are the same text.

Words
-----

- Write American English: initialize, behavior, license, labeled,
  modeled, toward. Write afterwards, userspace, file system, pre-flight,
  non-zero, re-run, key pair, host name, file name and lowercase as the
  pages do, and "at run time" for the phase, because the runtime is
  shirudo's.
- Write in ASCII. A time below a microsecond is in "ns", and "about",
  "to" and "by" take the place of the approximately-equal sign, an arrow
  and the multiplication sign.
- shirudo, upatch and upatches are always lowercase: at the start of a
  sentence, in a heading, in a navigation label and in a compound such
  as "shirudo-patched". Rephrase a sentence rather than capitalize them.
  The rule holds for the text the programs print, which pages quote, and
  for code comments and commit messages too. A word all in capitals,
  such as the table header ``UPATCH``, is the one exception.
- Use one term for one concept and define it in the
  :doc:`/concepts/glossary`. Link the term with ``:term:`` where a reader
  may not know it.
- Spell out a less familiar abbreviation at its first use on the page
  that explains it and on the start pages: "platform configuration
  register (PCR)". The glossary lists them all. Leave the ones every
  reader knows, such as CPU, JSON, TLS and URL.
- Write a product's name as the product does: GCC, clang, Docker,
  Podman, systemd, tpm2-tss.
- Write in the present tense and the active voice, and name the actor:
  "The kernel verifies the loader's signature", not "The signature is
  verified", and "root can edit the log", not "the log is root's to
  edit".
- State the claim, not a figure or a verdict in its place: "root can
  apply any directive at any time", not "root keeps the moment"; "a
  keepalive that reports ``ok`` does not show that the target is
  healthy", not "proves nothing".
- Describe what exists. Change history, bug stories and "now" or "new"
  belong in commit messages, not in the documentation.
- Prefer short sentences with one idea each. Do not chain clauses with
  semicolons in procedures and reference pages.
- Give a paragraph one point and open with it. Split a paragraph where
  its point changes, and turn a sentence that lists more than a handful
  of items into a list.
- End a list item with a period only when it is a sentence. Link lists,
  noun phrases and short "Label: value" items end without one. If any
  item of a list is a sentence, or a label followed by a paragraph, end
  every item of that list with a period. The cells of a table column
  follow the same rule, except that a cell holding only a literal
  value, such as ``none`` or ``http/json``, takes no period.
- Leave out filler words such as "simply", "just", "easily", "obviously"
  and "please", and Latin abbreviations such as "e.g.", "i.e." and "etc.".
- Do not use italics or bold for emphasis. Write the sentence so the
  important part comes first.
- Every security claim names its mechanism and its limit, and links the
  residual risk if there is one. Do not write "secure", "tamper-proof" or
  "guarantees" without the mechanism.
- No emojis and no marketing language.

Grammar and punctuation
-----------------------

- Put "only" right before what it limits: "the TPM answers only when the
  key is in it", not "only answers when".
- Write "because" for a reason. "Since" also means "from the time that",
  and on these pages "as" usually means "in the way that". Write
  "whereas" for a contrast where "while" could mean "at the same time".
- Use "that" without commas for a clause that picks a thing out, and
  ", which" for one that adds a fact about it. Keep a clause next to the
  noun it belongs to.
- Let an opening participle or infinitive describe the subject of its
  sentence: "When the kernel boots with ``bpf.keyring_unsealed=1``, the
  keyring starts open", not "Booted with ``bpf.keyring_unsealed=1``, it
  starts open".
- Choose "a" or "an" by sound, before a literal too: "a ``upatch_load``
  event", "an LSM".
- Leave out the comma before the last "and" or "or" of a list, unless
  the last item contains an "and" or the items are clauses: "the tamper
  and integrity counters, and every upatch's links". Separate items that
  contain commas with semicolons.
- Put a comma after an opening "if", "when", "once" or "because" clause,
  and commas around an appositive: "Copy Fail (CVE-2026-31431), a
  vulnerability in". Hyphenate a compound modifier before its noun: "a
  kernel-based example".
- Make the words before a colon a complete sentence. "It checks:" and
  "one of:" are not: name what follows, or let the list finish the
  sentence.
- Put a comma or a period after a closing quotation mark unless it is
  part of the quoted text, so a quoted string stays exact.
- Write "proved" after "is" or "was", and "proven" only before a noun.

Numbers and units
-----------------

- Write KiB, MiB and GiB for powers of two and KB, MB and GB for powers
  of ten, with a space before the unit: "4 KiB", "86 GB".
- Leave a four-digit number bare and group five or more digits with
  commas: 4096, 1,048,576. Write a value the reader types, such as a
  setting's default, as a literal: ``1048576``.
- Write a numeral before a unit, time included: "5 seconds", "every 5
  minutes", but "every minute". Write "432 million" and "600,000", not
  "432M" or "600k".
- Do not start a sentence with a numeral. Write "%" right after its
  numeral, "0.71%", and "percentage" for the noun.
- Give a measured value with how it was measured and its spread, and
  with no more digits than the measurement supports.

Literals and code
-----------------

- Format every literal as inline code: commands, options, file names,
  paths, keyrings (``.bpf``), extended attributes, units, failure
  categories (``tampered``), hooks, kernel symbols and Kconfig options.
- Write command examples as ``console`` blocks. The prompt says where the
  command runs: ``operator$`` on the operator host, ``target#`` as root
  on a target, ``$`` and ``#`` for anything else. The copy button leaves
  prompts and output out.

  .. code-block:: rst

     .. code-block:: console

        operator$ shirudo attest verify --evidence=ev.json --nonce=$NONCE \
            --ak-name=<ak-name> --cert=signer.der --upatch=fix.upatch
        target# shirudo status

- Put one shirudo command in a block unless the commands only make sense
  together. Introduce each block with a sentence that ends in a colon.
- Write placeholders as ``<lowercase-words>`` and say what each one is.
  Use long option forms, with ``=`` where the parser requires it.
- Show real output, copied from a run in the test VM, with timestamps and
  host-specific values removed. Run every command a page shows in the
  test VM before the page lands.

Links and cross-references
--------------------------

- Link pages with ``:doc:`` and sections with ``:ref:``. Give a section a
  label only when another page links to it.
- Link text is the title of the target, or a phrase that names it. Never
  "here" or "click here".
- Collect further reading at the end of a page under "Next steps" or
  "Related", not in the middle of a procedure.
- State a fact once and link to it. The CLI reference, the formats and
  the failure categories are the single home of what they describe.

Admonitions
-----------

Use ``.. warning::`` only for an action that breaks the trust model,
locks out a target or cannot be undone, and say why and what to do
instead. Use ``.. note::`` rarely. Never put two admonitions in a row and
never open a page with one.

Tables and figures
------------------

- Prefer ``list-table`` for tables, with a header row.
- A literal in a table cell breaks only after ``/ . _ - = , : |``, which
  the build marks, so a long path or option does not set the width of
  its column. A literal with none of them, such as a hex digest, still
  does: give it a separate line after the table.
- Include a figure with ``.. figure:: /images/<name>.svg`` and an
  ``:alt:`` that says what it shows. Number it in the caption ("Figure
  1.") and refer to it from the text before it appears. Spell out in the
  caption an abbreviation that its labels use.
- Draw a figure in TikZ, in ``Documentation/figures/<name>.tex``, and
  never edit its SVG by hand. Start from a figure there: the
  ``standalone`` class with ``shirudo-figure``, whose units are pixels of
  the page at full width, whose text is IBM Plex Sans and Mono as on the
  pages, and whose colors are roles (``fig-ink``, ``fig-muted``,
  ``fig-line``, ``fig-accent``, the chart series ``fig-s1`` to
  ``fig-s4`` and the rest it defines). Use those colors alone, a lighter
  shade as the same color with an opacity: the page writes the figure
  into its HTML and gives each role the value of the theme the reader
  picked, light or dark.
- ``make -C Documentation figures`` draws the SVG of every figure whose
  source changed, with LaTeX, TikZ and dvisvgm on the host; commit the
  source and the SVG together. The check fails on an SVG that its source
  no longer makes.

Building and checking
---------------------

Render and serve the documentation on ``http://127.0.0.1:8000``:

.. code-block:: console

   $ make docs

If ``fswatch`` or ``inotifywait`` is on your ``PATH``, the preview rebuilds
when files under ``Documentation/`` change. Refresh the page to see the
new build. Install ``fswatch`` or the ``inotify-tools`` package to enable
automatic rebuilds.

Render it and check it against the code, as CI does:

.. code-block:: console

   $ make -C Documentation check

The build turns every Sphinx warning into an error. The check verifies
that the commands, options, failure categories, tamper counters, hooks,
tests and units a page names exist in the tree, and that every figure is
what its TikZ source makes.

It also holds each command page to the option table of the command's
parser, both ways. The page titled ``shirudo <command>`` lists every
option of the command in the code block of its Usage section or in the
first column of a table under a heading that ends in "Options", and no
other. A program other than ``shirudo``, such as a generator, is
described in a section titled with its name, whose first code block is
its usage.

Related
-------

- :doc:`/contribute/code/contributing` for commit messages and the sign-off
- :doc:`/contribute/code/coding-style` for the C code
