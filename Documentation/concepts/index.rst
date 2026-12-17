..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Concepts
========

These pages explain the ideas the rest of the documentation relies on.
The background pages introduce the Linux and platform mechanisms that
shirudo builds on, for readers who have not worked with them. The pages
after them explain shirudo's own model: the operator and target roles,
the objects an operator ships to targets, the upatch trees and tenants
that decide which target runs which upatch, and the measurement register
that records what a target runs. The glossary defines each term with a
link to the page that explains it.

.. toctree::
   :titlesonly:

   background/index
   operator-and-target
   upatches-and-packages
   upatch-trees
   measurement-register
   comparisons
   glossary
