..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Read what it reports
====================

Node status gives the seven checks that decide, every minute, whether
each node is healthy, unhealthy or stale, and the history they compare a
node's records with. Exposure says which nodes run a vulnerable package
or kernel, and whether a upatch shields them. xtop shows the nodes, the
shields and the SBOM findings in a terminal on an operator's host. Read
node status first, because exposure and xtop refer to its checks.

.. toctree::
   :titlesonly:

   status
   exposure
   xtop
