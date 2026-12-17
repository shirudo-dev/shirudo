..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Run the backend
===============

Set up the ClickHouse server, the quote check and the collector first.
Then run the jobs that load the upatch trees, the SBOMs, and the labels,
tenants, key enrollments and shields you give the backend, and maintain
the tables: enroll and rename nodes, allow builds, change the thresholds
and set the retention. The last page explains the boot baselines that
check 3 compares a node's tamper counters with, and how long the backend
keeps them.

.. toctree::
   :titlesonly:

   set-up
   jobs/index
   maintain
   boot-baselines
