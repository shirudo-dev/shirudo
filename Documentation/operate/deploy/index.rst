..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Deploy
======

Bring a target to an enforcing first boot. The deployment checklist
lists every step, the production kernel page builds the kernel a target
runs, boot integration puts shirudo into the initrd of a signed unified
kernel image, and the last page checks ``init`` after every boot.

.. toctree::
   :titlesonly:

   deployment-checklist
   production-kernel
   boot-integration
   initialize
