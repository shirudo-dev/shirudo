..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Deploy
======

Bring a target to an enforcing first boot. The deployment checklist
lists every step, the production kernel page builds the kernel a target
runs, boot integration puts shirudo into the initrd of a signed unified
kernel image, the EC2 page builds an Amazon EC2 image from the
project's CI artifacts, and the last page checks ``init`` after every
boot.

.. toctree::
   :titlesonly:

   deployment-checklist
   production-kernel
   boot-integration
   ec2-target-image
   initialize
