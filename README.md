# Network Policy Enforcer

With extra AI goodness.

## Installation

A Kind cluster can be created/deleted using the `Makefile` (make create/make delete). Note: make create also pre-loads the Online Boutique Images into the Kind cluster but only if the images have already been pulled into your local registry.

Online Boutique can be deployed into your cluster using the helmfile (make install)