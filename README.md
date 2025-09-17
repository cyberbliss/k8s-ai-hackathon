# Network Policy Enforcer

With extra AI goodness.
To run the agent demo follow the instructions in this [README](./pocs/k8s-security-agent/network_policy_analyzer/README.md)

## Installation of a K8s cluster

A Kind cluster can be created/deleted using the `Makefile` (make create/make delete). Note: make create also pre-loads the Online Boutique Images into the Kind cluster but only if the images have already been pulled into your local registry.

Online Boutique can be deployed into your cluster using the helmfile (make install)