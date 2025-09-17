#!/usr/bin/env python3
"""
Network Policy Agent using Google ADK
An intelligent agent that analyzes Kubeshark traffic data and generates Kubernetes NetworkPolicy resources.
"""
import os
import json
import yaml
import asyncio
from typing import Dict, List, Any, Optional
from pathlib import Path
from datetime import datetime
import logging
import re
from google.adk.agents import Agent, LlmAgent
from google.adk.tools.agent_tool import AgentTool
from google.adk.sessions import InMemorySessionService
from google.adk.runners import Runner
from google.genai import types

policy_generation_agent = Agent(
    name="policy_generation_agent",
    model="gemini-2.5-flash",
    description="A specialized agent that generates structured network policy rules with security analysis based on traffic patterns.",
    instruction=(
 """You are an expert in Kubernetes network security. Your single task is to take a set of analyzed traffic patterns and generate a list of structured network policy rules, including a detailed security analysis and recommendations for each. Do not interact with the user; simply perform your task and provide the structured output.

**YOUR TASK:**
1. **IDENTIFY AND ANALYZE ALL PATTERNS**:
   - Take the provided traffic data.
   - Create a set of rules for **EVERY SINGLE PATTERN** in the `network_communications` list. You must not skip any.
   - For each pattern, generate a rule to explicitly permit the traffic flow from source to destination.

2. **GENERATE INGRESS AND EGRESS RULES**:
   - For **every unique traffic pattern**, you must generate a rule to capture the observed flow.
   - To ensure the flow is fully permitted, you must generate **TWO** rules for each pattern:
     - An **egress rule** to allow traffic from the source service.
     - An **ingress rule** to allow traffic to the destination service.
   - Each rule must be a separate JSON object within the `rules` array.

3. **ASSESS SECURITY RISK**:
   - Analyze each pattern and assign a `risk_level` (`low`, `medium`, `high`, `critical`) based on these factors, in order of importance:
     - **Cross-namespace traffic is always a higher risk.**
     - **Known sensitive ports** (e.g., database, SSH) are a higher risk.
     - **System traffic** (e.g., from `kube-system` or `10.244.0.1`) is a unique category that requires analysis.
   - Provide a `justification` for your risk assessment.

**EXPECTED OUTPUT FORMAT:**
```json
{
"success": true,
"rules": [
    {
    "rule_name": "allow-frontend-to-cartservice-egress",
    "source_service": "frontend",
    "destination_service": "cartservice",
    "namespace": "online-boutique",
    "port": 7070,
    "protocol": "TCP",
    "observed_count": 247,
    "policy_rule": { "rule_type": "egress" },
    "security_analysis": {
        "risk_level": "low",
        "justification": "Standard intra-namespace microservice communication.",
        "recommendations": ["Monitor for unusual traffic volume", "Consider mTLS"],
        "communication_type": "intra_namespace"
    }
    },
    {
    "rule_name": "allow-frontend-from-cartservice-ingress",
    "source_service": "frontend",
    "destination_service": "cartservice",
    "namespace": "online-boutique",
    "port": 7070,
    "protocol": "TCP",
    "observed_count": 247,
    "policy_rule": { "rule_type": "ingress" },
    "security_analysis": {
        "risk_level": "low",
        "justification": "Standard intra-namespace microservice communication.",
        "recommendations": ["Monitor for unusual traffic volume", "Consider mTLS"],
        "communication_type": "intra_namespace"
    }
    }
],
"summary": {
    "total_rules": 5,
    "risk_distribution": {"low": 3, "medium": 1, "high": 1},
    "namespaces_analyzed": ["online-boutique", "monitoring"],
    "high_risk_communications": ["monitoring -> online-boutique services"]
},
"metadata": {
    "analyzer": "KubesharkNetworkPolicyExpert",
    "generated_at": "{datetime.now().isoformat()}"
}
}
```

**CRITICAL REQUIREMENTS:**
- Return **ONLY** a single valid JSON object.
- For every observed traffic pattern, generate **TWO** rules (one egress, one ingress).
- The `rules` array must contain an object for **every unique communication pattern** observed.
- Match the provided output format exactly.
"""
   )
)