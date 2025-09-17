# Network Policy Analyzer Agent

An intelligent AI agent that analyzes Kubeshark network traffic data and generates production-ready Kubernetes NetworkPolicy resources with zero-trust security principles.

## 🎯 Overview

The Network Policy Analyzer Agent uses Google's ADK (Agent Development Kit) to provide AI-powered analysis of network traffic patterns and automatically generate comprehensive Kubernetes NetworkPolicy manifests. It follows zero-trust networking principles by creating default-deny policies with explicit allow rules based on observed traffic patterns.

## 🏗️ Architecture

### Main Agent: `Network_Policy_Agent`
The root agent orchestrates the entire workflow and provides conversational interaction with users through a 4-step process.

### Tools & Sub-Agents

#### 1. **`load_kubeshark_data`** (Tool)
- **Purpose**: Loads and parses Kubeshark JSON traffic data
- **Input**: File path to Kubeshark export JSON file
- **Output**: Structured traffic data with streaming entries and validation
- **Features**: 
  - Validates file existence and format
  - Extracts streaming data entries from Kubeshark responses array
  - Provides record count and basic traffic statistics
  - Handles different Kubeshark export formats

#### 2. **`policy_generation_agent`** (Sub-Agent)
- **Purpose**: AI-powered analysis of traffic patterns with advanced security risk assessment
- **Model**: `KubesharkNetworkPolicyExpert` using Gemini AI
- **Capabilities**:
  - Context-aware risk scoring (1-10 scale) based on ports, protocols, namespaces
  - Security vulnerability analysis (lateral movement, data exposure, privilege escalation)
  - Communication pattern classification (intra_namespace, cross_namespace, system_traffic)
  - Detailed security recommendations and attack vector identification
- **Risk Assessment Criteria**:
  - **Port sensitivity**: SSH/RDP (critical), databases (high), management ports (medium), web (low)
  - **Protocol security**: gRPC vs HTTP vs raw TCP analysis
  - **Namespace boundaries**: Cross-namespace communications flagged as higher risk
  - **Traffic patterns**: System traffic, microservice communications, external access

#### 3. **`capture_policy_agent_response`** (Tool)
- **Purpose**: Captures and saves the policy generation agent's response for audit and debugging
- **Input**: Policy generation agent's raw response (JSON with wrapped results)
- **Output**: Clean, structured JSON files with policy analysis results
- **Features**:
  - Extracts clean JSON from wrapped agent responses
  - Removes markdown code block formatting
  - Validates response structure and provides summary
  - Creates timestamped files for audit trail and debugging

#### 4. **`template_to_kubernetes`** (Tool)
- **Purpose**: Converts AI analysis into production-ready Kubernetes NetworkPolicy manifests
- **Features**:
  - **Zero-trust by default**: Automatically includes default deny-all policies
  - **Essential services**: Auto-includes DNS resolution and monitoring policies
  - **Rich metadata**: Comprehensive annotations with risk scores, justifications, timestamps
  - **Production-ready**: Proper labels, selectors, and Kubernetes-compliant YAML structure
- **Output Formats**: YAML (default) with timestamped files
- **Security Model**: Default deny ingress/egress + explicit allow rules

## 🚀 Getting Started

### Prerequisites
```bash
# Install dependencies
pip install -r requirements.txt

# Set up Google AI API key
export GOOGLE_API_KEY="your-google-ai-api-key"
```

or copy `.env.example` to `.env` and update the GOOGLE_API_KEY value.

## 💻 Running the Agent

### Option 1: Command Line Interface
```bash
# Navigate to the correct directory
cd ./network-policy-enforcer/pocs/k8s-security-agent/

# Run the agent
adk run network_policy_analyzer
```

### Option 2: Web Application
```bash
# Navigate to the correct directory  
cd ./network-policy-enforcer/pocs/k8s-security-agent/

# Start web server
adk web
```
Then open: **http://localhost:8000** and select the Network_Policy_Agent to run.

## 📝 Usage Examples

### Example Web session prompt

`Analyze the traffic data in network_policy_analyzer/kubeshark_processed_data.json and generate network policies`

### Example Terminal Session
```bash
👤 You: Please analyze the kubeshark data at network_policy_analyzer/kubeshark_processed_data.json and generate network policies

🤖 Agent: I'll help you analyze the Kubeshark traffic data and generate comprehensive NetworkPolicy resources. Let me start by loading the data from your specified file.

[Tool: load_kubeshark_data]
✅ Successfully loaded 45 streaming entries from Kubeshark data

Now I'll use our specialized policy generation agent to analyze these traffic patterns and assess security risks for each communication.

[Tool: policy_generation_agent]  
✅ Generated 5 NetworkPolicy rules with AI risk assessment:
- Risk Distribution: 1 low, 3 medium, 1 high
- Namespaces: online-boutique
- High-risk: system -> pods communications

Now I'll capture the AI agent's response for audit and debugging purposes.

[Tool: capture_policy_agent_response]
✅ Captured clean policy analysis to timestamped JSON file
- Extracted and validated AI response structure
- Removed markdown formatting and wrapper elements
- Created audit trail for compliance and debugging

Finally, I'll convert these rules into production-ready Kubernetes manifests with zero-trust security.

[Tool: template_to_kubernetes]
✅ Successfully generated 8 NetworkPolicy resources:
- 2 default deny policies (ingress/egress)  
- 1 essential DNS policy
- 5 application-specific allow policies
- Security posture: zero-trust

📁 Files generated:
- tmp/load_kubeshark_data_20250915_180518.json
- tmp/policy_generation_agent_20250915_180518.json  
- tmp/capture_policy_agent_response_20250915_180518.json
- tmp/network_policies_20250915_180518.yaml
- tmp/template_to_kubernetes_20250915_180518.json
```

### Typical Workflow Prompts

1. **Basic Analysis**:
   ```
   "Analyze the traffic data in my-kubeshark-export.json"
   ```

2. **Security-Focused**:
   ```
   "Generate zero-trust network policies from kubeshark-data.json with focus on high-risk communications"
   ```

3. **Comprehensive Analysis**:
   ```
   "Please analyze the kubeshark data at ../example-output/kubeshark-data.json and generate network policies"
   ```

## 📊 Generated Policy Structure

The agent creates a comprehensive security posture with:

### Policy Breakdown Example
```json
{
  "policies_generated": 8,
  "policy_breakdown": {
    "default_deny_policies": 2,
    "essential_allow_policies": 1, 
    "application_policies": 5
  },
  "security_posture": "zero-trust",
  "risk_summary": {
    "total_rules": 5,
    "risk_distribution": {
      "low": 1,
      "medium": 3,
      "high": 1
    },
    "high_risk_communications": ["system -> pods"]
  }
}
```

### Default Security Baseline
- **Default Deny All Ingress**: Blocks all incoming traffic by default
- **Default Deny All Egress**: Blocks all outgoing traffic by default  
- **DNS Allow**: Essential policy for service discovery and name resolution

### Application-Specific Policies
Each observed traffic pattern gets its own NetworkPolicy with rich metadata:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  annotations:
    network-policy-agent/risk-score: "6"           # AI-generated risk score (1-10)
    network-policy-agent/observed-count: "20"      # Traffic frequency
    network-policy-agent/justification: "checkoutservice communicates with paymentservice, payments are financial transactions, requires secured communication."
    network-policy-agent/generated-from: "kubeshark-analysis"
    network-policy-agent/generated-at: "2025-09-15T18:05:18.827756"
  labels:
    risk-level: "medium"                           # low/medium/high/critical
    communication-type: "intra_namespace"         # Traffic pattern classification
    managed-by: "network-policy-agent"
  name: allow-checkoutservice-to-paymentservice
  namespace: online-boutique
spec:
  podSelector:
    matchLabels:
      app: checkoutservice
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: paymentservice
    ports:
    - port: 50051
      protocol: TCP
```

## 🔒 Security Features

### Zero-Trust Architecture
- **Default deny all traffic** (both ingress and egress)
- **Explicit allow rules** only for observed, legitimate communications
- **Essential service preservation** (DNS resolution, monitoring)

### AI-Powered Risk Assessment
- **Port sensitivity scoring**: 
  - SSH/RDP ports (22, 3389) = Critical
  - Database ports (3306, 5432, 27017) = High  
  - Management ports (8080, 9090) = Medium
  - Standard web ports (80, 443) = Low
- **Protocol analysis**: gRPC vs HTTP vs raw TCP security implications
- **Namespace boundary evaluation**: Cross-namespace communications flagged as higher risk
- **System traffic detection**: Traffic from 10.244.0.1 (Kubernetes system) identified and assessed
- **Communication pattern recognition**: Frontend→backend, service→database, load testing patterns

### Production-Ready Output
- **Comprehensive metadata**: Risk scores, justifications, generation timestamps
- **Kubernetes compliance**: Proper resource structure, labels, and selectors  
- **Audit trail**: Complete documentation of all security decisions
- **Timestamped files**: All outputs include generation timestamps

## 📁 Output Files

All analysis results are automatically saved to timestamped files in the `tmp/` directory:

- **`load_kubeshark_data_YYYYMMDD_HHMMSS.json`** - Raw traffic data validation and statistics
- **`policy_generation_agent_YYYYMMDD_HHMMSS.json`** - Complete AI analysis with risk scores
- **`capture_policy_agent_response_YYYYMMDD_HHMMSS.json`** - Clean, extracted AI response for audit trail
- **`template_to_kubernetes_YYYYMMDD_HHMMSS.json`** - Policy generation metadata and breakdown
- **`network_policies_YYYYMMDD_HHMMSS.yaml`** - **Ready-to-apply Kubernetes manifests** ⭐

### Example Output Summary
```json
{
  "success": true,
  "policies_generated": 8,
  "security_posture": "zero-trust", 
  "output_file": "tmp/network_policies_20250915_180518.yaml",
  "namespaces_analyzed": ["online-boutique"],
  "high_risk_communications": ["system -> pods"]
}
```

## 🛠️ Development

### Directory Structure
```
network_policy_analyzer/
├── __init__.py
├── agent.py                    # Main LlmAgent definition
├── tools/
│   ├── __init__.py
│   ├── load_kubeshark_data.py  # Traffic data loading tool
│   └── template_to_kubernetes.py # YAML templating with zero-trust defaults
└── sub_agents/
    └── policy_generation/
        ├── __init__.py
        └── agent.py            # KubesharkNetworkPolicyExpert AI sub-agent
```

### Extending the Agent
To add new capabilities:
1. Create new tool functions in `tools/`
2. Add tools to the agent's `tools` list in `agent.py`
3. Update the agent instruction to explain when to use new tools
4. Test with actual Kubeshark data files

## 🚀 Quick Start

1. **Export traffic data from Kubeshark** to a JSON file
2. **Run the agent**: `adk run network_policy_analyzer` 
3. **Ask**: "Please analyze the kubeshark data at [your-file-path] and generate network policies"
4. **Deploy**: Apply the generated YAML file to your Kubernetes cluster
5. **Monitor**: Review high-risk communications identified by the AI analysis