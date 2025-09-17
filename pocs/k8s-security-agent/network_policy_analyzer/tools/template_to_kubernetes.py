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

def template_to_kubernetes(policy_data: Dict[str, Any], include_default_deny: bool = True) -> Dict[str, Any]:
    """
    Template policy rules into Kubernetes NetworkPolicy resources.
    Handles both clean JSON and wrapped agent responses.
    
    Args:
        policy_data: Policy data (can be clean JSON or wrapped agent response)
        include_default_deny: Whether to include default deny policies
    
    Returns:
        Dict with templating results
    """
    try:
        # Clean the policy data if it's wrapped
        cleaned_data = extract_clean_policy_data(policy_data)
        
        if not cleaned_data:
            return {
                "success": False,
                "error": "Failed to extract clean policy data"
            }
        
        # Validate the cleaned data structure
        if not cleaned_data.get("success") or not cleaned_data.get("rules"):
            return {
                "success": False,
                "error": "Invalid policy data structure or no rules found"
            }
        
        rules = cleaned_data["rules"]
        
        # Convert rules to NetworkPolicy resources
        policies = []
        
        # Add default deny policies first if requested
        if include_default_deny:
            # Extract namespace from first rule or use default
            namespace = rules[0].get("namespace", "online-boutique") if rules else "online-boutique"
            default_deny_policies = create_default_deny_policies(namespace)
            policies.extend(default_deny_policies)
        
        # Add application-specific policies
        for rule in rules:
            policy = create_network_policy_from_rule(rule)
            if policy:
                policies.append(policy)
        
        # Generate output
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        

        output_content = generate_yaml_output(policies)
        filename = f"network_policies_{timestamp}.yaml"
        
        # Write to file
        filepath = os.path.join("tmp", filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(output_content)
        
        # Count policy types
        default_deny_count = len([p for p in policies if p.get("metadata", {}).get("labels", {}).get("policy-type") == "default-deny"])
        essential_allow_count = len([p for p in policies if p.get("metadata", {}).get("labels", {}).get("policy-type") == "essential-allow"])
        app_policy_count = len(policies) - default_deny_count - essential_allow_count
        
        # Also write structured result
        result = {
            "success": True,
            "policies_generated": len(policies),
            "policy_breakdown": {
                "default_deny_policies": default_deny_count,
                "essential_allow_policies": essential_allow_count,
                "application_policies": app_policy_count
            },
            "output_file": filepath,
            "security_posture": "zero-trust" if include_default_deny else "permissive",
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "total_rules_processed": len(rules),
                "risk_summary": cleaned_data.get("summary", {}),
                "source_analyzer": cleaned_data.get("metadata", {}).get("analyzer", "unknown")
            }
        }
        
        write_output_to_file("template_to_kubernetes", result)
        
        return result
        
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }

def extract_clean_policy_data(policy_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Extract clean policy data from various input formats.
    Handles wrapped agent responses with escaped JSON.
    """
    try:
        # Case 1: Data is already clean JSON with rules
        if isinstance(policy_data, dict) and "rules" in policy_data:
            return policy_data
        
        # Case 2: Data is wrapped in 'result' field (agent response format)
        if isinstance(policy_data, dict) and "result" in policy_data:
            result_content = policy_data["result"]
            
            if isinstance(result_content, str):
                # Remove markdown code blocks
                cleaned_content = result_content
                
                # Handle ```json blocks
                if "```json" in cleaned_content:
                    start = cleaned_content.find("```json") + 7
                    end = cleaned_content.rfind("```")
                    if end > start:
                        cleaned_content = cleaned_content[start:end].strip()
                elif "```" in cleaned_content:
                    start = cleaned_content.find("```") + 3
                    end = cleaned_content.rfind("```")
                    if end > start:
                        cleaned_content = cleaned_content[start:end].strip()
                
                # Parse the JSON
                import json
                parsed_data = json.loads(cleaned_content)
                return parsed_data
            
            elif isinstance(result_content, dict):
                return result_content
        
        # Case 3: Try to find rules in nested structure
        if isinstance(policy_data, dict):
            for key, value in policy_data.items():
                if isinstance(value, dict) and "rules" in value:
                    return value
                elif isinstance(value, str) and "rules" in value:
                    try:
                        import json
                        return json.loads(value)
                    except:
                        continue
        
        return None
        
    except Exception as e:
        return None

def create_network_policy_from_rule(rule: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Create a Kubernetes NetworkPolicy from a rule definition.
    """
    try:
        rule_name = rule.get("rule_name", "unknown-rule")
        source_service = rule.get("source_service", "unknown")
        destination_service = rule.get("destination_service", "unknown") 
        namespace = rule.get("namespace", "online-boutique")
        port = rule.get("port", 80)
        protocol = rule.get("protocol", "TCP")
        security_analysis = rule.get("security_analysis", {})
        
        # Create the NetworkPolicy
        network_policy = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": sanitize_k8s_name(rule_name),
                "namespace": namespace,
                "labels": {
                    "managed-by": "network-policy-agent",
                    "risk-level": security_analysis.get("risk_level", "unknown"),
                    "communication-type": security_analysis.get("communication_type", "unknown")
                },
                "annotations": {
                    "network-policy-agent/generated-from": "kubeshark-analysis",
                    "network-policy-agent/generated-at": datetime.now().isoformat(),
                }
            },
            "spec": {
                "podSelector": {
                    "matchLabels": {
                        "app": source_service
                    }
                },
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [
                            {
                                "podSelector": {
                                    "matchLabels": {
                                        "app": destination_service
                                    }
                                }
                            }
                        ],
                        "ports": [
                            {
                                "protocol": protocol,
                                "port": int(port)
                            }
                        ]
                    }
                ]
            }
        }
        
        return network_policy
        
    except Exception as e:
        return None

def generate_yaml_output(policies: List[Dict[str, Any]]) -> str:
    """Generate YAML output for NetworkPolicy resources."""
    try:
        import yaml
        
        output_lines = []
        for i, policy in enumerate(policies):
            if i > 0:
                output_lines.append("---")
            
            yaml_content = yaml.dump(policy, default_flow_style=False, indent=2)
            output_lines.append(yaml_content)
        
        return "\n".join(output_lines)
        
    except Exception as e:
        return ""

def sanitize_k8s_name(name: str) -> str:
    """Sanitize name to be valid for Kubernetes resources."""
    if not name:
        return "unknown-policy"
    
    # Convert to lowercase
    sanitized = name.lower()
    
    # Replace invalid characters with hyphens
    sanitized = ''.join(c if c.isalnum() or c == '-' else '-' for c in sanitized)
    
    # Remove leading/trailing hyphens and limit length
    sanitized = sanitized.strip('-')[:63]
    
    # Ensure it doesn't end with a hyphen
    while sanitized.endswith('-'):
        sanitized = sanitized[:-1]
    
    return sanitized if sanitized else "unknown-policy"

# Add a dedicated tool for creating security baseline policies
def create_security_baseline_policies(namespace: str = "online-boutique", include_monitoring: bool = True) -> Dict[str, Any]:
    """
    Create comprehensive security baseline NetworkPolicy resources.
    
    Args:
        namespace: Target namespace
        include_monitoring: Whether to include monitoring/observability policies
    
    Returns:
        Dict with baseline security policies
    """
    try:
        policies = []
        
        # Get default deny policies
        policies.extend(create_default_deny_policies(namespace))
        
        # Add monitoring/observability allows if requested
        if include_monitoring:
            monitoring_policies = create_monitoring_policies(namespace)
            policies.extend(monitoring_policies)
        
        # Generate output files
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # YAML output
        yaml_content = generate_yaml_output(policies)
        yaml_filepath = os.path.join("tmp", f"security_baseline_policies_{timestamp}.yaml")
        with open(yaml_filepath, 'w', encoding='utf-8') as f:
            f.write(yaml_content)
        
        # # JSON output
        # json_content = generate_json_output(policies)
        # json_filepath = os.path.join("tmp", f"security_baseline_policies_{timestamp}.json")
        # with open(json_filepath, 'w', encoding='utf-8') as f:
        #     f.write(json_content)
        
        result = {
            "success": True,
            "baseline_policies_created": len(policies),
            "namespace": namespace,
            "includes_monitoring": include_monitoring,
            "files_generated": {
                "yaml": yaml_filepath
            },
            "policies": policies,
            "security_features": [
                "Default deny all ingress traffic",
                "Default deny all egress traffic", 
                "Allow essential DNS resolution",
            ],
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "security_model": "zero-trust-baseline"
            }
        }
        
        if include_monitoring:
            result["security_features"].append("Allow monitoring/observability traffic")
        
        write_output_to_file("create_security_baseline_policies", result)
        
        return result
        
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }

def create_monitoring_policies(namespace: str) -> List[Dict[str, Any]]:
    """Create policies to allow essential monitoring traffic."""
    policies = []
    
    # Allow Prometheus scraping
    prometheus_allow = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "allow-prometheus-scraping",
            "namespace": namespace,
            "labels": {
                "managed-by": "network-policy-agent",
                "policy-type": "monitoring-allow",
                "traffic-direction": "ingress"
            },
            "annotations": {
                "network-policy-agent/purpose": "Allow Prometheus to scrape metrics",
                "network-policy-agent/generated-at": datetime.now().isoformat()
            }
        },
        "spec": {
            "podSelector": {},  # Apply to all pods
            "policyTypes": ["Ingress"],
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "name": "monitoring"
                                }
                            }
                        }
                    ],
                    "ports": [
                        {
                            "protocol": "TCP",
                            "port": 8080  # Common metrics port
                        },
                        {
                            "protocol": "TCP", 
                            "port": 9090  # Prometheus port
                        }
                    ]
                }
            ]
        }
    }
    
    policies.append(prometheus_allow)
    return policies

def create_default_deny_policies(namespace: str = "online-boutique") -> List[Dict[str, Any]]:
    """
    Create default deny NetworkPolicy resources for comprehensive security.
    
    Args:
        namespace: Target namespace for the policies
    
    Returns:
        List of default deny NetworkPolicy resources
    """
    policies = []
    
    # Default deny all ingress traffic
    ingress_deny = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "default-deny-all-ingress",
            "namespace": namespace,
            "labels": {
                "managed-by": "network-policy-agent",
                "policy-type": "default-deny",
                "traffic-direction": "ingress"
            },
            "annotations": {
                "network-policy-agent/generated-from": "security-best-practice",
                "network-policy-agent/generated-at": datetime.now().isoformat(),
            }
        },
        "spec": {
            "podSelector": {},  # Apply to all pods in namespace
            "policyTypes": ["Ingress"]
            # No ingress rules = deny all ingress
        }
    }
    
    # Default deny all egress traffic
    egress_deny = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "default-deny-all-egress",
            "namespace": namespace,
            "labels": {
                "managed-by": "network-policy-agent",
                "policy-type": "default-deny",
                "traffic-direction": "egress"
            },
            "annotations": {
                "network-policy-agent/generated-from": "security-best-practice",
                "network-policy-agent/generated-at": datetime.now().isoformat(),
            }
        },
        "spec": {
            "podSelector": {},  # Apply to all pods in namespace
            "policyTypes": ["Egress"]
            # No egress rules = deny all egress
        }
    }
    
    policies.extend([ingress_deny, egress_deny])
    
    # Allow essential DNS traffic (pods need to resolve service names)
    dns_allow = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "allow-dns-egress",
            "namespace": namespace,
            "labels": {
                "managed-by": "network-policy-agent",
                "policy-type": "essential-allow",
                "traffic-direction": "egress"
            },
            "annotations": {
                "network-policy-agent/generated-from": "security-best-practice",
                "network-policy-agent/generated-at": datetime.now().isoformat(),
            }
        },
        "spec": {
            "podSelector": {},  # Apply to all pods
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "name": "kube-system"
                                }
                            }
                        }
                    ],
                    "ports": [
                        {
                            "protocol": "UDP",
                            "port": 53
                        },
                        {
                            "protocol": "TCP",
                            "port": 53
                        }
                    ]
                }
            ]
        }
    }
    
    policies.append(dns_allow)
    
    return policies

def write_output_to_file(tool_name: str, output: Any):
    """Writes the structured output of a tool to a file in the /tmp directory."""
    try:
        tmp_dir = "tmp"
        if not os.path.exists(tmp_dir):
            os.makedirs(tmp_dir)

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{tmp_dir}/{tool_name}_{timestamp}.json"
        
        with open(filename, 'w') as f:
            json.dump(output, f, indent=2)
        
        return filename
    except Exception as e:
        return None   
 