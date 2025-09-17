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


def capture_policy_agent_response(agent_response: Dict[str, Any]) -> Dict[str, Any]:
    """
    Capture and save the policy generation agent response to a file.
    
    Args:
        agent_response: The response from the policy_generation_agent
    
    Returns:
        Dict with success status and file information
    """
    try:
        if not agent_response:
            return {
                "success": False,
                "error": "No agent response provided"
            }
        
        # Write the response to file
        filename = write_output_to_file("policy_generation_agent_response", agent_response)
        
        if filename:
            return {
                "success": True,
                "file_path": filename,
                "response_summary": {
                    "has_rules": "rules" in agent_response if isinstance(agent_response, dict) else False,
                    "rule_count": len(agent_response.get("rules", [])) if isinstance(agent_response, dict) else 0,
                    "response_type": type(agent_response).__name__
                }
            }
        else:
            return {
                "success": False,
                "error": "Failed to write response to file"
            }
            
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }

def write_output_to_file(tool_name: str, output: Any):
    """Writes the structured output of a tool to a file in the /tmp directory. THIS IS CURREBTLY DUPLICATED."""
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
 