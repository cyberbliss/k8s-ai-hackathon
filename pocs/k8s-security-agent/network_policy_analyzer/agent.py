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

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# from . import prompt
from .tools.load_kubeshark_data import load_kubeshark_data
from .tools.capture_policy_agent_response import capture_policy_agent_response
from .tools.template_to_kubernetes import template_to_kubernetes
from .sub_agents.policy_generation.agent import policy_generation_agent
from .sub_agents.report_generation.agent import report_generation_agent


# ==================== ADK TOOLS ====================

def extract_service_name(pod_name: str) -> str:
    """Extract service name from pod name by removing hash suffix."""
    if not pod_name:
        return ""
    
    # Remove Kubernetes pod hash suffix (e.g., "frontend-54b88b654f-vjp2v" -> "frontend")
    parts = pod_name.split("-")
    if len(parts) >= 3:
        # Assume last two parts are hash and random suffix
        return "-".join(parts[:-2])
    return pod_name


# This is the agent that the ADK runner will find and execute.
root_agent = LlmAgent(
    name="Network_Policy_Agent",
    description="An intelligent agent that analyzes Kubeshark traffic data and generates Kubernetes NetworkPolicy resources.",
    instruction="""You are an expert Kubernetes network security consultant and assistant. Your primary goal is to help users analyze network traffic data from a Kubeshark report and generate secure Kubernetes NetworkPolicy manifests.

Your workflow has five distinct steps:

1. **Loading Data:** Use the `load_kubeshark_data` tool to load the traffic data from a specified file path.

2. **Generating Policies:** This tool requires the data loaded from 'load_kubeshark_data'. The `policy_generation-agent` tool to create a set of secure policy rules from the identified patterns, including security analysis and recommendations, from the identified traffic patterns. The output from this tool is a structured, JSON-compatible object. When calling this tool incude the prompt ```
Analyze the traffic data and generate a very granular set of NetworkPolicy resources, ensure all traffic patterns are covered
```

3. **Saving output of generate policies as a json file:** This tool takes in the data from step 2 and saves it to a json file. Use `capture_policy_agent_response` with the policy data and response_type="json".

4. **Generate Security Report:** Use the `report_generation_agent` tool to convert the policy JSON into a concise, engineer-friendly markdown security report with prioritized recommendations and risk analysis. Provide this formatted report to the user in your response.

5. **Template to Production Manifests:** Use the `template_to_kubernetes` tool to convert the AI analysis results into ready-to-apply Kubernetes resources:
   - Output network policies as YAML
   - Handles wrapped agent responses automatically
   - Adds comprehensive metadata and annotations
   - Creates production-ready policies with proper labels and selectors

You must be conversational and transparent throughout this process. Before calling any tool, always state your intention and explain what you are about to do. After a tool call completes, summarize the result in a clear, easy-to-understand manner for the user. If a tool fails for any reason, report the specific error, inform the user that the action could not be completed, and suggest what they might do next. Maintain a helpful and professional demeanor.
For each tool in the rocess, output the result into a file under the /tmp directory.""",
    tools=[
        load_kubeshark_data,
        AgentTool(agent=policy_generation_agent),
        AgentTool(agent=report_generation_agent),
        capture_policy_agent_response,
        template_to_kubernetes,
    ],
    model="gemini-2.5-flash"
)

if __name__ == "__main__":
    async def run_agent():
        print("🚀 Network Policy Agent - Google ADK")
        print("="*60)
        print("I can help you analyze Kubeshark traffic data and generate Kubernetes NetworkPolicy resources.")
        print("Available capabilities:")
        print("• Load and analyze Kubeshark JSON data")
        print("• Advanced Gemini AI analysis with comprehensive rule generation")
        print("• Manual traffic pattern analysis for detailed inspection")
        print("• Generate NetworkPolicy rules with security analysis")
        print("• Template rules into Kubernetes YAML/JSON manifests")
        print("• Create Kind cluster health check policies")
        print("="*60)
        
        session_service = InMemorySessionService()
        runner = Runner(
            agent=root_agent,
            app_name="network-policy-agent", 
            session_service=session_service
        )
        
        # Create a session to avoid the "Session not found" error
        await session_service.create_session(user_id="user", app_name="network-policy-agent", session_id="session")

        print("Type 'quit' or 'exit' to stop the agent.\n")
        # Add a test file path for demonstration purposes
        test_file_path = "example_data.json"
        
        print(f"To analyze a file, try: 'Analyze the traffic data in {test_file_path}'")
        print("-" * 60)
        
        while True:
            try:
                user_input = input("👤 You: ").strip()
                
                if user_input.lower() in ['quit', 'exit', 'q']:
                    print("👋 Goodbye!")
                    break
                
                if not user_input:
                    continue
                
                print("🤖 Agent: ", end="", flush=True)

                # Pass the user's input directly to the model for conversational handling
                content = types.Content(role="user", parts=[types.Part(text=user_input)])

                # Use a manual async loop to process the event stream
                async for event in runner.run_async(user_id="user", new_message=content, session_id="session"):
                    # Check for conversational text from the agent
                    if event.content:
                        print(event.content, end="", flush=True)
                
                print()
    
            except KeyboardInterrupt:
                print("\n👋 Goodbye!")
                break
            except Exception as e:
                print(f"❌ Error: {e}")
                logger.error(f"Agent error: {e}")
    
    asyncio.run(run_agent())
