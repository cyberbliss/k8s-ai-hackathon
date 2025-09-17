#!/usr/bin/env python3
"""
Network Traffic Data Preparation Tool for Google Cloud ADK Agent
Prepares JSON network traffic data in optimal format for LLM analysis and NetworkPolicy generation.
"""
import json
import re
from typing import Dict, List, Any, Optional
from collections import defaultdict
from datetime import datetime

def clean_service_name(name: str) -> str:
    """
    Remove Kubernetes ReplicaSet hashes and pod suffixes to get the base service name.
    
    Examples:
        'frontend-54b88b654f-vjp2v' -> 'frontend'
        'cartservice-7d57c4ccc4-xz8pm' -> 'cartservice'
        'regular-service' -> 'regular-service' (unchanged)
    """
    if not name:
        return name
    
    # Pattern to match ReplicaSet hash: service-name-{hash}-{pod-suffix}
    replicaset_pattern = r'^(.+)-[a-f0-9]{8,10}-[a-z0-9]{5}$'
    match = re.match(replicaset_pattern, name)
    if match:
        return match.group(1)
    
    # Pattern to match older ReplicaSet format: service-name-{hash}
    old_pattern = r'^(.+)-[a-f0-9]{8}$'
    match = re.match(old_pattern, name)
    if match:
        return match.group(1)
    
    return name

def extract_traffic_data(entry: Dict) -> Optional[Dict]:
    """Extract traffic data from different JSON formats (Kubeshark, etc.)"""
    
    try:
        # Handle Kubeshark format: {"type": "streaming_data", "filtered_data": {...}}
        if entry.get("type") == "streaming_data":
            record = entry.get("filtered_data", {})
        else:
            record = entry
        
        # Extract source and destination info
        src = record.get("src", {})
        dst = record.get("dst", {})
        
        return {
            'src_name': src.get('name', ''),
            'src_namespace': src.get('namespace', ''),
            'src_ip': src.get('ip', ''),
            'src_port': str(src.get('port', '')) if src.get('port') else '',
            'dst_name': dst.get('name', ''),
            'dst_namespace': dst.get('namespace', ''),
            'dst_ip': dst.get('ip', ''),
            'dst_port': str(dst.get('port', '')) if dst.get('port') else '',
            'protocol': record.get('protocol', {}).get('name', 'unknown'),
            'timestamp': record.get('timestamp', 0),
            'entry_id': record.get('id', entry.get('id', 'unknown'))
        }
    except Exception:
        return None

def analyze_and_prepare_traffic_data(json_data: str) -> Dict[str, Any]:
    """
    Analyze JSON network traffic and prepare structured data for LLM NetworkPolicy generation.
    
    Args:
        json_data: JSON string containing network traffic data
        
    Returns:
        Structured data optimized for LLM analysis
    """
    try:
        data = json.loads(json_data)
    except json.JSONDecodeError as e:
        return {
            "success": False,
            "error": f"Invalid JSON format: {str(e)}"
        }
    
    # Extract entries from different JSON structures
    entries = []
    
    if isinstance(data, dict):
        if 'responses' in data:
            entries = data['responses']
        elif 'entries' in data:
            entries = data['entries']
        elif 'data' in data and isinstance(data['data'], dict) and 'responses' in data['data']:
            entries = data['data']['responses']
        else:
            entries = [data] if data else []
    elif isinstance(data, list):
        entries = data
    else:
        return {
            "success": False,
            "error": f"Unsupported JSON structure: {type(data)}"
        }
    
    # Track all unique traffic patterns
    patterns = defaultdict(lambda: {
        'count': 0,
        'protocols': set(),
        'ports': set(),
        'first_seen': None,
        'last_seen': None,
        'source_ips': set(),
        'destination_ips': set()
    })
    
    # Statistics for data quality assessment
    stats = {
        'total_entries': len(entries),
        'processed': 0,
        'skipped_no_names': 0
    }
    
    # Process each entry
    for entry in entries:
        traffic = extract_traffic_data(entry)
        if not traffic:
            continue
            
        # Skip entries with no service/pod names at all
        if not traffic['src_name'] and not traffic['dst_name']:
            stats['skipped_no_names'] += 1
            continue
        
        # Clean service names (remove ReplicaSet hashes)
        clean_src = clean_service_name(traffic['src_name']) if traffic['src_name'] else 'unknown'
        clean_dst = clean_service_name(traffic['dst_name']) if traffic['dst_name'] else 'unknown'
        
        # Create pattern key
        src_full = f"{traffic['src_namespace']}/{clean_src}" if traffic['src_namespace'] else clean_src
        dst_full = f"{traffic['dst_namespace']}/{clean_dst}" if traffic['dst_namespace'] else clean_dst
        pattern_key = f"{src_full} -> {dst_full}"
        
        # Track this pattern
        patterns[pattern_key]['count'] += 1
        patterns[pattern_key]['protocols'].add(traffic['protocol'])
        if traffic['dst_port']:
            patterns[pattern_key]['ports'].add(traffic['dst_port'])
        
        # Track timing
        timestamp = traffic['timestamp']
        if timestamp:
            if patterns[pattern_key]['first_seen'] is None or timestamp < patterns[pattern_key]['first_seen']:
                patterns[pattern_key]['first_seen'] = timestamp
            if patterns[pattern_key]['last_seen'] is None or timestamp > patterns[pattern_key]['last_seen']:
                patterns[pattern_key]['last_seen'] = timestamp
        
        # Track IPs for reference
        if traffic['src_ip']:
            patterns[pattern_key]['source_ips'].add(traffic['src_ip'])
        if traffic['dst_ip']:
            patterns[pattern_key]['destination_ips'].add(traffic['dst_ip'])
            
        stats['processed'] += 1
    
    # Transform patterns into structured format for LLM
    network_communications = []
    
    for pattern_key, pattern_data in patterns.items():
        try:
            # Parse pattern key: "namespace/service -> namespace/service"
            src_part, dst_part = pattern_key.split(' -> ')
            
            # Parse source
            if '/' in src_part:
                src_namespace, src_service = src_part.split('/', 1)
            else:
                src_namespace, src_service = 'unknown', src_part
            
            # Parse destination  
            if '/' in dst_part:
                dst_namespace, dst_service = dst_part.split('/', 1)
            else:
                dst_namespace, dst_service = 'unknown', dst_part
            
            # Convert sets to sorted lists for consistent output
            protocols = sorted(list(pattern_data['protocols']))
            ports = sorted([int(p) for p in pattern_data['ports'] if p.isdigit()])
            source_ips = sorted(list(pattern_data['source_ips']))
            destination_ips = sorted(list(pattern_data['destination_ips']))
            
            # Calculate duration
            duration_ms = 0
            if pattern_data['first_seen'] and pattern_data['last_seen']:
                duration_ms = pattern_data['last_seen'] - pattern_data['first_seen']
            
            communication = {
                "source": {
                    "namespace": src_namespace,
                    "service": src_service,
                    "ips": source_ips
                },
                "destination": {
                    "namespace": dst_namespace,
                    "service": dst_service,
                    "ports": ports,
                    "ips": destination_ips
                },
                "protocols": protocols,
                "traffic_metrics": {
                    "total_connections": pattern_data['count'],
                    "first_seen_timestamp": pattern_data['first_seen'],
                    "last_seen_timestamp": pattern_data['last_seen'],
                    "duration_ms": duration_ms
                },
                "pattern_key": pattern_key
            }
            
            network_communications.append(communication)
            
        except Exception:
            # Skip malformed patterns
            continue
    
    # Sort by connection count (most active first) for prioritization
    network_communications.sort(key=lambda x: x['traffic_metrics']['total_connections'], reverse=True)
    
    # Group communications by namespace for easier analysis
    namespace_groups = defaultdict(lambda: {
        "services": set(),
        "inbound_patterns": [],
        "outbound_patterns": []
    })
    
    for comm in network_communications:
        src_ns = comm['source']['namespace']
        dst_ns = comm['destination']['namespace']
        
        # Track services in each namespace
        namespace_groups[src_ns]["services"].add(comm['source']['service'])
        namespace_groups[dst_ns]["services"].add(comm['destination']['service'])
        
        # Track traffic patterns
        namespace_groups[src_ns]["outbound_patterns"].append(comm)
        namespace_groups[dst_ns]["inbound_patterns"].append(comm)
    
    # Convert sets to sorted lists
    for ns_data in namespace_groups.values():
        ns_data["services"] = sorted(list(ns_data["services"]))
    
    # Identify communication categories for LLM context
    intra_namespace_comms = []
    cross_namespace_comms = []
    system_comms = []
    external_comms = []
    
    for comm in network_communications:
        src_ns = comm['source']['namespace']
        dst_ns = comm['destination']['namespace']
        
        if src_ns == dst_ns and src_ns != 'unknown':
            intra_namespace_comms.append(comm)
        elif src_ns != dst_ns and 'unknown' not in [src_ns, dst_ns]:
            cross_namespace_comms.append(comm)
        elif 'kube-system' in [src_ns, dst_ns]:
            system_comms.append(comm)
        elif 'unknown' in [src_ns, dst_ns]:
            external_comms.append(comm)
    
    return {
        "success": True,
        "metadata": {
            "analysis_timestamp": datetime.now().isoformat(),
            "data_quality": {
                "total_entries_analyzed": stats['total_entries'],
                "valid_patterns_extracted": stats['processed'],
                "entries_skipped": stats['skipped_no_names']
            },
            "summary": {
                "total_communications": len(network_communications),
                "total_namespaces": len(namespace_groups),
                "intra_namespace_communications": len(intra_namespace_comms),
                "cross_namespace_communications": len(cross_namespace_comms),
                "system_communications": len(system_comms),
                "external_communications": len(external_comms)
            }
        },
        "network_communications": network_communications,
        "namespace_groups": dict(namespace_groups),
        "communication_categories": {
            "intra_namespace": intra_namespace_comms,
            "cross_namespace": cross_namespace_comms,
            "system_related": system_comms,
            "external_or_unknown": external_comms
        }
    }

def load_kubeshark_data(json_file_path: str) -> str:
    """
    Main function to prepare traffic data for LLM analysis.
    
    Args:
        json_file_path: Path to JSON file containing network traffic data
        
    Returns:
        JSON string with prepared data for LLM analysis
    """
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            json_content = f.read()
        
        result = analyze_and_prepare_traffic_data(json_content)
        return json.dumps(result, indent=2)
        
    except FileNotFoundError:
        return json.dumps({
            "success": False,
            "error": f"File not found: {json_file_path}"
        })
    except Exception as e:
        return json.dumps({
            "success": False,
            "error": f"Error processing file: {str(e)}"
        })