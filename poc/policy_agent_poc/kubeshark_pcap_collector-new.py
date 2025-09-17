#!/usr/bin/env python3
import os
import sys
import tempfile
import time
import random
# import shutil
# import json
import logging
# Faster json processing than builtin
import orjson

from kubernetes import client, config
from kubernetes.stream import stream

import dpkt
import socket
import humanize

# Faster transfers with multiple nodes
from  concurrent.futures import ThreadPoolExecutor, as_completed

TEMP_DIR = tempfile.mkdtemp()
NAMESPACE = "kubeshark"
WORKER_LABEL = "app.kubernetes.io/instance=kubeshark,app.kubeshark.co/app=worker"

logging.basicConfig(
  level=getattr(logging, os.environ.get("LOG_LEVEL", "ERROR").upper(), logging.ERROR),
  stream=sys.stderr,
  format="%(asctime)s [%(levelname)s] %(message)s"
)

def get_k8s_client():
  config.load_kube_config()
  return client

def get_kubeshark_worker_pods():
  logging.info("Loading Kubernetes config and fetching Kubeshark worker pods...")
  v1 = get_k8s_client().CoreV1Api()
  pods = v1.list_namespaced_pod(
    namespace=NAMESPACE,
    label_selector=WORKER_LABEL
  ).items
  logging.info(f"Found {humanize.intcomma(len(pods))} worker pods.")
  return pods

def copy_pcaps_from_pod(v1, pod, node_name, temp_dir):
  pod_name = pod.metadata.name
  container_name = pod.spec.containers[0].name
  remote_path = f"/app/data/{node_name}/pcapdump"
  local_pod_dir = os.path.join(temp_dir, pod_name)
  os.makedirs(local_pod_dir, exist_ok=True)
  print(f"[DEBUG] Listing files in {remote_path} on pod {pod_name}...", file=sys.stderr)
  logging.info(f"Listing files in {remote_path} on pod {pod_name}...")
  exec_command = ["ls", remote_path]
  try:
    resp = stream(v1.connect_get_namespaced_pod_exec,
            pod_name,
            NAMESPACE,
            command=exec_command,
            container=container_name,
            stderr=True, stdin=False,
            stdout=True, tty=False)
    files = resp.strip().split('\n') if resp else []
    print(f"[DEBUG] Raw response from ls command: '{resp}'", file=sys.stderr)
    print(f"[DEBUG] Parsed files list: {files}", file=sys.stderr)
    logging.info(f"Found {humanize.intcomma(len(files))} files in pod {pod_name}.")
  except Exception as e:
    print(f"[ERROR] Failed to list files in pod {pod_name}: {e}", file=sys.stderr)
    logging.warning(f"Failed to list files in pod {pod_name}: {e}")
    return local_pod_dir

  # Filter out files that don't end with .pcap or are empty
  pcap_files = [f for f in files if f and f.endswith('.pcap')]
  print(f"[DEBUG] PCAP files found: {pcap_files}", file=sys.stderr)
  
  if not pcap_files:
    print(f"[DEBUG] No PCAP files found in {remote_path} on pod {pod_name}", file=sys.stderr)
    return local_pod_dir

  # Instead of tar, stream each pcap file individually using 'cat' in parallel
  def fetch_file(fname):
    remote_file = f"{remote_path}/{fname}"
    local_file = os.path.join(local_pod_dir, fname)
    exec_command = ["cat", remote_file]
    try:
      resp = stream(v1.connect_get_namespaced_pod_exec,
                    pod_name,
                    NAMESPACE,
                    command=exec_command,
                    container=container_name,
                    binary=True,
                    stderr=True, stdin=False,
                    stdout=True, tty=False,)
      # Write as binary
      with open(local_file, "wb") as f:
          f.write(resp)
      logging.info(f"Copied {fname} from pod {pod_name} ({humanize.naturalsize(len(resp))}).")
    except Exception as e:
      logging.warning(f"Failed to copy {fname} from pod {pod_name}: {e}")

  with ThreadPoolExecutor(max_workers=8) as executor:
    futures = [executor.submit(fetch_file, fname) for fname in files if fname and fname.endswith('.pcap')]
    for future in as_completed(futures):
      future.result()

  copied_files=[os.path.join(local_pod_dir, f) for f in os.listdir(local_pod_dir) if f.endswith('.pcap')]
  merge_pcaps(os.path.join(local_pod_dir, "processed.pcap"), copied_files)

  # Cleanup Copied files
  for f in copied_files:
    try:
      os.remove(f)
      logging.info(f"Removed file {f} after merging.")
    except Exception as e:
      logging.warning(f"Failed to remove file {f}: {e}")

  return local_pod_dir

def merge_pcaps(output_file, input_files, max_snaplen=65535):
  logging.info(f"Merging PCAP files: {input_files} into {output_file}")
  merging_errs = []
  try:
    with open(output_file, "wb") as out_f:
      writer = dpkt.pcap.Writer(out_f)
      # dpkt.pcap.Writer writes the header automatically on creation

      for input_file in input_files:
        try:
          if not os.path.exists(input_file):
            merging_errs.append(f"File not found: {input_file}")
            continue
          if os.path.getsize(input_file) == 0:
            logging.debug(f"Skipped empty file: {input_file}")
            continue

          with open(input_file, "rb") as in_f:
            try:
              reader = dpkt.pcap.Reader(in_f)
              # reader = dpkt.pcapng.Reader(in_f)
            except Exception as e:
              merging_errs.append(f"Failed to create pcap reader for {input_file}: {e}")
              continue

            for ts, buf in reader:
              try:
                writer.writepkt(buf, ts)
              except Exception as e:
                logging.error(f"Error writing packet to output file: {e}")
                merging_errs.append(f"Error writing packet from {input_file}: {e}")
                break
        except Exception as e:
          merging_errs.append(f"Failed to process {input_file}: {e}")
          continue

    if merging_errs:
      logging.error(f"Received {len(merging_errs)} errors during merging:")
      [ logging.error(f"Merging error: {err}") for err in merging_errs ]
      return merging_errs
    return None
  except Exception as e:
    logging.error(f"Failed to create output file: {e}")
    return e

def process_pcap_files(pcap_dir):
  logging.info(f"Processing pcap files in directory {pcap_dir}...")
  print(f"[DEBUG] Processing PCAP files in directory: {pcap_dir}", file=sys.stderr)
  results = []
  for root, _, files in os.walk(pcap_dir):
    print(f"[DEBUG] Found {len(files)} files in {root}: {files}", file=sys.stderr)
    for fname in files:
      if not fname.endswith('.pcap'):
        print(f"[DEBUG] Skipping non-PCAP file: {fname}", file=sys.stderr)
        continue
      fpath = os.path.join(root, fname)
      file_size = os.path.getsize(fpath)
      print(f"[DEBUG] Processing PCAP file: {fpath} (size: {humanize.naturalsize(file_size)})", file=sys.stderr)
      logging.info(f"Parsing pcap file {fpath}...")
      if file_size == 0:
        print(f"[DEBUG] Skipping empty file: {fpath}", file=sys.stderr)
        continue
      try:
        with open(fpath, 'rb') as f:
          pcap = dpkt.pcap.Reader(f)
          for idx, (ts, buf) in enumerate(pcap):
            eth = dpkt.ethernet.Ethernet(buf)
            if not isinstance(eth.data, dpkt.ip.IP):
              logging.warning(f"Non-IP packet found in {fpath}, skipping...")
              continue
            ip = eth.data

            proto = None
            if isinstance(ip.data, dpkt.tcp.TCP):
              tcp = ip.data
              try:
                http = dpkt.http.Request(tcp.data)
                proto = "http"
              except Exception:
                proto = "tcp"
            else:
              proto = "other"
            ip_source = socket.inet_ntoa(ip.src)
            result = {
              "id": f"{ip_source}:{tcp.sport}/{fname}-{idx}",
              "index": idx,
              "stream": fname,
              "worker": f"{ip_source}:{tcp.sport}",
              "node": {
                "ip": "",
                "name": ""
              },
              "protocol": {
                "name": proto,
                "version": "1.1" if proto == "http" else "",
                "abbr": proto.upper(),
                "longName": "Hypertext Transfer Protocol -- HTTP/1.1" if proto == "http" else "",
                "macro": proto,
                "ports": [str(tcp.sport), str(tcp.dport)] if proto == "tcp" else [],
                "layer4": "tcp" if proto in ["http", "tcp"] else "",
                "layer3": "ip",
                "priority": 0
              },
              "tls": (tcp and len(tcp.data) > 2 and tcp.data[0] == 22 and tcp.data[1] == 3),
              "src": {
                "ip": socket.inet_ntoa(ip.src),
                "port": str(tcp.sport) if proto in ["http", "tcp"] else "",
                "name": "",
                "namespace": "",
                "pod": None,
                "endpointSlice": None,
                "service": None,
                "resolutionMechanism": "ip"
              },
              "dst": {
                "ip": socket.inet_ntoa(ip.dst),
                "port": str(tcp.dport) if proto in ["http", "tcp"] else "",
                "name": "",
                "namespace": "",
                "pod": None,
                "endpointSlice": None,
                "service": None,
                "resolutionMechanism": "ip"
              },
              "timestamp": int(ts * 1000),
              "startTime": "",
              "request": {},
              "response": {},
              "requestRef": "",
              "responseRef": "",
              "requestSize": len(tcp.data) if proto in ["http", "tcp"] else 0,
              "responseSize": 0,
              "elapsedTime": 0,
              # "passed": False,
              # "failed": False,
              "error": (tcp.flags & dpkt.tcp.TH_RST) != 0,
              # "entryFile": f"{fname}_entry.json",
              # "record": "",
              # "event": None,
              # "eventRef": "",
              # "base": {},
              # "capture": {},
              "checksums": None,
              # "duplicate": "",
              "size": os.path.getsize(fpath),
              # "matcherKey": f"{result['src']['ip']}_{result['dst']['ip']}_{result['src']['port']}_{result['dst']['port']}_1_{proto.upper()}",
              # "networkProps": {},
              # "captureSource": 2,
              # "subProtocol": 2
            }
            results.append(result)
        logging.info(f"Finished parsing {fname}, found {humanize.intcomma(len(results))} records so far.")
      except dpkt.NeedData:
        logging.error(f"Need more data to parse {fname}")
      except Exception as e:
        logging.warning(f"Failed to process {fname}: {e}")
        continue
  return enrich_records_with_k8s(results)

def enrich_records_with_k8s(records):
  logging.info(f"Enriching [{len(records)}] records with Kubernetes metadata...")
  v1 = get_k8s_client().CoreV1Api()
  disc = get_k8s_client().DiscoveryV1Api()
  pod_ip_map = {}
  pod_ns_map = {}
  pod_name_map = {}
  svc_ip_map = {}
  eps_ip_map = {}
  node_map_to_ips = {}

  # Build pod maps
  logging.info("Build pod maps...")
  pods = v1.list_pod_for_all_namespaces().items
  logging.debug(f"Found {humanize.intcomma(len(pods))} pods.")
  for pod in pods:
    pod.metadata.managedFields = []
    pod_ip = pod.status.pod_ip
    if pod_ip:
      pod_ns_map[pod_ip] = pod.metadata.namespace
      pod_name_map[pod_ip] = pod.metadata.name
      pod_ip_map[pod_ip] = {
          "metadata": {
            "labels": pod.metadata.labels,
            "name": pod.metadata.name,
            "namespace": pod.metadata.namespace,
            "annotations": pod.metadata.annotations
          },
          "spec": pod.spec.to_dict() if hasattr(pod.spec, "to_dict") else dict(pod.spec),
        }

  logging.info("Build service maps...")
  services = v1.list_service_for_all_namespaces().items
  logging.debug(f"Found {humanize.intcomma(len(services))} services.")
  for service in services:
    for ip in service.spec.cluster_i_ps or []:
      svc_ip_map[ip] = {
          "metadata": {
            "labels": service.metadata.labels,
            "name": service.metadata.name,
            "namespace": service.metadata.namespace,
            "annotations": service.metadata.annotations
          },
          "spec": service.spec.to_dict() if hasattr(service.spec, "to_dict") else dict(service.spec),
      }

  # logging.info("Build EndpointSlice maps...")
  # eps = disc.list_endpoint_slice_for_all_namespaces().items
  # for ep in eps:
  #   for ip in ep.endpoints.addresses or []:
  #     eps_ip_map[ip] = {
  #         "metadata": {
  #           "labels": ep.metadata.labels,
  #           "name": ep.metadata.name,
  #           "namespace": ep.metadata.namespace,
  #           "annotations": ep.metadata.annotations
  #         },
  #         "endpoints": ep.endpoints.to_dict() if hasattr(ep.endpoints, "to_dict") else dict(ep.endpoints),
  #     }

  logging.info("Build node maps...")
  nodes = v1.list_node().items
  logging.debug(f"Found {humanize.intcomma(len(nodes))} nodes.")
  for node in nodes:
    node_map_to_ips[node.metadata.name] = [ip.address for ip in node.status.addresses if ip.type == "InternalIP"]

  # Enrich records in parallel
  logging.info("Enriching records with Kubernetes metadata in parallel...")
  def enrich_one(rec):
    for direction in ["src", "dst"]:
      ip = rec[direction]["ip"]
      pod = pod_ip_map.get(ip)
      if pod:
        rec[direction]["pod"] = pod
        rec[direction]["namespace"] = pod['metadata']['namespace']
        rec[direction]["name"] = pod['metadata']['name']
        node_ip = node_map_to_ips.get(pod['spec']['node_name'])
        if node_ip:
          rec[direction]["node"] = {
            "ip": node_ip[0],
            "name": pod['spec']['node_name'],
          }
      svc = svc_ip_map.get(ip)
      if svc:
        rec[direction]["service"] = svc
        rec[direction]["namespace"] = svc['metadata']['namespace']
        rec[direction]["name"] = svc['metadata']['name']
      eps = eps_ip_map.get(ip)
      if eps:
        rec[direction]["endpointSlice"] = eps
        rec[direction]["namespace"] = eps['metadata']['namespace']
        rec[direction]["name"] = eps['metadata']['name']
      if not pod and not svc:
        logging.warning(f"No pod or service found for {direction} {ip}, pod possibly terminated")
    return rec

  with ThreadPoolExecutor(max_workers=16) as executor:
    enriched = list(executor.map(enrich_one, records))
  logging.info("Kubernetes enrichment complete.")
  return deduplicate_records(enriched)

def deduplicate_records(records):
  logging.info(f"Deduplicating and filtering responses from {humanize.intcomma(len(records))} records...")
  seen = set()
  deduped = []
  
  for rec in records:
    # Filter out responses: exclude if src is a Service or EndpointSlice
    src = rec.get("src", {})
    dst = rec.get("dst", {})
    is_response = False
    if src.get("service") is not None or src.get("endpointSlice") is not None:
      is_response = True
    if is_response:
      continue

    # Create deduplication key
    key = (
      src.get("ip", ""),
      src.get("port", ""),
      dst.get("ip", ""),
      dst.get("port", ""),
      rec.get("protocol", {}).get("name", ""),
    )
    if key not in seen:
      seen.add(key)
      deduped.append(rec)
  
  logging.info(f"Deduplication complete. {humanize.intcomma(len(deduped))}/{humanize.intcomma(len(records))} records remain.")
  return deduped

def filter_and_sample_records(records, max_records=500):
  """
  Apply intelligent filtering and sampling to reduce data size while preserving important patterns.
  
  Args:
    records: List of network traffic records
    max_records: Maximum number of records to return
  
  Returns:
    Filtered and sampled list of records
  """
  logging.info(f"Filtering and sampling {humanize.intcomma(len(records))} records (target: {max_records})...")
  
  if len(records) <= max_records:
    logging.info(f"No sampling needed - {len(records)} records within limit")
    return records
  
  # Categorize records by importance
  high_priority = []    # Cross-namespace, suspicious ports, errors
  medium_priority = []  # Standard app traffic
  low_priority = []     # Health checks, internal traffic
  
  for rec in records:
    src = rec.get("src", {})
    dst = rec.get("dst", {})
    protocol = rec.get("protocol", {}).get("name", "").lower()
    dst_port = dst.get("port", "")
    
    # HIGH PRIORITY: Cross-namespace traffic
    if src.get("namespace") != dst.get("namespace") and src.get("namespace") and dst.get("namespace"):
      high_priority.append(rec)
      continue
    
    # HIGH PRIORITY: Suspicious ports (SSH, databases, admin)
    if dst_port in ["22", "23", "3389", "5432", "3306", "27017", "1433", "6379"]:
      high_priority.append(rec)
      continue
    
    # HIGH PRIORITY: Error conditions
    if rec.get("error", False):
      high_priority.append(rec)
      continue
    
    # LOW PRIORITY: Health checks and internal monitoring
    if (protocol in ["http", "https"] and 
        any(path in str(rec.get("request", {})) for path in ["/health", "/metrics", "/ready", "/live"])):
      low_priority.append(rec)
      continue
    
    # LOW PRIORITY: System traffic (no proper namespace/name)
    if not src.get("name") or not dst.get("name"):
      low_priority.append(rec)
      continue
    
    # MEDIUM PRIORITY: Everything else (normal app traffic)
    medium_priority.append(rec)
  
  logging.info(f"Categorized: {len(high_priority)} high, {len(medium_priority)} medium, {len(low_priority)} low priority")
  
  # Sample from each category
  sampled = []
  
  # Always include ALL high priority (security critical)
  sampled.extend(high_priority)
  remaining = max_records - len(sampled)
  
  if remaining > 0:
    # Sample medium priority (80% of remaining space)
    medium_sample_size = min(len(medium_priority), int(remaining * 0.8))
    if medium_sample_size > 0:
      import random
      sampled.extend(random.sample(medium_priority, medium_sample_size))
    
    remaining = max_records - len(sampled)
    
    # Sample low priority (remaining space)
    if remaining > 0 and low_priority:
      low_sample_size = min(len(low_priority), remaining)
      sampled.extend(random.sample(low_priority, low_sample_size))
  
  logging.info(f"Sampling complete: {len(sampled)} records selected from {len(records)} total")
  return sampled

def main():
  import time
  start_time = time.time()
  
  # Debug: Always print to stderr regardless of log level
  print(f"[DEBUG] Starting kubeshark pcap collector...", file=sys.stderr)
  
  try:
    temp_dir = tempfile.mkdtemp(prefix="kubeshark_pcaps_")
    print(f"[DEBUG] Created temporary directory: {temp_dir}", file=sys.stderr)
    logging.info(f"Created temporary directory {temp_dir} for pcap files.")
  except Exception as e:
    print(f"[ERROR] Failed to create temp directory: {e}", file=sys.stderr)
    sys.exit(1)
  
  try:
    print(f"[DEBUG] Loading Kubernetes config...", file=sys.stderr)
    config.load_kube_config()
    print(f"[DEBUG] Creating CoreV1Api client...", file=sys.stderr)
    v1 = client.CoreV1Api()
    print(f"[DEBUG] Getting Kubeshark worker pods...", file=sys.stderr)
    pods = get_kubeshark_worker_pods()
    print(f"[DEBUG] Found {len(pods)} worker pods", file=sys.stderr)
  except Exception as e:
    print(f"[ERROR] Kubernetes setup failed: {e}", file=sys.stderr)
    sys.exit(1)
  all_pcap_dirs = []

  def copy_pcap_worker(args):
    pod, v1, temp_dir = args
    node_name = pod.spec.node_name
    logging.info(f"Copying pcaps from pod {pod.metadata.name} on node {node_name}...")
    return copy_pcaps_from_pod(v1, pod, node_name, temp_dir)

  # With a pool of all the pods - means we can transfer all the files at the same time.
  with ThreadPoolExecutor(max_workers=len(pods)) as executor:
    futures = [executor.submit(copy_pcap_worker, (pod, v1, temp_dir)) for pod in pods]
    for future in as_completed(futures):
      pcap_dir = future.result()
      all_pcap_dirs.append(pcap_dir)

  results = []
  for pcap_dir in all_pcap_dirs:
    print(f"[DEBUG] Processing PCAP directory: {pcap_dir}", file=sys.stderr)
    dir_results = process_pcap_files(pcap_dir)
    print(f"[DEBUG] Found {len(dir_results)} records from {pcap_dir}", file=sys.stderr)
    results.extend(dir_results)

  print(f"[DEBUG] Total records before filtering: {len(results)}", file=sys.stderr)

  # Apply intelligent filtering and sampling to reduce data size
  filtered_results = filter_and_sample_records(results, max_records=1000)  # Configurable limit
  
  # Wrap results in proper JSON structure (like Kubeshark format)
  final_results = {
    "success": True,
    "total_records": len(filtered_results),
    "original_records": len(results),
    "sampling_applied": len(results) > len(filtered_results),
    "processed_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
    "responses": [
      {
        "id": i,
        "type": "streaming_data",
        "filtered_data": record
      }
      for i, record in enumerate(filtered_results)
    ]
  }

  logging.info(f"Total records processed: {humanize.intcomma(len(results))}")
  logging.info(f"Filtered records: {humanize.intcomma(len(filtered_results))} (reduction: {((len(results) - len(filtered_results)) / len(results) * 100):.1f}%)" if len(results) > len(filtered_results) else "No filtering applied")
  
  # Save results to file in temp directory
  output_file = os.path.join(temp_dir, "kubeshark_processed_data.json")
  try:
    # Ensure results is a proper JSON structure
    if not isinstance(final_results, (dict, list)):
      print(f"[ERROR] Results is not JSON serializable: {type(final_results)}", file=sys.stderr)
      sys.exit(1)
    
    # Validate JSON can be serialized and parsed back
    json_data = orjson.dumps(final_results, option=orjson.OPT_INDENT_2)
    
    # Test that it's valid JSON by parsing it back
    try:
      test_parse = orjson.loads(json_data)
      print(f"[DEBUG] JSON validation successful - can serialize/deserialize", file=sys.stderr)
    except Exception as parse_error:
      print(f"[ERROR] Generated JSON is invalid: {parse_error}", file=sys.stderr)
      sys.exit(1)
    
    with open(output_file, 'wb') as f:
      f.write(json_data)
    
    # Verify the file was written correctly
    file_size = os.path.getsize(output_file)
    print(f"[SUCCESS] Saved {len(results)} records to: {output_file} ({humanize.naturalsize(file_size)})", file=sys.stderr)
    logging.info(f"Saved processed data to {output_file}")
  except Exception as e:
    print(f"[ERROR] Failed to save results to file: {e}", file=sys.stderr)
    logging.error(f"Failed to save results: {e}")
    sys.exit(1)
  
  end_time = time.time()
  elapsed = end_time - start_time
  logging.info(f"Finished processing all pcap files in {humanize.naturaldelta(elapsed)} ({elapsed:.2f} seconds).")
if __name__ == "__main__":
  main()
