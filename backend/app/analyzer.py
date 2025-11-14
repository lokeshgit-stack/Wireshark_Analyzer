# backend/app/analyzer.py
import pyshark
from collections import defaultdict, Counter
from datetime import datetime, timedelta
import hashlib
import json
import os
import asyncio
import sys
import statistics
from typing import Dict, List, Tuple, Optional
import math

# MongoDB imports
from mongodb_client import (
    save_analysis, 
    get_analysis_by_hash, 
    compare_analyses,
    save_threat_intel,
    get_threat_intel
)
from threat_intelligence import ThreatIntelligence

# Optional ML and Visualization imports
try:
    from ml_detector import MLAnomalyDetector
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("⚠️ ML detector not available")

try:
    from visualization import NetworkVisualizer
    VIZ_AVAILABLE = True
except ImportError:
    VIZ_AVAILABLE = False
    print("⚠️ Visualizations not available")

# Known protocols for filtering
KNOWN_PROTOCOLS = {
    "ETHERNET", "IP", "TCP", "UDP", "ICMP", "DNS", "HTTP", "TLS", "ARP", "HTTPS", "DHCP", "SSH", "FTP", "SMTP"
}

# Threat intel domains
THREAT_INTEL_DOMAINS = {
    "malicious.com",
    "suspicious.net",
    "badactor.org",
}

# Common legitimate ports
COMMON_PORTS = {80, 443, 53, 22, 21, 20, 25, 110, 143, 995, 993, 3389, 3306, 5432, 8080}

# Suspicious ports
SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 31337, 12345, 54321}

# Well-known service ports
SERVICE_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-ALT", 27017: "MongoDB"
}


def calculate_file_hash(file_path: str) -> str:
    """Calculate SHA256 hash of file"""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def domain_in_threat_list(domain: str) -> bool:
    domain_lower = domain.lower()
    return any(t in domain_lower for t in THREAT_INTEL_DOMAINS)


def safe_parse_time(time_str):
    """Parse ISO8601 timestamp string to datetime object."""
    if not time_str:
        return None
    try:
        # Handle datetime objects
        if isinstance(time_str, datetime):
            return time_str
        if isinstance(time_str, str) and time_str.endswith("Z"):
            time_str = time_str[:-1] + "+00:00"
        return datetime.fromisoformat(time_str)
    except Exception:
        try:
            return datetime.fromtimestamp(float(time_str))
        except:
            return None


def calculate_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string - corrected formula."""
    if not data:
        return 0.0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(chr(x))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


def is_dga_domain(domain: str) -> bool:
    """Enhanced DGA detection based on entropy, length, and character patterns."""
    if not domain or len(domain) < 10:
        return False
    
    # Remove TLD for analysis
    parts = domain.split('.')
    if len(parts) > 1:
        subdomain = '.'.join(parts[:-1])
    else:
        subdomain = domain
    
    entropy = calculate_entropy(subdomain)
    consonant_ratio = sum(1 for c in subdomain if c.lower() in 'bcdfghjklmnpqrstvwxyz') / len(subdomain) if len(subdomain) > 0 else 0
    
    # DGA typically has high entropy, long length, and high consonant ratio
    return entropy > 3.5 and len(subdomain) > 15 and consonant_ratio > 0.7


def calculate_network_statistics(flows: List[Dict]) -> Dict:
    """Calculate comprehensive network statistics from flows."""
    if not flows:
        return {}
    
    total_bytes = sum(f.get('bytes', 0) for f in flows)
    total_packets = sum(f.get('packets', 0) for f in flows)
    durations = [f.get('duration', 0) for f in flows if f.get('duration', 0) > 0]
    bytes_list = [f.get('bytes', 0) for f in flows if f.get('bytes', 0) > 0]
    packets_list = [f.get('packets', 0) for f in flows if f.get('packets', 0) > 0]
    
    stats = {
        "total_flows": len(flows),
        "total_bytes": total_bytes,
        "total_packets": total_packets,
        "total_bytes_mb": round(total_bytes / (1024 * 1024), 2),
        "total_bytes_gb": round(total_bytes / (1024 * 1024 * 1024), 4),
        "avg_flow_bytes": round(statistics.mean(bytes_list), 2) if bytes_list else 0,
        "median_flow_bytes": round(statistics.median(bytes_list), 2) if bytes_list else 0,
        "avg_flow_packets": round(statistics.mean(packets_list), 2) if packets_list else 0,
        "avg_flow_duration": round(statistics.mean(durations), 2) if durations else 0,
        "median_flow_duration": round(statistics.median(durations), 2) if durations else 0,
        "max_flow_bytes": max(bytes_list) if bytes_list else 0,
        "min_flow_bytes": min(bytes_list) if bytes_list else 0
    }
    
    # Calculate throughput if we have duration
    if durations:
        total_duration = max(durations)
        if total_duration > 0:
            stats["avg_throughput_mbps"] = round((total_bytes * 8) / (total_duration * 1000000), 2)
            stats["avg_throughput_kbps"] = round((total_bytes * 8) / (total_duration * 1000), 2)
    
    return stats


def calculate_tcp_metrics(flows: List[Dict]) -> Dict:
    """Calculate TCP-specific metrics."""
    tcp_flows = [f for f in flows if f.get('protocol') == 'TCP']
    
    if not tcp_flows:
        return {"tcp_flows": 0}
    
    metrics = {
        "tcp_flows": len(tcp_flows),
        "tcp_bytes": sum(f.get('bytes', 0) for f in tcp_flows),
        "tcp_packets": sum(f.get('packets', 0) for f in tcp_flows),
        "avg_tcp_flow_bytes": round(statistics.mean([f.get('bytes', 0) for f in tcp_flows if f.get('bytes', 0) > 0]), 2) if tcp_flows else 0,
        "tcp_retransmissions_detected": 0,  # Would need packet-level flags
        "tcp_connections": len(tcp_flows)
    }
    
    # Analyze TCP ports
    tcp_ports = Counter()
    for flow in tcp_flows:
        tcp_ports[flow.get('dst_port')] += 1
    
    metrics["top_tcp_ports"] = tcp_ports.most_common(10)
    
    return metrics


def calculate_udp_metrics(flows: List[Dict]) -> Dict:
    """Calculate UDP-specific metrics."""
    udp_flows = [f for f in flows if f.get('protocol') == 'UDP']
    
    if not udp_flows:
        return {"udp_flows": 0}
    
    metrics = {
        "udp_flows": len(udp_flows),
        "udp_bytes": sum(f.get('bytes', 0) for f in udp_flows),
        "udp_packets": sum(f.get('packets', 0) for f in udp_flows),
        "avg_udp_flow_bytes": round(statistics.mean([f.get('bytes', 0) for f in udp_flows if f.get('bytes', 0) > 0]), 2) if udp_flows else 0
    }
    
    # Analyze UDP ports
    udp_ports = Counter()
    for flow in udp_flows:
        udp_ports[flow.get('dst_port')] += 1
    
    metrics["top_udp_ports"] = udp_ports.most_common(10)
    
    return metrics


def detect_port_scan(connections: dict) -> list:
    """Enhanced port scanning detection with multiple techniques."""
    scans = []
    src_to_ports = defaultdict(set)
    src_to_targets = defaultdict(set)
    
    for (src_ip, dst_ip, src_port, dst_port, proto), flow in connections.items():
        src_to_ports[src_ip].add(dst_port)
        src_to_targets[src_ip].add(dst_ip)
    
    for src_ip, ports in src_to_ports.items():
        # Horizontal scan: many ports on single/few targets
        if len(ports) > 10:
            scan_type = "HORIZONTAL" if len(src_to_targets[src_ip]) <= 5 else "NETWORK_WIDE"
            scans.append({
                "source_ip": src_ip,
                "scan_type": scan_type,
                "ports_scanned": len(ports),
                "targets_scanned": len(src_to_targets[src_ip]),
                "port_list": sorted(list(ports))[:50],
                "severity": "CRITICAL" if len(ports) > 100 else "HIGH"
            })
    
    # Vertical scan detection: single port, many targets
    port_to_targets = defaultdict(set)
    for (src_ip, dst_ip, src_port, dst_port, proto), flow in connections.items():
        port_to_targets[(src_ip, dst_port)].add(dst_ip)
    
    for (src_ip, dst_port), targets in port_to_targets.items():
        if len(targets) > 20:
            scans.append({
                "source_ip": src_ip,
                "scan_type": "VERTICAL",
                "port": dst_port,
                "service": SERVICE_PORTS.get(dst_port, "UNKNOWN"),
                "targets_scanned": len(targets),
                "severity": "HIGH"
            })
    
    return scans


def detect_beaconing(flows: list) -> list:
    """Enhanced beaconing detection with statistical analysis."""
    beacons = []
    flow_intervals = defaultdict(list)
    
    for flow in flows:
        key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"])
        start_time = flow.get("start_time")
        if start_time and isinstance(start_time, datetime):
            flow_intervals[key].append(start_time)
    
    for key, timestamps in flow_intervals.items():
        if len(timestamps) > 5:
            timestamps.sort()
            intervals = [(timestamps[i+1] - timestamps[i]).total_seconds() for i in range(len(timestamps)-1)]
            
            if intervals:
                avg_interval = statistics.mean(intervals)
                variance = statistics.variance(intervals) if len(intervals) > 1 else 0
                std_dev = math.sqrt(variance) if variance > 0 else 0
                
                # Coefficient of variation (lower = more regular)
                cv = (std_dev / avg_interval) if avg_interval > 0 else float('inf')
                
                # Beaconing typically has low variance and regular intervals
                if cv < 0.3 and avg_interval > 0 and len(timestamps) > 10:
                    confidence = "HIGH" if cv < 0.1 else "MEDIUM"
                    beacons.append({
                        "src_ip": key[0],
                        "dst_ip": key[1],
                        "dst_port": key[2],
                        "service": SERVICE_PORTS.get(key[2], "UNKNOWN"),
                        "connection_count": len(timestamps),
                        "avg_interval_seconds": round(avg_interval, 2),
                        "std_deviation": round(std_dev, 2),
                        "coefficient_of_variation": round(cv, 3),
                        "confidence": confidence,
                        "severity": "CRITICAL" if confidence == "HIGH" else "HIGH"
                    })
    
    return beacons


def detect_data_exfiltration(flows: List[Dict]) -> List[Dict]:
    """Detect potential data exfiltration based on traffic patterns."""
    exfiltration_suspects = []
    
    # Group outbound flows by source IP
    outbound_by_src = defaultdict(lambda: {"bytes": 0, "flows": 0, "destinations": set()})
    
    for flow in flows:
        src_ip = flow.get("src_ip")
        dst_ip = flow.get("dst_ip")
        bytes_sent = flow.get("bytes", 0)
        
        # Assume internal IPs start with 192.168, 10., or 172.16-31
        if src_ip and (src_ip.startswith("192.168") or src_ip.startswith("10.") or src_ip.startswith("172.")):
            outbound_by_src[src_ip]["bytes"] += bytes_sent
            outbound_by_src[src_ip]["flows"] += 1
            outbound_by_src[src_ip]["destinations"].add(dst_ip)
    
    # Detect excessive outbound traffic
    for src_ip, data in outbound_by_src.items():
        bytes_mb = data["bytes"] / (1024 * 1024)
        
        # Flag if > 100MB outbound from single source
        if bytes_mb > 100:
            exfiltration_suspects.append({
                "src_ip": src_ip,
                "total_bytes_mb": round(bytes_mb, 2),
                "total_flows": data["flows"],
                "unique_destinations": len(data["destinations"]),
                "severity": "CRITICAL" if bytes_mb > 1000 else "HIGH",
                "description": f"Excessive outbound traffic: {round(bytes_mb, 2)} MB"
            })
    
    return exfiltration_suspects


def detect_dns_tunneling(dns_queries: List[Dict]) -> List[Dict]:
    """Detect potential DNS tunneling."""
    tunneling_suspects = []
    domain_query_counts = Counter()
    long_queries = []
    
    for query in dns_queries:
        domain = query.get("query_name", "")
        domain_query_counts[domain] += 1
        
        # Detect unusually long queries (potential data encoding)
        if len(domain) > 50:
            long_queries.append({
                "domain": domain,
                "length": len(domain),
                "entropy": calculate_entropy(domain),
                "is_dga": is_dga_domain(domain)
            })
    
    # Detect excessive queries to same domain
    for domain, count in domain_query_counts.items():
        if count > 100:
            tunneling_suspects.append({
                "domain": domain,
                "query_count": count,
                "severity": "HIGH",
                "description": f"Excessive DNS queries to {domain}"
            })
    
    # Add long query suspects
    for query in long_queries[:10]:  # Top 10
        if query["entropy"] > 3.5:
            tunneling_suspects.append({
                "domain": query["domain"],
                "length": query["length"],
                "entropy": round(query["entropy"], 2),
                "is_dga": query["is_dga"],
                "severity": "HIGH",
                "description": "Suspicious DNS query pattern"
            })
    
    return tunneling_suspects


def analyze_http_traffic(http_requests: List[Dict]) -> Dict:
    """Analyze HTTP traffic patterns."""
    if not http_requests:
        return {}
    
    methods = Counter(req.get("method") for req in http_requests)
    hosts = Counter(req.get("host") for req in http_requests)
    
    # Detect suspicious patterns
    suspicious = []
    
    # Excessive POST requests
    post_count = methods.get("POST", 0)
    if post_count > len(http_requests) * 0.7:
        suspicious.append({
            "type": "Excessive POST requests",
            "count": post_count,
            "percentage": round(post_count / len(http_requests) * 100, 2)
        })
    
    analysis = {
        "total_requests": len(http_requests),
        "methods": dict(methods.most_common()),
        "top_hosts": hosts.most_common(10),
        "unique_hosts": len(hosts),
        "suspicious_patterns": suspicious
    }
    
    return analysis


def generate_executive_summary(analysis: Dict) -> Dict:
    """Generate executive summary for reports."""
    summary = {
        "capture_overview": {
            "total_packets": analysis.get("total_packets", 0),
            "total_flows": analysis.get("network_statistics", {}).get("total_flows", 0),
            "capture_duration_seconds": analysis.get("capture_duration", 0),
            "total_data_mb": analysis.get("network_statistics", {}).get("total_bytes_mb", 0),
            "analysis_timestamp": datetime.now().isoformat()
        },
        "security_posture": {
            "overall_risk_score": 0,
            "critical_alerts": 0,
            "high_alerts": 0,
            "medium_alerts": 0,
            "low_alerts": 0
        },
        "key_findings": [],
        "recommendations": []
    }
    
    # Count alerts by severity
    alerts = analysis.get("alerts", [])
    for alert in alerts:
        severity = alert.get("severity", "LOW")
        if severity == "CRITICAL":
            summary["security_posture"]["critical_alerts"] += 1
        elif severity == "HIGH":
            summary["security_posture"]["high_alerts"] += 1
        elif severity == "MEDIUM":
            summary["security_posture"]["medium_alerts"] += 1
        else:
            summary["security_posture"]["low_alerts"] += 1
    
    # Calculate risk score (0-100)
    risk_score = (
        summary["security_posture"]["critical_alerts"] * 25 +
        summary["security_posture"]["high_alerts"] * 10 +
        summary["security_posture"]["medium_alerts"] * 3
    )
    summary["security_posture"]["overall_risk_score"] = min(risk_score, 100)
    
    # Generate key findings
    if analysis.get("port_scans"):
        summary["key_findings"].append(f"{len(analysis['port_scans'])} port scanning activities detected")
    
    if analysis.get("beaconing_patterns"):
        summary["key_findings"].append(f"{len(analysis['beaconing_patterns'])} potential C2 beaconing patterns detected")
    
    if analysis.get("data_exfiltration"):
        summary["key_findings"].append(f"{len(analysis['data_exfiltration'])} potential data exfiltration events")
    
    # Generate recommendations
    if summary["security_posture"]["critical_alerts"] > 0:
        summary["recommendations"].append("Immediate investigation required for critical security alerts")
    
    if analysis.get("port_scans"):
        summary["recommendations"].append("Implement network segmentation and IPS rules to block port scanning")
    
    if analysis.get("beaconing_patterns"):
        summary["recommendations"].append("Isolate affected hosts and conduct forensic analysis for C2 communication")
    
    return summary


def evaluate_alerts(analysis: dict) -> list:
    """Generate comprehensive alerts with detailed information."""
    alerts = []

    # Port scanning
    port_scans = analysis.get("port_scans", [])
    if port_scans:
        for scan in port_scans:
            alerts.append({
                "severity": scan.get("severity", "HIGH"),
                "category": "Port Scanning Activity",
                "description": f"{scan.get('scan_type', 'HORIZONTAL')} scan from {scan['source_ip']}",
                "details": f"Scanned {scan['ports_scanned']} ports across {scan.get('targets_scanned', 1)} targets",
                "affected_systems": [scan['source_ip']],
                "recommendation": "Block source IP and investigate for compromise",
                "mitre_attack": "T1046 - Network Service Scanning"
            })

    # Beaconing
    beaconing = analysis.get("beaconing_patterns", [])
    if beaconing:
        for beacon in beaconing:
            alerts.append({
                "severity": beacon.get("severity", "CRITICAL"),
                "category": "C2 Beaconing Detected",
                "description": f"Regular beaconing from {beacon['src_ip']} to {beacon['dst_ip']}:{beacon['dst_port']}",
                "details": f"{beacon['connection_count']} connections, interval: {beacon['avg_interval_seconds']}s, confidence: {beacon.get('confidence', 'MEDIUM')}",
                "affected_systems": [beacon['src_ip']],
                "recommendation": "Isolate host immediately, preserve memory, conduct forensic analysis",
                "mitre_attack": "T1071 - Application Layer Protocol"
            })
    
    # Data exfiltration
    exfiltration = analysis.get("data_exfiltration", [])
    if exfiltration:
        for exfil in exfiltration:
            alerts.append({
                "severity": exfil.get("severity", "HIGH"),
                "category": "Potential Data Exfiltration",
                "description": exfil.get("description", "Excessive outbound traffic"),
                "details": f"Source: {exfil['src_ip']}, {exfil['total_bytes_mb']} MB to {exfil['unique_destinations']} destinations",
                "affected_systems": [exfil['src_ip']],
                "recommendation": "Review DLP policies, investigate data access patterns",
                "mitre_attack": "T1048 - Exfiltration Over Alternative Protocol"
            })
    
    # DNS tunneling
    dns_tunneling = analysis.get("dns_tunneling", [])
    if dns_tunneling:
        for tunnel in dns_tunneling[:5]:  # Top 5
            alerts.append({
                "severity": tunnel.get("severity", "HIGH"),
                "category": "DNS Tunneling Suspected",
                "description": tunnel.get("description", "Suspicious DNS activity"),
                "details": f"Domain: {tunnel.get('domain', 'N/A')}",
                "recommendation": "Block domain, investigate client systems",
                "mitre_attack": "T1071.004 - DNS"
            })
    
    # Suspicious ports
    flows = analysis.get("flows", [])
    suspicious_port_usage = []
    for flow in flows:
        if flow.get("dst_port") in SUSPICIOUS_PORTS:
            suspicious_port_usage.append(flow)
    
    if suspicious_port_usage:
        alerts.append({
            "severity": "HIGH",
            "category": "Suspicious Port Usage",
            "description": f"{len(suspicious_port_usage)} connections to known malicious ports",
            "details": f"Ports: {', '.join(str(f['dst_port']) for f in suspicious_port_usage[:10])}",
            "recommendation": "Investigate connections and block unauthorized services"
        })

    return alerts


def analyze_pcap(file_path: str) -> dict:
    """Main PCAP analysis function with comprehensive metrics - ALWAYS returns valid dict"""
    print(f"=" * 60)
    print(f"Starting advanced analysis of {file_path}...")
    print(f"File exists: {os.path.exists(file_path)}")
    if os.path.exists(file_path):
        file_size = os.path.getsize(file_path)
        print(f"File size: {file_size} bytes ({round(file_size / (1024 * 1024), 2)} MB)")
    print(f"=" * 60)
    
    # Initialize default structure
    analysis = {
        "total_packets": 0,
        "top_ips": [],
        "protocols": [],
        "alerts": [],
        "flows": [],
        "dns_queries": [],
        "http_requests": [],
        "tls_sessions": [],
        "packet_details_sample": [],
        "port_scans": [],
        "beaconing_patterns": [],
        "packet_errors": [],
        "network_statistics": {},
        "tcp_metrics": {},
        "udp_metrics": {},
        "data_exfiltration": [],
        "dns_tunneling": [],
        "http_analysis": {},
        "capture_start_time": None,
        "capture_end_time": None,
        "capture_duration": 0
    }
    
    try:
        # Check file exists
        if not os.path.exists(file_path):
            print(f"❌ File not found")
            analysis["alerts"].append({
                "severity": "CRITICAL",
                "category": "File Error",
                "description": f"File not found: {file_path}"
            })
            return analysis
        
        print(f"📂 Opening PCAP with PyShark...")
        
        # Create proper event loop based on platform
        if sys.platform == 'win32':
            loop = asyncio.ProactorEventLoop()
        else:
            loop = asyncio.new_event_loop()
        
        asyncio.set_event_loop(loop)
        
        # Pass the loop explicitly to PyShark
        cap = pyshark.FileCapture(
            file_path, 
            keep_packets=False,
            eventloop=loop
        )
        print(f"✅ PyShark capture created")
        
        ip_counter = Counter()
        protocol_counter = Counter()
        flows = {}
        dns_queries = []
        http_requests = []
        tls_sessions = []
        packet_samples = []
        packet_errors = []
        
        total_packets = 0
        first_packet_time = None
        last_packet_time = None
        
        print(f"🔄 Starting packet iteration...")
        
        for packet in cap:
            total_packets += 1
            
            # Log progress
            if total_packets % 1000 == 0:
                print(f"   Processed {total_packets} packets...")
            
            if total_packets > 100000:
                print(f"⚠️ Stopped at 100,000 packets")
                break
            
            try:
                # Track capture time range
                if hasattr(packet, 'sniff_time'):
                    packet_time = safe_parse_time(str(packet.sniff_time))
                    if packet_time:
                        if not first_packet_time:
                            first_packet_time = packet_time
                        last_packet_time = packet_time
                
                # Basic packet info
                if total_packets <= 100:
                    packet_info = {
                        "frame_number": total_packets,
                        "frame_length": int(packet.length) if hasattr(packet, 'length') else 0,
                        "timestamp": str(packet.sniff_time) if hasattr(packet, 'sniff_time') else "",
                        "layers": [layer.layer_name for layer in packet.layers] if hasattr(packet, 'layers') else []
                    }
                    packet_samples.append(packet_info)
                    
                    if total_packets == 1:
                        print(f"   First packet layers: {packet_info['layers']}")
                
                # IP tracking
                if hasattr(packet, 'ip'):
                    ip_counter[str(packet.ip.src)] += 1
                    ip_counter[str(packet.ip.dst)] += 1
                
                # Protocol counting
                if hasattr(packet, 'highest_layer'):
                    protocol_counter[packet.highest_layer] += 1
                
                # Flow tracking with enhanced metrics
                if hasattr(packet, 'ip') and (hasattr(packet, 'tcp') or hasattr(packet, 'udp')):
                    src_ip = str(packet.ip.src)
                    dst_ip = str(packet.ip.dst)
                    
                    if hasattr(packet, 'tcp'):
                        src_port = int(packet.tcp.srcport)
                        dst_port = int(packet.tcp.dstport)
                        protocol = "TCP"
                    else:
                        src_port = int(packet.udp.srcport)
                        dst_port = int(packet.udp.dstport)
                        protocol = "UDP"
                    
                    flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
                    if flow_key not in flows:
                        flows[flow_key] = {
                            "packets": 0,
                            "bytes": 0,
                            "start_time": safe_parse_time(str(packet.sniff_time)) if hasattr(packet, 'sniff_time') else None,
                            "end_time": None,
                            "packet_sizes": []
                        }
                    flows[flow_key]["packets"] += 1
                    packet_bytes = int(packet.length) if hasattr(packet, 'length') else 0
                    flows[flow_key]["bytes"] += packet_bytes
                    flows[flow_key]["packet_sizes"].append(packet_bytes)
                    flows[flow_key]["end_time"] = safe_parse_time(str(packet.sniff_time)) if hasattr(packet, 'sniff_time') else None
                
                # DNS queries with enhanced detection
                if hasattr(packet, 'dns') and hasattr(packet.dns, 'qry_name'):
                    query_name = str(packet.dns.qry_name)
                    dns_queries.append({
                        "query_name": query_name,
                        "query_type": str(packet.dns.qry_type) if hasattr(packet.dns, 'qry_type') else "A",
                        "query_length": len(query_name),
                        "entropy": calculate_entropy(query_name),
                        "is_suspicious": is_dga_domain(query_name)
                    })
                
                # HTTP requests
                if hasattr(packet, 'http'):
                    http_requests.append({
                        "method": str(packet.http.request_method) if hasattr(packet.http, 'request_method') else "UNKNOWN",
                        "host": str(packet.http.host) if hasattr(packet.http, 'host') else "UNKNOWN",
                        "uri": str(packet.http.request_uri) if hasattr(packet.http, 'request_uri') else "/",
                        "user_agent": str(packet.http.user_agent) if hasattr(packet.http, 'user_agent') else None
                    })
                
                # TLS sessions
                if hasattr(packet, 'tls'):
                    tls_info = {
                        "src_ip": str(packet.ip.src) if hasattr(packet, 'ip') else "UNKNOWN"
                    }
                    if hasattr(packet.tls, 'record_version'):
                        tls_info["version"] = str(packet.tls.record_version)
                    if hasattr(packet.tls, 'handshake_extensions_server_name'):
                        tls_info["server_name"] = str(packet.tls.handshake_extensions_server_name)
                    tls_sessions.append(tls_info)
                
            except Exception as e:
                packet_errors.append(f"Packet #{total_packets}: {str(e)}")
                continue
        
        print(f"✅ Packet iteration complete")
        cap.close()
        
        # Close the event loop properly
        try:
            if not loop.is_closed():
                loop.close()
        except:
            pass
        
        print(f"📊 Processing {total_packets} packets...")
        
        # Calculate capture duration
        if first_packet_time and last_packet_time:
            capture_duration = (last_packet_time - first_packet_time).total_seconds()
            analysis["capture_start_time"] = first_packet_time.isoformat()
            analysis["capture_end_time"] = last_packet_time.isoformat()
            analysis["capture_duration"] = round(capture_duration, 2)
        
        # Summarize flows with enhanced metrics
        summarized_flows = []
        for (src_ip, dst_ip, src_port, dst_port, proto), flow in flows.items():
            duration = 0
            if flow.get("start_time") and flow.get("end_time"):
                try:
                    duration = (flow["end_time"] - flow["start_time"]).total_seconds()
                except:
                    duration = 0
            
            # Calculate flow statistics
            packet_sizes = flow.get("packet_sizes", [])
            flow_data = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "dst_service": SERVICE_PORTS.get(dst_port, "UNKNOWN"),
                "protocol": proto,
                "packets": flow["packets"],
                "bytes": flow["bytes"],
                "duration": duration,
                "start_time": flow.get("start_time"),
                "avg_packet_size": round(statistics.mean(packet_sizes), 2) if packet_sizes else 0,
                "throughput_bps": round(flow["bytes"] * 8 / duration, 2) if duration > 0 else 0
            }
            summarized_flows.append(flow_data)
        
        # Calculate network statistics
        analysis["network_statistics"] = calculate_network_statistics(summarized_flows)
        analysis["tcp_metrics"] = calculate_tcp_metrics(summarized_flows)
        analysis["udp_metrics"] = calculate_udp_metrics(summarized_flows)
        
        # Detect threats
        analysis["port_scans"] = detect_port_scan(flows)
        analysis["beaconing_patterns"] = detect_beaconing(summarized_flows)
        analysis["data_exfiltration"] = detect_data_exfiltration(summarized_flows)
        analysis["dns_tunneling"] = detect_dns_tunneling(dns_queries)
        analysis["http_analysis"] = analyze_http_traffic(http_requests)
        
        # Build final analysis
        analysis["total_packets"] = total_packets
        analysis["top_ips"] = ip_counter.most_common(50)
        analysis["protocols"] = protocol_counter.most_common(20)
        analysis["flows"] = sorted(summarized_flows, key=lambda x: x["bytes"], reverse=True)[:200]
        analysis["dns_queries"] = dns_queries[:100]
        analysis["http_requests"] = http_requests[:50]
        analysis["tls_sessions"] = tls_sessions[:50]
        analysis["packet_details_sample"] = packet_samples
        analysis["packet_errors"] = packet_errors[:50]
        
        # Generate alerts
        analysis["alerts"] = evaluate_alerts(analysis)
        
        # Generate executive summary
        analysis["executive_summary"] = generate_executive_summary(analysis)
        
        print(f"✅ Analysis complete: {total_packets} packets processed")
        print(f"   IPs found: {len(ip_counter)}")
        print(f"   Protocols found: {len(protocol_counter)}")
        print(f"   Flows found: {len(summarized_flows)}")
        print(f"   Alerts generated: {len(analysis['alerts'])}")
        print(f"   Risk Score: {analysis['executive_summary']['security_posture']['overall_risk_score']}/100")
        print(f"=" * 60)
        
    except Exception as e:
        print(f"❌ Error analyzing PCAP: {e}")
        import traceback
        traceback.print_exc()
        analysis["alerts"].append({
            "severity": "CRITICAL",
            "category": "Analysis Error",
            "description": f"Critical error: {str(e)}"
        })
    
    return analysis


def analyze_pcap_with_threat_intel(file_path: str, filename: str) -> dict:
    """Enhanced analyzer with threat intelligence - ALWAYS returns valid dict"""
    
    # Calculate file hash
    try:
        file_hash = calculate_file_hash(file_path)
    except Exception as e:
        print(f"Error calculating hash: {e}")
        file_hash = f"error_{filename}"
    
    # Run standard analysis
    print(f"Running analysis on {filename}...")
    analysis = analyze_pcap(file_path)
    
    # Check if analysis is valid
    if not analysis or not isinstance(analysis, dict):
        print(f"❌ Analysis failed for {filename}")
        return {
            "total_packets": 0,
            "top_ips": [],
            "protocols": [],
            "alerts": [{"severity": "CRITICAL", "category": "Analysis Error", "description": "Failed to analyze PCAP"}],
            "flows": [],
            "file_hash": file_hash,
            "analysis_id": None
        }
    
    analysis["file_hash"] = file_hash
    analysis["filename"] = filename
    
    # Threat intelligence
    threat_intel_service = ThreatIntelligence()
    threat_intelligence = {}
    geo_data = {}
    
    print("Running threat intelligence checks...")
    
    for ip, count in analysis.get("top_ips", [])[:20]:
        try:
            cached = get_threat_intel(ip)
            if cached:
                threat_result = {
                    "ip": ip,
                    "reputation_score": cached.get("reputation_score", 0),
                    "is_malicious": cached.get("is_malicious", 0),
                    "country": cached.get("country"),
                    "isp": cached.get("isp"),
                    "virustotal": cached.get("virustotal_data"),
                    "abuseipdb": cached.get("abuseipdb_data"),
                    "geo": cached.get("geo_data"),
                    "cached": True
                }
            else:
                threat_result = threat_intel_service.check_ip_reputation(ip)
                save_threat_intel(ip, threat_result)
            
            threat_intelligence[ip] = threat_result
            if threat_result.get("geo"):
                geo_data[ip] = threat_result["geo"]
        except Exception as e:
            print(f"Threat intel error for {ip}: {e}")
    
    analysis["threat_intelligence"] = threat_intelligence
    analysis["geo_data"] = geo_data
    
    # Save to database
    try:
        analysis_id = save_analysis(filename, file_hash, analysis)
        analysis["analysis_id"] = analysis_id
    except Exception as e:
        print(f"Error saving to database: {e}")
        analysis["analysis_id"] = None
    
    # Comparison
    try:
        comparison = compare_analyses(file_hash)
        if comparison:
            analysis["comparison"] = comparison
    except ZeroDivisionError:
        print(f"❌ Error comparing analyses: division by zero")
        analysis["comparison"] = {
            "error": "Cannot compare - insufficient data",
            "message": "Need at least one previous analysis for comparison"
        }
    except Exception as e:
        print(f"❌ Error comparing analyses: {e}")
    
    print(f"✅ Analysis complete for {filename}")
    return analysis


def analyze_pcap_enhanced(file_path: str, filename: str, enable_ml: bool = True) -> dict:
    """Enhanced analyzer with ML and visualizations - ALWAYS returns valid dict"""
    
    # Run phase 1 analysis
    analysis = analyze_pcap_with_threat_intel(file_path, filename)
    
    # Verify valid
    if not analysis or not isinstance(analysis, dict):
        return {
            "total_packets": 0,
            "alerts": [{"severity": "CRITICAL", "category": "Analysis Error", "description": "Analysis failed"}],
            "ml_anomalies": {"anomalies": [], "anomaly_count": 0},
            "visualizations": {}
        }
    
    # ML Anomaly Detection
    if enable_ml and ML_AVAILABLE and analysis.get("flows"):
        try:
            ml_detector = MLAnomalyDetector()
            analysis["ml_anomalies"] = ml_detector.detect_anomalies(analysis["flows"])
            analysis["ml_port_scans"] = ml_detector.detect_port_scan_ml(analysis["flows"])
            analysis["ml_exfiltration"] = ml_detector.detect_data_exfiltration(analysis["flows"])
            analysis["ml_beaconing"] = ml_detector.detect_beaconing_ml(analysis["flows"])
            print("✅ ML analysis complete")
        except Exception as e:
            print(f"⚠️ ML analysis failed: {e}")
            analysis["ml_anomalies"] = {"anomalies": [], "anomaly_count": 0}
    else:
        analysis["ml_anomalies"] = {"anomalies": [], "anomaly_count": 0}
    
    # Visualizations
    if VIZ_AVAILABLE:
        try:
            visualizer = NetworkVisualizer(analysis)
            analysis["visualizations"] = {
                "network_topology": visualizer.create_network_topology(),
                "traffic_flow": visualizer.create_traffic_flow_sankey(),
                "geographic_map": visualizer.create_geographic_map(),
                "protocol_chart": visualizer.create_protocol_pie_chart(),
                "timeline": visualizer.create_timeline_chart()
            }
            print("✅ Visualizations generated")
        except Exception as e:
            print(f"⚠️ Visualization error: {e}")
            import traceback
            traceback.print_exc()
            analysis["visualizations"] = {}
    else:
        analysis["visualizations"] = {}
    
    return analysis
