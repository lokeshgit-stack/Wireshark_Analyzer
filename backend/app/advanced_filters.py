from datetime import datetime
from typing import List, Dict, Any

class AdvancedFilter:
    def __init__(self):
        self.filters = []
    
    def parse_bpf_filter(self, bpf_expression: str, flows: List[Dict]) -> List[Dict]:
        """Parse and apply BPF-like filter expression"""
        # Simple BPF parser (extend as needed)
        filtered = flows
        
        # Example: "port 80" or "host 192.168.1.1" or "tcp"
        tokens = bpf_expression.lower().split()
        
        if "port" in tokens:
            idx = tokens.index("port")
            if idx + 1 < len(tokens):
                port = tokens[idx + 1]
                filtered = [f for f in filtered if 
                           str(f.get("src_port")) == port or 
                           str(f.get("dst_port")) == port]
        
        if "host" in tokens:
            idx = tokens.index("host")
            if idx + 1 < len(tokens):
                host = tokens[idx + 1]
                filtered = [f for f in filtered if 
                           f.get("src_ip") == host or 
                           f.get("dst_ip") == host]
        
        if "tcp" in tokens:
            filtered = [f for f in filtered if f.get("protocol") == "TCP"]
        
        if "udp" in tokens:
            filtered = [f for f in filtered if f.get("protocol") == "UDP"]
        
        return filtered
    
    def filter_by_time_range(self, flows: List[Dict], start_time: datetime, end_time: datetime) -> List[Dict]:
        """Filter flows by time range"""
        filtered = []
        for flow in flows:
            flow_time = flow.get("start_time")
            if flow_time and start_time <= flow_time <= end_time:
                filtered.append(flow)
        return filtered
    
    def filter_by_protocol(self, flows: List[Dict], protocol: str) -> List[Dict]:
        """Filter by protocol"""
        return [f for f in flows if f.get("protocol") == protocol.upper()]
    
    def filter_by_ip_range(self, flows: List[Dict], ip_range: str) -> List[Dict]:
        """Filter by IP range (CIDR notation)"""
        import ipaddress
        try:
            network = ipaddress.ip_network(ip_range)
            filtered = []
            for flow in flows:
                src_ip = flow.get("src_ip")
                dst_ip = flow.get("dst_ip")
                if src_ip and ipaddress.ip_address(src_ip) in network:
                    filtered.append(flow)
                elif dst_ip and ipaddress.ip_address(dst_ip) in network:
                    filtered.append(flow)
            return filtered
        except Exception as e:
            print(f"Invalid IP range: {e}")
            return flows
    
    def filter_by_port_range(self, flows: List[Dict], port_min: int, port_max: int) -> List[Dict]:
        """Filter by port range"""
        filtered = []
        for flow in flows:
            src_port = flow.get("src_port")
            dst_port = flow.get("dst_port")
            try:
                if src_port and port_min <= int(src_port) <= port_max:
                    filtered.append(flow)
                elif dst_port and port_min <= int(dst_port) <= port_max:
                    filtered.append(flow)
            except:
                continue
        return filtered
    
    def filter_by_bytes(self, flows: List[Dict], min_bytes: int = 0, max_bytes: int = float('inf')) -> List[Dict]:
        """Filter by byte count"""
        return [f for f in flows if min_bytes <= f.get("bytes", 0) <= max_bytes]
    
    def advanced_search(self, flows: List[Dict], search_criteria: Dict) -> List[Dict]:
        """Apply multiple filter criteria"""
        filtered = flows
        
        if search_criteria.get("bpf_filter"):
            filtered = self.parse_bpf_filter(search_criteria["bpf_filter"], filtered)
        
        if search_criteria.get("protocol"):
            filtered = self.filter_by_protocol(filtered, search_criteria["protocol"])
        
        if search_criteria.get("ip_range"):
            filtered = self.filter_by_ip_range(filtered, search_criteria["ip_range"])
        
        if search_criteria.get("port_min") and search_criteria.get("port_max"):
            filtered = self.filter_by_port_range(
                filtered, 
                search_criteria["port_min"], 
                search_criteria["port_max"]
            )
        
        if search_criteria.get("min_bytes"):
            filtered = self.filter_by_bytes(
                filtered, 
                min_bytes=search_criteria.get("min_bytes", 0),
                max_bytes=search_criteria.get("max_bytes", float('inf'))
            )
        
        if search_criteria.get("start_time") and search_criteria.get("end_time"):
            filtered = self.filter_by_time_range(
                filtered,
                search_criteria["start_time"],
                search_criteria["end_time"]
            )
        
        return filtered
