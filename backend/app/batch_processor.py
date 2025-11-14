# backend/app/batch_processor.py
import os
from concurrent.futures import ProcessPoolExecutor, as_completed
from analyzer import analyze_pcap_with_threat_intel
import hashlib

class BatchProcessor:
    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers
    
    def process_batch(self, file_paths: list) -> dict:
        """Process multiple PCAP files in parallel"""
        results = {}
        total_stats = {
            "total_packets": 0,
            "total_ips": set(),
            "total_alerts": 0,
            "files_processed": 0,
            "failed_files": []
        }
        
        with ProcessPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {
                executor.submit(self._safe_analyze, fp, os.path.basename(fp)): fp 
                for fp in file_paths
            }
            
            for future in as_completed(future_to_file):
                file_path = future_to_file[future]
                filename = os.path.basename(file_path)
                
                try:
                    analysis = future.result()
                    
                    # Check if analysis is valid
                    if analysis and isinstance(analysis, dict):
                        results[filename] = analysis
                        
                        # Aggregate statistics
                        total_stats["total_packets"] += analysis.get("total_packets", 0)
                        total_stats["total_alerts"] += len(analysis.get("alerts", []))
                        total_stats["files_processed"] += 1
                        
                        for ip, _ in analysis.get("top_ips", []):
                            total_stats["total_ips"].add(ip)
                    else:
                        total_stats["failed_files"].append({
                            "filename": filename,
                            "error": "Analysis returned invalid data"
                        })
                    
                except Exception as e:
                    total_stats["failed_files"].append({
                        "filename": filename,
                        "error": str(e)
                    })
        
        total_stats["total_unique_ips"] = len(total_stats["total_ips"])
        total_stats["total_ips"] = list(total_stats["total_ips"])[:100]
        
        return {
            "individual_results": results,
            "aggregate_stats": total_stats
        }
    
    def _safe_analyze(self, file_path: str, filename: str) -> dict:
        """Safely analyze a file with error handling"""
        try:
            return analyze_pcap_with_threat_intel(file_path, filename)
        except Exception as e:
            print(f"Error analyzing {filename}: {e}")
            # Return minimal valid structure
            return {
                "total_packets": 0,
                "top_ips": [],
                "protocols": [],
                "alerts": [{
                    "severity": "CRITICAL",
                    "category": "Processing Error",
                    "description": f"Failed to analyze file: {str(e)}",
                    "details": str(e),
                    "recommendation": "Check file format and try again"
                }],
                "flows": [],
                "dns_queries": [],
                "http_requests": [],
                "tls_sessions": [],
                "packet_details_sample": []
            }
    
    def correlate_analyses(self, results: dict) -> dict:
        """Find correlations between multiple analyses"""
        all_ips = set()
        common_threats = []
        shared_domains = set()
        
        for filename, analysis in results.items():
            if not analysis or not isinstance(analysis, dict):
                continue
            
            # Collect all IPs
            for ip, _ in analysis.get("top_ips", []):
                all_ips.add(ip)
            
            # Find common threats
            threat_intel = analysis.get("threat_intelligence", {})
            if threat_intel and isinstance(threat_intel, dict):
                for ip, threat in threat_intel.items():
                    if isinstance(threat, dict) and threat.get("is_malicious", 0) >= 1:
                        common_threats.append({
                            "ip": ip,
                            "file": filename,
                            "severity": threat.get("is_malicious")
                        })
            
            # Collect domains
            for dns in analysis.get("dns_queries", []):
                if isinstance(dns, dict):
                    domain = dns.get("query_name")
                elif isinstance(dns, str):
                    domain = dns
                else:
                    domain = None
                
                if domain:
                    shared_domains.add(domain)
        
        return {
            "total_unique_ips": len(all_ips),
            "common_threats": common_threats,
            "shared_domains": list(shared_domains)[:100]
        }
