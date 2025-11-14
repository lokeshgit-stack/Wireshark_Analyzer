# backend/app/threat_intelligence.py
import requests
import os
from datetime import datetime, timedelta
from dotenv import load_dotenv

# MongoDB imports (NOT SQLAlchemy)
from mongodb_client import save_threat_intel, get_threat_intel

# Optional GeoIP2 - will use fallback if not available
try:
    import geoip2.database
    GEOIP2_AVAILABLE = True
except ImportError:
    GEOIP2_AVAILABLE = False
    print("⚠️ GeoIP2 not installed - using free API fallback")

load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
MAXMIND_LICENSE_KEY = os.getenv("MAXMIND_LICENSE_KEY")


class ThreatIntelligence:
    def __init__(self):
        self.vt_api_key = VT_API_KEY
        self.abuseipdb_key = ABUSEIPDB_API_KEY
        self.maxmind_key = MAXMIND_LICENSE_KEY
    
    def check_ip_reputation(self, ip_address: str) -> dict:
        """Check IP reputation from cache or APIs"""
        # Check MongoDB cache first (valid for 24 hours)
        cached = get_threat_intel(ip_address)
        
        if cached:
            return {
                "ip": ip_address,
                "reputation_score": cached.get("reputation_score", 0),
                "is_malicious": cached.get("is_malicious", 0),
                "country": cached.get("country"),
                "isp": cached.get("isp"),
                "virustotal": cached.get("virustotal_data"),
                "abuseipdb": cached.get("abuseipdb_data"),
                "geo": cached.get("geo_data"),
                "cached": True
            }
        
        # Fetch fresh data
        result = {
            "ip": ip_address,
            "reputation_score": 0,
            "is_malicious": 0,
            "country": None,
            "isp": None,
            "virustotal": None,
            "abuseipdb": None,
            "geo": None,
            "cached": False
        }
        
        # VirusTotal check (skip if no API key)
        if self.vt_api_key and self.vt_api_key != "your_virustotal_api_key_here":
            vt_data = self._check_virustotal(ip_address)
            result["virustotal"] = vt_data
            if vt_data and vt_data.get("malicious_count", 0) > 0:
                result["is_malicious"] = 2  # Confirmed malicious
                result["reputation_score"] += 50
        
        # AbuseIPDB check (skip if no API key)
        if self.abuseipdb_key and self.abuseipdb_key != "your_abuseipdb_api_key_here":
            abuse_data = self._check_abuseipdb(ip_address)
            result["abuseipdb"] = abuse_data
            if abuse_data:
                confidence = abuse_data.get("abuseConfidenceScore", 0)
                result["reputation_score"] += confidence
                if confidence > 75:
                    result["is_malicious"] = max(result["is_malicious"], 2)
                elif confidence > 25:
                    result["is_malicious"] = max(result["is_malicious"], 1)
        
        # GeoIP check
        geo_data = self._get_geo_data(ip_address)
        if geo_data:
            result["geo"] = geo_data
            result["country"] = geo_data.get("country_code")
            result["isp"] = geo_data.get("isp")
        
        # Cache the result in MongoDB
        save_threat_intel(ip_address, result)
        
        return result
    
    def _check_virustotal(self, ip_address: str) -> dict:
        """Check IP against VirusTotal"""
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "malicious_count": stats.get("malicious", 0),
                    "suspicious_count": stats.get("suspicious", 0),
                    "harmless_count": stats.get("harmless", 0),
                    "undetected_count": stats.get("undetected", 0),
                    "reputation": data.get("data", {}).get("attributes", {}).get("reputation", 0)
                }
            elif response.status_code == 401:
                print(f"⚠️ VirusTotal API key invalid")
            elif response.status_code == 429:
                print(f"⚠️ VirusTotal rate limit exceeded")
        except Exception as e:
            print(f"VirusTotal error for {ip_address}: {e}")
        return None
    
    def _check_abuseipdb(self, ip_address: str) -> dict:
        """Check IP against AbuseIPDB"""
        try:
            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {"Key": self.abuseipdb_key, "Accept": "application/json"}
            params = {"ipAddress": ip_address, "maxAgeInDays": "90"}
            response = requests.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json().get("data", {})
                return {
                    "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
                    "totalReports": data.get("totalReports", 0),
                    "countryCode": data.get("countryCode"),
                    "usageType": data.get("usageType"),
                    "isp": data.get("isp"),
                    "domain": data.get("domain")
                }
            elif response.status_code == 401:
                print(f"⚠️ AbuseIPDB API key invalid")
            elif response.status_code == 429:
                print(f"⚠️ AbuseIPDB rate limit exceeded")
        except Exception as e:
            print(f"AbuseIPDB error for {ip_address}: {e}")
        return None
    
    def _get_geo_data(self, ip_address: str) -> dict:
        """Get geographic data for IP"""
        # Method 1: Try GeoIP2 database if available
        if GEOIP2_AVAILABLE:
            try:
                # Check if GeoLite2 database exists
                db_path = 'GeoLite2-City.mmdb'
                if os.path.exists(db_path):
                    with geoip2.database.Reader(db_path) as reader:
                        response = reader.city(ip_address)
                        return {
                            "country_code": response.country.iso_code,
                            "country_name": response.country.name,
                            "city": response.city.name,
                            "latitude": response.location.latitude,
                            "longitude": response.location.longitude,
                            "timezone": response.location.time_zone,
                            "isp": None  # Not available in free database
                        }
            except Exception as e:
                print(f"GeoIP2 database error: {e}")
        
        # Method 2: Fallback to free IP-API service (no API key needed)
        try:
            response = requests.get(
                f"http://ip-api.com/json/{ip_address}?fields=status,country,countryCode,city,lat,lon,timezone,isp,org,as",
                timeout=5
            )
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return {
                        "country_code": data.get("countryCode"),
                        "country_name": data.get("country"),
                        "city": data.get("city"),
                        "latitude": data.get("lat"),
                        "longitude": data.get("lon"),
                        "timezone": data.get("timezone"),
                        "isp": data.get("isp") or data.get("org")
                    }
        except Exception as e:
            print(f"IP-API error for {ip_address}: {e}")
        
        return None
    
    def check_domain_reputation(self, domain: str) -> dict:
        """Check domain reputation"""
        if not self.vt_api_key or self.vt_api_key == "your_virustotal_api_key_here":
            return None
        
        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {
                    "domain": domain,
                    "malicious_count": stats.get("malicious", 0),
                    "suspicious_count": stats.get("suspicious", 0),
                    "reputation": data.get("data", {}).get("attributes", {}).get("reputation", 0)
                }
            elif response.status_code == 401:
                print(f"⚠️ VirusTotal API key invalid for domain check")
        except Exception as e:
            print(f"Domain check error: {e}")
        return None
