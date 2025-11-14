# backend/app/config.py
import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # MongoDB Configuration
    MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
    DATABASE_NAME = os.getenv("DATABASE_NAME", "network_analyzer")
    
    # API Keys
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    MAXMIND_LICENSE_KEY = os.getenv("MAXMIND_LICENSE_KEY", "")
    
    # ML Settings
    ML_ENABLED = os.getenv("ML_ENABLED", "true").lower() == "true"
    ML_CONTAMINATION = float(os.getenv("ML_CONTAMINATION", "0.1"))
    
    # Batch Processing
    MAX_BATCH_FILES = int(os.getenv("MAX_BATCH_FILES", "10"))
    MAX_WORKERS = int(os.getenv("MAX_WORKERS", "4"))
    
    # File Limits
    MAX_FILE_SIZE_MB = int(os.getenv("MAX_FILE_SIZE_MB", "500"))
    
    # Visualization
    VIZ_MAX_NODES = int(os.getenv("VIZ_MAX_NODES", "200"))
    VIZ_MAX_FLOWS = int(os.getenv("VIZ_MAX_FLOWS", "100"))
