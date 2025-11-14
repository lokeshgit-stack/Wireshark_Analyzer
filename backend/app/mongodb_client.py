# backend/app/mongodb_client.py
from pymongo import MongoClient, ASCENDING, DESCENDING
from datetime import datetime
import os
from dotenv import load_dotenv

load_dotenv()

# MongoDB Configuration
MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
DATABASE_NAME = os.getenv("DATABASE_NAME", "network_analyzer")

# Create MongoDB client
try:
    client = MongoClient(MONGODB_URI)
    db = client[DATABASE_NAME]
    
    # Test connection
    client.admin.command('ping')
    print(f"✅ Connected to MongoDB Atlas: {DATABASE_NAME}")
except Exception as e:
    print(f"❌ MongoDB connection failed: {e}")
    raise

# Collections
analysis_collection = db["analysis_history"]
threat_intel_collection = db["threat_intel_cache"]
export_collection = db["export_history"]

# Create indexes
try:
    analysis_collection.create_index([("file_hash", ASCENDING)], unique=True)
    analysis_collection.create_index([("upload_date", DESCENDING)])
    analysis_collection.create_index([("filename", ASCENDING)])
    
    threat_intel_collection.create_index([("ip_address", ASCENDING)], unique=True)
    threat_intel_collection.create_index([("last_checked", DESCENDING)])
    
    print("✅ MongoDB indexes created")
except Exception as e:
    print(f"⚠️ Index creation warning: {e}")

# Helper Functions
def save_analysis(filename: str, file_hash: str, analysis: dict):
    """Save analysis to MongoDB"""
    try:
        document = {
            "filename": filename,
            "upload_date": datetime.utcnow(),
            "total_packets": analysis.get("total_packets", 0),
            "total_ips": len(analysis.get("top_ips", [])),
            "total_protocols": len(analysis.get("protocols", [])),
            "alerts_count": len(analysis.get("alerts", [])),
            "file_hash": file_hash,
            "analysis_data": analysis,
            "threat_intel": analysis.get("threat_intelligence", {}),
            "geo_data": analysis.get("geo_data", {}),
            "created_at": datetime.utcnow()
        }
        
        result = analysis_collection.update_one(
            {"file_hash": file_hash},
            {"$set": document},
            upsert=True
        )
        
        # Get the ID
        if result.upserted_id:
            return str(result.upserted_id)
        else:
            doc = analysis_collection.find_one({"file_hash": file_hash})
            return str(doc["_id"]) if doc else None
            
    except Exception as e:
        print(f"❌ Error saving analysis: {e}")
        return None

def get_analysis_history(limit: int = 10):
    """Get recent analysis history"""
    try:
        cursor = analysis_collection.find().sort("created_at", DESCENDING).limit(limit)
        results = []
        for doc in cursor:
            results.append({
                "id": str(doc["_id"]),
                "filename": doc.get("filename"),
                "upload_date": doc.get("upload_date"),
                "total_packets": doc.get("total_packets", 0),
                "total_ips": doc.get("total_ips", 0),
                "alerts_count": doc.get("alerts_count", 0)
            })
        return results
    except Exception as e:
        print(f"❌ Error getting history: {e}")
        return []

def get_analysis_by_id(analysis_id: str):
    """Get analysis by ID"""
    try:
        from bson.objectid import ObjectId
        doc = analysis_collection.find_one({"_id": ObjectId(analysis_id)})
        if doc:
            doc["id"] = str(doc["_id"])
            del doc["_id"]
        return doc
    except Exception as e:
        print(f"❌ Error getting analysis: {e}")
        return None

def get_analysis_by_hash(file_hash: str):
    """Get analysis by file hash"""
    try:
        doc = analysis_collection.find_one({"file_hash": file_hash})
        if doc:
            doc["id"] = str(doc["_id"])
            del doc["_id"]
        return doc
    except Exception as e:
        print(f"❌ Error getting analysis: {e}")
        return None

def save_threat_intel(ip_address: str, threat_data: dict):
    """Save/update threat intelligence data"""
    try:
        document = {
            "ip_address": ip_address,
            "reputation_score": threat_data.get("reputation_score", 0),
            "is_malicious": threat_data.get("is_malicious", 0),
            "country": threat_data.get("country"),
            "isp": threat_data.get("isp"),
            "virustotal_data": threat_data.get("virustotal"),
            "abuseipdb_data": threat_data.get("abuseipdb"),
            "geo_data": threat_data.get("geo"),
            "last_checked": datetime.utcnow()
        }
        
        threat_intel_collection.update_one(
            {"ip_address": ip_address},
            {"$set": document},
            upsert=True
        )
        return True
    except Exception as e:
        print(f"❌ Error saving threat intel: {e}")
        return False

def get_threat_intel(ip_address: str):
    """Get cached threat intelligence"""
    try:
        from datetime import timedelta
        
        # Get cache if less than 24 hours old
        cutoff_time = datetime.utcnow() - timedelta(hours=24)
        doc = threat_intel_collection.find_one({
            "ip_address": ip_address,
            "last_checked": {"$gte": cutoff_time}
        })
        
        if doc:
            doc["id"] = str(doc["_id"])
            del doc["_id"]
        return doc
    except Exception as e:
        print(f"❌ Error getting threat intel: {e}")
        return None

def compare_analyses(current_hash: str, previous_hash: str = None):
    """Compare current analysis with previous"""
    try:
        current = analysis_collection.find_one({"file_hash": current_hash})
        
        if previous_hash:
            previous = analysis_collection.find_one({"file_hash": previous_hash})
        else:
            # Get most recent previous analysis
            previous = analysis_collection.find_one(
                {"file_hash": {"$ne": current_hash}},
                sort=[("created_at", DESCENDING)]
            )
        
        if not current or not previous:
            return None
        
        # Calculate differences
        comparison = {
            "current_date": current.get("created_at").isoformat() if current.get("created_at") else None,
            "previous_date": previous.get("created_at").isoformat() if previous.get("created_at") else None,
            "packets_diff": current.get("total_packets", 0) - previous.get("total_packets", 0),
            "packets_percent": ((current.get("total_packets", 0) - previous.get("total_packets", 0)) / previous.get("total_packets", 1) * 100),
            "ips_diff": current.get("total_ips", 0) - previous.get("total_ips", 0),
            "alerts_diff": current.get("alerts_count", 0) - previous.get("alerts_count", 0),
            "new_protocols": [],
            "removed_protocols": []
        }
        
        # Compare protocols
        current_data = current.get("analysis_data", {})
        previous_data = previous.get("analysis_data", {})
        
        current_protos = set([p[0] for p in current_data.get("protocols", [])])
        previous_protos = set([p[0] for p in previous_data.get("protocols", [])])
        
        comparison["new_protocols"] = list(current_protos - previous_protos)
        comparison["removed_protocols"] = list(previous_protos - current_protos)
        
        return comparison
    except Exception as e:
        print(f"❌ Error comparing analyses: {e}")
        return None
