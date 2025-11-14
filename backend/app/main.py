# backend/app/main.py
from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import shutil
import os
import sys
import asyncio

# Add the app directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import from MongoDB client (remove SQLAlchemy imports)
from analyzer import analyze_pcap_enhanced, analyze_pcap_with_threat_intel, compare_analyses
from export_reports import ReportExporter
from mongodb_client import (
    get_analysis_history,
    get_analysis_by_id,
    get_analysis_by_hash,
    save_analysis,
    analysis_collection
)
from batch_processor import BatchProcessor
from advanced_filters import AdvancedFilter
from concurrent.futures import ThreadPoolExecutor

app = FastAPI(
    title="Network Analyzer API", 
    version="3.0.0",
    description="Advanced PCAP Analysis with ML & Threat Intelligence powered by MongoDB Atlas"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],  # Add your frontend URL
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# CREATE EXECUTOR HERE - BEFORE ANY ENDPOINTS
executor = ThreadPoolExecutor(max_workers=4)

@app.get("/")
async def root():
    return {
        "message": "Network Analyzer API with MongoDB Atlas",
        "version": "3.0.0",
        "database": "MongoDB Atlas",
        "features": [
            "PCAP Analysis",
            "Threat Intelligence (VirusTotal, AbuseIPDB)",
            "ML Anomaly Detection",
            "Batch Processing",
            "PDF/Excel Export",
            "Historical Comparison",
            "Advanced Filtering"
        ]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    try:
        from mongodb_client import client
        client.admin.command('ping')
        return {
            "status": "healthy",
            "database": "connected",
            "message": "All systems operational"
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "database": "disconnected",
            "error": str(e)
        }

@app.post("/analyze/")
async def analyze(file: UploadFile = File(...)):
    """Basic analysis endpoint - runs in thread to avoid event loop conflict"""
    if not file.filename.endswith(('.pcap', '.pcapng')):
        raise HTTPException(status_code=400, detail="Only PCAP/PCAPNG files allowed")
    
    os.makedirs("uploads", exist_ok=True)
    tmp_path = f"uploads/{file.filename}"
    
    with open(tmp_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    
    try:
        # Run analysis in thread pool to avoid event loop conflict
        loop = asyncio.get_running_loop()
        analysis = await loop.run_in_executor(
            executor,
            analyze_pcap_with_threat_intel,
            tmp_path,
            file.filename
        )
        
        return {
            "analysis": analysis,
            "report": "Analysis completed successfully",
            "threat_intel_enabled": True
        }
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except:
                pass

@app.post("/analyze/enhanced/")
async def analyze_enhanced(file: UploadFile = File(...), enable_ml: bool = True):
    """Enhanced analysis with ML and visualizations"""
    print(f"📁 Received file: {file.filename}")
    
    if not file.filename.endswith(('.pcap', '.pcapng')):
        raise HTTPException(status_code=400, detail="Only PCAP/PCAPNG files allowed")
    
    os.makedirs("uploads", exist_ok=True)
    tmp_path = f"uploads/{file.filename}"
    
    try:
        with open(tmp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        print(f"📊 Starting analysis...")
        
        # Simpler approach - asyncio.to_thread handles everything
        analysis = await asyncio.to_thread(
            analyze_pcap_enhanced,
            tmp_path,
            file.filename,
            enable_ml
        )
        
        print(f"✅ Analysis complete!")
        
        return {
            "analysis": analysis,
            "ml_enabled": enable_ml,
            "visualizations_available": True
        }
    except Exception as e:
        print(f"❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except:
                pass
            
@app.post("/batch/analyze/")
async def batch_analyze(files: list[UploadFile] = File(...)):
    """Batch analysis of multiple PCAP files"""
    if len(files) > 10:
        raise HTTPException(status_code=400, detail="Maximum 10 files allowed per batch")
    
    os.makedirs("uploads/batch", exist_ok=True)
    file_paths = []
    
    try:
        for file in files:
            if not file.filename.endswith(('.pcap', '.pcapng')):
                continue
            tmp_path = f"uploads/batch/{file.filename}"
            with open(tmp_path, "wb") as buffer:
                shutil.copyfileobj(file.file, buffer)
            file_paths.append(tmp_path)
        
        # Run batch processing in thread pool
        loop = asyncio.get_event_loop()
        
        def process_batch_sync():
            processor = BatchProcessor(max_workers=4)
            results = processor.process_batch(file_paths)
            correlations = processor.correlate_analyses(results["individual_results"])
            return results, correlations
        
        results, correlations = await loop.run_in_executor(
            executor,
            process_batch_sync
        )
        
        return {
            "batch_results": results,
            "correlations": correlations,
            "files_processed": len(file_paths)
        }
    
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        for fp in file_paths:
            if os.path.exists(fp):
                try:
                    os.remove(fp)
                except:
                    pass

@app.post("/export/pdf/")
async def export_pdf(analysis_id: str):
    """Export analysis as PDF - MongoDB version (uses string ID)"""
    try:
        analysis_record = get_analysis_by_id(analysis_id)
        
        if not analysis_record:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        exporter = ReportExporter(
            analysis_record.get("analysis_data", {}),
            analysis_record.get("filename", "analysis")
        )
        pdf_path = exporter.export_to_pdf()
        
        return FileResponse(
            pdf_path, 
            media_type='application/pdf', 
            filename=os.path.basename(pdf_path)
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/export/excel/")
async def export_excel(analysis_id: str):
    """Export analysis as Excel - MongoDB version (uses string ID)"""
    try:
        analysis_record = get_analysis_by_id(analysis_id)
        
        if not analysis_record:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        exporter = ReportExporter(
            analysis_record.get("analysis_data", {}),
            analysis_record.get("filename", "analysis")
        )
        excel_path = exporter.export_to_excel()
        
        return FileResponse(
            excel_path, 
            media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 
            filename=os.path.basename(excel_path)
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/history/")
async def get_history(limit: int = 10):
    """Get analysis history from MongoDB"""
    try:
        history = get_analysis_history(limit)
        # MongoDB version already returns the right format
        return history
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/compare/{analysis_id}")
async def compare(analysis_id: str, compare_with: str = None):
    """Compare two analyses - MongoDB version (uses string IDs)"""
    try:
        current = get_analysis_by_id(analysis_id)
        
        if not current:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        previous_hash = None
        if compare_with:
            previous = get_analysis_by_id(compare_with)
            if previous:
                previous_hash = previous.get("file_hash")
        
        comparison = compare_analyses(current.get("file_hash"), previous_hash)
        return comparison or {}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/filter/advanced/")
async def advanced_filter(request: dict):
    """Apply advanced filters to analysis - MongoDB version"""
    analysis_id = request.get("analysis_id")
    filter_criteria = request.get("filter_criteria", {})
    
    try:
        analysis_record = get_analysis_by_id(analysis_id)
        
        if not analysis_record:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        flows = analysis_record.get("analysis_data", {}).get("flows", [])
        
        filter_engine = AdvancedFilter()
        filtered_flows = filter_engine.advanced_search(flows, filter_criteria)
        
        return {
            "total_flows": len(flows),
            "filtered_count": len(filtered_flows),
            "filtered_flows": filtered_flows[:100]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/visualizations/{analysis_id}")
async def get_visualizations(analysis_id: str):
    """Get pre-generated visualizations - MongoDB version"""
    try:
        analysis_record = get_analysis_by_id(analysis_id)
        
        if not analysis_record:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        visualizations = analysis_record.get("analysis_data", {}).get("visualizations", {})
        return visualizations
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/analysis/{analysis_id}")
async def get_analysis(analysis_id: str):
    """Get full analysis by ID"""
    try:
        analysis_record = get_analysis_by_id(analysis_id)
        
        if not analysis_record:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        return analysis_record
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.delete("/analysis/{analysis_id}")
async def delete_analysis(analysis_id: str):
    """Delete an analysis"""
    try:
        from bson.objectid import ObjectId
        result = analysis_collection.delete_one({"_id": ObjectId(analysis_id)})
        
        if result.deleted_count == 0:
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        return {"message": "Analysis deleted successfully", "deleted_id": analysis_id}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/stats/")
async def get_stats():
    """Get overall statistics"""
    try:
        total_analyses = analysis_collection.count_documents({})
        
        # Get latest analysis
        latest = analysis_collection.find_one(
            sort=[("created_at", -1)]
        )
        
        # Aggregate stats
        pipeline = [
            {
                "$group": {
                    "_id": None,
                    "total_packets": {"$sum": "$total_packets"},
                    "total_ips": {"$sum": "$total_ips"},
                    "total_alerts": {"$sum": "$alerts_count"}
                }
            }
        ]
        
        agg_result = list(analysis_collection.aggregate(pipeline))
        aggregated = agg_result[0] if agg_result else {}
        
        return {
            "total_analyses": total_analyses,
            "total_packets_analyzed": aggregated.get("total_packets", 0),
            "unique_ips_seen": aggregated.get("total_ips", 0),
            "total_alerts_generated": aggregated.get("total_alerts", 0),
            "latest_analysis": {
                "filename": latest.get("filename") if latest else None,
                "date": latest.get("created_at").isoformat() if latest else None
            } if latest else None
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
