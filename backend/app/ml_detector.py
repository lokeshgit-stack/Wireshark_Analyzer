import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from collections import Counter
import pickle
import os

class MLAnomalyDetector:
    def __init__(self):
        self.model = IsolationForest(
            contamination=0.1,  # 10% expected anomalies
            random_state=42
        )
        self.scaler = StandardScaler()
        self.is_trained = False
        self.model_path = "models/anomaly_detector.pkl"
        self.load_model()
    
    def extract_features(self, flows: list) -> np.array:
        """Extract features from network flows for ML"""
        features = []
        
        for flow in flows:
            feature_vector = [
                flow.get("packets", 0),
                flow.get("bytes", 0),
                flow.get("duration", 0),
                len(str(flow.get("src_port", ""))),
                len(str(flow.get("dst_port", ""))),
                1 if flow.get("protocol") == "TCP" else 0,
                1 if flow.get("protocol") == "UDP" else 0,
            ]
            features.append(feature_vector)
        
        return np.array(features)
    
    def detect_anomalies(self, flows: list) -> dict:
        """Detect anomalies in network flows"""
        if not flows:
            return {"anomalies": [], "anomaly_count": 0}
        
        features = self.extract_features(flows)
        
        if not self.is_trained:
            # Train on current data if no model exists
            self.train(features)
        
        # Scale features
        features_scaled = self.scaler.transform(features)
        
        # Predict anomalies (-1 = anomaly, 1 = normal)
        predictions = self.model.predict(features_scaled)
        anomaly_scores = self.model.score_samples(features_scaled)
        
        anomalies = []
        for idx, (pred, score) in enumerate(zip(predictions, anomaly_scores)):
            if pred == -1:  # Anomaly detected
                flow = flows[idx]
                anomalies.append({
                    "flow_index": idx,
                    "src_ip": flow.get("src_ip"),
                    "dst_ip": flow.get("dst_ip"),
                    "src_port": flow.get("src_port"),
                    "dst_port": flow.get("dst_port"),
                    "protocol": flow.get("protocol"),
                    "packets": flow.get("packets"),
                    "bytes": flow.get("bytes"),
                    "anomaly_score": float(score),
                    "reason": self._get_anomaly_reason(flow, features[idx])
                })
        
        return {
            "anomalies": anomalies,
            "anomaly_count": len(anomalies),
            "total_flows": len(flows),
            "anomaly_percentage": (len(anomalies) / len(flows) * 100) if flows else 0
        }
    
    def _get_anomaly_reason(self, flow: dict, features: np.array) -> str:
        """Determine why flow is considered anomalous"""
        reasons = []
        
        # Unusual packet count
        if features[0] > 10000:
            reasons.append("Unusually high packet count")
        
        # Large data transfer
        if features[1] > 100_000_000:  # >100MB
            reasons.append("Large data transfer")
        
        # Very short or long duration
        if features[2] < 0.1:
            reasons.append("Extremely short connection")
        elif features[2] > 3600:
            reasons.append("Very long connection duration")
        
        # Uncommon port
        dst_port = flow.get("dst_port")
        if dst_port and int(dst_port) > 49152:
            reasons.append("Using ephemeral/uncommon port")
        
        return "; ".join(reasons) if reasons else "Statistical anomaly detected"
    
    def train(self, features: np.array):
        """Train the anomaly detection model"""
        self.scaler.fit(features)
        features_scaled = self.scaler.transform(features)
        self.model.fit(features_scaled)
        self.is_trained = True
        self.save_model()
    
    def save_model(self):
        """Save trained model to disk"""
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        with open(self.model_path, 'wb') as f:
            pickle.dump({
                'model': self.model,
                'scaler': self.scaler,
                'is_trained': self.is_trained
            }, f)
    
    def load_model(self):
        """Load trained model from disk"""
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path, 'rb') as f:
                    data = pickle.load(f)
                    self.model = data['model']
                    self.scaler = data['scaler']
                    self.is_trained = data['is_trained']
            except Exception as e:
                print(f"Failed to load model: {e}")
                self.is_trained = False
    
    def detect_port_scan_ml(self, flows: list) -> list:
        """ML-based port scan detection"""
        port_scan_candidates = []
        src_ip_ports = defaultdict(set)
        
        for flow in flows:
            src_ip = flow.get("src_ip")
            dst_port = flow.get("dst_port")
            if src_ip and dst_port:
                src_ip_ports[src_ip].add(dst_port)
        
        # Flag IPs accessing many ports in short time
        for src_ip, ports in src_ip_ports.items():
            if len(ports) > 20:  # Threshold
                port_scan_candidates.append({
                    "src_ip": src_ip,
                    "ports_accessed": len(ports),
                    "confidence": min(100, (len(ports) / 100) * 100),
                    "type": "Horizontal port scan" if len(ports) > 50 else "Possible reconnaissance"
                })
        
        return port_scan_candidates
    
    def detect_data_exfiltration(self, flows: list, threshold_bytes: int = 50_000_000) -> list:
        """Detect potential data exfiltration"""
        exfiltration_candidates = []
        
        # Group by source IP
        src_ip_data = defaultdict(lambda: {"total_bytes": 0, "flows": []})
        
        for flow in flows:
            src_ip = flow.get("src_ip")
            bytes_sent = flow.get("bytes", 0)
            src_ip_data[src_ip]["total_bytes"] += bytes_sent
            src_ip_data[src_ip]["flows"].append(flow)
        
        # Flag large outbound transfers
        for src_ip, data in src_ip_data.items():
            if data["total_bytes"] > threshold_bytes:
                exfiltration_candidates.append({
                    "src_ip": src_ip,
                    "total_bytes": data["total_bytes"],
                    "flow_count": len(data["flows"]),
                    "confidence": min(100, (data["total_bytes"] / threshold_bytes) * 50),
                    "suspicious_destinations": [
                        f"{f['dst_ip']}:{f['dst_port']}" 
                        for f in data["flows"][:5]
                    ]
                })
        
        return exfiltration_candidates
    
    def detect_beaconing_ml(self, flows: list) -> list:
        """Enhanced beaconing detection using ML"""
        from collections import defaultdict
        
        beaconing_candidates = []
        connection_times = defaultdict(list)
        
        # Group by src_ip, dst_ip, dst_port
        for flow in flows:
            key = (flow.get("src_ip"), flow.get("dst_ip"), flow.get("dst_port"))
            start_time = flow.get("start_time")
            if start_time:
                connection_times[key].append(start_time)
        
        # Analyze timing patterns
        for (src_ip, dst_ip, dst_port), timestamps in connection_times.items():
            if len(timestamps) < 5:
                continue
            
            timestamps.sort()
            intervals = []
            for i in range(len(timestamps) - 1):
                interval = (timestamps[i+1] - timestamps[i]).total_seconds()
                intervals.append(interval)
            
            if not intervals:
                continue
            
            # Calculate statistics
            mean_interval = np.mean(intervals)
            std_interval = np.std(intervals)
            coefficient_variation = std_interval / mean_interval if mean_interval > 0 else 0
            
            # Low coefficient of variation indicates regular beaconing
            if coefficient_variation < 0.3 and len(timestamps) > 10:
                beaconing_candidates.append({
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "connection_count": len(timestamps),
                    "mean_interval": round(mean_interval, 2),
                    "std_deviation": round(std_interval, 2),
                    "regularity_score": round((1 - coefficient_variation) * 100, 2),
                    "confidence": min(100, len(timestamps) * 5)
                })
        
        return beaconing_candidates


from collections import defaultdict
