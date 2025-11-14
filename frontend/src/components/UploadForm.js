import React, { useState, useEffect } from "react";
import Plot from 'react-plotly.js';
import { ToastContainer, toast } from 'react-toastify';
import 'react-toastify/dist/ReactToastify.css';
import axios from 'axios';

const styles = {
  appContainer: {
    minHeight: '100vh',
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    padding: '2rem',
    fontFamily: "'Segoe UI', Tahoma, Geneva, Verdana, sans-serif",
  },
  header: {
    textAlign: 'center',
    color: 'white',
    marginBottom: '3rem',
  },
  mainTitle: {
    fontSize: '3rem',
    fontWeight: '700',
    marginBottom: '0.5rem',
    textShadow: '2px 2px 4px rgba(0, 0, 0, 0.2)',
  },
  subtitle: {
    fontSize: '1.2rem',
    opacity: 0.9,
  },
  uploadSection: {
    maxWidth: '800px',
    margin: '0 auto 3rem',
  },
  uploadForm: {
    background: 'white',
    padding: '2rem',
    borderRadius: '20px',
    boxShadow: '0 10px 40px rgba(0, 0, 0, 0.2)',
    display: 'flex',
    flexDirection: 'column',
    gap: '1rem',
  },
  fileLabel: {
    display: 'block',
    padding: '1.5rem',
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    color: 'white',
    borderRadius: '12px',
    textAlign: 'center',
    cursor: 'pointer',
    fontSize: '1.1rem',
    fontWeight: '600',
    transition: 'transform 0.2s, box-shadow 0.2s',
  },
  fileInput: {
    display: 'none',
  },
  optionsRow: {
    display: 'flex',
    gap: '1rem',
    alignItems: 'center',
    padding: '1rem',
    background: '#f8f9fa',
    borderRadius: '8px',
    flexWrap: 'wrap',
  },
  checkbox: {
    display: 'flex',
    alignItems: 'center',
    gap: '0.5rem',
    fontSize: '0.95rem',
    cursor: 'pointer',
  },
  analyzeButton: {
    padding: '1.5rem',
    background: 'linear-gradient(135deg, #f093fb 0%, #f5576c 100%)',
    color: 'white',
    border: 'none',
    borderRadius: '12px',
    fontSize: '1.1rem',
    fontWeight: '600',
    cursor: 'pointer',
    transition: 'transform 0.2s, box-shadow 0.2s',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '0.5rem',
  },
  errorBanner: {
    background: '#fff3cd',
    border: '2px solid #ffc107',
    borderRadius: '12px',
    padding: '1rem',
    marginTop: '1rem',
    color: '#856404',
    display: 'flex',
    alignItems: 'center',
    gap: '0.5rem',
    fontWeight: '500',
  },
  resultsContainer: {
    maxWidth: '1600px',
    margin: '0 auto',
    background: 'white',
    borderRadius: '20px',
    boxShadow: '0 10px 40px rgba(0, 0, 0, 0.2)',
    overflow: 'hidden',
  },
  tabs: {
    display: 'flex',
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.1) 0%, rgba(118, 75, 162, 0.1) 100%)',
    borderBottom: '2px solid #e9ecef',
    overflowX: 'auto',
  },
  tab: {
    padding: '1.5rem 2rem',
    background: 'none',
    border: 'none',
    fontSize: '1rem',
    fontWeight: '600',
    color: '#6c757d',
    cursor: 'pointer',
    transition: 'all 0.3s',
    whiteSpace: 'nowrap',
    borderBottom: '3px solid transparent',
  },
  tabActive: {
    color: '#667eea',
    borderBottomColor: '#667eea',
    background: 'white',
  },
  tabContent: {
    padding: '2rem',
    background: 'linear-gradient(180deg, rgba(102, 126, 234, 0.02) 0%, rgba(255, 255, 255, 1) 50%)',
    maxHeight: '800px',
    overflowY: 'auto',
  },
  statsGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
    gap: '1.5rem',
    marginBottom: '2rem',
  },
  statCard: {
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    padding: '2rem',
    borderRadius: '16px',
    textAlign: 'center',
    color: 'white',
    boxShadow: '0 5px 15px rgba(102, 126, 234, 0.3)',
    cursor: 'pointer',
    transition: 'transform 0.2s, box-shadow 0.2s',
  },
  statCardHover: {
    transform: 'translateY(-5px)',
    boxShadow: '0 10px 25px rgba(102, 126, 234, 0.4)',
  },
  statCardAlert: {
    background: 'linear-gradient(135deg, #f093fb 0%, #f5576c 100%)',
  },
  statIcon: {
    fontSize: '2.5rem',
    marginBottom: '0.5rem',
  },
  statValue: {
    fontSize: '2.5rem',
    fontWeight: '700',
    marginBottom: '0.5rem',
  },
  statLabel: {
    fontSize: '1rem',
    opacity: '0.9',
  },
  clickHint: {
    fontSize: '0.75rem',
    marginTop: '0.5rem',
    opacity: 0.8,
  },
  mlSection: {
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.08) 0%, rgba(118, 75, 162, 0.08) 100%)',
    border: '2px solid rgba(102, 126, 234, 0.3)',
    borderRadius: '12px',
    padding: '1.5rem',
    marginBottom: '2rem',
  },
  mlTitle: {
    fontSize: '1.5rem',
    color: '#667eea',
    marginBottom: '1rem',
    display: 'flex',
    alignItems: 'center',
    gap: '0.5rem',
  },
  anomalyCard: {
    background: 'white',
    border: '1px solid #e9ecef',
    borderLeft: '4px solid #dc3545',
    borderRadius: '8px',
    padding: '1rem',
    marginBottom: '1rem',
    transition: 'all 0.2s',
  },
  anomalyHeader: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: '0.5rem',
  },
  anomalyTitle: {
    fontSize: '1.1rem',
    fontWeight: '600',
    color: '#2d3748',
  },
  scoreBadge: {
    padding: '0.25rem 0.75rem',
    borderRadius: '20px',
    fontSize: '0.85rem',
    fontWeight: '600',
  },
  filterSection: {
    background: 'white',
    border: '1px solid #e9ecef',
    borderRadius: '12px',
    padding: '1.5rem',
    marginBottom: '2rem',
  },
  filterInput: {
    width: '100%',
    padding: '0.75rem',
    border: '1px solid #dee2e6',
    borderRadius: '8px',
    fontSize: '0.95rem',
    marginBottom: '0.5rem',
  },
  filterButton: {
    background: '#667eea',
    color: 'white',
    border: 'none',
    padding: '0.75rem 1.5rem',
    borderRadius: '8px',
    fontSize: '0.95rem',
    fontWeight: '600',
    cursor: 'pointer',
    transition: 'all 0.2s',
  },
  exportButtons: {
    display: 'flex',
    gap: '1rem',
    marginTop: '1rem',
    flexWrap: 'wrap',
  },
  exportButton: {
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    color: 'white',
    border: 'none',
    padding: '0.75rem 1.5rem',
    borderRadius: '8px',
    fontSize: '0.95rem',
    fontWeight: '600',
    cursor: 'pointer',
    display: 'flex',
    alignItems: 'center',
    gap: '0.5rem',
    transition: 'all 0.2s',
  },
  historySection: {
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.05) 0%, rgba(118, 75, 162, 0.05) 100%)',
    borderRadius: '12px',
    padding: '1.5rem',
    marginBottom: '2rem',
  },
  historyItem: {
    background: 'white',
    border: '1px solid #e9ecef',
    borderRadius: '8px',
    padding: '1rem',
    marginBottom: '0.75rem',
    cursor: 'pointer',
    transition: 'all 0.2s',
  },
  comparisonCard: {
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.08) 0%, rgba(118, 75, 162, 0.08) 100%)',
    border: '2px solid rgba(102, 126, 234, 0.3)',
    borderRadius: '12px',
    padding: '1.5rem',
    marginBottom: '2rem',
  },
  visualizationContainer: {
    background: 'white',
    borderRadius: '12px',
    padding: '1.5rem',
    marginBottom: '1.5rem',
    boxShadow: '0 2px 8px rgba(0,0,0,0.1)',
  },
  sectionTitle: {
    fontSize: '1.5rem',
    color: '#2d3748',
    marginBottom: '1rem',
    paddingBottom: '0.5rem',
    borderBottom: '3px solid #667eea',
  },
  modalOverlay: {
    position: 'fixed',
    top: 0,
    left: 0,
    right: 0,
    bottom: 0,
    background: 'rgba(0, 0, 0, 0.7)',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    zIndex: 1000,
    padding: '2rem',
  },
  modalContent: {
    background: 'white',
    borderRadius: '20px',
    maxWidth: '900px',
    maxHeight: '80vh',
    width: '100%',
    overflow: 'hidden',
    boxShadow: '0 20px 60px rgba(0, 0, 0, 0.3)',
  },
  modalHeader: {
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    color: 'white',
    padding: '1.5rem 2rem',
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  modalTitle: {
    fontSize: '1.5rem',
    fontWeight: '700',
  },
  closeButton: {
    background: 'rgba(255, 255, 255, 0.2)',
    border: 'none',
    color: 'white',
    fontSize: '1.5rem',
    width: '40px',
    height: '40px',
    borderRadius: '50%',
    cursor: 'pointer',
    transition: 'background 0.2s',
  },
  modalBody: {
    padding: '2rem',
    maxHeight: 'calc(80vh - 100px)',
    overflowY: 'auto',
    background: 'linear-gradient(180deg, rgba(102, 126, 234, 0.05) 0%, rgba(255, 255, 255, 1) 30%)',
  },
  ipItem: {
    display: 'grid',
    gridTemplateColumns: '150px 1fr 120px',
    alignItems: 'center',
    gap: '1rem',
    padding: '1rem',
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.05) 0%, rgba(118, 75, 162, 0.05) 100%)',
    borderRadius: '8px',
    marginBottom: '0.75rem',
  },
  ipAddress: {
    fontFamily: "'Courier New', monospace",
    fontWeight: '600',
    color: '#667eea',
  },
  ipBarContainer: {
    background: '#dee2e6',
    height: '8px',
    borderRadius: '4px',
    overflow: 'hidden',
  },
  ipBar: {
    height: '100%',
    background: 'linear-gradient(90deg, #667eea 0%, #764ba2 100%)',
    transition: 'width 0.5s ease',
  },
  ipCount: {
    textAlign: 'right',
    fontWeight: '600',
    color: '#6c757d',
  },
  protocolGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))',
    gap: '1rem',
  },
  protocolCard: {
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.08) 0%, rgba(118, 75, 162, 0.08) 100%)',
    padding: '1.5rem',
    borderRadius: '12px',
    textAlign: 'center',
    border: '2px solid rgba(102, 126, 234, 0.2)',
  },
  protocolName: {
    fontWeight: '700',
    color: '#667eea',
    marginBottom: '0.5rem',
    fontSize: '1.1rem',
  },
  protocolCount: {
    fontSize: '1.5rem',
    fontWeight: '600',
    color: '#2d3748',
  },
  portServiceCard: {
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.08) 0%, rgba(118, 75, 162, 0.08) 100%)',
    border: '2px solid rgba(102, 126, 234, 0.2)',
    borderRadius: '12px',
    padding: '1.5rem',
    marginBottom: '1rem',
    transition: 'all 0.3s',
  },
  portNumber: {
    fontSize: '1.5rem',
    fontWeight: '700',
    color: '#667eea',
    marginBottom: '0.5rem',
  },
  serviceBadge: {
    display: 'inline-block',
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    color: 'white',
    padding: '0.4rem 1rem',
    borderRadius: '20px',
    fontSize: '0.9rem',
    fontWeight: '600',
    marginBottom: '1rem',
  },
  dataTransferInfo: {
    background: 'rgba(102, 126, 234, 0.1)',
    padding: '0.75rem',
    borderRadius: '8px',
    marginBottom: '1rem',
    fontSize: '0.9rem',
    color: '#2d3748',
  },
  connectionList: {
    fontSize: '0.9rem',
    color: '#6c757d',
  },
  connectionItem: {
    padding: '0.75rem',
    background: 'white',
    borderRadius: '6px',
    marginBottom: '0.5rem',
    fontFamily: "'Courier New', monospace",
    fontSize: '0.85rem',
    border: '1px solid rgba(102, 126, 234, 0.15)',
  },
  viewAllButton: {
    background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
    color: 'white',
    border: 'none',
    padding: '0.75rem 1.5rem',
    borderRadius: '8px',
    fontSize: '0.9rem',
    fontWeight: '600',
    cursor: 'pointer',
    marginTop: '0.5rem',
    width: '100%',
    transition: 'all 0.2s',
  },
  alertCard: {
    background: 'white',
    border: '1px solid #e9ecef',
    borderLeft: '5px solid',
    borderRadius: '12px',
    padding: '1.5rem',
    boxShadow: '0 2px 8px rgba(0, 0, 0, 0.1)',
    marginBottom: '1.5rem',
  },
  alertHeader: {
    display: 'flex',
    alignItems: 'center',
    gap: '1rem',
    marginBottom: '1rem',
  },
  severityBadge: {
    padding: '0.25rem 0.75rem',
    borderRadius: '20px',
    color: 'white',
    fontSize: '0.875rem',
    fontWeight: '600',
    textTransform: 'uppercase',
  },
  alertCategory: {
    color: '#2d3748',
    fontSize: '1.3rem',
    flex: 1,
  },
  alertSection: {
    padding: '1rem',
    background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.05) 0%, rgba(118, 75, 162, 0.05) 100%)',
    borderRadius: '8px',
    marginBottom: '1rem',
  },
  alertDetails: {
    fontFamily: "'Courier New', monospace",
    whiteSpace: 'pre-wrap',
    background: '#e9ecef',
    padding: '1rem',
    borderRadius: '6px',
    fontSize: '0.9rem',
    lineHeight: '1.6',
    overflowX: 'auto',
  },
  recommendation: {
    background: 'linear-gradient(135deg, #e0f7fa 0%, #e1f5fe 100%)',
    borderLeft: '4px solid #0288d1',
  },
};

const PORT_SERVICES = {
  20: 'FTP Data Transfer',
  21: 'FTP Control',
  22: 'SSH (Secure Shell)',
  23: 'Telnet',
  25: 'SMTP (Email)',
  53: 'DNS (Domain Name System)',
  80: 'HTTP (Web)',
  110: 'POP3 (Email Retrieval)',
  143: 'IMAP (Email)',
  443: 'HTTPS (Secure Web)',
  445: 'SMB (File Sharing)',
  465: 'SMTPS (Secure Email)',
  587: 'SMTP Submission',
  993: 'IMAPS (Secure Email)',
  995: 'POP3S (Secure Email)',
  3306: 'MySQL Database',
  3389: 'RDP (Remote Desktop)',
  5432: 'PostgreSQL Database',
  5900: 'VNC (Remote Desktop)',
  6379: 'Redis Database',
  8080: 'HTTP Alternative',
  8443: 'HTTPS Alternative',
  27017: 'MongoDB Database',
};

const getServiceName = (port) => {
  const portNum = parseInt(port);
  return PORT_SERVICES[portNum] || `Custom Service (Port ${port})`;
};

export default function UploadForm() {
  const [files, setFiles] = useState([]);
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState("overview");
  const [modalData, setModalData] = useState(null);
  const [selectedPortDetails, setSelectedPortDetails] = useState(null);
  const [hoveredCard, setHoveredCard] = useState(null);
  
  // Phase 2 & 3 States
  const [enableML, setEnableML] = useState(true);
  const [batchMode, setBatchMode] = useState(false);
  const [history, setHistory] = useState([]);
  const [filterCriteria, setFilterCriteria] = useState({});
  const [filteredData, setFilteredData] = useState(null);
  const [comparison, setComparison] = useState(null);
  // ✅ FIX 1: Added batch-specific state
  const [batchResults, setBatchResults] = useState(null);
  const [isBatchAnalysis, setIsBatchAnalysis] = useState(false);
  const [batchProgress, setBatchProgress] = useState({ current: 0, total: 0 });


  useEffect(() => {
    loadHistory();
  }, []);

  const loadHistory = async () => {
    try {
      const response = await axios.get('http://localhost:8000/history/');
      setHistory(response.data);
    } catch (error) {
      console.error("Error loading history:", error);
    }
  };

  
  // ✅ FIX 3: Added file validation
  const validateFiles = (fileList) => {
    const validExtensions = ['.pcap', '.pcapng'];
    const maxFileSize = 500 * 1024 * 1024; // 500MB per file
    const errors = [];

    for (let i = 0; i < fileList.length; i++) {
      const file = fileList[i];
      const fileName = file.name.toLowerCase();
      const fileExt = fileName.substring(fileName.lastIndexOf('.'));

      if (!validExtensions.includes(fileExt)) {
        errors.push(`${file.name}: Invalid file format. Only .pcap and .pcapng files are allowed.`);
      }

      if (file.size > maxFileSize) {
        errors.push(`${file.name}: File size exceeds 500MB limit.`);
      }
    }

    return errors;
  };

  const handleFileChange = (e) => {
    const selectedFiles = batchMode ? Array.from(e.target.files) : [e.target.files[0]];

    // ✅ FIX 3: Validate files before setting
    const validationErrors = validateFiles(selectedFiles);

    if (validationErrors.length > 0) {
      setError(validationErrors.join('\n'));
      toast.error(`Validation failed: ${validationErrors.length} error(s)`);
      return;
    }

    setFiles(selectedFiles);
    setAnalysis(null);
    setError("");
    setComparison(null);
    setBatchResults(null);
    setIsBatchAnalysis(false);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (files.length === 0) {
      setError("Please select at least one PCAP/PCAPNG file.");
      return;
    }

    setLoading(true);
    setError("");
    setAnalysis(null);
    setBatchResults(null);

    try {
      if (batchMode && files.length > 1) {
        // ✅ FIX 1 & 6: Enhanced batch analysis with error handling
        setIsBatchAnalysis(true);
        setBatchProgress({ current: 0, total: files.length });

        const formData = new FormData();
        files.forEach(file => formData.append('files', file));

        const response = await axios.post(
          'http://localhost:8000/batch/analyze/',
          formData,
          {
            headers: { 'Content-Type': 'multipart/form-data' },
            onUploadProgress: (progressEvent) => {
              const progress = Math.round((progressEvent.loaded * 100) / progressEvent.total);
              console.log(`Upload Progress: ${progress}%`);
            }
          }
        );

        // ✅ FIX 1: Proper batch response handling
        const batchData = response.data;
        setBatchResults(batchData);

        // ✅ FIX 5: Create aggregated analysis for display
        if (batchData.aggregated) {
          setAnalysis({
            ...batchData.aggregated,
            is_batch: true,
            batch_id: batchData.batch_id,
            file_count: files.length,
            individual_results: batchData.results,
            batch_errors: batchData.errors || []
          });
        }

        // ✅ FIX 6: Show errors for failed files
        if (batchData.errors && batchData.errors.length > 0) {
          toast.warning(`${batchData.errors.length} file(s) failed to analyze. Check results for details.`);
        }

        toast.success(`Successfully analyzed ${batchData.results?.length || 0} out of ${files.length} files!`);
      } else {
        // Single file analysis
        const formData = new FormData();
        formData.append('file', files[0]);

        const response = await axios.post(
          `http://localhost:8000/analyze/enhanced/?enable_ml=${enableML}`,
          formData,
          { headers: { 'Content-Type': 'multipart/form-data' } }
        );

        setAnalysis(response.data.analysis);
        
        // Load comparison if available
        if (response.data.analysis.analysis_id) {
          loadComparison(response.data.analysis.analysis_id);
        }
        
        toast.success("Analysis completed successfully!");
      }
      
      loadHistory();
    } catch (err) {
      // ✅ FIX 6: Enhanced error handling
      const errorMsg = err.response?.data?.detail || err.message || "Error analyzing file(s)";
      setError(errorMsg);
      toast.error("Analysis failed: " + errorMsg);
      console.error("Analysis error:", err);
    } finally {
      setLoading(false);
      setBatchProgress({ current: 0, total: 0 });
    }
  };

  const loadComparison = async (analysisId) => {
    try {
      const response = await axios.get(`http://localhost:8000/compare/${analysisId}`);
      if (response.data && Object.keys(response.data).length > 0) {
        setComparison(response.data);
      }
    } catch (error) {
      console.error("Error loading comparison:", error);
    }
  };

  const handleExport = async (format) => {
    if (!analysis?.analysis_id) {
      toast.error("No analysis available to export");
      return;
    }

    try {
      toast.info(`Generating ${format.toUpperCase()} report...`);
      
      const response = await axios.post(
        `http://localhost:8000/export/${format}/`,
        null,
        { 
          params: { analysis_id: analysis.analysis_id },
          responseType: 'blob' 
        }
      );

      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `analysis_report_${new Date().getTime()}.${format === 'pdf' ? 'pdf' : 'xlsx'}`);
      document.body.appendChild(link);
      link.click();
      link.remove();

      toast.success(`${format.toUpperCase()} report downloaded!`);
    } catch (error) {
      toast.error(`Export failed: ${error.message}`);
    }
  };

  const applyFilter = async () => {
    if (!analysis?.analysis_id) {
      toast.error("No analysis loaded");
      return;
    }

    try {
      toast.info("Applying filters...");
      
      const response = await axios.post('http://localhost:8000/filter/advanced/', {
        analysis_id: analysis.analysis_id,
        filter_criteria: filterCriteria
      });

      setFilteredData(response.data);
      toast.success(`Filtered ${response.data.filtered_count} flows`);
    } catch (error) {
      toast.error("Filter failed");
    }
  };

  const openModal = (type) => {
    setModalData({ type, data: analysis });
  };

  const closeModal = () => {
    setModalData(null);
  };

  const openPortDetails = (portInfo) => {
    setSelectedPortDetails(portInfo);
  };

  const closePortDetails = () => {
    setSelectedPortDetails(null);
  };

  const getSeverityColor = (severity) => {
    const colors = {
      CRITICAL: "#dc3545",
      HIGH: "#fd7e14",
      MEDIUM: "#ffc107",
      LOW: "#17a2b8",
    };
    return colors[severity] || "#6c757d";
  };

  const getScoreColor = (score) => {
    if (score > 75) return '#dc3545';
    if (score > 50) return '#fd7e14';
    if (score > 25) return '#ffc107';
    return '#28a745';
  };

  const extractPortsAndServices = (flows) => {
    if (!flows || flows.length === 0) return [];

    const portMap = {};

    flows.forEach(flow => {
      const srcPort = flow.src_port;
      const dstPort = flow.dst_port;

      if (dstPort) {
        if (!portMap[dstPort]) {
          portMap[dstPort] = {
            port: dstPort,
            service: getServiceName(dstPort),
            protocol: flow.protocol,
            connections: [],
            totalBytes: 0,
            totalPackets: 0
          };
        }
        portMap[dstPort].connections.push({
          src_ip: flow.src_ip,
          dst_ip: flow.dst_ip,
          src_port: flow.src_port,
          packets: flow.packets,
          bytes: flow.bytes,
          duration: flow.duration
        });
        portMap[dstPort].totalBytes += flow.bytes;
        portMap[dstPort].totalPackets += flow.packets;
      }

      if (srcPort && PORT_SERVICES[parseInt(srcPort)]) {
        if (!portMap[srcPort]) {
          portMap[srcPort] = {
            port: srcPort,
            service: getServiceName(srcPort),
            protocol: flow.protocol,
            connections: [],
            totalBytes: 0,
            totalPackets: 0
          };
        }
        portMap[srcPort].connections.push({
          src_ip: flow.src_ip,
          dst_ip: flow.dst_ip,
          dst_port: flow.dst_port,
          packets: flow.packets,
          bytes: flow.bytes,
          duration: flow.duration
        });
        portMap[srcPort].totalBytes += flow.bytes;
        portMap[srcPort].totalPackets += flow.packets;
      }
    });

    return Object.values(portMap).sort((a, b) => parseInt(a.port) - parseInt(b.port));
  };

  const renderModalContent = () => {
    if (!modalData) return null;

    switch (modalData.type) {
      case 'packets':
        return (
          <div>
            <h3 style={{marginBottom: '1rem', color: '#667eea'}}>
              Total Packets: {analysis.total_packets?.toLocaleString()}
            </h3>
            {(analysis.packet_details_sample || []).map((packet, idx) => (
              <div key={idx} style={{...styles.anomalyCard, borderLeftColor: '#667eea'}}>
                <div style={styles.anomalyHeader}>
                  <span>Frame #{packet.frame_number}</span>
                  <span>{packet.frame_length} bytes</span>
                </div>
                <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                  <strong>Timestamp:</strong> {packet.timestamp}
                </div>
                <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.25rem'}}>
                  <strong>Layers:</strong> {packet.layers?.join(' → ')}
                </div>
                {packet.ip && (
                  <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.25rem'}}>
                    <strong>IP:</strong> {packet.ip.src} → {packet.ip.dst} (TTL: {packet.ip.ttl})
                  </div>
                )}
                {packet.tcp && (
                  <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.25rem'}}>
                    <strong>TCP:</strong> Port {packet.tcp.src_port} → {packet.tcp.dst_port} [Flags: {packet.tcp.flags}]
                  </div>
                )}
                {packet.udp && (
                  <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.25rem'}}>
                    <strong>UDP:</strong> Port {packet.udp.src_port} → {packet.udp.dst_port}
                  </div>
                )}
              </div>
            ))}
          </div>
        );

      case 'ips':
        return (
          <div>
            <h3 style={{marginBottom: '1rem', color: '#667eea'}}>
              All IP Addresses ({analysis.top_ips?.length || 0})
            </h3>
            {(analysis.top_ips || []).map(([ip, count]) => (
              <div key={ip} style={styles.ipItem}>
                <span style={styles.ipAddress}>{ip}</span>
                <div style={styles.ipBarContainer}>
                  <div style={{...styles.ipBar, width: `${(count / analysis.top_ips[0][1]) * 100}%`}}></div>
                </div>
                <span style={styles.ipCount}>{count} packets</span>
              </div>
            ))}
          </div>
        );

      case 'protocols':
        return (
          <div>
            <h3 style={{marginBottom: '1rem', color: '#667eea'}}>
              All Protocols ({analysis.protocols?.length || 0})
            </h3>
            <div style={styles.protocolGrid}>
              {(analysis.protocols || []).map(([proto, count]) => (
                <div key={proto} style={styles.protocolCard}>
                  <div style={styles.protocolName}>{proto}</div>
                  <div style={styles.protocolCount}>{count.toLocaleString()}</div>
                  <div style={{fontSize: '0.85rem', color: '#6c757d', marginTop: '0.5rem'}}>
                    {((count / analysis.total_packets) * 100).toFixed(2)}%
                  </div>
                </div>
              ))}
            </div>
          </div>
        );

      case 'alerts':
        return (
          <div>
            <h3 style={{marginBottom: '1rem', color: '#667eea'}}>
              All Security Alerts ({analysis.alerts?.length || 0})
            </h3>
            {(analysis.alerts || []).map((alert, idx) => {
              if (typeof alert === 'string') {
                return (
                  <div key={idx} style={{...styles.anomalyCard, borderLeftColor: '#ffc107'}}>
                    <div style={styles.anomalyTitle}>{alert}</div>
                  </div>
                );
              }
              
              return (
                <div key={idx} style={{...styles.alertCard, borderLeftColor: getSeverityColor(alert.severity)}}>
                  <div style={styles.alertHeader}>
                    <span style={{...styles.severityBadge, backgroundColor: getSeverityColor(alert.severity)}}>
                      {alert.severity}
                    </span>
                    <h4 style={styles.alertCategory}>{alert.category}</h4>
                  </div>
                  <div style={styles.alertSection}>
                    <strong>Description:</strong>
                    <p>{alert.description}</p>
                  </div>
                </div>
              );
            })}
          </div>
        );

      default:
        return null;
    }
  };

  return (
    <div style={styles.appContainer}>
      <ToastContainer position="top-right" autoClose={3000} theme="colored" />
      
      <div style={styles.header}>
        <h1 style={styles.mainTitle}>🛡️ Advanced Network Analyzer</h1>
        <p style={styles.subtitle}>AI-Powered PCAP Analysis & Threat Intelligence Platform</p>
      </div>

      {/* Upload Section */}
      <div style={styles.uploadSection}>
        <form onSubmit={handleSubmit} style={styles.uploadForm}>
          <div>
            <label htmlFor="file-upload" style={styles.fileLabel}>
              {files.length > 0 
                ? `📁 ${files.length} file(s) selected: ${files.map(f => f.name).join(', ')}` 
                : "📂 Choose PCAP/PCAPNG File(s)"}
            </label>
            <input
              id="file-upload"
              type="file"
              accept=".pcap,.pcapng"
              onChange={handleFileChange}
              style={styles.fileInput}
              multiple={batchMode}
            />
          </div>

          <div style={styles.optionsRow}>
            <label style={styles.checkbox}>
              <input
                type="checkbox"
                checked={enableML}
                onChange={(e) => setEnableML(e.target.checked)}
              />
              🤖 Enable ML Anomaly Detection
            </label>

            {/* <label style={styles.checkbox}>
              <input
                type="checkbox"
                checked={batchMode}
                onChange={(e) => {
                  setBatchMode(e.target.checked);
                  setFiles([]);
                }}
              />
              📦 Batch Mode (Multiple Files)
            </label> */}
          </div>

          <button
            type="submit"
            disabled={loading || files.length === 0}
            style={{...styles.analyzeButton, opacity: (loading || files.length === 0) ? 0.6 : 1}}
            onMouseOver={(e) => !loading && files.length > 0 && (e.target.style.transform = 'translateY(-2px)')}
            onMouseOut={(e) => e.target.style.transform = 'translateY(0)'}
          >
            {loading ? (
              <>
                <span style={{
                  width: '20px',
                  height: '20px',
                  border: '3px solid rgba(255,255,255,0.3)',
                  borderTop: '3px solid white',
                  borderRadius: '50%',
                  animation: 'spin 1s linear infinite',
                }}></span>
                Analyzing...
              </>
            ) : (
              "🔍 Analyze Network Traffic"
            )}
          </button>
        </form>

        {error && (
          <div style={styles.errorBanner}>
            <span>⚠️</span> {error}
          </div>
        )}
      </div>

      {/* Analysis History */}
      {history.length > 0 && !analysis && (
        <div style={{...styles.uploadSection, marginTop: '2rem'}}>
          <div style={styles.historySection}>
            <h3 style={{color: '#667eea', marginBottom: '1rem'}}>📜 Recent Analyses</h3>
            {history.slice(0, 5).map((item) => (
              <div 
                key={item.id} 
                style={styles.historyItem}
                onMouseOver={(e) => e.currentTarget.style.transform = 'translateX(5px)'}
                onMouseOut={(e) => e.currentTarget.style.transform = 'translateX(0)'}
              >
                <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center'}}>
                  <strong style={{color: '#2d3748'}}>{item.filename}</strong>
                  <span style={{color: '#6c757d', fontSize: '0.85rem'}}>
                    {new Date(item.upload_date).toLocaleString()}
                  </span>
                </div>
                <div style={{fontSize: '0.85rem', color: '#6c757d', marginTop: '0.5rem', display: 'flex', gap: '1rem'}}>
                  <span>📦 {item.total_packets.toLocaleString()} packets</span>
                  <span>🌐 {item.total_ips} IPs</span>
                  <span>⚠️ {item.alerts_count} alerts</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Results Section */}
      {analysis && (
        <div style={styles.resultsContainer}>
          <div style={styles.tabs}>
            {/* {["overview", "ml-insights", "visualizations", "threats", "traffic", "filters", "export"].map(tab => ( */}
            {["overview", "ml-insights", "threats", "traffic", "export"].map(tab => (
              <button
                key={tab}
                style={{...styles.tab, ...(activeTab === tab ? styles.tabActive : {})}}
                onClick={() => setActiveTab(tab)}
              >
                {tab === "overview" && "📊 Overview"}
                {tab === "ml-insights" && "🤖 ML Insights"}
                {tab === "threats" && "🚨 Threat Intel"}
                {tab === "traffic" && "🌐 Traffic"}
                {tab === "export" && "📤 Export"}
                {/* {tab === "visualizations" && "📈 Visualizations"} */}
                {/* {tab === "filters" && "🔍 Filters"} */}
              </button>
            ))}
          </div>

          {/* OVERVIEW TAB */}
          {activeTab === "overview" && (
            <div style={styles.tabContent}>
              <div style={styles.statsGrid}>
                <div 
                  style={{
                    ...styles.statCard, 
                    ...(hoveredCard === 'packets' ? styles.statCardHover : {})
                  }}
                  onClick={() => openModal('packets')}
                  onMouseEnter={() => setHoveredCard('packets')}
                  onMouseLeave={() => setHoveredCard(null)}
                >
                  <div style={styles.statIcon}>📦</div>
                  <div style={styles.statValue}>{analysis.total_packets?.toLocaleString() || 0}</div>
                  <div style={styles.statLabel}>Total Packets</div>
                  <div style={styles.clickHint}>Click to view details</div>
                </div>
                
                <div 
                  style={{
                    ...styles.statCard,
                    ...(hoveredCard === 'ips' ? styles.statCardHover : {})
                  }}
                  onClick={() => openModal('ips')}
                  onMouseEnter={() => setHoveredCard('ips')}
                  onMouseLeave={() => setHoveredCard(null)}
                >
                  <div style={styles.statIcon}>🌍</div>
                  <div style={styles.statValue}>{analysis.top_ips?.length || 0}</div>
                  <div style={styles.statLabel}>Unique IPs</div>
                  <div style={styles.clickHint}>Click to view all</div>
                </div>
                
                <div 
                  style={{
                    ...styles.statCard,
                    ...(hoveredCard === 'protocols' ? styles.statCardHover : {})
                  }}
                  onClick={() => openModal('protocols')}
                  onMouseEnter={() => setHoveredCard('protocols')}
                  onMouseLeave={() => setHoveredCard(null)}
                >
                  <div style={styles.statIcon}>🔌</div>
                  <div style={styles.statValue}>{analysis.protocols?.length || 0}</div>
                  <div style={styles.statLabel}>Protocols</div>
                  <div style={styles.clickHint}>Click to view all</div>
                </div>
                
                <div 
                  style={{
                    ...styles.statCard, 
                    ...styles.statCardAlert,
                    ...(hoveredCard === 'alerts' ? styles.statCardHover : {})
                  }}
                  onClick={() => openModal('alerts')}
                  onMouseEnter={() => setHoveredCard('alerts')}
                  onMouseLeave={() => setHoveredCard(null)}
                >
                  <div style={styles.statIcon}>⚠️</div>
                  <div style={styles.statValue}>{analysis.alerts?.length || 0}</div>
                  <div style={styles.statLabel}>Security Alerts</div>
                  <div style={styles.clickHint}>Click to view all</div>
                </div>
              </div>

              {/* Top IPs */}
              <div>
                <h3 style={styles.sectionTitle}>🔝 Top IP Addresses</h3>
                {(analysis.top_ips ?? []).slice(0, 10).map(([ip, count]) => (
                  <div key={ip} style={styles.ipItem}>
                    <span style={styles.ipAddress}>{ip}</span>
                    <div style={styles.ipBarContainer}>
                      <div style={{...styles.ipBar, width: `${(count / analysis.top_ips[0][1]) * 100}%`}}></div>
                    </div>
                    <span style={styles.ipCount}>{count} packets</span>
                  </div>
                ))}
              </div>

              {/* Protocol Distribution */}
              <div style={{marginTop: '2rem'}}>
                <h3 style={styles.sectionTitle}>📡 Protocol Distribution</h3>
                <div style={styles.protocolGrid}>
                  {(analysis.protocols ?? []).slice(0, 8).map(([proto, count]) => (
                    <div key={proto} style={styles.protocolCard}>
                      <div style={styles.protocolName}>{proto}</div>
                      <div style={styles.protocolCount}>{count.toLocaleString()}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* ML INSIGHTS TAB */}
          {activeTab === "ml-insights" && enableML && analysis.ml_anomalies && (
            <div style={styles.tabContent}>
              <div style={styles.mlSection}>
                <h2 style={styles.mlTitle}>
                  🤖 Machine Learning Anomaly Detection
                </h2>
                <div style={{display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem', marginBottom: '1.5rem'}}>
                  <div style={{background: 'white', padding: '1.5rem', borderRadius: '12px', textAlign: 'center', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                    <div style={{fontSize: '2.5rem', fontWeight: '700', color: '#dc3545'}}>
                      {analysis.ml_anomalies.anomaly_count}
                    </div>
                    <div style={{color: '#6c757d', marginTop: '0.5rem'}}>Anomalies Detected</div>
                  </div>
                  <div style={{background: 'white', padding: '1.5rem', borderRadius: '12px', textAlign: 'center', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                    <div style={{fontSize: '2.5rem', fontWeight: '700', color: '#667eea'}}>
                      {analysis.ml_anomalies.total_flows}
                    </div>
                    <div style={{color: '#6c757d', marginTop: '0.5rem'}}>Total Flows Analyzed</div>
                  </div>
                  <div style={{background: 'white', padding: '1.5rem', borderRadius: '12px', textAlign: 'center', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                    <div style={{fontSize: '2.5rem', fontWeight: '700', color: '#ffc107'}}>
                      {analysis.ml_anomalies.anomaly_percentage?.toFixed(2)}%
                    </div>
                    <div style={{color: '#6c757d', marginTop: '0.5rem'}}>Anomaly Rate</div>
                  </div>
                </div>

                <h3 style={{color: '#2d3748', marginBottom: '1rem', fontSize: '1.3rem'}}>⚠️ Detected Anomalies:</h3>
                {analysis.ml_anomalies.anomalies && analysis.ml_anomalies.anomalies.length > 0 ? (
                  analysis.ml_anomalies.anomalies.slice(0, 20).map((anomaly, idx) => (
                    <div key={idx} style={styles.anomalyCard}>
                      <div style={styles.anomalyHeader}>
                        <div style={styles.anomalyTitle}>
                          {anomaly.src_ip} → {anomaly.dst_ip}:{anomaly.dst_port}
                        </div>
                        <div 
                          style={{
                            ...styles.scoreBadge,
                            background: getScoreColor(Math.abs(anomaly.anomaly_score * 100)),
                            color: 'white'
                          }}
                        >
                          Score: {(anomaly.anomaly_score * 100).toFixed(1)}
                        </div>
                      </div>
                      <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                        <strong>Protocol:</strong> {anomaly.protocol} | 
                        <strong> Packets:</strong> {anomaly.packets} | 
                        <strong> Bytes:</strong> {anomaly.bytes.toLocaleString()}
                      </div>
                      <div style={{fontSize: '0.9rem', color: '#dc3545', marginTop: '0.5rem', fontWeight: '500'}}>
                        <strong>Reason:</strong> {anomaly.reason}
                      </div>
                    </div>
                  ))
                ) : (
                  <div style={{textAlign: 'center', padding: '2rem', color: '#28a745'}}>
                    ✅ No anomalies detected - Traffic appears normal
                  </div>
                )}
              </div>

              {/* Port Scan Detection */}
              {analysis.ml_port_scans && analysis.ml_port_scans.length > 0 && (
                <div style={styles.mlSection}>
                  <h3 style={styles.mlTitle}>🔍 Port Scan Detection</h3>
                  {analysis.ml_port_scans.map((scan, idx) => (
                    <div key={idx} style={{...styles.anomalyCard, borderLeftColor: '#fd7e14'}}>
                      <div style={styles.anomalyHeader}>
                        <div style={styles.anomalyTitle}>
                          🎯 Source: {scan.src_ip}
                        </div>
                        <div style={{...styles.scoreBadge, background: '#fd7e14', color: 'white'}}>
                          {scan.confidence}% Confidence
                        </div>
                      </div>
                      <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                        <strong>Type:</strong> {scan.type} | 
                        <strong> Ports Accessed:</strong> {scan.ports_accessed}
                      </div>
                      <div style={{fontSize: '0.85rem', color: '#fd7e14', marginTop: '0.5rem', fontWeight: '500'}}>
                        ⚠️ This pattern indicates reconnaissance activity
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Beaconing Detection */}
              {analysis.ml_beaconing && analysis.ml_beaconing.length > 0 && (
                <div style={styles.mlSection}>
                  <h3 style={styles.mlTitle}>📡 Beaconing Detection (C2 Communication)</h3>
                  {analysis.ml_beaconing.map((beacon, idx) => (
                    <div key={idx} style={{...styles.anomalyCard, borderLeftColor: '#dc3545'}}>
                      <div style={styles.anomalyHeader}>
                        <div style={styles.anomalyTitle}>
                          🎯 {beacon.src_ip} → {beacon.dst_ip}:{beacon.dst_port}
                        </div>
                        <div style={{...styles.scoreBadge, background: '#dc3545', color: 'white'}}>
                          {beacon.regularity_score}% Regular
                        </div>
                      </div>
                      <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                        <strong>Connections:</strong> {beacon.connection_count} | 
                        <strong> Interval:</strong> ~{beacon.mean_interval}s (±{beacon.std_deviation}s) | 
                        <strong> Confidence:</strong> {beacon.confidence}%
                      </div>
                      <div style={{fontSize: '0.85rem', color: '#dc3545', marginTop: '0.5rem', fontWeight: '500'}}>
                        🚨 CRITICAL: Regular beaconing indicates potential Command & Control communication
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Data Exfiltration */}
              {analysis.ml_exfiltration && analysis.ml_exfiltration.length > 0 && (
                <div style={styles.mlSection}>
                  <h3 style={styles.mlTitle}>💾 Potential Data Exfiltration</h3>
                  {analysis.ml_exfiltration.map((exfil, idx) => (
                    <div key={idx} style={{...styles.anomalyCard, borderLeftColor: '#dc3545'}}>
                      <div style={styles.anomalyHeader}>
                        <div style={styles.anomalyTitle}>
                          📤 Source: {exfil.src_ip}
                        </div>
                        <div style={{...styles.scoreBadge, background: '#dc3545', color: 'white'}}>
                          {exfil.confidence}% Confidence
                        </div>
                      </div>
                      <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                        <strong>Total Data:</strong> {(exfil.total_bytes / 1024 / 1024).toFixed(2)} MB | 
                        <strong> Flows:</strong> {exfil.flow_count}
                      </div>
                      <div style={{fontSize: '0.85rem', color: '#6c757d', marginTop: '0.5rem'}}>
                        <strong>Suspicious Destinations:</strong> {exfil.suspicious_destinations.join(', ')}
                      </div>
                      <div style={{fontSize: '0.85rem', color: '#dc3545', marginTop: '0.5rem', fontWeight: '500'}}>
                        🚨 Large outbound transfer detected - Investigate immediately
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* VISUALIZATIONS TAB
          {activeTab === "visualizations" && analysis.visualizations && (
            <div style={styles.tabContent}>
              {analysis.visualizations.network_topology && (
                <div style={styles.visualizationContainer}>
                  <h3 style={{color: '#667eea', marginBottom: '1rem', fontSize: '1.4rem'}}>🗺️ Network Topology Map</h3>
                  <Plot
                    data={analysis.visualizations.network_topology.data}
                    layout={{...analysis.visualizations.network_topology.layout, autosize: true}}
                    config={{responsive: true, displayModeBar: true}}
                    style={{width: '100%', height: '600px'}}
                  />
                </div>
              )}

              {analysis.visualizations.traffic_flow && (
                <div style={styles.visualizationContainer}>
                  <h3 style={{color: '#667eea', marginBottom: '1rem', fontSize: '1.4rem'}}>🔄 Traffic Flow Diagram</h3>
                  <Plot
                    data={analysis.visualizations.traffic_flow.data}
                    layout={{...analysis.visualizations.traffic_flow.layout, autosize: true}}
                    config={{responsive: true}}
                    style={{width: '100%', height: '500px'}}
                  />
                </div>
              )}

              {analysis.visualizations.geographic_map && (
                <div style={styles.visualizationContainer}>
                  <h3 style={{color: '#667eea', marginBottom: '1rem', fontSize: '1.4rem'}}>🌍 Geographic Distribution of IPs</h3>
                  <Plot
                    data={analysis.visualizations.geographic_map.data}
                    layout={{...analysis.visualizations.geographic_map.layout, autosize: true}}
                    config={{responsive: true}}
                    style={{width: '100%', height: '500px'}}
                  />
                </div>
              )}

              {analysis.visualizations.protocol_chart && (
                <div style={styles.visualizationContainer}>
                  <h3 style={{color: '#667eea', marginBottom: '1rem', fontSize: '1.4rem'}}>📊 Protocol Distribution</h3>
                  <Plot
                    data={analysis.visualizations.protocol_chart.data}
                    layout={{...analysis.visualizations.protocol_chart.layout, autosize: true}}
                    config={{responsive: true}}
                    style={{width: '100%', height: '400px'}}
                  />
                </div>
              )}

              {analysis.visualizations.timeline && (
                <div style={styles.visualizationContainer}>
                  <h3 style={{color: '#667eea', marginBottom: '1rem', fontSize: '1.4rem'}}>⏱️ Network Activity Timeline</h3>
                  <Plot
                    data={analysis.visualizations.timeline.data}
                    layout={{...analysis.visualizations.timeline.layout, autosize: true}}
                    config={{responsive: true}}
                    style={{width: '100%', height: '400px'}}
                  />
                </div>
              )}
              
              {(!analysis.visualizations.network_topology && !analysis.visualizations.traffic_flow && 
                !analysis.visualizations.geographic_map && !analysis.visualizations.protocol_chart && 
                !analysis.visualizations.timeline) && (
                <div style={{textAlign: 'center', padding: '3rem', color: '#6c757d'}}>
                  📊 No visualizations available for this analysis
                </div>
              )}
            </div>
          )} */}

          {/* THREAT INTELLIGENCE TAB */}
          {activeTab === "threats" && (
            <div style={styles.tabContent}>
              {/* Historical Comparison */}
              {/* {comparison && (
                <div style={styles.comparisonCard}>
                  <h3 style={{color: '#667eea', marginBottom: '1.5rem', fontSize: '1.4rem'}}>📊 Comparison with Previous Analysis</h3>
                  <div style={{display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem'}}>
                    <div style={{background: 'white', padding: '1.5rem', borderRadius: '12px', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                      <div style={{fontSize: '2rem', fontWeight: '700', color: comparison.packets_diff >= 0 ? '#28a745' : '#dc3545'}}>
                        {comparison.packets_diff >= 0 ? '+' : ''}{comparison.packets_diff.toLocaleString()}
                      </div>
                      <div style={{color: '#6c757d', fontSize: '0.9rem', marginTop: '0.5rem'}}>Packet Difference</div>
                      <div style={{color: '#6c757d', fontSize: '0.8rem', marginTop: '0.25rem'}}>
                        ({comparison.packets_percent >= 0 ? '+' : ''}{comparison.packets_percent.toFixed(2)}%)
                      </div>
                    </div>
                    <div style={{background: 'white', padding: '1.5rem', borderRadius: '12px', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                      <div style={{fontSize: '2rem', fontWeight: '700', color: comparison.ips_diff >= 0 ? '#ffc107' : '#28a745'}}>
                        {comparison.ips_diff >= 0 ? '+' : ''}{comparison.ips_diff}
                      </div>
                      <div style={{color: '#6c757d', fontSize: '0.9rem', marginTop: '0.5rem'}}>IP Difference</div>
                    </div>
                    <div style={{background: 'white', padding: '1.5rem', borderRadius: '12px', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                      <div style={{fontSize: '2rem', fontWeight: '700', color: comparison.alerts_diff >= 0 ? '#dc3545' : '#28a745'}}>
                        {comparison.alerts_diff >= 0 ? '+' : ''}{comparison.alerts_diff}
                      </div>
                      <div style={{color: '#6c757d', fontSize: '0.9rem', marginTop: '0.5rem'}}>Alert Difference</div>
                    </div>
                  </div>
                  
                  {comparison.new_protocols && comparison.new_protocols.length > 0 && (
                    <div style={{marginTop: '1rem', padding: '1rem', background: 'white', borderRadius: '8px', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                      <strong style={{color: '#667eea'}}>🆕 New Protocols:</strong> {comparison.new_protocols.join(', ')}
                    </div>
                  )}
                  
                  {comparison.removed_protocols && comparison.removed_protocols.length > 0 && (
                    <div style={{marginTop: '0.5rem', padding: '1rem', background: 'white', borderRadius: '8px', boxShadow: '0 2px 8px rgba(0,0,0,0.1)'}}>
                      <strong style={{color: '#dc3545'}}>❌ Removed Protocols:</strong> {comparison.removed_protocols.join(', ')}
                    </div>
                  )}
                </div>
              )} */}

              {/* Threat Intelligence Results */}
              {analysis.threat_intelligence && Object.keys(analysis.threat_intelligence).length > 0 && (
                <div style={styles.mlSection}>
                  <h3 style={styles.mlTitle}>🛡️ Threat Intelligence Analysis</h3>
                  <div style={{marginBottom: '1rem', padding: '1rem', background: 'rgba(255,255,255,0.7)', borderRadius: '8px'}}>
                    <strong>Note:</strong> IPs are checked against VirusTotal, AbuseIPDB, and GeoIP databases
                  </div>
                  {Object.entries(analysis.threat_intelligence).slice(0, 20).map(([ip, threat]) => {
                    if (threat.is_malicious === 0) return null;
                    
                    return (
                      <div key={ip} style={{...styles.anomalyCard, borderLeftColor: threat.is_malicious === 2 ? '#dc3545' : '#ffc107'}}>
                        <div style={styles.anomalyHeader}>
                          <div style={styles.anomalyTitle}>
                            🌐 {ip}
                          </div>
                          <div style={{
                            ...styles.scoreBadge,
                            background: threat.is_malicious === 2 ? '#dc3545' : '#ffc107',
                            color: 'white'
                          }}>
                            {threat.is_malicious === 2 ? '🚨 MALICIOUS' : '⚠️ SUSPICIOUS'}
                          </div>
                        </div>
                        
                        {threat.geo && (
                          <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                            📍 <strong>Location:</strong> {threat.geo.city}, {threat.geo.country_name} ({threat.geo.country_code})
                          </div>
                        )}
                        
                        {threat.abuseipdb && (
                          <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                            🚨 <strong>AbuseIPDB:</strong> Confidence Score: {threat.abuseipdb.abuseConfidenceScore}% | 
                            Total Reports: {threat.abuseipdb.totalReports}
                            {threat.abuseipdb.usageType && ` | Type: ${threat.abuseipdb.usageType}`}
                          </div>
                        )}
                        
                        {threat.virustotal && (
                          <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                            🔍 <strong>VirusTotal:</strong> {threat.virustotal.malicious_count} malicious detections, 
                            {threat.virustotal.suspicious_count} suspicious, 
                            {threat.virustotal.harmless_count} harmless
                          </div>
                        )}
                        
                        <div style={{fontSize: '0.85rem', color: threat.is_malicious === 2 ? '#dc3545' : '#ffc107', marginTop: '0.75rem', fontWeight: '500', padding: '0.5rem', background: 'rgba(255,255,255,0.5)', borderRadius: '4px'}}>
                          💡 <strong>Recommendation:</strong> {threat.is_malicious === 2 
                            ? 'Block this IP immediately and investigate all connections' 
                            : 'Monitor this IP closely for suspicious activity'}
                        </div>
                      </div>
                    );
                  })}
                  
                  {Object.values(analysis.threat_intelligence).filter(t => t.is_malicious > 0).length === 0 && (
                    <div style={{textAlign: 'center', padding: '2rem', color: '#28a745', background: 'rgba(40, 167, 69, 0.1)', borderRadius: '8px'}}>
                      ✅ All checked IPs are clean - No known threats detected
                    </div>
                  )}
                </div>
              )}
              
              {/* Domain Reputation */}
              {analysis.domain_reputation && Object.keys(analysis.domain_reputation).length > 0 && (
                <div style={styles.mlSection}>
                  <h3 style={styles.mlTitle}>🌍 Domain Reputation Analysis</h3>
                  {Object.entries(analysis.domain_reputation).map(([domain, rep]) => {
                    if (rep.malicious_count === 0 && rep.suspicious_count === 0) return null;
                    
                    return (
                      <div key={domain} style={{...styles.anomalyCard, borderLeftColor: rep.malicious_count > 0 ? '#dc3545' : '#ffc107'}}>
                        <div style={styles.anomalyHeader}>
                          <div style={styles.anomalyTitle}>
                            🌐 {domain}
                          </div>
                          <div style={{
                            ...styles.scoreBadge,
                            background: rep.malicious_count > 0 ? '#dc3545' : '#ffc107',
                            color: 'white'
                          }}>
                            {rep.malicious_count > 0 ? 'MALICIOUS' : 'SUSPICIOUS'}
                          </div>
                        </div>
                        <div style={{fontSize: '0.9rem', color: '#6c757d', marginTop: '0.5rem'}}>
                          🔍 <strong>Malicious:</strong> {rep.malicious_count} | 
                          <strong> Suspicious:</strong> {rep.suspicious_count} | 
                          <strong> Reputation:</strong> {rep.reputation}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TRAFFIC TAB */}
          {activeTab === "traffic" && (
            <div style={styles.tabContent}>
              {/* Ports & Services */}
              {analysis.flows && analysis.flows.length > 0 && (
                <div style={{marginBottom: '2rem'}}>
                  <h3 style={styles.sectionTitle}>🔌 Ports & Services Analysis</h3>
                  {extractPortsAndServices(analysis.flows).map((portInfo, idx) => (
                    <div key={idx} style={styles.portServiceCard}>
                      <div style={styles.portNumber}>
                        🔌 Port {portInfo.port} ({portInfo.protocol})
                      </div>
                      <div style={styles.serviceBadge}>
                        {portInfo.service}
                      </div>
                      
                      <div style={styles.dataTransferInfo}>
                        <strong>📊 Data Transfer Statistics:</strong><br/>
                        💾 Total Data: {portInfo.totalBytes.toLocaleString()} bytes ({(portInfo.totalBytes / 1024 / 1024).toFixed(2)} MB) | 
                        📦 Total Packets: {portInfo.totalPackets.toLocaleString()} | 
                        🔗 Active Connections: {portInfo.connections.length}
                      </div>

                      <div style={styles.connectionList}>
                        <strong>🔗 Active Connections ({portInfo.connections.length}):</strong>
                        {portInfo.connections.slice(0, 5).map((conn, connIdx) => (
                          <div key={connIdx} style={styles.connectionItem}>
                            <div>
                              <strong>From:</strong> {conn.src_ip}:{conn.src_port || 'dynamic'} → 
                              <strong> To:</strong> {conn.dst_ip}:{conn.dst_port || portInfo.port}
                            </div>
                            <div style={{marginTop: '0.25rem', fontSize: '0.8rem', color: '#667eea'}}>
                              📦 {conn.packets} packets | 💾 {conn.bytes.toLocaleString()} bytes | 
                              ⏱️ {conn.duration?.toFixed(2)}s duration
                            </div>
                          </div>
                        ))}
                        {portInfo.connections.length > 5 && (
                          <button 
                            style={styles.viewAllButton}
                            onClick={() => openPortDetails(portInfo)}
                            onMouseOver={(e) => e.target.style.transform = 'translateY(-2px)'}
                            onMouseOut={(e) => e.target.style.transform = 'translateY(0)'}
                          >
                            📋 View All {portInfo.connections.length} Connections
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* FILTERS TAB */}
          {/* {activeTab === "filters" && (
            <div style={styles.tabContent}>
              <div style={styles.filterSection}>
                <h3 style={{color: '#667eea', marginBottom: '1.5rem', fontSize: '1.4rem'}}>🔍 Advanced Traffic Filters</h3>
                
                <div style={{marginBottom: '1rem'}}>
                  <label style={{display: 'block', marginBottom: '0.5rem', fontWeight: '600', color: '#2d3748'}}>
                    BPF Filter Expression
                  </label>
                  <input
                    type="text"
                    style={styles.filterInput}
                    placeholder="e.g., port 80, host 192.168.1.1, tcp"
                    onChange={(e) => setFilterCriteria({...filterCriteria, bpf_filter: e.target.value})}
                  />
                  <div style={{fontSize: '0.85rem', color: '#6c757d', marginTop: '0.25rem'}}>
                    Supports: port, host, tcp, udp filters
                  </div>
                </div>

                <div style={{display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginBottom: '1rem'}}>
                  <div>
                    <label style={{display: 'block', marginBottom: '0.5rem', fontWeight: '600', color: '#2d3748'}}>
                      Protocol
                    </label>
                    <select 
                      style={styles.filterInput}
                      onChange={(e) => setFilterCriteria({...filterCriteria, protocol: e.target.value})}
                    >
                      <option value="">All Protocols</option>
                      <option value="TCP">TCP</option>
                      <option value="UDP">UDP</option>
                      <option value="ICMP">ICMP</option>
                    </select>
                  </div>

                  <div>
                    <label style={{display: 'block', marginBottom: '0.5rem', fontWeight: '600', color: '#2d3748'}}>
                      IP Range (CIDR)
                    </label>
                    <input
                      type="text"
                      style={styles.filterInput}
                      placeholder="e.g., 192.168.1.0/24"
                      onChange={(e) => setFilterCriteria({...filterCriteria, ip_range: e.target.value})}
                    />
                  </div>
                </div>

                <div style={{display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginBottom: '1.5rem'}}>
                  <div>
                    <label style={{display: 'block', marginBottom: '0.5rem', fontWeight: '600', color: '#2d3748'}}>
                      Min Bytes
                    </label>
                    <input
                      type="number"
                      style={styles.filterInput}
                      placeholder="0"
                      onChange={(e) => setFilterCriteria({...filterCriteria, min_bytes: parseInt(e.target.value) || 0})}
                    />
                  </div>

                  <div>
                    <label style={{display: 'block', marginBottom: '0.5rem', fontWeight: '600', color: '#2d3748'}}>
                      Max Bytes
                    </label>
                    <input
                      type="number"
                      style={styles.filterInput}
                      placeholder="Unlimited"
                      onChange={(e) => setFilterCriteria({...filterCriteria, max_bytes: parseInt(e.target.value)})}
                    />
                  </div>
                </div>

                <button 
                  style={styles.filterButton} 
                  onClick={applyFilter}
                  onMouseOver={(e) => e.target.style.transform = 'translateY(-2px)'}
                  onMouseOut={(e) => e.target.style.transform = 'translateY(0)'}
                >
                  Apply Filters
                </button>

                {filteredData && (
                  <div style={{marginTop: '1.5rem', padding: '1.5rem', background: 'linear-gradient(135deg, rgba(40, 167, 69, 0.1) 0%, rgba(40, 167, 69, 0.05) 100%)', borderRadius: '12px', border: '2px solid #28a745'}}>
                    <h4 style={{color: '#28a745', marginBottom: '0.5rem'}}>✅ Filter Results</h4>
                    <p style={{color: '#2d3748', fontSize: '1.1rem'}}>
                      <strong>{filteredData.filtered_count}</strong> flows match your criteria 
                      (out of <strong>{filteredData.total_flows}</strong> total flows)
                    </p>
                  </div>
                )}
              </div>
            </div>
          )} */}

          {/* EXPORT TAB */}
          {activeTab === "export" && (
            <div style={styles.tabContent}>
              <div style={styles.filterSection}>
                <h3 style={{color: '#667eea', marginBottom: '1.5rem', fontSize: '1.4rem'}}>📤 Export Analysis Reports</h3>
                
                <div style={styles.exportButtons}>
                  <button 
                    style={styles.exportButton}
                    onClick={() => handleExport('pdf')}
                    onMouseOver={(e) => e.target.style.transform = 'translateY(-2px)'}
                    onMouseOut={(e) => e.target.style.transform = 'translateY(0)'}
                  >
                    📄 Export as PDF
                  </button>
                  
                  <button 
                    style={{...styles.exportButton, background: 'linear-gradient(135deg, #28a745 0%, #20c997 100%)'}}
                    onClick={() => handleExport('excel')}
                    onMouseOver={(e) => e.target.style.transform = 'translateY(-2px)'}
                    onMouseOut={(e) => e.target.style.transform = 'translateY(0)'}
                  >
                    📊 Export as Excel
                  </button>
                </div>

                <div style={{marginTop: '2rem', padding: '2rem', background: 'linear-gradient(135deg, rgba(102, 126, 234, 0.05) 0%, rgba(118, 75, 162, 0.05) 100%)', borderRadius: '12px', border: '2px solid rgba(102, 126, 234, 0.2)'}}>
                  <h4 style={{color: '#2d3748', marginBottom: '1.5rem', fontSize: '1.2rem'}}>📋 Export Features:</h4>
                  <ul style={{color: '#6c757d', lineHeight: '2.5', listStyle: 'none', padding: 0}}>
                    <li>✅ Complete analysis summary with statistics</li>
                    <li>✅ Top IPs with threat intelligence data</li>
                    <li>✅ Protocol distribution charts and tables</li>
                    <li>✅ Security alerts with severity and recommendations</li>
                    <li>✅ ML anomaly detection results (if enabled)</li>
                    <li>✅ Network flow statistics and details</li>
                    <li>✅ Timestamps and metadata for audit trails</li>
                  </ul>
                </div>

                <div style={{marginTop: '1.5rem', padding: '1.5rem', background: 'rgba(255, 193, 7, 0.1)', borderRadius: '8px', border: '1px solid #ffc107'}}>
                  <strong style={{color: '#856404'}}>💡 Tip:</strong> 
                  <span style={{color: '#6c757d', marginLeft: '0.5rem'}}>
                    PDF reports are ideal for presentations, while Excel exports are better for detailed data analysis
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Modal for Overview Cards */}
      {modalData && (
        <div style={styles.modalOverlay} onClick={closeModal}>
          <div style={styles.modalContent} onClick={(e) => e.stopPropagation()}>
            <div style={styles.modalHeader}>
              <h2 style={styles.modalTitle}>
                {modalData.type === 'packets' && '📦 Packet Details'}
                {modalData.type === 'ips' && '🌍 IP Addresses'}
                {modalData.type === 'protocols' && '🔌 Protocols'}
                {modalData.type === 'alerts' && '⚠️ Security Alerts'}
              </h2>
              <button 
                style={styles.closeButton} 
                onClick={closeModal}
                onMouseOver={(e) => e.target.style.background = 'rgba(255, 255, 255, 0.3)'}
                onMouseOut={(e) => e.target.style.background = 'rgba(255, 255, 255, 0.2)'}
              >
                ×
              </button>
            </div>
            <div style={styles.modalBody}>
              {renderModalContent()}
            </div>
          </div>
        </div>
      )}

      {/* Modal for Port Details */}
      {selectedPortDetails && (
        <div style={styles.modalOverlay} onClick={closePortDetails}>
          <div style={styles.modalContent} onClick={(e) => e.stopPropagation()}>
            <div style={styles.modalHeader}>
              <h2 style={styles.modalTitle}>
                🔌 Port {selectedPortDetails.port} - All Connections ({selectedPortDetails.connections.length})
              </h2>
              <button 
                style={styles.closeButton} 
                onClick={closePortDetails}
                onMouseOver={(e) => e.target.style.background = 'rgba(255, 255, 255, 0.3)'}
                onMouseOut={(e) => e.target.style.background = 'rgba(255, 255, 255, 0.2)'}
              >
                ×
              </button>
            </div>
            <div style={styles.modalBody}>
              <div style={styles.serviceBadge}>
                {selectedPortDetails.service}
              </div>
              
              <div style={{...styles.dataTransferInfo, marginTop: '1rem', marginBottom: '1.5rem'}}>
                <strong>📊 Total Data Transfer:</strong><br/>
                💾 Total Bytes: {selectedPortDetails.totalBytes.toLocaleString()} ({(selectedPortDetails.totalBytes / 1024 / 1024).toFixed(2)} MB) | 
                📦 Total Packets: {selectedPortDetails.totalPackets.toLocaleString()}
              </div>

              <h3 style={{color: '#667eea', marginBottom: '1rem'}}>All Connections:</h3>
              {selectedPortDetails.connections.map((conn, idx) => (
                <div key={idx} style={styles.connectionItem}>
                  <div style={{marginBottom: '0.5rem'}}>
                    <strong style={{color: '#667eea'}}>Connection #{idx + 1}</strong>
                  </div>
                  <div>
                    <strong>From:</strong> {conn.src_ip}:{conn.src_port || 'dynamic'} → 
                    <strong> To:</strong> {conn.dst_ip}:{conn.dst_port || selectedPortDetails.port}
                  </div>
                  <div style={{marginTop: '0.5rem', fontSize: '0.85rem', color: '#667eea'}}>
                    📦 Packets: {conn.packets} | 
                    💾 Bytes: {conn.bytes.toLocaleString()} | 
                    ⏱️ Duration: {conn.duration?.toFixed(2)}s
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      <style>{`
        @keyframes spin {
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
}