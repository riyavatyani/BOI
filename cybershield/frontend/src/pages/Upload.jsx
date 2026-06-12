import { useState, useCallback, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { 
  Upload, File, X, Shield, AlertCircle, 
  CheckCircle, Loader, Clock, ArrowRight,
  FileCode, Zap, Terminal
} from "lucide-react";

const API_URL = "http://localhost:5000";

export default function UploadPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);
  
  const [file, setFile] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [uploadState, setUploadState] = useState("idle");
  const [progress, setProgress] = useState(0);
  const [uploadData, setUploadData] = useState(null);
  const [error, setError] = useState(null);
  const [analysisPhase, setAnalysisPhase] = useState("");
  const [logs, setLogs] = useState([]);

  const MAX_SIZE = 100 * 1024 * 1024;

  const addLog = (msg) => {
    setLogs(prev => [...prev.slice(-4), `[${new Date().toLocaleTimeString()}] ${msg}`]);
  };

  const handleDrag = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(e.type === "dragenter" || e.type === "dragover");
  }, []);

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const droppedFile = e.dataTransfer.files[0];
    if (droppedFile) validateAndSetFile(droppedFile);
  }, []);

  const handleFileSelect = (e) => {
    const selectedFile = e.target.files[0];
    if (selectedFile) validateAndSetFile(selectedFile);
  };

  const validateAndSetFile = (file) => {
    setError(null);
    if (!file.name.endsWith(".apk")) {
      setError("Only APK files are allowed");
      return;
    }
    if (file.size > MAX_SIZE) {
      setError(`File too large. Max size: 100MB`);
      return;
    }
    setFile(file);
    setUploadState("idle");
  };

  const clearFile = () => {
    setFile(null);
    setError(null);
    setUploadState("idle");
    setProgress(0);
    setLogs([]);
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploadState("uploading");
    setProgress(10);
    setError(null);
    addLog("Initializing upload...");

    const formData = new FormData();
    formData.append("apk", file);

    try {
      const res = await fetch(`${API_URL}/api/upload`, {
        method: "POST",
        body: formData,
      });

      const contentType = res.headers.get("content-type");
      if (!contentType || !contentType.includes("application/json")) {
        const text = await res.text();
        console.error("Server returned non-JSON:", text.slice(0, 200));
        throw new Error(`Server error ${res.status}: Backend crashed or returned HTML.`);
      }

      const data = await res.json();
      
      if (!data.success) {
        throw new Error(data.error?.message || data.error || "Upload failed");
      }

      setUploadData(data.data);
      setUploadState("queued");
      setProgress(20);
      addLog(`APK queued: ${data.data.uploadId.slice(0, 8)}...`);
      pollAnalysisProgress(data.data.uploadId);

    } catch (err) {
      setUploadState("error");
      setError(err.message);
      setProgress(0);
      addLog(`ERROR: ${err.message}`);
    }
  };

  const pollAnalysisProgress = async (uploadId) => {
    const poll = async () => {
      try {
        const res = await fetch(`${API_URL}/api/upload/${uploadId}/progress`);
        
        const contentType = res.headers.get("content-type");
        if (!contentType || !contentType.includes("application/json")) {
          const text = await res.text();
          throw new Error(`Progress endpoint returned non-JSON: ${text.slice(0, 100)}`);
        }

        const data = await res.json();
        if (!data.success) throw new Error(data.error?.message);

        const { status, statusLabel, progress, isComplete, isFailed, error: serverError } = data.data;
        
        if (statusLabel !== analysisPhase) {
          setAnalysisPhase(statusLabel);
          addLog(`Phase: ${statusLabel}`);
        }
        setProgress(progress);

        if (isComplete) {
          setUploadState("complete");
          addLog("Analysis complete. Generating report...");
          setTimeout(() => navigate(`/report/${uploadId}`), 1500);
          return;
        }
        if (isFailed) {
          setUploadState("error");
          setError(serverError || "Analysis failed");
          addLog(`FAILED: ${serverError}`);
          return;
        }

        setUploadState("analyzing");
        setTimeout(poll, 2000);
      } catch (err) {
        setUploadState("error");
        setError(err.message);
        addLog(`ERROR: ${err.message}`);
      }
    };
    poll();
  };

  const formatFileSize = (bytes) => {
    if (!bytes) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
  };

  const phases = [
    { label: "Static", threshold: 30 },
    { label: "Dynamic", threshold: 50 },
    { label: "Scoring", threshold: 70 },
    { label: "AI Report", threshold: 85 },
  ];

  return (
    <div style={{ minHeight: "100vh", backgroundColor: "#020617", color: "#e2e8f0", fontFamily: "system-ui, sans-serif" }}>
      {/* Header */}
      <div style={{ borderBottom: "1px solid #1e293b", backgroundColor: "rgba(15, 23, 42, 0.5)", padding: "16px 24px" }}>
        <div style={{ maxWidth: 1024, margin: "0 auto", display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{ width: 32, height: 32, borderRadius: 6, backgroundColor: "rgba(34, 211, 238, 0.2)", display: "flex", alignItems: "center", justifyContent: "center" }}>
            <Shield style={{ width: 20, height: 20, color: "#22d3ee" }} />
          </div>
          <h1 style={{ fontSize: 18, fontWeight: 700, color: "#ffffff", margin: 0 }}>CYBERSHIELD</h1>
          <span style={{ fontSize: 12, backgroundColor: "#1e293b", padding: "4px 8px", borderRadius: 6, color: "#94a3b8", marginLeft: "auto", border: "1px solid #334155" }}>
            APK Malware Analyzer
          </span>
        </div>
      </div>

      <div style={{ maxWidth: 1024, margin: "0 auto", padding: "48px 24px" }}>
        <div style={{ textAlign: "center", marginBottom: 40 }}>
          <h2 style={{ fontSize: 30, fontWeight: 700, color: "#ffffff", margin: "0 0 12px 0" }}>Upload APK for Analysis</h2>
          <p style={{ color: "#94a3b8", maxWidth: 512, margin: "0 auto", lineHeight: 1.6 }}>
            Drop your Android application package and our AI-powered engine will perform 
            static analysis, dynamic behavior monitoring, and risk scoring.
          </p>
        </div>

        <div style={{ maxWidth: 672, margin: "0 auto" }}>
          {!file ? (
            <div
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              style={{
                border: `2px dashed ${isDragging ? "#22d3ee" : "#334155"}`,
                borderRadius: 16,
                padding: 48,
                textAlign: "center",
                cursor: "pointer",
                backgroundColor: isDragging ? "rgba(34, 211, 238, 0.1)" : "rgba(15, 23, 42, 0.5)",
                transition: "all 0.3s",
              }}
            >
              <input ref={fileInputRef} type="file" accept=".apk" onChange={handleFileSelect} style={{ display: "none" }} />
              <div style={{ width: 64, height: 64, borderRadius: 12, backgroundColor: "#1e293b", display: "flex", alignItems: "center", justifyContent: "center", margin: "0 auto 16px" }}>
                <Upload style={{ width: 32, height: 32, color: isDragging ? "#22d3ee" : "#94a3b8" }} />
              </div>
              <p style={{ fontSize: 18, fontWeight: 500, color: "#cbd5e1", margin: "0 0 8px 0" }}>
                {isDragging ? "Drop APK here" : "Drag & drop APK file"}
              </p>
              <p style={{ fontSize: 14, color: "#64748b" }}>
                or <span style={{ color: "#22d3ee" }}>browse files</span>
              </p>
              <p style={{ fontSize: 12, color: "#475569", marginTop: 16 }}>Maximum file size: 100MB</p>
            </div>
          ) : (
            <div style={{ backgroundColor: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden" }}>
              <div style={{ padding: 24, display: "flex", alignItems: "flex-start", gap: 16 }}>
                <div style={{ width: 48, height: 48, borderRadius: 8, backgroundColor: "rgba(34, 211, 238, 0.1)", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 }}>
                  <FileCode style={{ width: 24, height: 24, color: "#22d3ee" }} />
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
                    <h3 style={{ fontWeight: 600, color: "#ffffff", margin: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{file.name}</h3>
                    {uploadState === "complete" && <CheckCircle style={{ width: 16, height: 16, color: "#4ade80", flexShrink: 0 }} />}
                  </div>
                  <p style={{ fontSize: 14, color: "#94a3b8", margin: 0 }}>{formatFileSize(file.size)}</p>
                </div>
                {uploadState === "idle" && (
                  <button onClick={clearFile} style={{ padding: 8, borderRadius: 8, border: "none", background: "transparent", cursor: "pointer" }}>
                    <X style={{ width: 20, height: 20, color: "#94a3b8" }} />
                  </button>
                )}
              </div>

              {(uploadState !== "idle" && uploadState !== "error") && (
                <div style={{ padding: "0 24px 24px" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      {uploadState === "uploading" && <Loader style={{ width: 16, height: 16, animation: "spin 1s linear infinite", color: "#22d3ee" }} />}
                      {uploadState === "queued" && <Clock style={{ width: 16, height: 16, color: "#facc15" }} />}
                      {uploadState === "analyzing" && <Zap style={{ width: 16, height: 16, color: "#22d3ee" }} />}
                      {uploadState === "complete" && <CheckCircle style={{ width: 16, height: 16, color: "#4ade80" }} />}
                      <span style={{ fontSize: 14, fontWeight: 500, color: "#cbd5e1" }}>{analysisPhase || "Processing..."}</span>
                    </div>
                    <span style={{ fontSize: 14, fontFamily: "monospace", color: "#94a3b8" }}>{progress}%</span>
                  </div>

                  <div style={{ height: 8, backgroundColor: "#1e293b", borderRadius: 999, overflow: "hidden" }}>
                    <div style={{ height: "100%", borderRadius: 999, transition: "all 0.7s ease-out", width: `${progress}%`, background: uploadState === "complete" ? "#4ade80" : "linear-gradient(90deg, #06b6d4, #3b82f6)" }} />
                  </div>

                  {uploadState === "analyzing" && (
                    <div style={{ display: "flex", justifyContent: "space-between", marginTop: 12 }}>
                      {phases.map((phase) => (
                        <div key={phase.label} style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 4 }}>
                          <div style={{ width: 8, height: 8, borderRadius: "50%", background: progress >= phase.threshold ? "#22d3ee" : "#334155" }} />
                          <span style={{ fontSize: 12, color: progress >= phase.threshold ? "#22d3ee" : "#475569" }}>{phase.label}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {logs.length > 0 && (
                    <div style={{ marginTop: 16, backgroundColor: "#020617", borderRadius: 8, border: "1px solid #1e293b", padding: 12, fontFamily: "monospace" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8, paddingBottom: 8, borderBottom: "1px solid #1e293b" }}>
                        <Terminal style={{ width: 12, height: 12, color: "#64748b" }} />
                        <span style={{ color: "#64748b", fontSize: 12 }}>Analysis Log</span>
                      </div>
                      <div style={{ maxHeight: 96, overflowY: "auto" }}>
                        {logs.map((log, i) => (
                          <div key={i} style={{ color: "#4ade80", fontSize: 12, opacity: 0.8 }}>{log}</div>
                        ))}
                        <div style={{ color: "#4ade80", fontSize: 12 }}>_</div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {uploadState === "error" && (
                <div style={{ padding: "0 24px 24px" }}>
                  <div style={{ backgroundColor: "rgba(127, 29, 29, 0.3)", border: "1px solid rgba(127, 29, 29, 0.5)", borderRadius: 8, padding: 16, display: "flex", alignItems: "flex-start", gap: 12 }}>
                    <AlertCircle style={{ width: 20, height: 20, color: "#f87171", flexShrink: 0, marginTop: 2 }} />
                    <div>
                      <p style={{ color: "#fca5a5", fontSize: 14, fontWeight: 500, margin: 0 }}>Upload Failed</p>
                      <p style={{ color: "#f87171", fontSize: 14, marginTop: 4, opacity: 0.8 }}>{error}</p>
                      <button onClick={() => { clearFile(); setError(null); }} style={{ marginTop: 12, fontSize: 14, color: "#fca5a5", background: "none", border: "none", cursor: "pointer", textDecoration: "underline", padding: 0 }}>
                        Try again
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {uploadState === "idle" && (
                <div style={{ padding: "0 24px 24px" }}>
                  <button onClick={handleUpload} style={{ width: "100%", padding: "12px 0", backgroundColor: "#0891b2", color: "#ffffff", fontWeight: 500, fontSize: 16, borderRadius: 8, border: "none", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center", gap: 8 }}>
                    <Shield style={{ width: 20, height: 20 }} />
                    Start Security Analysis
                  </button>
                </div>
              )}

              {uploadState === "complete" && (
                <div style={{ padding: "0 24px 24px" }}>
                  <div style={{ backgroundColor: "rgba(20, 83, 45, 0.3)", border: "1px solid rgba(20, 83, 45, 0.5)", borderRadius: 8, padding: 16, display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                      <CheckCircle style={{ width: 20, height: 20, color: "#4ade80" }} />
                      <div>
                        <p style={{ color: "#86efac", fontSize: 14, fontWeight: 500, margin: 0 }}>Analysis Complete</p>
                        <p style={{ color: "#4ade80", fontSize: 12, marginTop: 2, opacity: 0.7 }}>Redirecting to report...</p>
                      </div>
                    </div>
                    <ArrowRight style={{ width: 20, height: 20, color: "#4ade80" }} />
                  </div>
                </div>
              )}
            </div>
          )}

          {error && !file && (
            <div style={{ marginTop: 16, backgroundColor: "rgba(127, 29, 29, 0.3)", border: "1px solid rgba(127, 29, 29, 0.5)", borderRadius: 8, padding: 16, display: "flex", alignItems: "center", gap: 12 }}>
              <AlertCircle style={{ width: 20, height: 20, color: "#f87171" }} />
              <p style={{ color: "#fca5a5", fontSize: 14, margin: 0 }}>{error}</p>
            </div>
          )}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))", gap: 16, marginTop: 48, maxWidth: 768, margin: "48px auto 0" }}>
          {[
            { icon: <FileCode style={{ width: 20, height: 20 }} />, title: "Static Analysis", desc: "Decompiles APK, extracts permissions, APIs, and certificates" },
            { icon: <Zap style={{ width: 20, height: 20 }} />, title: "Dynamic Monitoring", desc: "Tracks runtime behavior, network calls, and system interactions" },
            { icon: <Shield style={{ width: 20, height: 20 }} />, title: "AI Risk Scoring", desc: "Generative AI explains threats and assigns 0-100 risk score" },
          ].map((item, i) => (
            <div key={i} style={{ backgroundColor: "rgba(15, 23, 42, 0.5)", border: "1px solid #1e293b", borderRadius: 12, padding: 20 }}>
              <div style={{ width: 40, height: 40, borderRadius: 8, backgroundColor: "#1e293b", display: "flex", alignItems: "center", justifyContent: "center", marginBottom: 12, color: "#22d3ee" }}>
                {item.icon}
              </div>
              <h4 style={{ fontWeight: 500, color: "#e2e8f0", margin: "0 0 4px 0" }}>{item.title}</h4>
              <p style={{ fontSize: 14, color: "#64748b", lineHeight: 1.5, margin: 0 }}>{item.desc}</p>
            </div>
          ))}
        </div>
      </div>

      <style>{`
        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
}