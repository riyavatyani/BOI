import React from 'react';
import { useNavigate } from 'react-router-dom';

export default function Home() {
  const navigate = useNavigate();

  return (
    <div
      style={{
        minHeight: '100vh',
        background: '#0f172a',
        color: 'white',
        padding: '60px',
        fontFamily: 'Arial, sans-serif'
      }}
    >
      <h1
        style={{
          fontSize: '48px',
          marginBottom: '10px',
          color: '#00d4ff'
        }}
      >
        🛡️ CyberShield
      </h1>

      <h2 style={{ marginBottom: '20px' }}>
        AI-Powered APK Malware Analysis Platform
      </h2>

      <p
        style={{
          maxWidth: '700px',
          lineHeight: '1.8',
          color: '#cbd5e1',
          marginBottom: '30px'
        }}
      >
        Upload Android APK files and perform automated reverse engineering,
        static analysis, dynamic analysis, malware detection, risk scoring,
        behavioral graph generation, and AI-powered threat assessment.
      </p>

      <button
        onClick={() => navigate('/upload')}
        style={{
          padding: '12px 24px',
          background: '#00d4ff',
          border: 'none',
          borderRadius: '8px',
          cursor: 'pointer',
          fontWeight: 'bold',
          color: '#000'
        }}
      >
        Analyze APK
      </button>

      <div
        style={{
          marginTop: '50px',
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))',
          gap: '20px'
        }}
      >
        <div
          style={{
            background: '#1e293b',
            padding: '20px',
            borderRadius: '10px'
          }}
        >
          <h3>Static Analysis</h3>
          <p>
            Manifest inspection, permissions analysis, certificate validation,
            and secret detection.
          </p>
        </div>

        <div
          style={{
            background: '#1e293b',
            padding: '20px',
            borderRadius: '10px'
          }}
        >
          <h3>Dynamic Analysis</h3>
          <p>
            Runtime behavior tracking, API monitoring, and suspicious activity
            detection.
          </p>
        </div>

        <div
          style={{
            background: '#1e293b',
            padding: '20px',
            borderRadius: '10px'
          }}
        >
          <h3>AI Threat Assessment</h3>
          <p>
            Generate executive summaries, malware explanations, and risk scores
            using Generative AI.
          </p>
        </div>

        <div
          style={{
            background: '#1e293b',
            padding: '20px',
            borderRadius: '10px'
          }}
        >
          <h3>Risk Scoring</h3>
          <p>
            CVSS-based scoring combined with behavioral indicators and malware
            signatures.
          </p>
        </div>
      </div>
    </div>
  );
}