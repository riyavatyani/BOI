import React from 'react';
import { useParams } from 'react-router-dom';

export default function Report() {
  const { id } = useParams();

  const report = {
    appName: 'Suspicious APK',
    riskScore: 92,
    riskLevel: 'CRITICAL',
    permissions: [
      'SEND_SMS',
      'READ_CONTACTS',
      'READ_SMS',
      'CAMERA'
    ],
    threats: [
      'SMS Exfiltration',
      'Contact Harvesting',
      'Dynamic Code Loading',
      'Root Escalation Attempt'
    ],
    summary:
      'This APK exhibits multiple malicious indicators including SMS interception, contact theft, dynamic payload execution, and insecure network communication.',
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        background: '#0f172a',
        color: 'white',
        padding: '40px',
        fontFamily: 'Arial, sans-serif',
      }}
    >
      <h1 style={{ color: '#00d4ff' }}>
        🛡️ CyberShield Analysis Report
      </h1>

      <p>
        Report ID: <strong>{id}</strong>
      </p>

      <div
        style={{
          marginTop: '20px',
          background: '#1e293b',
          padding: '20px',
          borderRadius: '10px',
        }}
      >
        <h2>{report.appName}</h2>

        <h3>
          Risk Score:
          <span
            style={{
              color:
                report.riskScore >= 80
                  ? '#ff4d4d'
                  : report.riskScore >= 50
                  ? '#ffa500'
                  : '#00ff88',
              marginLeft: '10px',
            }}
          >
            {report.riskScore}/100
          </span>
        </h3>

        <h3>Risk Level: {report.riskLevel}</h3>
      </div>

      <div
        style={{
          marginTop: '25px',
          background: '#1e293b',
          padding: '20px',
          borderRadius: '10px',
        }}
      >
        <h2>Executive Summary</h2>
        <p>{report.summary}</p>
      </div>

      <div
        style={{
          marginTop: '25px',
          background: '#1e293b',
          padding: '20px',
          borderRadius: '10px',
        }}
      >
        <h2>Dangerous Permissions</h2>
        <ul>
          {report.permissions.map((perm) => (
            <li key={perm}>{perm}</li>
          ))}
        </ul>
      </div>

      <div
        style={{
          marginTop: '25px',
          background: '#1e293b',
          padding: '20px',
          borderRadius: '10px',
        }}
      >
        <h2>Detected Threats</h2>
        <ul>
          {report.threats.map((threat) => (
            <li key={threat}>{threat}</li>
          ))}
        </ul>
      </div>

      <div
        style={{
          marginTop: '25px',
          display: 'flex',
          gap: '10px',
        }}
      >
        <button
          style={{
            padding: '10px 20px',
            background: '#00d4ff',
            border: 'none',
            borderRadius: '6px',
            cursor: 'pointer',
            fontWeight: 'bold',
          }}
        >
          Download PDF
        </button>

        <button
          style={{
            padding: '10px 20px',
            background: '#22c55e',
            border: 'none',
            borderRadius: '6px',
            cursor: 'pointer',
            fontWeight: 'bold',
          }}
        >
          Export JSON
        </button>
      </div>
    </div>
  );
}