// ── Colour helpers ────────────────────────────────────────────────────────

export function riskColor(score) {
  if (score == null) return '#6B7280'
  if (score <= 30) return '#00FF88'
  if (score <= 60) return '#FFB800'
  if (score <= 80) return '#FF6B35'
  return '#FF3B3B'
}

export function riskLabel(score) {
  if (score == null) return 'UNKNOWN'
  if (score <= 30) return 'SAFE'
  if (score <= 60) return 'MEDIUM'
  if (score <= 80) return 'HIGH'
  return 'CRITICAL'
}

export function riskBg(score) {
  if (score == null) return 'rgba(107,114,128,0.15)'
  if (score <= 30) return 'rgba(0,255,136,0.12)'
  if (score <= 60) return 'rgba(255,184,0,0.12)'
  if (score <= 80) return 'rgba(255,107,53,0.12)'
  return 'rgba(255,59,59,0.12)'
}

export function categoryColor(category) {
  const map = {
    safe: '#00FF88',
    low: '#00D4FF',
    medium: '#FFB800',
    high: '#FF6B35',
    critical: '#FF3B3B',
    unknown: '#6B7280',
  }
  return map[category] || '#6B7280'
}

export function severityColor(severity) {
  const map = {
    critical: '#FF3B3B',
    high: '#FF6B35',
    medium: '#FFB800',
    low: '#00FF88',
    normal: '#6B7280',
    dangerous: '#FF3B3B',
    signature: '#FF6B35',
    unknown: '#6B7280',
  }
  return map[severity] || '#6B7280'
}

// ── Formatting helpers ────────────────────────────────────────────────────

export function formatDate(date) {
  if (!date) return '—'
  return new Date(date).toLocaleDateString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  })
}

export function formatFileSize(bytes) {
  if (!bytes) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

export function formatDuration(seconds) {
  if (seconds == null) return '—'
  if (seconds < 60) return `${Math.round(seconds)}s`
  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`
}