import axios from 'axios'

const BASE = import.meta.env.VITE_API_URL || 'http://localhost:5000/api'

const API = axios.create({
  baseURL: BASE,
  timeout: 120_000,
})

API.interceptors.response.use(
  (res) => res,
  (err) => {
    const msg = err.response?.data?.error || err.message || 'Unknown error'
    return Promise.reject(new Error(msg))
  }
)

// ── Upload ────────────────────────────────────────────────────────────────

export const uploadAPK = (file, onProgress) => {
  const form = new FormData()
  form.append('apk', file)
  return API.post('/upload', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress: (e) =>
      onProgress && onProgress(Math.round((e.loaded / e.total) * 100)),
  })
}

export const getUploadStatus = (id) => API.get(`/upload/${id}`)

// ── Analysis ──────────────────────────────────────────────────────────────

export const startAnalysis = (id) => API.post(`/analyze/${id}`)
export const getStatus = (id) => API.get(`/analyze/${id}/status`)
export const getHistory = (params) => API.get('/analyze', { params })

// ── Report ────────────────────────────────────────────────────────────────

export const getReport = (id) => API.get(`/report/${id}`)
export const compareReports = (a, b) =>
  API.get(`/report/compare/two?a=${a}&b=${b}`)

export const getPDFUrl = (id) => `${BASE}/report/${id}/pdf`
export const getJSONUrl = (id) => `${BASE}/report/${id}/json`

// ── Dashboard ─────────────────────────────────────────────────────────────

export const getStats = () => API.get('/dashboard/stats')

export default API