import React from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import Layout from './components/ui/Layout.jsx'
import Home from './pages/Home.jsx'
import Upload from './pages/Upload.jsx'
import Report from './pages/Report.jsx'


export default function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/upload" element={<Upload />} />
        <Route path="/report/:id" element={<Report />} />
       
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  )
}