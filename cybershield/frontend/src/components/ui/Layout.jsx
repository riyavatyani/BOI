import React, { useState } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import {
  Shield,
  Upload,
  BarChart2,
  Clock,
  GitCompare,
  Menu,
  X,
} from 'lucide-react'

const NAV_ITEMS = [
  { to: '/', label: 'Home', icon: Shield },
  { to: '/upload', label: 'Upload APK', icon: Upload },
  { to: '/dashboard', label: 'Dashboard', icon: BarChart2 },
  { to: '/history', label: 'History', icon: Clock },
  { to: '/compare', label: 'Compare', icon: GitCompare },
]

export default function Layout({ children }) {
  const [collapsed, setCollapsed] = useState(false)
  const location = useLocation()

  return (
    <div
      style={{
        display: 'flex',
        minHeight: '100vh',
        background: 'var(--bg)',
      }}
    >
      {/* ── Sidebar ── */}
      <aside
        style={{
          width: collapsed ? 60 : 220,
          minHeight: '100vh',
          background: 'var(--bg2)',
          borderRight: '1px solid var(--border)',
          display: 'flex',
          flexDirection: 'column',
          transition: 'width 0.2s ease',
          flexShrink: 0,
          position: 'sticky',
          top: 0,
          height: '100vh',
          overflowY: 'auto',
          overflowX: 'hidden',
          zIndex: 100,
        }}
      >
        {/* Logo row */}
        <div
          style={{
            padding: collapsed ? '18px 14px' : '18px 22px',
            borderBottom: '1px solid var(--border)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            overflow: 'hidden',
          }}
        >
          <div
            style={{
              width: 30,
              height: 30,
              borderRadius: 7,
              background: 'rgba(0,212,255,0.12)',
              border: '1px solid var(--primary)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            <Shield size={15} color="var(--primary)" />
          </div>

          {!collapsed && (
            <span
              style={{
                fontWeight: 700,
                fontSize: 14,
                color: 'var(--primary)',
                letterSpacing: '0.06em',
                whiteSpace: 'nowrap',
              }}
            >
              CYBER
              <span style={{ color: 'var(--text)' }}>SHIELD</span>
            </span>
          )}
        </div>

        {/* Nav links */}
        <nav style={{ flex: 1, padding: '10px 0' }}>
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => {
            const active =
              to === '/'
                ? location.pathname === '/'
                : location.pathname.startsWith(to)

            return (
              <NavLink key={to} to={to} style={{ textDecoration: 'none' }}>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 11,
                    padding: collapsed ? '10px 14px' : '10px 22px',
                    margin: '2px 6px',
                    borderRadius: 7,
                    background: active ? 'var(--primary-dim)' : 'transparent',
                    borderLeft: active
                      ? '2px solid var(--primary)'
                      : '2px solid transparent',
                    color: active ? 'var(--primary)' : 'var(--text-muted)',
                    fontWeight: active ? 600 : 400,
                    fontSize: 13,
                    transition: 'all 0.15s',
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    cursor: 'pointer',
                  }}
                >
                  <Icon size={15} style={{ flexShrink: 0 }} />
                  {!collapsed && label}
                </div>
              </NavLink>
            )
          })}
        </nav>

        {/* Collapse toggle */}
        <button
          onClick={() => setCollapsed((c) => !c)}
          style={{
            background: 'none',
            border: 'none',
            borderTop: '1px solid var(--border)',
            padding: '12px 14px',
            color: 'var(--text-muted)',
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            fontSize: 12,
            cursor: 'pointer',
            width: '100%',
          }}
        >
          {collapsed ? (
            <Menu size={15} />
          ) : (
            <>
              <X size={13} />
              <span>Collapse</span>
            </>
          )}
        </button>
      </aside>

      {/* ── Main content ── */}
      <main style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
        {children}
      </main>
    </div>
  )
}