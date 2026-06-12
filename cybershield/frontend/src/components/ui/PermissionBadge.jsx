import React from 'react'
import { AlertTriangle, Shield, Info, HelpCircle } from 'lucide-react'
import { severityColor } from '../../utils/risk.js'

const ICONS = {
  dangerous: AlertTriangle,
  signature: Shield,
  normal: Info,
  unknown: HelpCircle,
}

/**
 * A single permission row with icon, name, optional description, and severity badge.
 *
 * Props:
 *   name        {string}
 *   severity    {string}  'dangerous' | 'signature' | 'normal' | 'unknown'
 *   description {string}  (optional)
 */
export default function PermissionBadge({ name, severity = 'normal', description }) {
  const color = severityColor(severity)
  const Icon = ICONS[severity] ?? Info

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: 10,
        padding: '8px 12px',
        background: 'var(--panel)',
        borderRadius: 6,
        borderLeft: `3px solid ${color}`,
        marginBottom: 6,
      }}
    >
      <Icon
        size={13}
        color={color}
        style={{ marginTop: 2, flexShrink: 0 }}
      />

      <div style={{ flex: 1, minWidth: 0 }}>
        <div
          style={{
            fontFamily: 'var(--mono)',
            fontSize: 11,
            color,
            fontWeight: 500,
            wordBreak: 'break-all',
          }}
        >
          {name}
        </div>

        {description && (
          <div
            style={{
              fontSize: 11,
              color: 'var(--text-muted)',
              marginTop: 2,
              lineHeight: 1.4,
            }}
          >
            {description}
          </div>
        )}
      </div>

      <span
        style={{
          fontSize: 9,
          fontWeight: 700,
          padding: '2px 6px',
          borderRadius: 4,
          background: `${color}22`,
          color,
          letterSpacing: '0.08em',
          flexShrink: 0,
          textTransform: 'uppercase',
        }}
      >
        {severity}
      </span>
    </div>
  )
}