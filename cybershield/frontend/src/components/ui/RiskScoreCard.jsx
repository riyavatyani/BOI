import React, { useEffect, useState } from 'react'
import { riskColor, riskLabel, riskBg } from '../../utils/risk.js'

/**
 * Animated circular progress ring showing the risk score.
 *
 * Props:
 *   score      {number}  – overall/display score  (0-100)
 *   ruleScore  {number}  – rule-based score
 *   aiScore    {number}  – AI-generated score
 *   size       {number}  – SVG diameter in px (default 160)
 */
export default function RiskScoreCard({
  score,
  ruleScore,
  aiScore,
  size = 160,
}) {
  const [animated, setAnimated] = useState(0)

  useEffect(() => {
    const target = score ?? 0
    let current = 0
    const steps = 40
    const increment = target / steps

    const timer = setInterval(() => {
      current = Math.min(current + increment, target)
      setAnimated(Math.round(current))
      if (current >= target) clearInterval(timer)
    }, 25)

    return () => clearInterval(timer)
  }, [score])

  const radius = (size - 20) / 2
  const circumference = 2 * Math.PI * radius
  const dashOffset = ((100 - animated) / 100) * circumference
  const color = riskColor(score)
  const label = riskLabel(score)

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: 14,
      }}
    >
      {/* SVG ring */}
      <div style={{ position: 'relative', width: size, height: size }}>
        <svg
          width={size}
          height={size}
          style={{ transform: 'rotate(-90deg)' }}
          aria-label={`Risk score: ${score ?? 0} out of 100`}
        >
          {/* Track */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="var(--border)"
            strokeWidth={8}
          />
          {/* Filled arc */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={8}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            style={{
              transition: 'stroke-dashoffset 0.04s linear',
              filter: `drop-shadow(0 0 5px ${color})`,
            }}
          />
        </svg>

        {/* Centre text */}
        <div
          style={{
            position: 'absolute',
            inset: 0,
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <span
            style={{
              fontSize: size * 0.25,
              fontWeight: 700,
              color,
              lineHeight: 1,
              fontFamily: 'var(--mono)',
            }}
          >
            {animated}
          </span>
          <span
            style={{
              fontSize: size * 0.09,
              color: 'var(--text-muted)',
              marginTop: 3,
              letterSpacing: '0.06em',
            }}
          >
            / 100
          </span>
        </div>
      </div>

      {/* Risk label badge */}
      <div
        style={{
          padding: '4px 16px',
          borderRadius: 20,
          background: riskBg(score),
          border: `1px solid ${color}55`,
          color,
          fontWeight: 700,
          fontSize: 11,
          letterSpacing: '0.1em',
        }}
      >
        {label}
      </div>

      {/* Score breakdown row */}
      {(ruleScore != null || aiScore != null) && (
        <div
          style={{
            display: 'flex',
            gap: 16,
            fontSize: 11,
          }}
        >
          {ruleScore != null && (
            <div style={{ textAlign: 'center' }}>
              <div style={{ color: 'var(--text-muted)' }}>Rule-Based</div>
              <div
                style={{
                  color: riskColor(ruleScore),
                  fontWeight: 700,
                  fontFamily: 'var(--mono)',
                }}
              >
                {ruleScore}
              </div>
            </div>
          )}
          {aiScore != null && (
            <div style={{ textAlign: 'center' }}>
              <div style={{ color: 'var(--text-muted)' }}>AI Score</div>
              <div
                style={{
                  color: riskColor(aiScore),
                  fontWeight: 700,
                  fontFamily: 'var(--mono)',
                }}
              >
                {aiScore}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}