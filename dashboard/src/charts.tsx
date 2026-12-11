import { useEffect, useId, useRef, useState } from 'react'
import { AlertCircle, Check, Layers, X } from 'lucide-react'
import { decisions, type Bucket, type Counts, type Range } from './api'
import { integer, utc } from './components'

const hours = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
})
const days = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short' })

function sum(counts: Counts) {
  return counts.allow + counts.verify + counts.warning
}

export function Metrics({ counts }: { counts: Counts }) {
  const metrics = [
    { key: 'volume', label: 'Evaluated calls', value: sum(counts), icon: Layers, caption: 'SIP calls evaluated for admission.' },
    { key: 'allow', label: 'Allowed', value: counts.allow, icon: Check, caption: 'Proposed for admission.' },
    { key: 'verify', label: 'Needs verification', value: counts.verify, icon: AlertCircle, caption: 'Flagged for additional verification.' },
    { key: 'warning', label: 'Warning', value: counts.warning, icon: X, caption: 'Flagged with a warning.' },
  ]
  return <section className="metrics" aria-label="Evaluation totals">
    {metrics.map(({ key, label, value, icon: Icon, caption }) => <article className="panel metric" key={key}>
      <div className="metric-icon-row"><h2>{label}</h2><span className={`metric-icon ${key}`}>
        <Icon size={21} aria-hidden="true" />
      </span></div>
      <strong>{integer.format(value)}</strong>
      <p><span className={`dot ${key === 'volume' ? 'allow' : key}`} />{caption}</p>
    </article>)}
  </section>
}

export function ActivityChart({ buckets, range }: { buckets: Bucket[]; range: Range }) {
  const chart = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(630)
  const [active, setActive] = useState<number | null>(null)
  const fill = useId()
  const description = useId()
  useEffect(() => {
    const element = chart.current
    if (!element) return
    const observer = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)))
    observer.observe(element)
    return () => observer.disconnect()
  }, [])

  const daily = range === '7d' || range === '30d'
  const values = buckets.map(sum)
  const height = 214
  const left = width >= 520 ? 51 : 29
  const right = 12
  const top = 14
  const bottom = 176
  const chartWidth = Math.max(1, width - left - right)
  const spacing = chartWidth / Math.max(1, buckets.length - 1)
  const peak = Math.max(0, ...values)
  const magnitude = Math.pow(10, Math.floor(Math.log10(Math.max(1, peak / 5))))
  const unit = [1, 2, 2.5, 5, 10].find((value) => value * magnitude * 5 >= peak) ?? 10
  const step = Math.max(1, Math.ceil(unit * magnitude))
  const ceiling = step * 5
  const ticks = Array.from({ length: 6 }, (_, index) => index * step)
  const points = values.map((value, index) => ({
    x: left + spacing * index,
    y: bottom - (value / ceiling) * (bottom - top),
  }))
  const path = points.map(({ x, y }, index) => {
    if (!index) return `M ${x} ${y}`
    const previous = points[index - 1]
    const midpoint = (previous.x + x) / 2
    return `C ${midpoint} ${previous.y}, ${midpoint} ${y}, ${x} ${y}`
  }).join(' ')
  const displayEvery = Math.max(1, Math.ceil(buckets.length / Math.max(3, Math.floor(chartWidth / 56))))
  const current = active === null || active >= points.length ? null : {
    point: points[active], bucket: buckets[active], value: values[active],
  }

  return <section className="panel chart-panel" aria-labelledby="activity-title">
    <div className="chart-heading">
      <div><h2 id="activity-title">Evaluation activity</h2><p>SIP admission decisions over time.</p></div>
      <span className="chart-key"><span className="dot volume" /> Evaluations</span>
    </div>
    <div ref={chart} className="activity-chart" tabIndex={0} role="group"
      aria-label="Evaluation activity chart" aria-describedby={description}
      onBlur={() => setActive(null)} onPointerLeave={() => setActive(null)}
      onKeyDown={(event) => {
        if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return
        event.preventDefault()
        const direction = event.key === 'ArrowRight' ? 1 : -1
        setActive((index) => index === null
          ? direction === 1 ? 0 : buckets.length - 1
          : Math.max(0, Math.min(buckets.length - 1, index + direction)))
      }}>
      <span id={description} className="sr-only">Use the left and right arrow keys to inspect time buckets.</span>
      <svg viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
        <defs><linearGradient id={fill} x2="0" y2="1" gradientUnits="objectBoundingBox">
          <stop offset="0%" stopColor="#b4d4ff" stopOpacity=".9" />
          <stop offset="100%" stopColor="#e5f1ff" stopOpacity=".85" />
        </linearGradient></defs>
        {ticks.map((tick) => {
          const y = bottom - (tick / ceiling) * (bottom - top)
          return <g key={tick}>
            <line x1={left} y1={y} x2={width - right} y2={y} className={tick ? 'grid-line' : 'chart-axis'} />
            <text x={left - 8} y={y + 4} textAnchor="end">{integer.format(tick)}</text>
          </g>
        })}
        {width >= 520 ? <text transform="translate(13 98) rotate(-90)" textAnchor="middle">Evaluations</text> : null}
        {path ? <>
          <path d={`${path} L ${points.at(-1)?.x} ${bottom} L ${left} ${bottom} Z`} fill={`url(#${fill})`} />
          <path className="activity-line" d={path} />
        </> : null}
        {buckets.map((bucket, index) => index % displayEvery === 0 ? <text
          key={bucket.start} x={points[index].x} y={bottom + 18}
          textAnchor={index === 0 ? 'start' : index === points.length - 1 ? 'end' : 'middle'}>
          {(daily ? days : hours).format(new Date(bucket.start))}
          {!daily ? <tspan x={points[index].x} dy="14">UTC</tspan> : null}
        </text> : null)}
        {current ? <g>
          <line x1={current.point.x} x2={current.point.x} y1={top} y2={bottom} className="hover-line" />
          <circle cx={current.point.x} cy={current.point.y} r="4" className="hover-dot" />
        </g> : null}
        {points.map((point, index) => <rect key={buckets[index].start} x={point.x - spacing / 2}
          y={top} width={spacing} height={bottom - top} fill="transparent"
          onPointerEnter={() => setActive(index)} />)}
      </svg>
      {current ? <div className="chart-tooltip" role="status"
        style={{ left: Math.max(6, Math.min(current.point.x + 10, width - 188)) }}>
        <strong>{integer.format(current.value)} evaluations</strong>
        <span>{utc(current.bucket.start)}</span>
      </div> : null}
    </div>
  </section>
}

export function DecisionChart({ counts }: { counts: Counts }) {
  const total = sum(counts)
  const allowEnd = total ? (counts.allow / total) * 100 : 0
  const verifyEnd = total ? ((counts.allow + counts.verify) / total) * 100 : 0
  const ring = total ? `conic-gradient(var(--allow-chart) 0% ${allowEnd}%, var(--verify-chart) ${allowEnd}% ${verifyEnd}%, var(--warning-chart) ${verifyEnd}% 100%)`
    : 'var(--border)'

  return <section className="panel chart-panel decision-panel" aria-labelledby="decision-title">
    <div className="chart-heading"><div><h2 id="decision-title">Decision breakdown</h2><p>Share by proposed action.</p></div></div>
    <div className="decision-content">
      <div className="donut" style={{ background: ring }}>
        <div className="donut-center"><strong>{integer.format(total)}</strong><span>evaluations</span></div>
      </div>
      <ul className="decision-legend">
        {decisions.map(({ value, label }) => <li key={value}>
          <span className={`dot ${value}`} />
          <span>{label}</span><strong>{integer.format(counts[value])}</strong>
        </li>)}
      </ul>
    </div>
  </section>
}
