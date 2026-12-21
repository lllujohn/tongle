import { useState, type PointerEvent } from 'react'
import { truncateVisual, type LayerModel, type Severity, type TelemetryModel } from '@/lib/diagnostics'

function sevColor(sev: Severity, isDark: boolean): string {
  switch (sev) {
    case 'ok':
      return isDark ? '#3B82F6' : '#0A6CFF'
    case 'info':
      return isDark ? '#A1A1AA' : '#52525B'
    case 'warn':
      return isDark ? '#F5A524' : '#C25900'
    case 'fail':
      return isDark ? '#FF554A' : '#D92018'
    default:
      return isDark ? '#52525B' : '#A1A1AA'
  }
}

function sevGlowSoft(sev: Severity, isDark: boolean): string {
  switch (sev) {
    case 'ok':
      return isDark ? 'rgba(59,130,246,0.28)' : 'rgba(10,108,255,0.16)'
    case 'warn':
      return isDark ? 'rgba(245,165,36,0.28)' : 'rgba(194,89,0,0.16)'
    case 'fail':
      return isDark ? 'rgba(255,85,74,0.32)' : 'rgba(217,32,24,0.18)'
    case 'info':
      return isDark ? 'rgba(161,161,170,0.18)' : 'rgba(82,82,91,0.12)'
    default:
      return isDark ? 'rgba(113,113,122,0.16)' : 'rgba(161,161,170,0.12)'
  }
}

/**
 * C1-continuous rounded isometric diamond (squircle wafer top) using quadratic Beziers around all 4 corners.
 */
function waferTopPath(cx: number, cy: number, rx: number, ry: number, k = 0.165): string {
  const f = (n: number) => n.toFixed(2)
  const T = [cx, cy - ry]
  const R = [cx + rx, cy]
  const B = [cx, cy + ry]
  const L = [cx - rx, cy]

  const p0 = [L[0] + k * (T[0] - L[0]), L[1] + k * (T[1] - L[1])]
  const p1 = [T[0] - k * (T[0] - L[0]), T[1] - k * (T[1] - L[1])]
  const p2 = [T[0] + k * (R[0] - T[0]), T[1] + k * (R[1] - T[1])]
  const p3 = [R[0] - k * (R[0] - T[0]), R[1] - k * (R[1] - T[1])]
  const p4 = [R[0] + k * (B[0] - R[0]), R[1] + k * (B[1] - R[1])]
  const p5 = [B[0] - k * (B[0] - R[0]), B[1] - k * (B[1] - R[1])]
  const p6 = [B[0] + k * (L[0] - B[0]), B[1] + k * (L[1] - B[1])]
  const p7 = [L[0] - k * (L[0] - B[0]), L[1] - k * (L[1] - B[1])]

  return [
    `M ${f(p0[0])} ${f(p0[1])}`,
    `L ${f(p1[0])} ${f(p1[1])}`,
    `Q ${f(T[0])} ${f(T[1])} ${f(p2[0])} ${f(p2[1])}`,
    `L ${f(p3[0])} ${f(p3[1])}`,
    `Q ${f(R[0])} ${f(R[1])} ${f(p4[0])} ${f(p4[1])}`,
    `L ${f(p5[0])} ${f(p5[1])}`,
    `Q ${f(B[0])} ${f(B[1])} ${f(p6[0])} ${f(p6[1])}`,
    `L ${f(p7[0])} ${f(p7[1])}`,
    `Q ${f(L[0])} ${f(L[1])} ${f(p0[0])} ${f(p0[1])}`,
    'Z',
  ].join(' ')
}

/**
 * Seamless wraparound 3D bevel skirt with zero vertical front crease line.
 * Uses exact De Casteljau half-corner splits at the left and right vertices.
 */
function waferSkirtPath(cx: number, cy: number, rx: number, ry: number, dz: number, k = 0.165): string {
  const f = (n: number) => n.toFixed(2)
  const R = [cx + rx, cy]
  const B = [cx, cy + ry]
  const L = [cx - rx, cy]

  const p7 = [L[0] + k * (B[0] - L[0]), L[1] + k * (B[1] - L[1])]
  const p6 = [B[0] - k * (B[0] - L[0]), B[1] - k * (B[1] - L[1])]
  const p5 = [B[0] + k * (R[0] - B[0]), B[1] + k * (R[1] - B[1])]
  const p4 = [R[0] - k * (R[0] - B[0]), R[1] - k * (R[1] - B[1])]

  const lApex = [cx - (1 - 0.5 * k) * rx, cy]
  const lCtrl = [cx - (1 - 0.5 * k) * rx, cy + 0.5 * k * ry]
  const rApex = [cx + (1 - 0.5 * k) * rx, cy]
  const rCtrl = [cx + (1 - 0.5 * k) * rx, cy + 0.5 * k * ry]

  return [
    `M ${f(lApex[0])} ${f(lApex[1])}`,
    `Q ${f(lCtrl[0])} ${f(lCtrl[1])} ${f(p7[0])} ${f(p7[1])}`,
    `L ${f(p6[0])} ${f(p6[1])}`,
    `Q ${f(B[0])} ${f(B[1])} ${f(p5[0])} ${f(p5[1])}`,
    `L ${f(p4[0])} ${f(p4[1])}`,
    `Q ${f(rCtrl[0])} ${f(rCtrl[1])} ${f(rApex[0])} ${f(rApex[1])}`,
    `L ${f(rApex[0])} ${f(rApex[1] + dz)}`,
    `Q ${f(rCtrl[0])} ${f(rCtrl[1] + dz)} ${f(p4[0])} ${f(p4[1] + dz)}`,
    `L ${f(p5[0])} ${f(p5[1] + dz)}`,
    `Q ${f(B[0])} ${f(B[1] + dz)} ${f(p6[0])} ${f(p6[1] + dz)}`,
    `L ${f(p7[0])} ${f(p7[1] + dz)}`,
    `Q ${f(lCtrl[0])} ${f(lCtrl[1] + dz)} ${f(lApex[0])} ${f(lApex[1] + dz)}`,
    'Z',
  ].join(' ')
}

function isoPt(cx: number, cy: number, rx: number, ry: number, u: number, v: number): [number, number] {
  return [cx + (u - v) * rx * 0.5, cy + (u + v) * ry * 0.5]
}

function renderSlabMotif(
  idx: number,
  cx: number,
  cy: number,
  rx: number,
  ry: number,
  layer: LayerModel,
  isDark: boolean,
) {
  const pt = (u: number, v: number) => isoPt(cx, cy, rx, ry, u, v)
  const pStr = (u: number, v: number) => {
    const [x, y] = pt(u, v)
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }
  const lineProps = (u1: number, v1: number, u2: number, v2: number) => {
    const [x1, y1] = pt(u1, v1)
    const [x2, y2] = pt(u2, v2)
    return { x1, y1, x2, y2 }
  }
  const ink = isDark ? 'rgba(244,244,245,0.74)' : 'rgba(24,24,27,0.68)'
  const inkSoft = isDark ? 'rgba(244,244,245,0.28)' : 'rgba(24,24,27,0.22)'
  const accent = sevColor(layer.sev, isDark)

  if (idx === 0) {
    // L1: True isometric NIC silicon die frame + glowing pad + 4 axis traces
    const dieCol = layer.sev === 'fail' ? accent : isDark ? '#3B82F6' : '#0A6CFF'
    const traces = [
      lineProps(-0.46, 0, -0.84, 0),
      lineProps(0.46, 0, 0.84, 0),
      lineProps(0, -0.46, 0, -0.84),
      lineProps(0, 0.46, 0, 0.84),
    ]
    return (
      <g>
        {traces.map((l, k) => (
          <line key={k} {...l} stroke={inkSoft} strokeWidth="1.2" strokeLinecap="round" />
        ))}
        <path
          d={waferTopPath(cx, cy, rx * 0.48, ry * 0.48, 0.2)}
          fill={isDark ? 'rgba(255,255,255,0.03)' : 'rgba(0,0,0,0.025)'}
          stroke={ink}
          strokeWidth="1.15"
        />
        <path
          d={waferTopPath(cx, cy, rx * 0.22, ry * 0.22, 0.26)}
          fill={dieCol}
          fillOpacity="0.92"
        />
      </g>
    )
  }

  if (idx === 1) {
    // L2: Two isometric peer nodes on the diagonal + permeable gateway plane (or red barrier on fail)
    const [aX, aY] = pt(-0.62, -0.62)
    const [bX, bY] = pt(0.62, 0.62)
    const barrier = lineProps(-0.65, 0.65, 0.65, -0.65)
    if (layer.sev === 'fail') {
      return (
        <g>
          <circle cx={aX} cy={aY} r="3.4" fill={inkSoft} />
          <circle cx={bX} cy={bY} r="3.4" fill={inkSoft} />
          <polygon
            points={`${barrier.x1},${barrier.y1} ${barrier.x2},${barrier.y2} ${barrier.x2},${barrier.y2 - 14} ${barrier.x1},${barrier.y1 - 14}`}
            fill={accent}
            fillOpacity="0.72"
            stroke={accent}
            strokeWidth="1.1"
            strokeLinejoin="round"
          />
        </g>
      )
    }
    return (
      <g>
        <line x1={aX} y1={aY} x2={bX} y2={bY} stroke={inkSoft} strokeWidth="1.1" strokeDasharray="3 4" />
        <line
          {...barrier}
          stroke={layer.sev === 'ok' ? accent : ink}
          strokeOpacity={layer.sev === 'ok' ? 0.72 : 0.45}
          strokeWidth="1.3"
          strokeDasharray="4 4"
          strokeLinecap="round"
        />
        <circle cx={aX} cy={aY} r="4.8" fill={accent} fillOpacity="0.22" />
        <circle cx={aX} cy={aY} r="2.6" fill={accent} />
        <circle cx={bX} cy={bY} r="4.8" fill={accent} fillOpacity="0.22" />
        <circle cx={bX} cy={bY} r="2.6" fill={accent} />
      </g>
    )
  }

  if (idx === 2) {
    // L3: Smooth isometric bifurcating split-tunnel curves (trunk -> TUN lane + glowing 100.64 bypass lane)
    const trunk = [pt(-0.85, 0), pt(-0.22, 0)]
    const laneA = [pt(0.08, -0.42), pt(0.84, -0.42)]
    const laneB = [pt(0.08, 0.42), pt(0.84, 0.42)]
    const [jX, jY] = trunk[1]
    const [cAX, cAY] = pt(-0.02, -0.24)
    const [cBX, cBY] = pt(-0.02, 0.24)
    const meshCol = layer.sev === 'fail' ? accent : isDark ? '#3B82F6' : '#0A6CFF'
    return (
      <g fill="none" strokeLinecap="round">
        <path
          d={`M ${trunk[0][0]} ${trunk[0][1]} L ${jX} ${jY} Q ${cAX} ${cAY} ${laneA[0][0]} ${laneA[0][1]} L ${laneA[1][0]} ${laneA[1][1]}`}
          stroke={inkSoft}
          strokeWidth="2.1"
        />
        <path
          d={`M ${trunk[0][0]} ${trunk[0][1]} L ${jX} ${jY} Q ${cBX} ${cBY} ${laneB[0][0]} ${laneB[0][1]} L ${laneB[1][0]} ${laneB[1][1]}`}
          stroke={meshCol}
          strokeOpacity="0.28"
          strokeWidth="5.5"
        />
        <path
          d={`M ${trunk[0][0]} ${trunk[0][1]} L ${jX} ${jY} Q ${cBX} ${cBY} ${laneB[0][0]} ${laneB[0][1]} L ${laneB[1][0]} ${laneB[1][1]}`}
          stroke={meshCol}
          strokeWidth="2.0"
        />
        <circle cx={jX} cy={jY} r="2.6" fill={meshCol} />
        <circle cx={laneA[1][0]} cy={laneA[1][1]} r="2.1" fill={ink} fillOpacity="0.55" />
        <circle cx={laneB[1][0]} cy={laneB[1][1]} r="2.5" fill={meshCol} />
      </g>
    )
  }

  if (idx === 3) {
    // L4: Isometric optical iris / aperture + diamond lens
    const scale = layer.sev === 'warn' ? 0.62 : 1
    const ticks = [
      lineProps(-0.62, 0, -0.82, 0),
      lineProps(0.62, 0, 0.82, 0),
      lineProps(0, -0.62, 0, -0.82),
      lineProps(0, 0.62, 0, 0.82),
    ]
    if (layer.sev === 'fail') {
      return (
        <g stroke={accent} strokeWidth="2" strokeLinecap="round">
          <ellipse cx={cx} cy={cy} rx="24" ry="12" fill={accent} fillOpacity="0.14" strokeOpacity="0.5" strokeWidth="1.2" />
          <line {...lineProps(-0.4, -0.4, 0.4, 0.4)} />
          <line {...lineProps(0.4, -0.4, -0.4, 0.4)} />
        </g>
      )
    }
    return (
      <g>
        {ticks.map((l, k) => (
          <line key={k} {...l} stroke={accent} strokeOpacity="0.45" strokeWidth="1.15" strokeLinecap="round" />
        ))}
        <ellipse
          cx={cx}
          cy={cy}
          rx={27 * scale}
          ry={13.5 * scale}
          fill={accent}
          fillOpacity="0.1"
          stroke={accent}
          strokeOpacity="0.6"
          strokeWidth="1.2"
          strokeDasharray={layer.sev === 'warn' ? '3 3' : undefined}
        />
        <polygon
          points={`${pStr(0, -0.28)} ${pStr(0.28, 0)} ${pStr(0, 0.28)} ${pStr(-0.28, 0)}`}
          fill={accent}
          fillOpacity="0.34"
          stroke={accent}
          strokeWidth="1.25"
          strokeLinejoin="round"
        />
      </g>
    )
  }

  // L5: Projected 3-node mesh constellation on sapphire/matte wafer plane
  const topInk = layer.sev === 'ok' ? '#FFFFFF' : ink
  const n1 = pt(-0.56, -0.08)
  const n2 = pt(0.56, 0.1)
  const n3 = pt(-0.04, -0.58)
  return (
    <g>
      <line
        x1={n1[0]}
        y1={n1[1]}
        x2={n2[0]}
        y2={n2[1]}
        stroke={topInk}
        strokeWidth="1.5"
        strokeOpacity="0.92"
        strokeDasharray={layer.sev === 'warn' ? '3 3' : undefined}
      />
      <line x1={n1[0]} y1={n1[1]} x2={n3[0]} y2={n3[1]} stroke={topInk} strokeWidth="1.15" strokeOpacity="0.68" />
      <line x1={n2[0]} y1={n2[1]} x2={n3[0]} y2={n3[1]} stroke={topInk} strokeWidth="1.15" strokeOpacity="0.68" />
      {[n1, n2, n3].map(([nx, ny], k) => (
        <g key={k}>
          <circle cx={nx} cy={ny} r={k === 2 ? 5.6 : 6.4} fill={topInk} fillOpacity="0.18" />
          <circle cx={nx} cy={ny} r={k === 2 ? 2.8 : 3.4} fill={topInk} />
        </g>
      ))}
    </g>
  )
}

export function IsometricStack({
  model,
  isDark,
  selectedLayer,
  onSelectLayer,
  stageSummary,
  paused = false,
  externalHoverLayer = -1,
  onHoverLayerChange,
}: {
  model: TelemetryModel | null
  isDark: boolean
  selectedLayer: number
  onSelectLayer: (idx: number, section: string) => void
  stageSummary: string
  paused?: boolean
  externalHoverLayer?: number
  onHoverLayerChange?: (idx: number) => void
}) {
  const [hoverIdx, setHoverIdx] = useState(-1)
  const [tilt, setTilt] = useState({ rx: 0, ry: 0, mx: 50, my: 50, inside: false })

  const cx = 186
  const rx = 84
  const ry = 42
  const dz = 10
  const k = 0.165
  const cys = [366, 295, 224, 153, 82]

  const hover = hoverIdx >= 0 ? hoverIdx : externalHoverLayer
  const activeIdx = hover >= 0 ? hover : selectedLayer

  const ink = isDark ? '#F5F5F7' : '#09090B'
  const sub = isDark ? '#9EA1AA' : '#52525B'
  const codeInk = isDark ? '#7E828C' : '#6B7280'
  const guide = isDark ? 'rgba(255,255,255,0.09)' : 'rgba(24,24,27,0.1)'
  const chamber = isDark ? '#0B0C0F' : '#FAFAFC'

  const bypass = model?.bypass
  const bypassBadgeClass =
    bypass?.sev === 'fail'
      ? 'border-red-500/35 bg-red-500/12 text-red-500 dark:text-red-400'
      : 'border-black/10 bg-black/[0.04] text-neutral-600 dark:border-white/12 dark:bg-white/[0.05] dark:text-neutral-300'

  const setHovered = (idx: number) => {
    setHoverIdx(idx)
    onHoverLayerChange?.(idx)
  }

  const handlePointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (paused) return
    const rect = e.currentTarget.getBoundingClientRect()
    const px = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width))
    const py = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height))
    setTilt({
      rx: (0.5 - py) * 5.6,
      ry: (px - 0.5) * 6.4,
      mx: px * 100,
      my: py * 100,
      inside: true,
    })
  }

  const handlePointerLeave = () => {
    setTilt((prev) => ({ ...prev, rx: 0, ry: 0, inside: false }))
    setHovered(-1)
  }

  return (
    <div
      id="stack"
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      className="relative overflow-hidden rounded-[28px] border border-black/10 bg-white/95 p-4 shadow-[0_24px_60px_rgba(0,0,0,0.06)] sm:p-5 dark:border-white/[0.11] dark:bg-[#0B0C0F]/95 dark:shadow-[0_28px_70px_rgba(0,0,0,0.58)]"
    >
      {/* Concentric inner hairline bezel replacing boxy corner brackets */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-2.5 rounded-[20px] border border-black/[0.04] dark:border-white/[0.045]"
      />

      {/* Ambient studio backlight */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-0"
        style={{
          background: isDark
            ? 'radial-gradient(ellipse 62% 52% at 38% 26%, rgba(59,130,246,0.12) 0%, rgba(255,255,255,0.025) 45%, transparent 72%)'
            : 'radial-gradient(ellipse 62% 52% at 38% 26%, rgba(10,108,255,0.09) 0%, rgba(0,0,0,0.015) 45%, transparent 72%)',
        }}
      />

      {/* Pointer-tracking soft specular spotlight */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-0 transition-opacity duration-300 ease-out"
        style={{
          opacity: tilt.inside && !paused ? 1 : 0,
          background: isDark
            ? `radial-gradient(360px circle at ${tilt.mx}% ${tilt.my}%, rgba(255,255,255,0.065), transparent 60%)`
            : `radial-gradient(360px circle at ${tilt.mx}% ${tilt.my}%, rgba(10,108,255,0.06), transparent 60%)`,
        }}
      />

      <div className="relative z-10 mb-2 flex items-center justify-between px-3 text-[11px] font-medium tracking-[0.12em] uppercase">
        <span className="font-mono-num text-neutral-500 dark:text-neutral-400">STACK · L1–L5</span>
        <span className={`font-mono-num rounded-full border px-2.5 py-0.5 text-[10px] tracking-[0.08em] ${bypassBadgeClass}`}>
          {bypass?.tag || 'PROBING'}
        </span>
      </div>

      {/* Subtle 3D perspective tilt wrapper */}
      <div
        className="relative z-10"
        style={{
          transform: paused
            ? undefined
            : `perspective(1100px) rotateX(${tilt.rx.toFixed(2)}deg) rotateY(${tilt.ry.toFixed(2)}deg)`,
          transition: tilt.inside
            ? 'transform 120ms cubic-bezier(0.22, 1, 0.36, 1)'
            : 'transform 380ms cubic-bezier(0.22, 1, 0.36, 1)',
          willChange: paused ? undefined : 'transform',
        }}
      >
        <svg
          viewBox="0 0 520 444"
          className="block h-auto w-full select-none"
          role="img"
          aria-label="L1 to L5 interactive network stack diagram"
        >
          <defs>
            {/* Dark & light wafer surface gradients */}
            <linearGradient id="tg-wafer-top" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={isDark ? '#232630' : '#FFFFFF'} stopOpacity={isDark ? '0.9' : '0.96'} />
              <stop offset="100%" stopColor={isDark ? '#12141A' : '#ECEFF4'} stopOpacity={isDark ? '0.84' : '0.92'} />
            </linearGradient>
            <linearGradient id="tg-wafer-base" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={isDark ? '#292D38' : '#F6F7FA'} stopOpacity={isDark ? '0.94' : '0.98'} />
              <stop offset="100%" stopColor={isDark ? '#151820' : '#E5E9F0'} stopOpacity={isDark ? '0.9' : '0.96'} />
            </linearGradient>
            <linearGradient id="tg-wafer-skirt" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor={isDark ? '#1B1E26' : '#DCE1EA'} />
              <stop offset="48%" stopColor={isDark ? '#12141A' : '#EBEEF4'} />
              <stop offset="100%" stopColor={isDark ? '#0B0C10' : '#CDD3DE'} />
            </linearGradient>
            <linearGradient id="tg-l5-top" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.96" />
              <stop offset="55%" stopColor="#0A6CFF" stopOpacity="0.94" />
              <stop offset="100%" stopColor="#0A4CC7" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="tg-l5-skirt" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#1D63DB" />
              <stop offset="48%" stopColor="#0D51C4" />
              <stop offset="100%" stopColor="#062F7A" />
            </linearGradient>
            <linearGradient id="tg-warn-top" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={isDark ? '#2B2214' : '#FFF9EF'} stopOpacity="0.94" />
              <stop offset="100%" stopColor={isDark ? '#16130E' : '#F8EFE0'} stopOpacity="0.9" />
            </linearGradient>
            <linearGradient id="tg-warn-skirt" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor={isDark ? '#6F4910' : '#E7BC78'} />
              <stop offset="50%" stopColor={isDark ? '#4B3008' : '#F1CFA0'} />
              <stop offset="100%" stopColor={isDark ? '#2C1C05' : '#D2A258'} />
            </linearGradient>
            <linearGradient id="tg-fail-top" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor={isDark ? '#2D1617' : '#FFF3F2'} stopOpacity="0.94" />
              <stop offset="100%" stopColor={isDark ? '#170E0F' : '#F9E4E2'} stopOpacity="0.9" />
            </linearGradient>
            <linearGradient id="tg-fail-skirt" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor={isDark ? '#7B2520' : '#E79690'} />
              <stop offset="50%" stopColor={isDark ? '#541814' : '#F0B2AD'} />
              <stop offset="100%" stopColor={isDark ? '#330E0C' : '#D17872'} />
            </linearGradient>
            <radialGradient id="tg-floor-shadow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={isDark ? '#000000' : '#18181B'} stopOpacity={isDark ? '0.68' : '0.16'} />
              <stop offset="65%" stopColor={isDark ? '#000000' : '#18181B'} stopOpacity={isDark ? '0.26' : '0.06'} />
              <stop offset="100%" stopColor={isDark ? '#000000' : '#18181B'} stopOpacity="0" />
            </radialGradient>
            <radialGradient id="tg-l5-halo" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#3B82F6" stopOpacity={isDark ? '0.32' : '0.2'} />
              <stop offset="100%" stopColor="#3B82F6" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="tg-wafer-sheen" cx="30%" cy="18%" r="65%">
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity={isDark ? '0.14' : '0.55'} />
              <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0" />
            </radialGradient>
            <linearGradient id="tg-leader-active" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor={isDark ? '#FFFFFF' : '#09090B'} stopOpacity="0.9" />
              <stop offset="100%" stopColor={isDark ? '#FFFFFF' : '#09090B'} stopOpacity="0.28" />
            </linearGradient>
            <filter id="tg-soft-glow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="3.2" result="b" />
              <feMerge>
                <feMergeNode in="b" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {/* Soft ambient grounding shadow below L1 */}
          <ellipse cx={cx} cy={406} rx={78} ry={30} fill="url(#tg-floor-shadow)" />

          {/* Subtle vertical axis guide hairs */}
          {[{ x: cx - rx + 10, dy: 0 }, { x: cx + rx - 10, dy: 0 }, { x: cx, dy: -ry + 6 }].map((c, m) => (
            <line
              key={m}
              x1={c.x}
              y1={cys[4] + c.dy}
              x2={c.x}
              y2={cys[0] + c.dy}
              stroke={guide}
              strokeWidth="1"
              strokeDasharray="2 5"
            />
          ))}

          {/* Left 100.64 smooth rounded optical waveguide + comet */}
          {bypass?.active &&
            (() => {
              const bCol = bypass.sev === 'fail' ? sevColor('fail', isDark) : isDark ? '#3B82F6' : '#0A6CFF'
              const targetY = bypass.sev === 'fail' ? cys[2] : cys[4]
              const xRail = 56
              const xStart = cx - rx + 8
              const r = 16
              const d = [
                `M ${xStart} ${cys[0]}`,
                `L ${xRail + r} ${cys[0]}`,
                `Q ${xRail} ${cys[0]} ${xRail} ${cys[0] - r}`,
                `L ${xRail} ${targetY + r}`,
                `Q ${xRail} ${targetY} ${xRail + r} ${targetY}`,
                `L ${xStart} ${targetY}`,
              ].join(' ')
              const midY = Math.round((cys[0] + targetY) / 2)
              return (
                <g>
                  <path d={d} fill="none" stroke={bCol} strokeOpacity="0.2" strokeWidth="4" strokeLinecap="round" />
                  <path d={d} fill="none" stroke={bCol} strokeOpacity="0.48" strokeWidth="1.3" strokeLinecap="round" />
                  <path
                    d={d}
                    fill="none"
                    stroke={isDark ? '#93C5FD' : '#0A6CFF'}
                    strokeWidth="2.1"
                    strokeLinecap="round"
                    strokeDasharray="26 134"
                    className={!paused ? 'tongle-bypass-comet' : undefined}
                    filter={isDark ? 'url(#tg-soft-glow)' : undefined}
                  />
                  <rect
                    x="25"
                    y={midY - 10}
                    width="62"
                    height="20"
                    rx="10"
                    fill={chamber}
                    stroke={bCol}
                    strokeOpacity="0.72"
                    strokeWidth="1.15"
                  />
                  <text
                    x="56"
                    y={midY + 3.5}
                    textAnchor="middle"
                    fill={ink}
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                    fontSize="10"
                    fontWeight="600"
                    letterSpacing="0.02em"
                  >
                    {truncateVisual(bypass.label || '100.64', 8)}
                  </text>
                </g>
              )
            })()}

          {/* Central vertical optical spine connecting layers */}
          {(model?.layers || []).map((layer, i) => {
            if (i === 0) return null
            const prev = model!.layers[i - 1]
            const yBottom = cys[i - 1] - 10
            const yTop = cys[i] + dz + 10
            const hasFail = prev.sev === 'fail' || layer.sev === 'fail'
            const hasWarn = prev.sev === 'warn' || layer.sev === 'warn'
            const segCol = hasFail ? sevColor('fail', isDark) : hasWarn ? sevColor('warn', isDark) : isDark ? '#3B82F6' : '#0A6CFF'
            return (
              <g key={`spine-${layer.code}`}>
                <line
                  x1={cx}
                  y1={yBottom}
                  x2={cx}
                  y2={yTop}
                  stroke={segCol}
                  strokeOpacity="0.28"
                  strokeWidth="1.4"
                  strokeLinecap="round"
                />
                {!hasFail && (
                  <line
                    x1={cx}
                    y1={yBottom}
                    x2={cx}
                    y2={yTop}
                    stroke={segCol}
                    strokeOpacity="0.88"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                    strokeDasharray="6 18"
                    className={!paused ? 'tongle-spine-pulse' : undefined}
                  />
                )}
              </g>
            )
          })}

          {/* 5 rounded optical wafers with accordion exploded-view hover */}
          {(model?.layers || []).map((layer, i) => {
            const cy = cys[i]
            const isActive = activeIdx === i
            const isHovered = hover === i
            const dimmed = hover >= 0 && hover !== i
            const isMeshTopOk = i === 4 && layer.sev === 'ok'

            // Smooth exploded-view vertical parting
            let offsetY = 0
            if (hover >= 0) {
              if (i > hover) offsetY = -7
              else if (i === hover) offsetY = -3
              else offsetY = 5
            } else if (isActive) {
              offsetY = -2
            }

            const topFill = isMeshTopOk
              ? 'url(#tg-l5-top)'
              : layer.sev === 'warn'
                ? 'url(#tg-warn-top)'
                : layer.sev === 'fail'
                  ? 'url(#tg-fail-top)'
                  : i === 0
                    ? 'url(#tg-wafer-base)'
                    : 'url(#tg-wafer-top)'

            const skirtFill = isMeshTopOk
              ? 'url(#tg-l5-skirt)'
              : layer.sev === 'warn'
                ? 'url(#tg-warn-skirt)'
                : layer.sev === 'fail'
                  ? 'url(#tg-fail-skirt)'
                  : 'url(#tg-wafer-skirt)'

            const rimStroke =
              layer.sev === 'fail'
                ? sevColor('fail', isDark)
                : layer.sev === 'warn'
                  ? sevColor('warn', isDark)
                  : isMeshTopOk
                    ? '#93C5FD'
                    : isActive
                      ? isDark
                        ? 'rgba(255,255,255,0.82)'
                        : 'rgba(9,9,11,0.58)'
                      : isDark
                        ? 'rgba(255,255,255,0.22)'
                        : 'rgba(24,24,27,0.18)'

            const dotCol = sevColor(layer.sev, isDark)
            const titleCol =
              layer.sev === 'fail' || layer.sev === 'warn' ? dotCol : ink
            const topPath = waferTopPath(cx, cy, rx, ry, k)
            const skirtPath = waferSkirtPath(cx, cy, rx, ry, dz, k)
            const pillFill = isDark
              ? isActive
                ? 'rgba(255,255,255,0.06)'
                : 'rgba(255,255,255,0)'
              : isActive
                ? 'rgba(0,0,0,0.04)'
                : 'rgba(0,0,0,0)'
            const pillStroke = isActive
              ? isDark
                ? 'rgba(255,255,255,0.14)'
                : 'rgba(0,0,0,0.1)'
              : 'transparent'

            const anchorX = cx + rx - 6

            return (
              <g
                key={layer.code}
                style={{
                  cursor: 'pointer',
                  opacity: dimmed ? 0.38 : 1,
                  transform: `translate3d(0, ${offsetY}px, 0)`,
                  transition: 'transform 320ms cubic-bezier(0.22, 1, 0.36, 1), opacity 220ms ease',
                }}
                tabIndex={0}
                role="button"
                aria-label={`${layer.code} ${layer.name}: ${layer.sub}`}
                onMouseEnter={() => setHovered(i)}
                onMouseLeave={() => setHovered(-1)}
                onFocus={() => setHovered(i)}
                onBlur={() => setHovered(-1)}
                onClick={() => onSelectLayer(i, layer.section)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onSelectLayer(i, layer.section)
                  }
                }}
              >
                {/* Soft sapphire glow under healthy L5 mesh wafer */}
                {isMeshTopOk && (
                  <ellipse cx={cx} cy={cy + 20} rx={72} ry={26} fill="url(#tg-l5-halo)" />
                )}

                {/* Seamless wraparound bevel skirt (no harsh front crease) */}
                <path
                  d={skirtPath}
                  fill={skirtFill}
                  stroke={rimStroke}
                  strokeOpacity={isMeshTopOk ? 0.55 : isActive ? 0.72 : 0.45}
                  strokeWidth="0.95"
                  strokeLinejoin="round"
                />

                {/* Top squircle glass wafer */}
                <path
                  d={topPath}
                  fill={topFill}
                  stroke={rimStroke}
                  strokeWidth={isActive ? 1.35 : 1.05}
                  strokeLinejoin="round"
                />

                {/* Subtle top-left optical specular sheen */}
                <path d={topPath} fill="url(#tg-wafer-sheen)" pointerEvents="none" />

                {/* True 30° isometric projected micro-schematic */}
                {renderSlabMotif(i, cx, cy, rx, ry, layer, isDark)}

                {/* Right leader line with rim anchor dot */}
                <line
                  x1={anchorX}
                  y1={cy}
                  x2={306}
                  y2={cy}
                  stroke={isActive ? 'url(#tg-leader-active)' : guide}
                  strokeWidth={isActive ? 1.25 : 1}
                  strokeLinecap="round"
                />
                <circle
                  cx={anchorX}
                  cy={cy}
                  r={isActive ? 2.6 : 1.9}
                  fill={isActive ? dotCol : isDark ? 'rgba(255,255,255,0.4)' : 'rgba(24,24,27,0.3)'}
                />

                {/* Soft rounded callout pill highlight on active / hovered row */}
                <rect
                  x="306"
                  y={cy - 21}
                  width="198"
                  height="42"
                  rx="11"
                  fill={pillFill}
                  stroke={pillStroke}
                  strokeWidth="1"
                  style={{ transition: 'fill 220ms ease, stroke 220ms ease' }}
                />

                {/* LED status beacon + subtle breathing halo ring */}
                <circle
                  cx="322"
                  cy={cy - 6}
                  r="6"
                  fill={sevGlowSoft(layer.sev, isDark)}
                  className={!paused && (isHovered || layer.sev === 'warn' || layer.sev === 'fail' || isMeshTopOk) ? 'tongle-beacon-ring' : undefined}
                />
                <circle cx="322" cy={cy - 6} r="3" fill={dotCol} />

                <text
                  x="336"
                  y={cy - 2}
                  fill={codeInk}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  fontSize="10.5"
                  fontWeight="600"
                  letterSpacing="0.04em"
                >
                  {layer.code}
                </text>
                <text
                  x="358"
                  y={cy - 2}
                  fill={titleCol}
                  fontSize="13.5"
                  fontWeight="650"
                  letterSpacing="-0.01em"
                >
                  {truncateVisual(layer.name, 15)}
                </text>
                <text
                  x="336"
                  y={cy + 14}
                  fill={sub}
                  fontSize="11.5"
                >
                  {truncateVisual(layer.sub, 20)}
                </text>
              </g>
            )
          })}
        </svg>
      </div>

      <div className="relative z-10 mt-1 flex items-center justify-between px-3 text-[11px] text-neutral-500 dark:text-neutral-400">
        <span className="font-mono-num">{stageSummary}</span>
        <span className="font-mono-num tracking-[0.08em]">AXONOMETRIC 30°</span>
      </div>
    </div>
  )
}
