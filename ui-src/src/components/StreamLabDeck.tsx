import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type PointerEvent } from 'react'
import { GlassButton } from '@/components/liquid-glass/glass-button'
import { GlassTabs } from '@/components/liquid-glass/glass-tabs'
import {
  cleanRedactedTokensEn,
  findEvidence,
  I18N,
  type Lang,
  type ProbeListenResponse,
  type Report,
  type Section,
} from '@/lib/diagnostics'

type LabTab = 'bench' | 'listen'
type BitratePreset = '15' | '30' | '50'
type ProbeDirection = 'downlink' | 'uplink'

export interface StreamLabDeckProps {
  isLive: boolean
  redact: boolean
  lang: Lang
  isDark: boolean
  isNarrow: boolean
  motionPaused: boolean
  report: Report | null
  apiPost: (path: string, payload: unknown) => Promise<Response>
  onMergeReport: (rep: Report) => void
  onCopy: (text: string, label?: string) => void
}

interface ProbeMetrics {
  hasSection: boolean
  udpUnreachable: boolean
  mtuBlackhole: boolean
  pathMtu: string
  sunshinePacketSize: string
  dfEnforced: string
  rttP50: string
  rttP95: string
  rttP99: string
  jitter: string
  lossPct: string
  reorderPct: string
  achievedMbps: string
  recommendedMbps: string
  recommendedRes: string
  direction: string
  samples: number[]
}

function readProbeMetrics(section: Section | undefined): ProbeMetrics {
  const empty: ProbeMetrics = {
    hasSection: false,
    udpUnreachable: false,
    mtuBlackhole: false,
    pathMtu: '',
    sunshinePacketSize: '',
    dfEnforced: '',
    rttP50: '',
    rttP95: '',
    rttP99: '',
    jitter: '',
    lossPct: '',
    reorderPct: '',
    achievedMbps: '',
    recommendedMbps: '',
    recommendedRes: '',
    direction: '',
    samples: [],
  }
  if (!section || !Array.isArray(section.findings)) return empty

  const find = (id: string) => section.findings?.find((f) => f.id === id)
  const presc = find('probe.stream_prescription')
  const ev = (key: string) => {
    const primary = findEvidence(presc, key)
    if (primary) return primary
    for (const f of section.findings || []) {
      const hit = findEvidence(f, key)
      if (hit) return hit
    }
    return ''
  }

  const csv = ev('frame_rtts_csv')
  const samples = csv
    ? csv
        .split(/[,\s]+/)
        .map((v) => Number(v))
        .filter((n) => Number.isFinite(n) && n >= 0)
    : []

  return {
    hasSection: true,
    udpUnreachable: Boolean(find('probe.udp_unreachable')),
    mtuBlackhole: Boolean(find('probe.mtu_blackhole')),
    pathMtu: ev('path_mtu'),
    sunshinePacketSize: ev('sunshine_packet_size'),
    dfEnforced: ev('df_enforced'),
    rttP50: ev('rtt_p50_ms'),
    rttP95: ev('rtt_p95_ms'),
    rttP99: ev('rtt_p99_ms'),
    jitter: ev('jitter_ms'),
    lossPct: ev('loss_pct'),
    reorderPct: ev('reorder_pct'),
    achievedMbps: ev('achieved_mbps'),
    recommendedMbps: ev('recommended_mbps'),
    recommendedRes: ev('recommended_res'),
    direction: ev('direction').toLowerCase(),
    samples,
  }
}

function fmtNum(raw: string, suffix = ''): string {
  if (!raw) return '—'
  return `${raw}${suffix}`
}

function FrameOscilloscope({
  samples,
  p99Raw,
  direction,
  isDark,
  lang,
  motionPaused,
}: {
  samples: number[]
  p99Raw: string
  direction: string
  isDark: boolean
  lang: Lang
  motionPaused: boolean
}) {
  const t = I18N[lang]
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)

  const width = 720
  const height = 188
  const pad = { top: 20, right: 20, bottom: 26, left: 46 }
  const plotW = width - pad.left - pad.right
  const plotH = height - pad.top - pad.bottom

  const geometry = useMemo(() => {
    if (samples.length === 0) return null
    const parsedP99 = Number(p99Raw)
    const maxSample = Math.max(...samples, Number.isFinite(parsedP99) ? parsedP99 : 0, 1)
    const yMax = Math.ceil(maxSample * 1.18 * 10) / 10
    const yMin = 0

    const xOf = (idx: number) =>
      samples.length === 1 ? pad.left + plotW / 2 : pad.left + (idx / (samples.length - 1)) * plotW
    const yOf = (val: number) => pad.top + plotH - ((val - yMin) / Math.max(yMax - yMin, 0.001)) * plotH

    const pts = samples.map((v, i) => ({ x: xOf(i), y: yOf(v), v, i }))
    const linePath = pts
      .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
      .join(' ')
    const areaPath =
      pts.length > 1
        ? `${linePath} L ${pts[pts.length - 1].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} Z`
        : ''

    const ticks = [0, 0.5, 1].map((frac) => {
      const val = yMin + (yMax - yMin) * (1 - frac)
      return { y: pad.top + frac * plotH, label: val >= 10 ? val.toFixed(0) : val.toFixed(1) }
    })

    const p99Val = Number.isFinite(parsedP99) && parsedP99 > 0 ? parsedP99 : null
    const p99Y = p99Val !== null ? yOf(Math.min(p99Val, yMax)) : null

    return { pts, linePath, areaPath, ticks, p99Val, p99Y, yMax }
  }, [samples, p99Raw, plotW, plotH, pad.left, pad.top])

  const handlePointerMove = useCallback(
    (ev: PointerEvent<SVGSVGElement>) => {
      if (!geometry || !svgRef.current) return
      const rect = svgRef.current.getBoundingClientRect()
      if (rect.width <= 0) return
      const relX = ((ev.clientX - rect.left) / rect.width) * width
      const clamped = Math.max(pad.left, Math.min(pad.left + plotW, relX))
      const ratio = (clamped - pad.left) / plotW
      const idx = Math.round(ratio * (geometry.pts.length - 1))
      setHoverIdx(Math.max(0, Math.min(geometry.pts.length - 1, idx)))
    },
    [geometry, pad.left, plotW]
  )

  if (!geometry) {
    return (
      <div className="rounded-[18px] border border-black/[0.08] bg-black/[0.02] px-4 py-8 text-center text-[13px] text-neutral-500 dark:border-white/[0.08] dark:bg-white/[0.02] dark:text-neutral-400">
        {t.probeOscEmpty}
      </div>
    )
  }

  const activePt = hoverIdx !== null ? geometry.pts[hoverIdx] : null
  const strokeColor = isDark ? '#78B4FF' : '#0A6CFF'
  const gridColor = isDark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.08)'
  const labelColor = isDark ? 'rgba(245,245,247,0.46)' : 'rgba(9,9,11,0.48)'
  const gradId = isDark ? 'tongle-osc-fill-dark' : 'tongle-osc-fill-light'
  const tipOnLeft = activePt ? activePt.x > width * 0.68 : false

  return (
    <div className="rounded-[20px] border border-black/[0.08] bg-black/[0.02] p-4 dark:border-white/[0.08] dark:bg-[#06070A]">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`size-1.5 rounded-full bg-[#0A6CFF] dark:bg-[#78B4FF] ${
              motionPaused ? '' : 'tongle-beacon-ring'
            }`}
          />
          <span className="text-[12px] font-medium tracking-[0.02em] text-neutral-800 dark:text-neutral-200">
            {t.probeOscTitle}
          </span>
          {(direction === 'downlink' || direction === 'uplink') && (
            <span
              className={`font-mono-num inline-flex h-5 items-center rounded-full border px-2 text-[10.5px] font-medium ${
                direction === 'downlink'
                  ? 'border-[#0A6CFF]/30 bg-[#0A6CFF]/10 text-[#0A6CFF] dark:border-[#78B4FF]/35 dark:bg-[#78B4FF]/12 dark:text-[#78B4FF]'
                  : 'border-black/12 bg-black/[0.04] text-neutral-700 dark:border-white/14 dark:bg-white/[0.06] dark:text-neutral-200'
              }`}
            >
              {direction === 'downlink' ? t.probeDirDownTag : t.probeDirUpTag}
            </span>
          )}
        </div>
        <span className="font-mono-num text-[11px] text-neutral-500 dark:text-neutral-400">
          {t.probeOscSamples(samples.length)}
        </span>
      </div>

      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${height}`}
        className="block h-auto w-full touch-none select-none"
        role="img"
        aria-label={t.probeOscTitle}
        onPointerMove={handlePointerMove}
        onPointerLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={strokeColor} stopOpacity={isDark ? 0.24 : 0.16} />
            <stop offset="100%" stopColor={strokeColor} stopOpacity={0} />
          </linearGradient>
        </defs>

        {/* Subtle horizontal scale guides */}
        {geometry.ticks.map((tk, i) => (
          <g key={i}>
            <line
              x1={pad.left}
              y1={tk.y}
              x2={pad.left + plotW}
              y2={tk.y}
              stroke={gridColor}
              strokeWidth="1"
            />
            <text
              x={pad.left - 8}
              y={tk.y + 3.5}
              textAnchor="end"
              fill={labelColor}
              fontSize="10"
              fontFamily="JetBrains Mono, SF Mono, Menlo, monospace"
            >
              {tk.label}
            </text>
          </g>
        ))}

        {/* Dashed P99 guide line (underneath waveform) */}
        {geometry.p99Val !== null && geometry.p99Y !== null && (
          <line
            x1={pad.left}
            y1={geometry.p99Y}
            x2={pad.left + plotW}
            y2={geometry.p99Y}
            stroke={isDark ? 'rgba(255,255,255,0.28)' : 'rgba(9,9,11,0.26)'}
            strokeWidth="1"
            strokeDasharray="4 4"
          />
        )}

        {/* Area & pulse line */}
        {geometry.areaPath && <path d={geometry.areaPath} fill={`url(#${gradId})`} />}
        <path
          d={geometry.linePath}
          fill="none"
          stroke={strokeColor}
          strokeWidth="1.75"
          strokeLinejoin="round"
          strokeLinecap="round"
        />

        {/* P99 opaque pill label (painted above waveform so spikes never overlap text) */}
        {geometry.p99Val !== null && geometry.p99Y !== null && (() => {
          const p99Text = `${t.probeOscP99} ${geometry.p99Val.toFixed(1)} ms`
          const pillW = Math.max(82, p99Text.length * 6.4 + 14)
          const pillX = pad.left + plotW - pillW - 2
          const pillY = Math.max(pad.top - 15, geometry.p99Y - 19)
          return (
            <g pointerEvents="none">
              <rect
                x={pillX}
                y={pillY}
                width={pillW}
                height="16"
                rx="5"
                fill={isDark ? '#0B0D12' : '#F4F5F8'}
                stroke={isDark ? 'rgba(255,255,255,0.14)' : 'rgba(0,0,0,0.12)'}
                strokeWidth="0.75"
              />
              <text
                x={pillX + pillW / 2}
                y={pillY + 11.2}
                textAnchor="middle"
                fill={isDark ? 'rgba(245,245,247,0.88)' : 'rgba(9,9,11,0.82)'}
                fontSize="9.5"
                fontFamily="JetBrains Mono, SF Mono, Menlo, monospace"
              >
                {p99Text}
              </text>
            </g>
          )
        })()}

        {/* Single-sample dot */}
        {geometry.pts.length === 1 && (
          <circle cx={geometry.pts[0].x} cy={geometry.pts[0].y} r="3.5" fill={strokeColor} />
        )}

        {/* Bottom frame index axis */}
        <text
          x={pad.left}
          y={height - 6}
          textAnchor="start"
          fill={labelColor}
          fontSize="10"
          fontFamily="JetBrains Mono, SF Mono, Menlo, monospace"
        >
          #1
        </text>
        <text
          x={pad.left + plotW}
          y={height - 6}
          textAnchor="end"
          fill={labelColor}
          fontSize="10"
          fontFamily="JetBrains Mono, SF Mono, Menlo, monospace"
        >
          #{samples.length} (ms)
        </text>

        {/* Interactive crosshair tooltip */}
        {activePt && (
          <g pointerEvents="none">
            <line
              x1={activePt.x}
              y1={pad.top}
              x2={activePt.x}
              y2={pad.top + plotH}
              stroke={isDark ? 'rgba(255,255,255,0.32)' : 'rgba(9,9,11,0.28)'}
              strokeWidth="1"
            />
            <circle
              cx={activePt.x}
              cy={activePt.y}
              r="4"
              fill={isDark ? '#06070A' : '#FFFFFF'}
              stroke={strokeColor}
              strokeWidth="2"
            />
            <g transform={`translate(${tipOnLeft ? activePt.x - 166 : activePt.x + 10}, ${Math.max(pad.top, activePt.y - 26)})`}>
              <rect
                width="156"
                height="24"
                rx="7"
                fill={isDark ? '#14161B' : '#FFFFFF'}
                stroke={isDark ? 'rgba(255,255,255,0.16)' : 'rgba(0,0,0,0.12)'}
              />
              <text
                x="78"
                y="15.5"
                textAnchor="middle"
                fill={isDark ? '#F5F5F7' : '#09090B'}
                fontSize="10.5"
                fontFamily="JetBrains Mono, SF Mono, Menlo, monospace"
              >
                {`${t.probeOscFrame} #${activePt.i + 1} · ${activePt.v.toFixed(2)} ms`}
              </text>
            </g>
          </g>
        )}
      </svg>
    </div>
  )
}

export function StreamLabDeck({
  isLive,
  redact,
  lang,
  isDark,
  isNarrow,
  motionPaused,
  report,
  apiPost,
  onMergeReport,
  onCopy,
}: StreamLabDeckProps) {
  const t = I18N[lang]
  const en = lang === 'en'

  const [tab, setTab] = useState<LabTab>('bench')
  const [allowLAN, setAllowLAN] = useState(false)
  const [listenState, setListenState] = useState<ProbeListenResponse | null>(null)
  const [listenBusy, setListenBusy] = useState(false)
  const [listenErr, setListenErr] = useState('')

  const [pairing, setPairing] = useState('')
  const [bitrate, setBitrate] = useState<BitratePreset>('30')
  const [direction, setDirection] = useState<ProbeDirection>('downlink')
  const [benchBusy, setBenchBusy] = useState(false)
  const [benchErr, setBenchErr] = useState('')

  const probeSection = useMemo(
    () => (report?.sections || []).find((s) => s.check_id === 'probe'),
    [report]
  )
  const metrics = useMemo(() => readProbeMetrics(probeSection), [probeSection])

  const pollTimerRef = useRef<number | null>(null)
  const mountedRef = useRef(true)

  const clearPoll = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }, [])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      clearPoll()
    }
  }, [clearPoll])

  const fetchListenStatus = useCallback(
    async (wantRedact: boolean) => {
      try {
        const res = await apiPost('/api/probe/listen', { action: 'status', redact: wantRedact })
        const data: ProbeListenResponse = await res.json()
        if (!mountedRef.current) return
        setListenState(data)
        setListenErr('')
        if (!data.active) clearPoll()
      } catch (err) {
        if (!mountedRef.current) return
        setListenErr(err instanceof Error ? err.message : t.probeListenError)
        clearPoll()
      }
    },
    [apiPost, clearPoll, t.probeListenError]
  )

  useEffect(() => {
    if (!isLive || !listenState?.active) {
      clearPoll()
      return
    }
    clearPoll()
    pollTimerRef.current = window.setInterval(() => {
      fetchListenStatus(redact)
    }, 2000)
    return clearPoll
  }, [isLive, listenState?.active, redact, fetchListenStatus, clearPoll])

  const redactPrevRef = useRef(redact)
  useEffect(() => {
    if (redactPrevRef.current !== redact) {
      redactPrevRef.current = redact
      if (isLive && listenState?.active) {
        fetchListenStatus(redact)
      }
    }
  }, [isLive, redact, listenState?.active, fetchListenStatus])

  const handleToggleListen = async () => {
    if (!isLive || listenBusy) return
    setListenBusy(true)
    setListenErr('')
    const action = listenState?.active ? 'stop' : 'start'
    try {
      const res = await apiPost('/api/probe/listen', {
        action,
        ...(action === 'start' ? { ttl_sec: 90, allow_lan: allowLAN } : {}),
        redact,
      })
      const data: ProbeListenResponse = await res.json()
      if (!mountedRef.current) return
      setListenState(data)
      if (!data.active) clearPoll()
    } catch (err) {
      if (!mountedRef.current) return
      setListenErr(err instanceof Error ? err.message : t.probeListenError)
    } finally {
      if (mountedRef.current) setListenBusy(false)
    }
  }

  const handleBenchSubmit = async (ev: FormEvent) => {
    ev.preventDefault()
    if (!isLive || benchBusy) return
    setBenchErr('')
    const trimmed = pairing.trim()
    if (!trimmed) {
      setBenchErr(t.probePairingReq)
      return
    }
    setBenchBusy(true)
    try {
      const res = await apiPost('/api/probe/bench', {
        pairing: trimmed,
        duration_ms: 4000,
        bitrate_mbps: Number(bitrate),
        direction,
        redact,
      })
      const rep: Report = await res.json()
      if (!mountedRef.current) return
      onMergeReport(rep)
    } catch (err) {
      if (!mountedRef.current) return
      setBenchErr(err instanceof Error ? err.message : 'Error')
    } finally {
      if (mountedRef.current) setBenchBusy(false)
    }
  }

  // In static mode, only show the panel when the report actually carries probe oscilloscope / prescription data
  if (!isLive && (!metrics.hasSection || (metrics.samples.length === 0 && !metrics.recommendedMbps && !metrics.pathMtu))) {
    return null
  }

  const scopeLabel = (scope: 'mesh' | 'lan' | 'loopback') => {
    if (scope === 'mesh') return t.probeScopeMesh
    if (scope === 'lan') return t.probeScopeLan
    return t.probeScopeLoopback
  }

  return (
    <section
      id="stream-lab"
      className="mt-4 rounded-[28px] border border-black/10 bg-white/95 p-6 shadow-[0_12px_36px_rgba(0,0,0,0.04)] sm:p-7 dark:border-white/[0.09] dark:bg-[#0B0C0F]/95"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <h2 className="m-0 text-[16px] font-semibold tracking-[-0.01em] text-neutral-950 dark:text-white">
              {t.probeLabTitle}
            </h2>
            <span className="font-mono-num shrink-0 rounded-full border border-black/10 px-2.5 py-0.5 text-[11px] font-medium text-neutral-600 dark:border-white/12 dark:text-neutral-300">
              P1
            </span>
          </div>
          <p className="mt-1 max-w-[66ch] text-[13px] leading-[1.6] text-neutral-500 dark:text-neutral-400">
            {isLive ? t.probeLabDesc : t.probeLabReadOnlyDesc}
          </p>
        </div>

        {isLive && (
          <div className="no-scrollbar max-w-full overflow-x-auto">
            <GlassTabs
              aria-label={t.probeLabTitle}
              size={isNarrow ? 'sm' : 'md'}
              value={tab}
              onValueChange={(v) => setTab(v as LabTab)}
              options={[
                { value: 'bench', label: t.probeLabTabBench },
                { value: 'listen', label: t.probeLabTabListen },
              ]}
            />
          </div>
        )}
      </div>

      {/* Host Echo Listener (90s) */}
      {isLive && tab === 'listen' && (
        <div className="mt-5 flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[20px] border border-black/[0.08] bg-black/[0.02] p-4 dark:border-white/[0.08] dark:bg-white/[0.025]">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                aria-pressed={allowLAN}
                disabled={listenBusy || Boolean(listenState?.active)}
                onClick={() => setAllowLAN((v) => !v)}
                className={`inline-flex h-10 cursor-pointer items-center gap-2 rounded-full border px-4 text-[12.5px] font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${
                  allowLAN
                    ? 'border-[#0A6CFF]/45 bg-[#0A6CFF]/10 text-[#0A6CFF] dark:border-[#78B4FF]/45 dark:bg-[#78B4FF]/12 dark:text-[#78B4FF]'
                    : 'border-black/12 bg-white/70 text-neutral-700 hover:border-black/25 dark:border-white/14 dark:bg-white/[0.04] dark:text-neutral-300 dark:hover:border-white/28'
                }`}
              >
                <span
                  className={`size-2 rounded-full ${
                    allowLAN ? 'bg-[#0A6CFF] dark:bg-[#78B4FF]' : 'bg-neutral-400 dark:bg-neutral-500'
                  }`}
                />
                {t.probeAllowLan}
              </button>

              {listenState?.active && (
                <span
                  className={`font-mono-num inline-flex h-7 items-center rounded-full border px-2.5 text-[11px] font-medium ${
                    listenState.df_enforced
                      ? 'border-[#0A6CFF]/35 bg-[#0A6CFF]/10 text-[#0A6CFF] dark:border-[#78B4FF]/35 dark:bg-[#78B4FF]/12 dark:text-[#78B4FF]'
                      : 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:border-amber-400/35 dark:bg-amber-400/10 dark:text-amber-300'
                  }`}
                >
                  {listenState.df_enforced ? t.probeDfOk : t.probeDfBestEffort}
                </span>
              )}
            </div>

            <GlassButton
              size="md"
              material="tinted"
              disabled={listenBusy}
              onClick={handleToggleListen}
              className={
                listenState?.active
                  ? 'border border-black/15 bg-neutral-100 text-neutral-950 dark:border-white/25 dark:bg-neutral-800 dark:text-white'
                  : 'bg-neutral-950 text-white dark:bg-white dark:text-neutral-950'
              }
            >
              {listenBusy
                ? t.probeListenStarting
                : listenState?.active
                  ? t.probeStopListen
                  : t.probeStartListen}
            </GlassButton>
          </div>

          {listenErr && <p className="m-0 text-[12.5px] text-red-600 dark:text-red-400">{listenErr}</p>}

          {listenState?.active ? (
            <div className="flex flex-col gap-3">
              <div className="grid grid-cols-3 gap-2.5">
                <div className="rounded-[18px] border border-black/[0.08] bg-black/[0.02] px-4 py-3 dark:border-white/[0.08] dark:bg-white/[0.02]">
                  <div className="text-[11px] text-neutral-500 dark:text-neutral-400">{t.probeRemaining}</div>
                  <div className="font-mono-num mt-1 text-[20px] font-semibold tracking-[-0.02em] text-neutral-950 dark:text-white">
                    {Math.max(0, listenState.remaining_sec)}s
                  </div>
                </div>
                <div className="rounded-[18px] border border-black/[0.08] bg-black/[0.02] px-4 py-3 dark:border-white/[0.08] dark:bg-white/[0.02]">
                  <div className="text-[11px] text-neutral-500 dark:text-neutral-400">{t.probePackets}</div>
                  <div className="font-mono-num mt-1 text-[20px] font-semibold tracking-[-0.02em] text-neutral-950 dark:text-white">
                    {listenState.packets_served}
                  </div>
                </div>
                <div className="rounded-[18px] border border-black/[0.08] bg-black/[0.02] px-4 py-3 dark:border-white/[0.08] dark:bg-white/[0.02]">
                  <div className="text-[11px] text-neutral-500 dark:text-neutral-400">{t.probeRuns}</div>
                  <div className="font-mono-num mt-1 text-[20px] font-semibold tracking-[-0.02em] text-neutral-950 dark:text-white">
                    {listenState.runs_completed}
                  </div>
                </div>
              </div>

              <p className="m-0 text-[12.5px] text-neutral-500 dark:text-neutral-400">{t.probeWaiting}</p>

              {listenState.candidates && listenState.candidates.length > 0 ? (
                <div className="divide-y divide-black/[0.07] rounded-[18px] border border-black/[0.08] bg-black/[0.02] dark:divide-white/[0.07] dark:border-white/[0.08] dark:bg-white/[0.02]">
                  {listenState.candidates.map((cand, idx) => {
                    const displayCode = en ? cleanRedactedTokensEn(cand.display_code) : cand.display_code
                    const labelText = en ? cleanRedactedTokensEn(cand.label || cand.iface) : cand.label || cand.iface
                    return (
                      <div
                        key={`${cand.iface}-${cand.port}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono-num rounded-md border border-black/10 bg-black/[0.04] px-1.5 py-0.5 text-[10px] font-semibold tracking-[0.06em] text-neutral-600 dark:border-white/12 dark:bg-white/[0.05] dark:text-neutral-300">
                              {scopeLabel(cand.scope)}
                            </span>
                            <span className="text-[12.5px] font-medium text-neutral-900 dark:text-neutral-100">
                              {labelText}
                            </span>
                            <span className="font-mono-num text-[11px] text-neutral-500 dark:text-neutral-400">
                              {cand.iface}
                            </span>
                          </div>
                          <div className="font-mono-num mt-1 break-all text-[12.5px] text-neutral-800 dark:text-neutral-200">
                            {displayCode}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => onCopy(cand.copy_code, t.probeCopiedCode)}
                          className="shrink-0 cursor-pointer rounded-full border border-black/14 bg-white px-3.5 py-1.5 text-[12px] font-medium text-neutral-900 transition hover:border-[#0A6CFF]/50 hover:text-[#0A6CFF] dark:border-white/16 dark:bg-white/[0.06] dark:text-white dark:hover:border-[#78B4FF]/55 dark:hover:text-[#78B4FF]"
                        >
                          {t.probeCopyCode}
                        </button>
                      </div>
                    )
                  })}
                </div>
              ) : (
                <div className="rounded-[18px] border border-black/[0.08] bg-black/[0.02] px-4 py-5 text-center text-[12.5px] text-neutral-500 dark:border-white/[0.08] dark:bg-white/[0.02] dark:text-neutral-400">
                  {t.probeNoCandidates}
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-[18px] border border-dashed border-black/12 bg-black/[0.015] px-4 py-5 text-[13px] text-neutral-500 dark:border-white/12 dark:bg-white/[0.015] dark:text-neutral-400">
              {t.probeInactive}
            </div>
          )}
        </div>
      )}

      {/* Peer Bench + Oscilloscope */}
      {(!isLive || tab === 'bench') && (
        <div className="mt-5 flex flex-col gap-4">
          {isLive && (
            <form onSubmit={handleBenchSubmit} className="flex flex-col gap-2.5 lg:flex-row lg:items-center">
              <div className="flex min-w-0 flex-1 overflow-hidden rounded-[14px] border border-black/10 bg-black/[0.025] focus-within:border-[#0A6CFF]/60 dark:border-white/[0.11] dark:bg-white/[0.035]">
                <input
                  type="text"
                  value={pairing}
                  onChange={(e) => setPairing(e.target.value)}
                  placeholder={t.probePairingPh}
                  aria-label={t.probePairingPh}
                  className="font-mono-num h-10 min-w-0 flex-1 border-0 bg-transparent px-3.5 text-[13px] text-neutral-950 placeholder:text-neutral-400 focus:outline-none dark:text-white dark:placeholder:text-neutral-500"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <div className="no-scrollbar max-w-full overflow-x-auto">
                  <GlassTabs
                    aria-label={t.probeDirAria}
                    size={isNarrow ? 'sm' : 'md'}
                    value={direction}
                    onValueChange={(v) => setDirection(v as ProbeDirection)}
                    options={[
                      { value: 'downlink', label: t.probeDirDownlink },
                      { value: 'uplink', label: t.probeDirUplink },
                    ]}
                  />
                </div>

                <div className="no-scrollbar max-w-full overflow-x-auto">
                  <GlassTabs
                    aria-label={t.probeBitrateAria}
                    size={isNarrow ? 'sm' : 'md'}
                    value={bitrate}
                    onValueChange={(v) => setBitrate(v as BitratePreset)}
                    options={[
                      { value: '15', label: '15M' },
                      { value: '30', label: '30M' },
                      { value: '50', label: '50M' },
                    ]}
                  />
                </div>

                <GlassButton
                  type="submit"
                  size={isNarrow ? 'sm' : 'md'}
                  material="tinted"
                  disabled={benchBusy}
                  className="bg-neutral-950 text-white dark:bg-white dark:text-neutral-950"
                >
                  {benchBusy ? t.probeBenching : t.probeStartBench}
                </GlassButton>
              </div>
            </form>
          )}

          {benchErr && <p className="m-0 text-[12.5px] text-red-600 dark:text-red-400">{benchErr}</p>}

          {metrics.hasSection && (
            <div className="flex flex-col gap-3.5">
              {metrics.udpUnreachable && metrics.samples.length === 0 ? (
                <div className="rounded-[18px] border border-red-500/25 bg-red-500/[0.05] px-4 py-4 text-[13px] leading-[1.6] text-red-700 dark:border-red-400/25 dark:bg-red-500/[0.08] dark:text-red-300">
                  {t.probeOscUnreachable}
                </div>
              ) : (
                <>
                  {/* 3 clean instrument KPI tiles */}
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div className="rounded-[20px] border border-black/[0.08] bg-black/[0.02] p-4 dark:border-white/[0.08] dark:bg-white/[0.02]">
                      <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-neutral-500 dark:text-neutral-400">
                        <span>{t.probeKpiMtu}</span>
                        {metrics.dfEnforced && (
                          <span className="font-mono-num rounded-full border border-black/10 px-2 py-0.5 text-[10px] dark:border-white/12">
                            {metrics.dfEnforced === 'true' ? t.probeDfOk : t.probeDfBestEffort}
                          </span>
                        )}
                      </div>
                      <div
                        className={`font-mono-num mt-2 text-[22px] leading-none font-semibold tracking-[-0.03em] ${
                          metrics.mtuBlackhole
                            ? 'text-red-700 dark:text-red-400'
                            : 'text-neutral-950 dark:text-white'
                        }`}
                      >
                        {fmtNum(metrics.pathMtu, ' B')}
                      </div>
                      <div className="font-mono-num mt-2 text-[11.5px] text-neutral-500 dark:text-neutral-400">
                        {`${t.probePacketSize} ${fmtNum(metrics.sunshinePacketSize, ' B')}`}
                      </div>
                    </div>

                    <div className="rounded-[20px] border border-black/[0.08] bg-black/[0.02] p-4 dark:border-white/[0.08] dark:bg-white/[0.02]">
                      <div className="text-[11px] font-medium text-neutral-500 dark:text-neutral-400">
                        {t.probeKpiRtt}
                      </div>
                      <div className="font-mono-num mt-2 text-[22px] leading-none font-semibold tracking-[-0.03em] text-neutral-950 dark:text-white">
                        {`${metrics.rttP50 || '—'} / ${metrics.rttP99 || '—'} ms`}
                      </div>
                      <div className="font-mono-num mt-2 text-[11.5px] text-neutral-500 dark:text-neutral-400">
                        {[
                          `${t.probeJitter} ${fmtNum(metrics.jitter, ' ms')}`,
                          metrics.lossPct ? `${t.probeLoss} ${metrics.lossPct}%` : '',
                          metrics.reorderPct ? `${t.probeReorder} ${metrics.reorderPct}%` : '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </div>
                    </div>

                    <div className="rounded-[20px] border border-black/[0.08] bg-black/[0.02] p-4 dark:border-white/[0.08] dark:bg-white/[0.02]">
                      <div className="text-[11px] font-medium text-neutral-500 dark:text-neutral-400">
                        {t.probeKpiRec}
                      </div>
                      <div className="font-mono-num mt-2 text-[22px] leading-none font-semibold tracking-[-0.03em] text-neutral-950 dark:text-white">
                        {fmtNum(metrics.recommendedMbps, ' Mbps')}
                      </div>
                      <div className="font-mono-num mt-2 text-[11.5px] text-neutral-500 dark:text-neutral-400">
                        {[
                          metrics.recommendedRes ? (en ? cleanRedactedTokensEn(metrics.recommendedRes) : metrics.recommendedRes) : '',
                          metrics.achievedMbps ? `${t.probeAchieved} ${metrics.achievedMbps} Mbps` : '',
                        ]
                          .filter(Boolean)
                          .join(' · ') || '—'}
                      </div>
                    </div>
                  </div>

                  {/* Frame-Latency Pulse Oscilloscope */}
                  <FrameOscilloscope
                    samples={metrics.samples}
                    p99Raw={metrics.rttP99}
                    direction={metrics.direction}
                    isDark={isDark}
                    lang={lang}
                    motionPaused={motionPaused}
                  />
                </>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
