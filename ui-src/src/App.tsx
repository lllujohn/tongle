import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { GlassActionButton } from '@/components/liquid-glass/glass-action-button'
import { GlassButton } from '@/components/liquid-glass/glass-button'
import {
  GlassButtonGroup,
  GlassButtonGroupItem,
  GlassButtonGroupSeparator,
} from '@/components/liquid-glass/glass-button-group'
import { GlassTabs } from '@/components/liquid-glass/glass-tabs'
import { GlassToaster, toast } from '@/components/liquid-glass/glass-toast'
import { AmbientStage } from '@/components/AmbientStage'
import { HardeningPanel } from '@/components/HardeningPanel'
import { IsometricStack } from '@/components/IsometricStack'
import { SnapshotDiffBar } from '@/components/SnapshotDiffBar'
import { StreamLabDeck } from '@/components/StreamLabDeck'
import {
  buildMarkdownSummary,
  CHECK_META,
  cleanRedactedTokensEn,
  computeSummary,
  copyToClipboard,
  deriveModel,
  findEvidence,
  I18N,
  localizeFindingForEn,
  OS_LABELS,
  parseDerpTopCSV,
  peerPortsPlaceholder,
  sectionStats,
  sortedSections,
  translateDerpNameEn,
  type BootstrapData,
  type FilterMode,
  type Lang,
  type PeerProfile,
  type ProxyOverrideResponse,
  type Report,
  type Severity,
} from '@/lib/diagnostics'
import { compareReports, type DiffEntryKind } from '@/lib/diff'

function readBootstrap(): { boot: BootstrapData; logoURI: string } {
  const root = document.getElementById('root')
  const logoAttr = root?.getAttribute('data-logo') || ''
  const logoURI = logoAttr.startsWith('data:') ? logoAttr : ''
  const el = document.getElementById('tongle-bootstrap')
  let boot: BootstrapData = { mode: 'static', redacted: true, report: null }
  if (el?.textContent) {
    try {
      boot = JSON.parse(el.textContent)
    } catch (err) {
      console.error('Failed to parse bootstrap JSON:', err)
    }
  }
  return { boot, logoURI }
}

function sevDotClass(sev: Severity): string {
  switch (sev) {
    case 'ok':
      return 'bg-[#0A6CFF]'
    case 'warn':
      return 'bg-amber-400'
    case 'fail':
      return 'bg-red-500'
    case 'info':
      return 'bg-neutral-400 dark:bg-neutral-500'
    default:
      return 'bg-neutral-300 dark:bg-neutral-700'
  }
}

function sevTextClass(sev: Severity): string {
  switch (sev) {
    case 'ok':
      return 'text-[#0A6CFF] dark:text-[#5EA2FF]'
    case 'warn':
      return 'text-amber-700 dark:text-amber-400'
    case 'fail':
      return 'text-red-700 dark:text-red-400'
    default:
      return 'text-neutral-500 dark:text-neutral-400'
  }
}

function renderInlineText(text: string, onCopy: (v: string) => void) {
  const parts = String(text || '').split(/(`[^`]+`)/g)
  return parts.map((seg, i) => {
    if (seg.startsWith('`') && seg.endsWith('`') && seg.length > 2) {
      const cmd = seg.slice(1, -1)
      return (
        <button
          key={i}
          type="button"
          onClick={() => onCopy(cmd)}
          className="font-mono-num mx-0.5 inline-flex cursor-pointer items-center rounded-md border border-black/10 bg-black/[0.04] px-1.5 py-0.5 text-[12px] text-neutral-900 transition hover:border-[#0A6CFF]/50 hover:text-[#0A6CFF] dark:border-white/12 dark:bg-white/[0.06] dark:text-neutral-100 dark:hover:border-[#5EA2FF]/60 dark:hover:text-[#78B4FF]"
        >
          {cmd}
        </button>
      )
    }
    return <span key={i}>{seg}</span>
  })
}

const GithubGlyph = () => (
  <svg viewBox="0 0 16 16" className="size-3.5 shrink-0" fill="currentColor" aria-hidden="true">
    <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
  </svg>
)

const SunGlyph = () => (
  <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
  </svg>
)

const MoonGlyph = () => (
  <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79Z" />
  </svg>
)

const ShieldGlyph = () => (
  <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
)

const EyeGlyph = () => (
  <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" />
    <circle cx="12" cy="12" r="3" />
  </svg>
)

export default function App() {
  const { boot, logoURI } = useMemo(readBootstrap, [])
  const isLive = boot.mode === 'live'

  const [isDark, setIsDark] = useState<boolean>(() => {
    try {
      return localStorage.getItem('tongle-theme-v2') !== 'light'
    } catch {
      return true
    }
  })
  const [lang, setLang] = useState<Lang>(() => {
    try {
      return localStorage.getItem('tongle-lang') === 'en' ? 'en' : 'zh'
    } catch {
      return 'zh'
    }
  })
  const [redact, setRedact] = useState<boolean>(
    typeof boot.default_redact === 'boolean' ? boot.default_redact : !!boot.redacted
  )
  const [report, setReport] = useState<Report | null>(boot.report || null)
  const [baselineReport, setBaselineReport] = useState<Report | null>(null)
  const [importedReport, setImportedReport] = useState<Report | null>(null)
  const [importedName, setImportedName] = useState('')
  const [viewingImported, setViewingImported] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string>('')
  const [selectedLayer, setSelectedLayer] = useState(-1)
  const [hoverLayer, setHoverLayer] = useState(-1)
  const [filter, setFilter] = useState<FilterMode>('all')
  const [evidenceExpanded, setEvidenceExpanded] = useState(false)
  const [motionPaused, setMotionPaused] = useState<boolean>(() =>
    typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)').matches : false
  )
  const [isNarrow, setIsNarrow] = useState<boolean>(() => (typeof window !== 'undefined' ? window.innerWidth < 640 : false))

  const [peerProfile, setPeerProfile] = useState<PeerProfile>('default')
  const [peerIP, setPeerIP] = useState('')
  const [peerPorts, setPeerPorts] = useState('')
  const [peerErr, setPeerErr] = useState('')
  const [tsStatus, setTsStatus] = useState<{ kind: 'idle' | 'busy' | 'done' | 'error'; msg?: string }>({ kind: 'idle' })
  const [overrideBusy, setOverrideBusy] = useState(false)
  const [flashID, setFlashID] = useState('')

  const peerInputRef = useRef<HTMLInputElement>(null)
  const viewCacheRef = useRef<{ redacted: Report | null; raw: Report | null }>({ redacted: null, raw: null })
  const redactSeqRef = useRef(0)
  const t = I18N[lang]
  const en = lang === 'en'

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 639px)')
    const sync = () => setIsNarrow(mq.matches)
    sync()
    mq.addEventListener('change', sync)
    return () => mq.removeEventListener('change', sync)
  }, [])

  useEffect(() => {
    const root = document.documentElement
    root.classList.toggle('dark', isDark)
    root.setAttribute('data-theme', isDark ? 'dark' : 'light')
    try {
      localStorage.setItem('tongle-theme-v2', isDark ? 'dark' : 'light')
    } catch {
      // ignore
    }
  }, [isDark])

  useEffect(() => {
    document.documentElement.lang = t.htmlLang
    document.title = t.docTitle
    try {
      localStorage.setItem('tongle-lang', lang)
    } catch {
      // ignore
    }
  }, [lang, t.htmlLang, t.docTitle])

  const displayReport = viewingImported && importedReport ? importedReport : report
  const telemetry = useMemo(() => (displayReport ? deriveModel(displayReport, lang) : null), [displayReport, lang])
  const sections = useMemo(() => sortedSections(displayReport), [displayReport])
  const diffResult = useMemo(() => {
    if (viewingImported && importedReport && baselineReport) {
      return compareReports(baselineReport, importedReport)
    }
    if (baselineReport && report) {
      return compareReports(baselineReport, report)
    }
    if (importedReport && report) {
      return compareReports(importedReport, report)
    }
    return null
  }, [baselineReport, importedReport, report, viewingImported])

  const effectiveLayer = selectedLayer >= 0 ? selectedLayer : telemetry?.priorityIdx ?? 0
  const totalMs = useMemo(
    () => (displayReport?.sections || []).reduce((acc, s) => acc + (s.elapsed_ms || 0), 0),
    [displayReport]
  )
  const osLabel = displayReport?.os
    ? OS_LABELS[displayReport.os] || displayReport.os
    : boot.os
      ? OS_LABELS[boot.os] || boot.os
      : ''
  const archLabel = displayReport?.arch || boot.arch || ''

  const apiPost = useCallback(
    async (path: string, payload: unknown) => {
      const res = await fetch(path, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Tongle-Token': boot.token || '',
        },
        body: JSON.stringify(payload || {}),
      })
      if (!res.ok) {
        let msg = `Request failed (${res.status})`
        try {
          const errData = await res.json()
          if (errData?.error) msg = errData.error
        } catch {
          // ignore
        }
        throw new Error(msg)
      }
      return res
    },
    [boot.token]
  )

  const handleCopy = useCallback(
    async (text: string, label?: string) => {
      const ok = await copyToClipboard(text)
      if (ok) toast.success(label || t.copiedClip)
      else toast.error(t.copyFail)
    },
    [t.copiedClip, t.copyFail]
  )

  const scrollToChapter = useCallback(
    (checkID: string) => {
      if (!checkID) return
      let target = document.querySelector(`[data-section-id="${CSS.escape(checkID)}"]`)
      if (!target && filter !== 'all') {
        setFilter('all')
        setTimeout(() => {
          const retry = document.querySelector(`[data-section-id="${CSS.escape(checkID)}"]`)
          if (retry) {
            retry.scrollIntoView({ behavior: 'smooth', block: 'start' })
            setFlashID(checkID)
            setTimeout(() => setFlashID(''), 900)
          }
        }, 60)
        return
      }
      if (!target) {
        if (checkID === 'peer') {
          const deck = document.getElementById('probe-bench')
          deck?.scrollIntoView({ behavior: 'smooth', block: 'center' })
          setTimeout(() => peerInputRef.current?.focus(), 260)
          return
        }
        toast(t.noSection)
        return
      }
      target.scrollIntoView({ behavior: 'smooth', block: 'start' })
      setFlashID(checkID)
      setTimeout(() => setFlashID(''), 900)
    },
    [filter, t.noSection]
  )

  const runDiagnose = useCallback(
    async (wantRedact: boolean, opts?: { notifySuccess?: boolean; notifyError?: boolean }) => {
      if (!isLive) return
      const notifySuccess = opts?.notifySuccess === true
      const notifyError = opts?.notifyError !== false
      setBusy(true)
      setErrorMsg('')
      try {
        const res = await apiPost('/api/diagnose', { redact: wantRedact })
        const rep: Report = await res.json()
        redactSeqRef.current++
        viewCacheRef.current = wantRedact ? { redacted: rep, raw: null } : { redacted: null, raw: rep }
        setReport(rep)
        setViewingImported(false)
        setSelectedLayer(-1)
        if (notifySuccess) {
          toast.success(wantRedact ? t.rerunDoneRedacted : t.rerunDoneRaw)
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Error'
        setErrorMsg(msg)
        if (notifyError) toast.error(msg)
        throw err
      } finally {
        setBusy(false)
      }
    },
    [apiPost, isLive, t.rerunDoneRaw, t.rerunDoneRedacted]
  )

  const initialRanRef = useRef(false)
  useEffect(() => {
    if (isLive && !initialRanRef.current) {
      initialRanRef.current = true
      runDiagnose(redact, { notifySuccess: false, notifyError: false }).catch(() => {})
    }
  }, [isLive, redact, runDiagnose])

  const mergeSection = useCallback((singleRep: Report) => {
    const incoming = singleRep.sections?.[0]
    if (!incoming) return
    setViewingImported(false)
    setReport((prev) => {
      if (!prev?.sections) return singleRep
      const next = prev.sections.slice()
      const idx = next.findIndex((s) => s.check_id === incoming.check_id)
      if (idx >= 0) next[idx] = incoming
      else next.push(incoming)
      const merged: Report = {
        ...prev,
        started_at: singleRep.started_at || prev.started_at,
        sections: next,
      }
      merged.summary = computeSummary(merged)
      const activeKey = redact ? 'redacted' : 'raw'
      const otherKey = redact ? 'raw' : 'redacted'
      viewCacheRef.current[activeKey] = merged
      viewCacheRef.current[otherKey] = null
      return merged
    })
    setTimeout(() => scrollToChapter(incoming.check_id), 90)
  }, [redact, scrollToChapter])

  const handlePeerSubmit = async (ev: FormEvent) => {
    ev.preventDefault()
    if (!isLive || busy) return
    setPeerErr('')
    const target = peerIP.trim()
    if (!target) {
      setPeerErr(t.enterPeerIp)
      peerInputRef.current?.focus()
      return
    }
    const ports: number[] = []
    if (peerPorts.trim()) {
      for (const tok of peerPorts.trim().split(/[,\s]+/)) {
        if (!tok) continue
        const n = Number(tok)
        if (!Number.isInteger(n) || n < 1 || n > 65535) {
          setPeerErr(t.badPort(tok))
          return
        }
        ports.push(n)
      }
    }
    setBusy(true)
    try {
      const res = await apiPost('/api/peer', { target, ports, profile: peerProfile, redact })
      const rep: Report = await res.json()
      setSelectedLayer(1)
      mergeSection(rep)
      toast.success(t.peerDone)
    } catch (err) {
      setPeerErr(err instanceof Error ? err.message : 'Error')
    } finally {
      setBusy(false)
    }
  }

  const handleTSPing = async () => {
    if (!isLive || busy) return
    setBusy(true)
    setTsStatus({ kind: 'busy' })
    try {
      const res = await apiPost('/api/tailscale', { ping: true, netcheck: true, redact })
      const rep: Report = await res.json()
      setSelectedLayer(4)
      mergeSection(rep)
      setTsStatus({ kind: 'done' })
      toast.success(t.tsDone)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Error'
      setTsStatus({ kind: 'error', msg })
      toast.error(msg)
    } finally {
      setBusy(false)
    }
  }

  const handleExportClashOverride = async (format: 'clash-script' | 'clash-verge' = 'clash-script') => {
    if (!isLive || overrideBusy) return
    setOverrideBusy(true)
    try {
      const res = await apiPost('/api/proxy/override', { format })
      const data: ProxyOverrideResponse = await res.json()
      const isScript = format === 'clash-script'
      const blob = new Blob([data.content || ''], {
        type: isScript ? 'text/javascript;charset=utf-8' : 'text/yaml;charset=utf-8',
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = data.filename || (isScript ? 'tongle-clash-verge-script.js' : 'tongle-clash-verge-override.yaml')
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      toast.success(isScript ? t.exportedClashScript : t.exportedClashOverride)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Error')
    } finally {
      setOverrideBusy(false)
    }
  }

  const handleExportHTML = async () => {
    if (!isLive || !displayReport || busy) return
    try {
      const res = await apiPost('/api/export-html', { report: displayReport, redacted: redact })
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = redact ? 'tongle-report-redacted.html' : 'tongle-report.html'
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      toast.success(t.exportedHtml)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Error')
    }
  }

  const toggleRedact = () => {
    if (!isLive) return
    const next = !redact
    setRedact(next)
    const slot = next ? 'redacted' : 'raw'
    const cached = viewCacheRef.current[slot]
    if (cached) {
      redactSeqRef.current++
      setReport(cached)
      return
    }
    const seq = ++redactSeqRef.current
    apiPost('/api/report/view', { redact: next })
      .then((res) => res.json() as Promise<Report>)
      .then((rep) => {
        viewCacheRef.current[slot] = rep
        if (seq === redactSeqRef.current) {
          setReport(rep)
        }
      })
      .catch((err) => {
        if (seq === redactSeqRef.current) {
          setRedact(!next)
          toast.error(err instanceof Error ? err.message : 'Error')
        }
      })
  }

  const totalFindings = useMemo(() => {
    const s = telemetry?.sum
    if (!s) return 0
    return s.ok + s.warn + s.fail + s.info + s.skip
  }, [telemetry])

  const meterSegments = useMemo(() => {
    const s = telemetry?.sum
    if (!s || totalFindings === 0) return { ok: 0, info: 100, warn: 0, fail: 0 }
    return {
      ok: (s.ok / totalFindings) * 100,
      info: ((s.info + s.skip) / totalFindings) * 100,
      warn: (s.warn / totalFindings) * 100,
      fail: (s.fail / totalFindings) * 100,
    }
  }, [telemetry, totalFindings])

  const hasProbeSection = useMemo(() => sections.some((s) => s.check_id === 'probe'), [sections])

  const derpRadar = useMemo(() => {
    const tsSec = (displayReport?.sections || []).find((s) => s.check_id === 'tailscale')
    const hit = tsSec?.findings?.find((f) => f.id === 'tailscale.derp_radar')
    if (!hit) return null
    const regions = parseDerpTopCSV(findEvidence(hit, 'derp_top_csv')).slice(0, 6)
    if (regions.length === 0) return null
    const portmapRaw = findEvidence(hit, 'portmap').trim()
    const portmapLabel =
      !portmapRaw || portmapRaw.toLowerCase() === 'none' || portmapRaw === '无'
        ? t.derpPortmapNone
        : en
          ? cleanRedactedTokensEn(portmapRaw)
          : portmapRaw
    const preferredCode = (findEvidence(hit, 'preferred_derp') || '').trim().toLowerCase()
    const maxRtt = Math.max(...regions.map((r) => r.rttMs), 40)
    return { regions, portmapLabel, preferredCode, maxRtt }
  }, [displayReport, en, t.derpPortmapNone])

  const canonicalChapters = useMemo(() => {
    const byId = new Map(sections.map((s) => [s.check_id, s]))
    const base = [
      { id: 'netinfo', tag: 'L1', layerIdx: 0 },
      { id: 'peer', tag: 'L2', layerIdx: 1 },
      { id: 'firewall', tag: 'F1', layerIdx: 1 },
      { id: 'proxy', tag: 'L3', layerIdx: 2 },
      { id: 'nat', tag: 'L4', layerIdx: 3 },
      { id: 'tailscale', tag: 'L5', layerIdx: 4 },
      { id: 'mesh', tag: 'M1', layerIdx: 4 },
      { id: 'stream', tag: 'S1', layerIdx: 4 },
    ]
    if (hasProbeSection) {
      base.push({ id: 'probe', tag: 'P1', layerIdx: 4 })
    }
    return base.map((c) => {
      const sec = byId.get(c.id)
      const st = sec ? sectionStats(sec, lang) : { worst: 'skip' as Severity, label: en ? 'Ready' : '待实测' }
      return { ...c, label: t.jumps[c.id] || c.id, statusLabel: st.label, sev: st.worst, exists: Boolean(sec) }
    })
  }, [sections, hasProbeSection, lang, en, t.jumps])

  const visibleSections = useMemo(() => {
    return sections
      .map((sec) => {
        const items = (sec.findings || []).filter((f) => {
          if (filter === 'attention') return f.severity === 'fail' || f.severity === 'warn'
          if (filter === 'ok') return f.severity === 'ok'
          return true
        })
        return { sec, items }
      })
      .filter((x) => x.items.length > 0)
  }, [sections, filter])

  const priorityLayer = telemetry?.layers[telemetry.priorityIdx]
  const focusBtnLabel =
    priorityLayer?.sev === 'fail'
      ? t.heroFocusFail(priorityLayer.code)
      : priorityLayer?.sev === 'warn'
        ? t.heroFocusWarn(priorityLayer.code)
        : t.heroFocusAll

  return (
    <div className="relative min-h-screen overflow-x-clip text-[#09090B] transition-colors duration-300 dark:text-[#F5F5F7]">
      <AmbientStage isDark={isDark} paused={motionPaused} worst={telemetry?.worst || 'info'} />

      {/* Top Navigation Bar — Glass only on controls, single uniform height per breakpoint */}
      <header className="sticky top-0 z-40 bg-gradient-to-b from-[#F5F5F7] via-[#F5F5F7]/85 to-transparent px-3 pt-3 pb-3 sm:px-6 sm:pt-3.5 dark:from-[#050506] dark:via-[#050506]/85 dark:to-transparent">
        <div className="mx-auto flex max-w-[1160px] flex-wrap items-center justify-between gap-2 sm:flex-nowrap sm:gap-2.5">
          <a href="#top" className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full pr-1 text-inherit no-underline sm:h-10 sm:gap-2.5 sm:pr-2">
            {logoURI && (
              <span className="inline-flex size-7 items-center justify-center overflow-hidden rounded-[9px] border border-black/10 bg-[#0A0B0E] p-1 sm:size-8 sm:rounded-[10px] dark:border-white/15">
                <img src={logoURI} alt="Tongle" width={24} height={24} className="size-5 object-contain sm:size-6" />
              </span>
            )}
            <span className="text-[12.5px] font-semibold tracking-[0.14em] text-neutral-950 sm:text-[14px] sm:tracking-[0.22em] dark:text-white">
              {t.brand}
            </span>
            <span
              className={`font-mono-num inline-flex h-[22px] shrink-0 items-center gap-1.5 rounded-full border px-2 text-[10px] leading-none font-semibold tracking-[0.12em] sm:px-2.5 sm:text-[10.5px] ${
                isLive
                  ? 'border-[#0A6CFF]/35 bg-[#0A6CFF]/12 text-[#0A6CFF] dark:border-[#3B82F6]/40 dark:bg-[#3B82F6]/16 dark:text-[#60A5FA]'
                  : 'border-black/15 bg-black/[0.06] text-neutral-700 dark:border-white/20 dark:bg-white/[0.08] dark:text-neutral-300'
              }`}
            >
              <span
                className={`size-1.5 rounded-full ${isLive ? 'bg-[#0A6CFF] dark:bg-[#60A5FA]' : 'bg-neutral-500 dark:bg-neutral-400'}`}
              />
              {isLive ? 'LIVE' : 'FILE'}
            </span>
          </a>

          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <GlassButtonGroup aria-label="Preferences" tempo="quick" size={isNarrow ? 'sm' : 'md'} material="clear">
              <GlassButtonGroupItem
                aria-label={redact ? t.redactOn : t.redactOff}
                aria-pressed={redact}
                disabled={!isLive}
                onClick={toggleRedact}
                className="gap-1.5"
              >
                {redact ? <ShieldGlyph /> : <EyeGlyph />}
                <span className="hidden text-center sm:inline-block sm:w-[3.5rem]">{redact ? t.redactOn : t.redactOff}</span>
              </GlassButtonGroupItem>
              <GlassButtonGroupSeparator />
              <GlassButtonGroupItem onClick={() => setLang((v) => (v === 'zh' ? 'en' : 'zh'))}>
                <span className="font-mono-num inline-block w-[1.5rem] text-center text-[11.5px] font-semibold sm:text-[12px]">{t.langSwitch}</span>
              </GlassButtonGroupItem>
              <GlassButtonGroupSeparator />
              <GlassButtonGroupItem
                aria-label={isDark ? t.themeToLight : t.themeToDark}
                onClick={() => setIsDark((v) => !v)}
              >
                {isDark ? <SunGlyph /> : <MoonGlyph />}
              </GlassButtonGroupItem>
            </GlassButtonGroup>

            {isLive && (
              <GlassActionButton
                size={isNarrow ? 'sm' : 'md'}
                material="tinted"
                className="bg-neutral-950 text-white dark:bg-white dark:text-neutral-950"
                pendingLabel={t.sampling}
                successLabel={t.updated}
                resetAfter={2200}
                onAction={() => runDiagnose(redact, { notifySuccess: false, notifyError: true })}
              >
                {t.rerun}
              </GlassActionButton>
            )}
          </div>
        </div>
      </header>

      <main id="top" className="mx-auto max-w-[1160px] px-4 pt-10 pb-20 sm:px-6 sm:pt-14">
        {/* Hero Stage: SkyLens monochrome typography + WebGL2 dual pill CTAs × Viewfinder Isometric Chamber */}
        <section className="grid grid-cols-1 items-center gap-10 lg:grid-cols-[minmax(0,1fr)_520px] lg:gap-12">
          <div>
            <div className="mb-5 flex flex-wrap items-center gap-2.5 text-[11px] font-medium tracking-[0.1em] text-neutral-500 uppercase dark:text-neutral-400">
              <span>{t.sealTitle}</span>
              <span aria-hidden className="text-neutral-400 dark:text-neutral-600">·</span>
              <span className="font-mono-num">
                {osLabel} {archLabel.toUpperCase()}
                {report ? ` · ${totalMs} MS` : ''}
              </span>
            </div>

            <h1 className="m-0 text-[34px] leading-[1.12] font-semibold tracking-[-0.03em] text-neutral-950 sm:text-[50px] dark:text-white">
              {errorMsg && !report
                ? t.svcDisconnected
                : telemetry
                  ? telemetry.headline
                  : isLive
                    ? t.samplingName
                    : t.emptyReport}
            </h1>

            <p className="mt-5 max-w-[52ch] text-[15px] leading-[1.7] text-neutral-600 sm:text-[16px] dark:text-neutral-400">
              {errorMsg && !report
                ? `${errorMsg} — ${t.svcDisconnectedDesc}`
                : telemetry
                  ? telemetry.lead
                  : t.footPrivacy}
            </p>

            {/* Primary CTA Row — SkyLens signature dual glass pills (48px lg, gap-3) */}
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <GlassButton
                size="lg"
                material="tinted"
                className="bg-neutral-950 text-white dark:bg-white dark:text-neutral-950"
                onClick={() => scrollToChapter(priorityLayer?.section || 'netinfo')}
              >
                {focusBtnLabel}
              </GlassButton>
              {isLive && (
                <GlassButton
                  size="lg"
                  tint={isDark ? 0.14 : 0.45}
                  onClick={() => scrollToChapter('peer')}
                >
                  {t.heroProbeBtn}
                </GlassButton>
              )}
            </div>

            <div className="mt-8 flex items-center gap-4 text-[12px] text-neutral-500 dark:text-neutral-500">
              <span className="font-mono-num inline-flex items-center gap-2">
                <span className={`size-1.5 rounded-full ${sevDotClass(telemetry?.worst || 'info')}`} />
                {telemetry ? t.stageSummary(telemetry.sum) : isLive ? t.samplingState : ''}
              </span>
              <button
                type="button"
                onClick={() => setMotionPaused((p) => !p)}
                className="cursor-pointer border-0 bg-transparent p-0 text-[12px] text-neutral-500 underline decoration-neutral-500/30 underline-offset-4 transition hover:text-neutral-900 dark:hover:text-neutral-200"
              >
                {motionPaused ? t.resumeMeteor : t.pauseMeteor}
              </button>
            </div>
          </div>

          <IsometricStack
            model={telemetry}
            isDark={isDark}
            selectedLayer={effectiveLayer}
            paused={motionPaused}
            externalHoverLayer={hoverLayer}
            onHoverLayerChange={setHoverLayer}
            onSelectLayer={(idx, sec) => {
              setSelectedLayer(idx)
              scrollToChapter(sec)
            }}
            stageSummary={telemetry ? t.stageSummary(telemetry.sum) : 'L1–L5'}
          />
        </section>

        {/* Segmented Health Meter Card — SkyLens matte 28px instrument panel (replaces harsh blue banner) */}
        <section className="mt-10 rounded-[28px] border border-black/10 bg-white/95 p-6 shadow-[0_12px_36px_rgba(0,0,0,0.04)] sm:p-7 dark:border-white/[0.09] dark:bg-[#0B0C0F]/95">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div className="flex items-baseline gap-3">
              <span className="font-mono-num text-[34px] leading-none font-semibold tracking-[-0.04em] text-neutral-950 dark:text-white">
                {telemetry ? telemetry.sum.ok : '—'}
              </span>
              <span className="text-[13px] text-neutral-500 dark:text-neutral-400">
                / {totalFindings || '—'} {t.meterTitle}
              </span>
            </div>
            <span className="font-mono-num text-[11px] tracking-[0.08em] text-neutral-500 uppercase dark:text-neutral-400">
              {redact ? (isLive ? t.redactOn : t.staticRedacted) : isLive ? t.redactOff : t.staticRaw}
            </span>
          </div>

          {/* Precision Segmented Scale */}
          <div className="mt-5 flex h-2 w-full gap-0.5 overflow-hidden rounded-full bg-black/[0.06] dark:bg-white/[0.07]">
            {meterSegments.ok > 0 && <div className="h-full bg-[#0A6CFF] transition-all duration-500" style={{ width: `${meterSegments.ok}%` }} />}
            {meterSegments.info > 0 && <div className="h-full bg-neutral-400/50 transition-all duration-500 dark:bg-neutral-500/50" style={{ width: `${meterSegments.info}%` }} />}
            {meterSegments.warn > 0 && <div className="h-full bg-amber-400 transition-all duration-500" style={{ width: `${meterSegments.warn}%` }} />}
            {meterSegments.fail > 0 && <div className="h-full bg-red-500 transition-all duration-500" style={{ width: `${meterSegments.fail}%` }} />}
          </div>

          {/* Clean L1–S1 (and dynamic P1) Quick Index Grid */}
          <div
            className={`mt-5 grid grid-cols-2 gap-2.5 sm:grid-cols-4 ${
              hasProbeSection ? 'lg:grid-cols-9' : 'lg:grid-cols-8'
            }`}
          >
            {canonicalChapters.map((c) => {
              const isPrimaryLayer = ['L1', 'L2', 'L3', 'L4', 'L5'].includes(c.tag)
              return (
                <button
                  key={c.id}
                  type="button"
                  onMouseEnter={() => setHoverLayer(c.layerIdx)}
                  onMouseLeave={() => setHoverLayer(-1)}
                  onClick={() => {
                    setSelectedLayer(c.layerIdx)
                    scrollToChapter(c.id)
                  }}
                  className={`group flex min-w-0 cursor-pointer flex-col items-start gap-1.5 rounded-[16px] border px-3 py-3 text-left transition-[transform,border-color,background-color,box-shadow] duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] hover:-translate-y-0.5 ${
                    hoverLayer === c.layerIdx && isPrimaryLayer
                      ? 'border-black/25 bg-black/[0.045] dark:border-white/25 dark:bg-white/[0.06]'
                      : 'border-black/[0.07] bg-black/[0.02] hover:border-black/20 hover:bg-black/[0.04] dark:border-white/[0.07] dark:bg-white/[0.025] dark:hover:border-white/20 dark:hover:bg-white/[0.05]'
                  }`}
                >
                  <div className="flex w-full items-center justify-between">
                    <span className="font-mono-num text-[11px] font-semibold tracking-[0.06em] text-neutral-500 dark:text-neutral-400">
                      {c.tag}
                    </span>
                    <span className={`size-2 rounded-full ${sevDotClass(c.sev)}`} />
                  </div>
                  <span className="w-full truncate text-[12.5px] font-medium text-neutral-900 dark:text-neutral-100">
                    {c.label}
                  </span>
                  <span className={`font-mono-num w-full truncate text-[11px] ${sevTextClass(c.sev)}`}>
                    {c.statusLabel}
                  </span>
                </button>
              )
            })}
          </div>
        </section>

        {/* Live Active Probe Deck — matte 28px bays + WebGL2 GlassTabs preset switcher */}
        {isLive && (
          <section
            id="probe-bench"
            className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]"
          >
            <div className="rounded-[28px] border border-black/10 bg-white/95 p-6 shadow-[0_12px_36px_rgba(0,0,0,0.04)] dark:border-white/[0.09] dark:bg-[#0B0C0F]/95">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="m-0 text-[16px] font-semibold tracking-[-0.01em] text-neutral-950 dark:text-white">
                    {t.probeL2Title}
                  </h2>
                  <p className="mt-1 text-[13px] text-neutral-500 dark:text-neutral-400">{t.probeL2Desc}</p>
                </div>
                <span className="font-mono-num shrink-0 rounded-full border border-black/10 px-2.5 py-0.5 text-[11px] font-medium text-neutral-600 dark:border-white/12 dark:text-neutral-300">
                  L2
                </span>
              </div>

              <div className="no-scrollbar -mx-2 mt-0 -mb-1 overflow-x-auto overflow-y-hidden px-2 py-5 xl:mx-0 xl:mt-5 xl:mb-0 xl:overflow-visible xl:px-0 xl:py-0">
                <GlassTabs
                  aria-label={t.peerPresetAria}
                  size={isNarrow ? 'sm' : 'md'}
                  value={peerProfile}
                  onValueChange={(v) => setPeerProfile(v as PeerProfile)}
                  options={t.peerPresets}
                />
              </div>

              <form onSubmit={handlePeerSubmit} className="mt-4 flex flex-col gap-2.5 sm:flex-row sm:items-center">
                <div className="flex min-w-0 flex-1 flex-col overflow-hidden rounded-[14px] border border-black/10 bg-black/[0.025] focus-within:border-[#0A6CFF]/60 sm:flex-row sm:items-center dark:border-white/[0.11] dark:bg-white/[0.035]">
                  <input
                    ref={peerInputRef}
                    type="text"
                    value={peerIP}
                    onChange={(e) => setPeerIP(e.target.value)}
                    placeholder={t.peerIpPh}
                    aria-label={t.peerIpPh}
                    className="font-mono-num h-10 min-w-0 flex-[1.4] border-0 bg-transparent px-3.5 text-[13px] text-neutral-950 placeholder:text-neutral-400 focus:outline-none dark:text-white dark:placeholder:text-neutral-500"
                  />
                  <span aria-hidden className="hidden h-5 w-px bg-black/10 sm:block dark:bg-white/12" />
                  <input
                    type="text"
                    value={peerPorts}
                    onChange={(e) => setPeerPorts(e.target.value)}
                    placeholder={peerPortsPlaceholder(lang, peerProfile)}
                    aria-label={peerPortsPlaceholder(lang, peerProfile)}
                    className="font-mono-num h-10 min-w-0 flex-1 border-t border-black/10 bg-transparent px-3.5 text-[12.5px] text-neutral-950 placeholder:text-neutral-400 focus:outline-none sm:border-t-0 dark:border-white/10 dark:text-white dark:placeholder:text-neutral-500"
                  />
                </div>
                <GlassButton
                  type="submit"
                  size="md"
                  material="tinted"
                  disabled={busy}
                  className="bg-neutral-950 text-white sm:shrink-0 dark:bg-white dark:text-neutral-950"
                >
                  {t.peerRun}
                </GlassButton>
              </form>
              {peerErr && <p className="mt-2.5 text-[12.5px] text-red-600 dark:text-red-400">{peerErr}</p>}
            </div>

            <div className="flex flex-col justify-between rounded-[28px] border border-black/10 bg-white/95 p-6 shadow-[0_12px_36px_rgba(0,0,0,0.04)] dark:border-white/[0.09] dark:bg-[#0B0C0F]/95">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="m-0 text-[16px] font-semibold tracking-[-0.01em] text-neutral-950 dark:text-white">
                    {t.probeL5Title}
                  </h2>
                  <p className="mt-1 text-[13px] text-neutral-500 dark:text-neutral-400">
                    {tsStatus.kind === 'busy'
                      ? t.probeL5Busy
                      : tsStatus.kind === 'done'
                        ? t.probeL5Done
                        : tsStatus.kind === 'error'
                          ? tsStatus.msg || 'Error'
                          : t.probeL5Desc}
                  </p>
                </div>
                <span className="font-mono-num shrink-0 rounded-full border border-black/10 px-2.5 py-0.5 text-[11px] font-medium text-neutral-600 dark:border-white/12 dark:text-neutral-300">
                  L5
                </span>
              </div>

              {derpRadar && derpRadar.regions.length > 0 && (
                <div className="mt-5 rounded-[18px] border border-black/[0.07] bg-black/[0.02] p-3.5 dark:border-white/[0.07] dark:bg-white/[0.02]">
                  <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11.5px] font-medium text-neutral-700 dark:text-neutral-300">
                      {t.derpRadarTitle}
                    </span>
                    <span className="font-mono-num text-[10.5px] text-neutral-500 dark:text-neutral-400">
                      {`${t.derpPortmap}: ${derpRadar.portmapLabel}`}
                    </span>
                  </div>
                  <div className="flex flex-col gap-2">
                    {derpRadar.regions.map((r, idx) => {
                      const pct = Math.max(4, Math.min(100, Math.round((r.rttMs / derpRadar.maxRtt) * 100)))
                      const isHome = r.preferred || (derpRadar.preferredCode !== '' && r.code.toLowerCase() === derpRadar.preferredCode)
                      const isBest = idx === 0
                      const barColor =
                        r.rttMs > 160
                          ? 'bg-amber-400'
                          : (isHome || isBest) && r.rttMs <= 80
                            ? 'bg-[#0A6CFF] dark:bg-[#78B4FF]'
                            : 'bg-neutral-400/60 dark:bg-neutral-500/60'
                      const city = en ? translateDerpNameEn(r.code, r.name) : r.name
                      const rttLabel = r.rttMs % 1 === 0 ? r.rttMs.toFixed(0) : r.rttMs.toFixed(1)
                      return (
                        <div key={`${r.code}-${idx}`} className="flex min-w-0 items-center gap-2 text-[11px]">
                          <span className="font-mono-num w-9 shrink-0 font-semibold uppercase text-neutral-800 dark:text-neutral-200">
                            {r.code}
                          </span>
                          <span
                            title={`${city}${isHome ? ` (${t.derpPreferred})` : r.custom ? ` (${t.derpCustom})` : ''}`}
                            className="flex w-[72px] shrink-0 items-center gap-1 text-neutral-500 sm:w-[116px] dark:text-neutral-400"
                          >
                            <span className="truncate">{city}</span>
                            {isHome && (
                              <>
                                <span
                                  className="size-1.5 shrink-0 rounded-full bg-[#0A6CFF] sm:hidden dark:bg-[#78B4FF]"
                                  aria-label={t.derpPreferred}
                                />
                                <span className="hidden shrink-0 text-[10px] font-medium text-[#0A6CFF] sm:inline dark:text-[#78B4FF]">
                                  {t.derpPreferred}
                                </span>
                              </>
                            )}
                          </span>
                          <div className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-black/[0.07] dark:bg-white/[0.08]">
                            <div
                              className={`h-full rounded-full transition-[width] duration-300 ${barColor}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className="font-mono-num w-12 shrink-0 text-right text-neutral-700 dark:text-neutral-200">
                            {`${rttLabel} ms`}
                          </span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}

              <div className="mt-5">
                <GlassButton
                  size="md"
                  tint={isDark ? 0.14 : 0.5}
                  disabled={busy}
                  onClick={handleTSPing}
                  className="w-full"
                >
                  {t.tsPingBtn}
                </GlassButton>
              </div>
            </div>
          </section>
        )}

        {/* Dual-End Stream Lab (interactive in live mode, oscilloscope-only in static reports containing probe data) */}
        <StreamLabDeck
          isLive={isLive}
          redact={redact}
          lang={lang}
          isDark={isDark}
          isNarrow={isNarrow}
          motionPaused={motionPaused}
          report={displayReport}
          apiPost={apiPost}
          onMergeReport={(rep) => {
            mergeSection(rep)
            toast.success(t.probeBenchDone)
          }}
          onCopy={handleCopy}
        />

        {/* Collapsible Read-Only Hardening Preview (live mode only) */}
        <HardeningPanel
          isLive={isLive}
          redact={redact}
          lang={lang}
          apiPost={apiPost}
          onCopy={handleCopy}
        />

        {/* Dossier Control Bar — snapshot diff bar + 1 GlassTabs filter + 1 GlassButtonGroup toolbar */}
        <section className="mt-12">
          <SnapshotDiffBar
            currentReport={report}
            baselineReport={baselineReport}
            importedReport={importedReport}
            importedName={importedName}
            viewingImported={viewingImported}
            diffResult={diffResult}
            lang={lang}
            onPinBaseline={() => {
              if (!report) return
              setBaselineReport(report)
              toast.success(t.diffPinnedToast)
            }}
            onClearBaseline={() => {
              setBaselineReport(null)
              toast.success(t.diffClearedToast)
            }}
            onImportReport={(rep, filename) => {
              setImportedReport(rep)
              setImportedName(filename)
              toast.success(t.diffImportedToast)
            }}
            onToggleViewImported={() => setViewingImported((v) => !v)}
            onExitImport={() => {
              setImportedReport(null)
              setImportedName('')
              setViewingImported(false)
            }}
            onJumpToSection={scrollToChapter}
            onError={(msg) => toast.error(msg)}
          />

          <div className="flex flex-wrap items-center justify-between gap-3 pb-5">
            <GlassTabs
              aria-label={en ? 'Dossier filter' : '卷宗筛选'}
              size="md"
              value={filter}
              onValueChange={(v) => setFilter(v as FilterMode)}
              options={t.filterOptions}
            />

            <GlassButtonGroup aria-label={en ? 'Dossier actions' : '卷宗操作'} size="md" material="clear">
              <GlassButtonGroupItem onClick={() => setEvidenceExpanded((v) => !v)}>
                {evidenceExpanded ? t.evCollapseAll : t.evExpandAll}
              </GlassButtonGroupItem>
              <GlassButtonGroupSeparator />
              <GlassButtonGroupItem
                onClick={() => {
                  const md = buildMarkdownSummary(displayReport, telemetry, lang, redact, displayReport?.version || boot.version)
                  if (md) handleCopy(md, t.copiedMD)
                }}
              >
                {t.copyMD}
              </GlassButtonGroupItem>
              {isLive && (
                <>
                  <GlassButtonGroupSeparator />
                  <GlassButtonGroupItem disabled={busy || !displayReport} onClick={handleExportHTML}>
                    {t.exportHtml}
                  </GlassButtonGroupItem>
                </>
              )}
              <GlassButtonGroupSeparator />
              <GlassButtonGroupItem
                onClick={() => {
                  if (displayReport) handleCopy(JSON.stringify(displayReport, null, 2), redact ? t.copiedRedactedJson : t.copiedRawJson)
                }}
              >
                {t.copyJson}
              </GlassButtonGroupItem>
            </GlassButtonGroup>
          </div>

          {/* Dossier Chapters — SkyLens rounded-[28px] matte graphite cards with hairline dividers */}
          <div className="flex flex-col gap-5">
            {visibleSections.length === 0 ? (
              <div className="rounded-[28px] border border-black/10 bg-white/90 py-14 text-center text-[14px] text-neutral-500 dark:border-white/[0.09] dark:bg-[#0B0C0F]/90 dark:text-neutral-400">
                {displayReport ? t.emptyFilter : t.emptyReport}
              </div>
            ) : (
              visibleSections.map(({ sec, items }) => {
                const meta = CHECK_META[sec.check_id] || { tag: '•', enTitle: sec.title }
                const title = en ? meta.enTitle : sec.title
                const st = sectionStats(sec, lang)
                const isFlashed = flashID === sec.check_id

                return (
                  <article
                    key={sec.check_id}
                    data-section-id={sec.check_id}
                    className={`scroll-mt-24 rounded-[28px] border bg-white/95 p-6 shadow-[0_12px_36px_rgba(0,0,0,0.035)] transition-[border-color,box-shadow,background-color] duration-200 sm:p-7 dark:bg-[#0B0C0F]/95 ${
                      isFlashed
                        ? 'border-[#0A6CFF] ring-2 ring-[#0A6CFF]/20'
                        : 'border-black/10 dark:border-white/[0.09]'
                    }`}
                  >
                    <header className="flex flex-wrap items-center justify-between gap-2 pb-4">
                      <div className="flex items-center gap-3">
                        <span className="font-mono-num inline-flex h-7 items-center rounded-full border border-black/10 bg-black/[0.03] px-2.5 text-[11px] font-semibold tracking-[0.06em] text-neutral-600 dark:border-white/12 dark:bg-white/[0.05] dark:text-neutral-300">
                          {meta.tag}
                        </span>
                        <h3 className="m-0 text-[18px] font-semibold tracking-[-0.02em] text-neutral-950 dark:text-white">
                          {title}
                        </h3>
                      </div>
                      <div className="font-mono-num flex flex-wrap items-center gap-3 text-[11.5px]">
                        {isLive && sec.check_id === 'proxy' && (
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={overrideBusy}
                              onClick={() => handleExportClashOverride('clash-script')}
                              className="inline-flex h-7 shrink-0 cursor-pointer items-center rounded-full border border-[#0A6CFF]/35 bg-[#0A6CFF]/[0.08] px-3 font-sans text-[11.5px] font-medium text-[#0A6CFF] transition-[border-color,color,background-color] hover:border-[#0A6CFF]/60 hover:bg-[#0A6CFF]/[0.14] disabled:cursor-not-allowed disabled:opacity-50 dark:border-[#78B4FF]/40 dark:bg-[#78B4FF]/[0.10] dark:text-[#78B4FF] dark:hover:border-[#78B4FF]/65 dark:hover:bg-[#78B4FF]/[0.18]"
                            >
                              {t.exportClashScript}
                            </button>
                            <button
                              type="button"
                              disabled={overrideBusy}
                              onClick={() => handleExportClashOverride('clash-verge')}
                              className="inline-flex h-7 shrink-0 cursor-pointer items-center rounded-full border border-black/14 bg-white px-3 font-sans text-[11.5px] font-medium text-neutral-800 transition-[border-color,color,background-color] hover:border-[#0A6CFF]/50 hover:text-[#0A6CFF] disabled:cursor-not-allowed disabled:opacity-50 dark:border-white/16 dark:bg-white/[0.06] dark:text-neutral-100 dark:hover:border-[#78B4FF]/55 dark:hover:text-[#78B4FF]"
                            >
                              {t.exportClashOverride}
                            </button>
                          </div>
                        )}
                        <span className={`inline-flex items-center gap-1.5 font-medium ${sevTextClass(st.worst)}`}>
                          <span className={`size-1.5 rounded-full ${sevDotClass(st.worst)}`} />
                          {st.label}
                        </span>
                        <span className="text-neutral-400 dark:text-neutral-500">{sec.elapsed_ms || 0} ms</span>
                      </div>
                    </header>

                    <div className="divide-y divide-black/[0.07] border-t border-black/[0.07] dark:divide-white/[0.07] dark:border-white/[0.07]">
                      {items.map((f, idx) => {
                        const loc = en
                          ? localizeFindingForEn(f)
                          : { title: f.title, detail: f.detail || '', fix: f.fix || [] }
                        const evItems = Array.isArray(f.evidence) ? f.evidence : []
                        const evRows = [
                          { key: 'probe_id', value: f.id },
                          ...evItems.map((e) => ({ key: e.key, value: en ? cleanRedactedTokensEn(e.value) : e.value })),
                        ]
                        const diffKind: DiffEntryKind | undefined = diffResult?.by_finding_key[`${sec.check_id}|${f.id}`]
                        const diffBadge = diffKind
                          ? diffKind === 'resolved'
                            ? {
                                label: t.diffBadgeResolved,
                                cls: 'border-[#0A6CFF]/30 bg-[#0A6CFF]/[0.08] text-[#0A6CFF] dark:border-[#78B4FF]/35 dark:bg-[#78B4FF]/10 dark:text-[#78B4FF]',
                              }
                            : diffKind === 'regressed'
                              ? {
                                  label: t.diffBadgeRegressed,
                                  cls: 'border-red-500/30 bg-red-500/[0.08] text-red-700 dark:border-red-400/35 dark:bg-red-400/10 dark:text-red-300',
                                }
                              : diffKind === 'improved_info'
                                ? {
                                    label: t.diffBadgeImproved,
                                    cls: 'border-black/14 bg-black/[0.04] text-neutral-700 dark:border-white/16 dark:bg-white/[0.06] dark:text-neutral-200',
                                  }
                                : {
                                    label: t.diffBadgeMetric,
                                    cls: 'border-amber-500/30 bg-amber-500/[0.08] text-amber-800 dark:border-amber-400/35 dark:bg-amber-400/10 dark:text-amber-300',
                                  }
                          : null

                        return (
                          <div key={`${f.id}-${idx}`} className="py-5 first:pt-5 last:pb-1">
                            <div className="flex items-start gap-3.5">
                              <span className={`mt-2 size-2 shrink-0 rounded-full ${sevDotClass(f.severity)}`} />
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-2 text-[15px] leading-[1.45] font-medium text-neutral-950 dark:text-white">
                                  <span>{loc.title}</span>
                                  {diffBadge && (
                                    <span className={`font-mono-num inline-flex h-5 items-center rounded-full border px-2 text-[10.5px] font-medium ${diffBadge.cls}`}>
                                      {diffBadge.label}
                                    </span>
                                  )}
                                </div>
                                {loc.detail && (
                                  <p className="mt-1.5 text-[13.5px] leading-[1.65] whitespace-pre-line text-neutral-600 dark:text-neutral-400">
                                    {renderInlineText(loc.detail, (v) => handleCopy(v))}
                                  </p>
                                )}

                                {loc.fix.length > 0 && (
                                  <div className="mt-3.5 rounded-[18px] border border-black/[0.07] bg-black/[0.025] p-4 dark:border-white/[0.07] dark:bg-white/[0.025]">
                                    <div className="mb-2 text-[11px] font-semibold tracking-[0.08em] text-neutral-500 uppercase dark:text-neutral-400">
                                      {t.fixHeading}
                                    </div>
                                    <ol className="m-0 flex list-decimal flex-col gap-3 pl-4 text-[13px] leading-[1.6] text-neutral-700 dark:text-neutral-300">
                                      {loc.fix.map((step, sIdx) => {
                                        const nl = step.indexOf('\n')
                                        if (nl > 0) {
                                          const lead = step.slice(0, nl).trim()
                                          const code = step.slice(nl + 1).replace(/\s+$/, '')
                                          const label = code.includes('function main(')
                                            ? t.cfgClashScript
                                            : code.trim().startsWith('"') || code.trim().startsWith('{')
                                              ? t.cfgSingbox
                                              : t.cfgClash
                                          return (
                                            <li key={sIdx}>
                                              <div>{renderInlineText(lead, (v) => handleCopy(v))}</div>
                                              <div className="mt-2 overflow-hidden rounded-[12px] border border-white/10 bg-[#050608] text-neutral-100">
                                                <div className="flex items-center justify-between border-b border-white/[0.08] px-3.5 py-2 text-[11px] text-neutral-400">
                                                  <span className="font-mono-num">{label}</span>
                                                  <button
                                                    type="button"
                                                    onClick={() => handleCopy(code, t.copied)}
                                                    className="cursor-pointer rounded-md border border-white/20 bg-white/[0.06] px-2.5 py-0.5 text-[11px] font-medium text-white transition hover:border-white/40 hover:bg-white/15"
                                                  >
                                                    {t.copyConfig}
                                                  </button>
                                                </div>
                                                <pre className="font-mono-num m-0 overflow-x-auto p-3.5 text-[12px] leading-[1.55]">
                                                  <code>{code}</code>
                                                </pre>
                                              </div>
                                            </li>
                                          )
                                        }
                                        return <li key={sIdx}>{renderInlineText(step, (v) => handleCopy(v))}</li>
                                      })}
                                    </ol>
                                  </div>
                                )}

                                {/* Native accordion with SkyLens-style left-key / right-aligned-value table */}
                                <details className="ev-details mt-3" open={evidenceExpanded || undefined}>
                                  <summary className="font-mono-num inline-flex cursor-pointer items-center gap-2 text-[11.5px] text-neutral-500 transition hover:text-neutral-900 dark:text-neutral-500 dark:hover:text-neutral-200">
                                    {evItems.length > 0 ? t.evFields(evItems.length) : t.evProbeOnly}
                                  </summary>
                                  <dl className="mt-2.5 divide-y divide-black/[0.07] rounded-[14px] border border-black/[0.07] bg-black/[0.02] px-4 py-1 dark:divide-white/[0.07] dark:border-white/[0.07] dark:bg-white/[0.02]">
                                    {evRows.map((row, rIdx) => (
                                      <div key={`${row.key}-${rIdx}`} className="flex items-start justify-between gap-4 py-2 text-[12px]">
                                        <dt className="shrink-0 text-neutral-500 dark:text-neutral-400">{row.key}</dt>
                                        <dd className="font-mono-num m-0 text-right break-all text-neutral-900 dark:text-neutral-100">
                                          {row.value}
                                        </dd>
                                      </div>
                                    ))}
                                  </dl>
                                </details>
                              </div>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </article>
                )
              })
            )}
          </div>
        </section>

        {/* Minimal Footer with official GlassButton GitHub link */}
        <footer className="mt-14 flex flex-wrap items-center justify-between gap-4 border-t border-black/[0.08] pt-6 text-[12px] text-neutral-500 dark:border-white/[0.08] dark:text-neutral-400">
          <div className="inline-flex items-center gap-2.5">
            {logoURI && <img src={logoURI} alt="" width={18} height={18} className="size-[18px] rounded-[4px] bg-[#0A0B0E] p-0.5 object-contain" />}
            <span>{t.footPrivacy}</span>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <GlassButton asChild size="sm" tint={isDark ? 0.14 : 0.45}>
              <a
                id="foot-github"
                href="https://github.com/lllujohn"
                target="_blank"
                rel="noopener noreferrer"
                aria-label={t.footGithubAria}
              >
                <GithubGlyph />
                <span className="font-mono-num text-[11.5px]">github.com/lllujohn</span>
                <span aria-hidden="true">↗</span>
              </a>
            </GlassButton>
            <span className="font-mono-num text-[11.5px] text-neutral-400 dark:text-neutral-500">
              {displayReport?.version || boot.version || 'v0.2'} · schema v{displayReport?.schema_version || 1}
            </span>
          </div>
        </footer>
      </main>

      <GlassToaster
        side="bottom"
        align="end"
        gather={false}
        offset={20}
        labels={{ less: en ? 'Show less' : '收起', clear: en ? 'Clear' : '清空' }}
      />
    </div>
  )
}
