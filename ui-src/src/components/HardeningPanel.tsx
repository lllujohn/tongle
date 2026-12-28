import { useCallback, useEffect, useRef, useState } from 'react'
import {
  cleanRedactedTokensEn,
  I18N,
  type FixPlan,
  type FixPreviewResponse,
  type Lang,
} from '@/lib/diagnostics'

export interface HardeningPanelProps {
  isLive: boolean
  redact: boolean
  lang: Lang
  apiPost: (path: string, payload: unknown) => Promise<Response>
  onCopy: (text: string, label?: string) => void
}

const CJK_RE = /[\u3400-\u9fff]/

function localizePlanText(plan: FixPlan, lang: Lang): { title: string; summary: string } {
  if (lang === 'zh') {
    return { title: plan.title, summary: plan.summary }
  }
  const id = (plan.id || '').toLowerCase()
  const known: Record<string, { title: string; summary: string }> = {
    'win-mesh-private': {
      title: 'Switch Mesh Interface to Private Profile',
      summary: 'Move detected mesh virtual adapters from Public to Private so Windows Firewall allows scoped inbound streaming.',
    },
    'win-scope-streaming-firewall': {
      title: 'Scope Streaming Firewall Rules to Mesh Interfaces',
      summary: 'Add inbound rules for RDP and Sunshine TCP/UDP ports strictly bound to active mesh virtual adapters.',
    },
    'macos-pf-mesh-guide': {
      title: 'macOS Application Firewall & Mesh Guidance',
      summary: 'Inspect macOS Application Firewall and stealth mode status, and review manual mesh-only access guidance.',
    },
    'linux-ufw-allow-mesh': {
      title: 'Allow Streaming Ports via ufw on Mesh Interface',
      summary: 'Permit Sunshine/RDP traffic strictly on the active mesh virtual interface using ufw.',
    },
    'win-firewall-profile': {
      title: 'Switch Mesh Interface to Private Profile',
      summary: 'Move detected mesh virtual adapters from Public to Private so Windows Firewall allows scoped inbound streaming.',
    },
    'win-sunshine-firewall': {
      title: 'Allow Sunshine Ports on Mesh Interface',
      summary: 'Add scoped inbound rules for Sunshine TCP/UDP streaming ports restricted to the active mesh interface.',
    },
    'win-rdp-firewall': {
      title: 'Allow RDP on Mesh Interface',
      summary: 'Scope Remote Desktop TCP/UDP 3389 rules to the active mesh virtual interface.',
    },
    'win-mesh-profile': {
      title: 'Reclassify Mesh Network Profile',
      summary: 'Reclassify mesh adapter profile from Public to Private without touching physical uplinks.',
    },
    'macos-stealth': {
      title: 'Review macOS Firewall Stealth Mode',
      summary: 'Manual System Settings adjustment to allow peer echo and streaming probes through the macOS application firewall.',
    },
    'macos-firewall': {
      title: 'macOS Application Firewall Guidance',
      summary: 'Inspect macOS firewall settings for Sunshine and local mesh binaries.',
    },
    'linux-ufw-mesh': {
      title: 'Allow Streaming Ports via ufw on Mesh Interface',
      summary: 'Permit Sunshine/RDP traffic strictly on the mesh virtual interface using ufw.',
    },
    'linux-firewalld-mesh': {
      title: 'Allow Streaming Ports via firewalld on Mesh Interface',
      summary: 'Permit Sunshine/RDP traffic strictly on the mesh virtual interface using firewalld.',
    },
    'proxy-tun-exclude': {
      title: 'Exclude Mesh Subnets from Proxy TUN',
      summary: 'Add route-exclude-address entries so virtual mesh traffic bypasses the proxy TUN interface.',
    },
  }
  if (known[id]) return known[id]

  const cleanedTitle = cleanRedactedTokensEn(plan.title)
  const cleanedSummary = cleanRedactedTokensEn(plan.summary)
  return {
    title: CJK_RE.test(cleanedTitle) ? `Hardening Plan (${plan.id})` : cleanedTitle,
    summary: CJK_RE.test(cleanedSummary)
      ? 'Review the before/after delta and copy the generated CLI commands to apply explicitly in your terminal.'
      : cleanedSummary,
  }
}

function localizePlanValueEn(raw: string): string {
  const s = cleanRedactedTokensEn(raw || '—')
  if (s.includes('系统设置') && s.includes('防火墙')) {
    return 'System Settings -> Network -> Firewall; access Sunshine / SSH via mesh IP only'
  }
  const replaced = s
    .replace(/（保持不变）/g, '(unchanged)')
    .replace(/\(保持不变\)/g, '(unchanged)')
    .replace(/公用网络/g, 'Public')
    .replace(/专用网络/g, 'Private')
    .replace(/公用/g, 'Public')
    .replace(/专用/g, 'Private')
    .replace(/已开启|已启用/g, 'Enabled')
    .replace(/已关闭|未启用/g, 'Disabled')
    .replace(/未放行|已拦截/g, 'Blocked')
    .replace(/已放行/g, 'Allowed')
    .replace(/未配置/g, 'Not set')
    .replace(/未知/g, 'Unknown')
    .replace(/仅限组网/g, 'Mesh only')
    .replace(/仅组网/g, 'Mesh only')
    .replace(/全部接口/g, 'All interfaces')
  return CJK_RE.test(replaced) ? 'See CLI preview (`tongle fix preview`)' : replaced
}

const ShieldIcon = () => (
  <svg viewBox="0 0 24 24" className="size-4 shrink-0" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
    <path d="M12 8v4" />
    <path d="M12 16h.01" />
  </svg>
)

const ChevronIcon = ({ open }: { open: boolean }) => (
  <svg
    viewBox="0 0 24 24"
    className={`size-4 shrink-0 transition-transform duration-200 ${open ? 'rotate-180' : ''}`}
    fill="none"
    stroke="currentColor"
    strokeWidth="1.75"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="m6 9 6 6 6-6" />
  </svg>
)

export function HardeningPanel({ isLive, redact, lang, apiPost, onCopy }: HardeningPanelProps) {
  const t = I18N[lang]
  const en = lang === 'en'

  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [data, setData] = useState<FixPreviewResponse | null>(null)
  const fetchedRedactRef = useRef<boolean | null>(null)

  const loadPreview = useCallback(
    async (wantRedact: boolean) => {
      setLoading(true)
      setError('')
      try {
        const res = await apiPost('/api/fix/preview', { redact: wantRedact })
        const json: FixPreviewResponse = await res.json()
        setData(json)
        fetchedRedactRef.current = wantRedact
      } catch (err) {
        setError(err instanceof Error ? err.message : t.hardError)
      } finally {
        setLoading(false)
      }
    },
    [apiPost, t.hardError]
  )

  useEffect(() => {
    if (!isLive || !open) return
    if (fetchedRedactRef.current !== redact) {
      loadPreview(redact)
    }
  }, [isLive, open, redact, loadPreview])

  if (!isLive) return null

  const plans = data?.plans || []

  return (
    <section
      id="hardening-preview"
      className="mt-4 rounded-[28px] border border-black/10 bg-white/95 shadow-[0_12px_36px_rgba(0,0,0,0.04)] dark:border-white/[0.09] dark:bg-[#0B0C0F]/95"
    >
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full cursor-pointer items-center justify-between gap-4 rounded-[28px] border-0 bg-transparent px-6 py-5 text-left transition hover:bg-black/[0.015] sm:px-7 dark:hover:bg-white/[0.015]"
      >
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="m-0 text-[15.5px] font-semibold tracking-[-0.01em] text-neutral-950 dark:text-white">
              {t.hardTitle}
            </h2>
            <span className="font-mono-num rounded-full border border-black/10 px-2.5 py-0.5 text-[10.5px] font-medium tracking-[0.06em] text-neutral-500 uppercase dark:border-white/12 dark:text-neutral-400">
              READ-ONLY
            </span>
          </div>
          <p className="mt-1 mb-0 text-[13px] text-neutral-500 dark:text-neutral-400">{t.hardDesc}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2 text-[12px] font-medium text-neutral-600 dark:text-neutral-300">
          <span className="hidden sm:inline">{open ? t.hardClose : t.hardOpen}</span>
          <ChevronIcon open={open} />
        </div>
      </button>

      {open && (
        <div className="border-t border-black/[0.07] px-6 pt-4 pb-6 sm:px-7 sm:pb-7 dark:border-white/[0.07]">
          {/* Permanent read-only shield banner */}
          <div className="flex items-center gap-2.5 rounded-[14px] border border-black/[0.08] bg-black/[0.025] px-3.5 py-2.5 text-[12.5px] text-neutral-700 dark:border-white/[0.08] dark:bg-white/[0.03] dark:text-neutral-300">
            <ShieldIcon />
            <span>{t.hardShield}</span>
          </div>

          {loading && (
            <div className="py-8 text-center text-[13px] text-neutral-500 dark:text-neutral-400">
              {t.hardLoading}
            </div>
          )}

          {!loading && error && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[16px] border border-red-500/25 bg-red-500/[0.05] px-4 py-3 text-[13px] text-red-700 dark:border-red-400/25 dark:bg-red-500/[0.08] dark:text-red-300">
              <span>{error}</span>
              <button
                type="button"
                onClick={() => loadPreview(redact)}
                className="cursor-pointer rounded-full border border-red-500/35 bg-transparent px-3 py-1 text-[12px] font-medium text-inherit transition hover:bg-red-500/10"
              >
                {t.hardRetry}
              </button>
            </div>
          )}

          {!loading && !error && plans.length === 0 && (
            <div className="py-8 text-center text-[13px] text-neutral-500 dark:text-neutral-400">
              {t.hardEmpty}
            </div>
          )}

          {!loading && !error && plans.length > 0 && (
            <div className="mt-4 flex flex-col gap-4">
              {plans.map((plan) => {
                const loc = localizePlanText(plan, lang)
                const allKeys = Array.from(
                  new Set([...Object.keys(plan.before || {}), ...Object.keys(plan.after || {})])
                )
                const tagText = plan.manual_only
                  ? t.hardManual
                  : plan.needed
                    ? t.hardNeeded
                    : t.hardReady
                const tagClass = plan.manual_only
                  ? 'border-black/14 bg-black/[0.04] text-neutral-600 dark:border-white/16 dark:bg-white/[0.05] dark:text-neutral-300'
                  : plan.needed
                    ? 'border-amber-500/35 bg-amber-500/[0.08] text-amber-800 dark:border-amber-400/35 dark:bg-amber-400/10 dark:text-amber-300'
                    : 'border-[#0A6CFF]/30 bg-[#0A6CFF]/[0.08] text-[#0A6CFF] dark:border-[#78B4FF]/35 dark:bg-[#78B4FF]/10 dark:text-[#78B4FF]'

                return (
                  <article
                    key={plan.id}
                    className="rounded-[20px] border border-black/[0.08] bg-black/[0.015] p-4 sm:p-5 dark:border-white/[0.08] dark:bg-white/[0.02]"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2.5">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="m-0 text-[14.5px] font-semibold text-neutral-950 dark:text-white">
                            {loc.title}
                          </h3>
                          <span className={`font-mono-num rounded-full border px-2 py-0.5 text-[10.5px] font-medium ${tagClass}`}>
                            {tagText}
                          </span>
                          {plan.requires_admin && (
                            <span className="font-mono-num rounded-full border border-black/12 px-2 py-0.5 text-[10.5px] text-neutral-500 dark:border-white/14 dark:text-neutral-400">
                              {t.hardAdminNote}
                            </span>
                          )}
                        </div>
                        <p className="mt-1.5 mb-0 text-[13px] leading-[1.6] text-neutral-600 dark:text-neutral-400">
                          {loc.summary}
                        </p>
                      </div>
                    </div>

                    {/* Before -> After side-by-side table */}
                    {allKeys.length > 0 ? (
                      <div className="mt-3.5 overflow-hidden rounded-[14px] border border-black/[0.07] bg-white/80 dark:border-white/[0.07] dark:bg-[#06070A]/80">
                        <div className="hidden grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)] gap-3 border-b border-black/[0.07] px-3.5 py-2 text-[11px] font-medium tracking-[0.04em] text-neutral-500 uppercase sm:grid dark:border-white/[0.07] dark:text-neutral-400">
                          <span>{t.hardKeyCol}</span>
                          <span>{t.hardBefore}</span>
                          <span>{t.hardAfter}</span>
                        </div>
                        <div className="divide-y divide-black/[0.06] dark:divide-white/[0.06]">
                          {allKeys.map((key) => {
                            const beforeVal = en
                              ? localizePlanValueEn(plan.before?.[key] || '—')
                              : plan.before?.[key] || '—'
                            const afterVal = en
                              ? localizePlanValueEn(plan.after?.[key] || '—')
                              : plan.after?.[key] || '—'
                            return (
                              <div
                                key={key}
                                className="grid grid-cols-1 gap-1.5 px-3.5 py-2.5 text-[12px] sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)] sm:gap-3"
                              >
                                <span className="font-mono-num break-all text-neutral-500 dark:text-neutral-400">
                                  {key}
                                </span>
                                <span className="font-mono-num break-all text-neutral-700 dark:text-neutral-300">
                                  <span className="mr-1.5 text-[10.5px] text-neutral-400 sm:hidden">{t.hardBefore}:</span>
                                  {beforeVal}
                                </span>
                                <span className="font-mono-num break-all font-medium text-neutral-950 dark:text-white">
                                  <span className="mr-1.5 text-[10.5px] text-neutral-400 sm:hidden">{t.hardAfter}:</span>
                                  {afterVal}
                                </span>
                              </div>
                            )
                          })}
                        </div>
                      </div>
                    ) : (
                      <div className="mt-3 text-[12px] text-neutral-500 dark:text-neutral-400">{t.hardNoDiff}</div>
                    )}

                    {/* CLI Copy Actions */}
                    <div className="mt-3.5 flex flex-wrap items-center gap-2">
                      {!plan.manual_only && plan.cli_apply && (
                        <button
                          type="button"
                          onClick={() => onCopy(plan.cli_apply, t.hardCopiedCmd)}
                          className="cursor-pointer rounded-full border border-neutral-950 bg-neutral-950 px-3.5 py-1.5 text-[12px] font-medium text-white transition hover:opacity-85 dark:border-white dark:bg-white dark:text-neutral-950"
                        >
                          {t.hardCopyApply}
                        </button>
                      )}
                      {plan.cli_restore && (
                        <button
                          type="button"
                          onClick={() => onCopy(plan.cli_restore, t.hardCopiedCmd)}
                          className="cursor-pointer rounded-full border border-black/14 bg-white px-3.5 py-1.5 text-[12px] font-medium text-neutral-800 transition hover:border-black/30 dark:border-white/16 dark:bg-white/[0.06] dark:text-neutral-200 dark:hover:border-white/30"
                        >
                          {t.hardCopyRestore}
                        </button>
                      )}
                    </div>

                    {/* Raw apply commands */}
                    {plan.apply_cmds && plan.apply_cmds.length > 0 && (
                      <div className="mt-3 overflow-hidden rounded-[12px] border border-white/10 bg-[#050608] text-neutral-100">
                        <div className="border-b border-white/[0.08] px-3.5 py-2 text-[11px] font-medium text-neutral-400">
                          {t.hardRawCmds}
                        </div>
                        <div className="divide-y divide-white/[0.06]">
                          {plan.apply_cmds.map((cmd, idx) => (
                            <div
                              key={`${plan.id}-cmd-${idx}`}
                              className="flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5"
                            >
                              <code className="font-mono-num min-w-0 flex-1 break-all text-[12px] leading-[1.5] text-neutral-100">
                                {cmd.display}
                              </code>
                              <button
                                type="button"
                                onClick={() => onCopy(cmd.display, t.hardCopiedCmd)}
                                className="shrink-0 cursor-pointer rounded-md border border-white/20 bg-white/[0.06] px-2.5 py-0.5 text-[11px] font-medium text-white transition hover:border-white/40 hover:bg-white/15"
                              >
                                {t.hardCopyCmd}
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </article>
                )
              })}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
