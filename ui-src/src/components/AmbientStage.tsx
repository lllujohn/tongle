import { useEffect, useRef } from 'react'
import type { Severity } from '@/lib/diagnostics'

interface Meteor {
  x: number
  y: number
  ux: number
  uy: number
  speed: number
  tailLen: number
  headRadius: number
  alpha: number
  tier: 'hero' | 'mid' | 'far'
  delay: number
  life?: number
  maxLife?: number
  maxAlpha?: number
  accent?: boolean
}

export function AmbientStage({
  isDark,
  paused,
  worst,
}: {
  isDark: boolean
  paused: boolean
  worst: Severity
}) {
  const stageRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const pausedRef = useRef(paused)
  const worstRef = useRef(worst)
  const isDarkRef = useRef(isDark)

  pausedRef.current = paused
  worstRef.current = worst
  isDarkRef.current = isDark

  useEffect(() => {
    const canvas = canvasRef.current
    const host = stageRef.current
    if (!canvas || !host) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    let w = 0
    let h = 0
    let raf = 0
    let lastTs = 0
    let meteors: Meteor[] = []

    const spawn = (tier: 'hero' | 'mid' | 'far', spread: boolean): Meteor => {
      const angle = (154 + (Math.random() - 0.5) * 4) * (Math.PI / 180)
      const ux = Math.cos(angle)
      const uy = Math.sin(angle)
      const cfg =
        tier === 'hero'
          ? { speed: 460 + Math.random() * 140, tailLen: 220 + Math.random() * 90, headRadius: 1.45, alpha: 0.58, delay: Math.random() * 3.0 }
          : tier === 'mid'
            ? { speed: 300 + Math.random() * 100, tailLen: 130 + Math.random() * 60, headRadius: 1.05, alpha: 0.38, delay: Math.random() * 1.6 }
            : { speed: 190 + Math.random() * 70, tailLen: 75 + Math.random() * 40, headRadius: 0.75, alpha: 0.22, delay: Math.random() * 1.2 }

      const x = spread ? w * (0.1 + Math.random() * 0.95) : Math.random() < 0.65 ? w * (0.25 + Math.random() * 0.85) : w + 40
      const y = spread ? h * (0.05 + Math.random() * 0.85) : Math.random() < 0.65 ? -40 : h * (Math.random() * 0.6)
      return { x, y, ux, uy, ...cfg, tier, delay: spread ? 0 : cfg.delay, accent: tier === 'mid' && Math.random() < 0.14 }
    }

    const seed = () => {
      meteors = [
        spawn('hero', true),
        spawn('mid', true),
        spawn('mid', true),
        spawn('mid', false),
        spawn('far', true),
        spawn('far', true),
        spawn('far', false),
      ]
    }

    const drawOne = (m: Meteor) => {
      const dark = isDarkRef.current
      const tailX = m.x - m.ux * m.tailLen
      const tailY = m.y - m.uy * m.tailLen
      const localAlpha = m.alpha * (dark ? 1 : 0.45)
      if (localAlpha < 0.03) return

      let rgb = dark ? '228, 232, 238' : '40, 44, 52'
      if (m.accent) {
        if (worstRef.current === 'fail') rgb = dark ? '255, 105, 97' : '217, 32, 24'
        else if (worstRef.current === 'warn') rgb = dark ? '255, 196, 76' : '184, 80, 0'
      }

      const nx = -m.uy
      const ny = m.ux
      const r = m.headRadius
      const grad = ctx.createLinearGradient(tailX, tailY, m.x, m.y)
      grad.addColorStop(0, `rgba(${rgb}, 0)`)
      grad.addColorStop(0.55, `rgba(${rgb}, ${(localAlpha * 0.2).toFixed(3)})`)
      grad.addColorStop(0.9, `rgba(${rgb}, ${(localAlpha * 0.65).toFixed(3)})`)
      grad.addColorStop(1, dark ? `rgba(255, 255, 255, ${Math.min(1, localAlpha * 1.1).toFixed(3)})` : `rgba(24, 24, 27, ${localAlpha.toFixed(3)})`)

      ctx.fillStyle = grad
      ctx.beginPath()
      ctx.moveTo(tailX, tailY)
      ctx.lineTo(m.x + nx * r, m.y + ny * r)
      ctx.arc(m.x, m.y, r, Math.atan2(ny, nx), Math.atan2(-ny, -nx), false)
      ctx.closePath()
      ctx.fill()
    }

    const render = (ts: number) => {
      if (w === 0 || h === 0) return
      const dt = lastTs ? Math.min(0.05, (ts - lastTs) * 0.001) : 0.016
      lastTs = ts
      ctx.clearRect(0, 0, w, h)

      for (let i = 0; i < meteors.length; i++) {
        const m = meteors[i]
        if (!pausedRef.current) {
          if (m.delay > 0) {
            m.delay -= dt
            continue
          }
          m.x += m.ux * m.speed * dt
          m.y += m.uy * m.speed * dt
          const tx = m.x - m.ux * m.tailLen
          const ty = m.y - m.uy * m.tailLen
          if (tx < -80 || ty > h + 80) {
            meteors[i] = spawn(m.tier, false)
            continue
          }
        } else if (m.delay > 0) {
          continue
        }
        drawOne(m)
      }

      if (!pausedRef.current) {
        raf = requestAnimationFrame(render)
      }
    }

    const layout = () => {
      const rect = host.getBoundingClientRect()
      w = Math.max(320, Math.round(rect.width))
      h = Math.max(480, Math.round(rect.height))
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      canvas.width = Math.round(w * dpr)
      canvas.height = Math.round(h * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      if (meteors.length === 0) seed()
      render(0)
    }

    layout()
    const ro = 'ResizeObserver' in window ? new ResizeObserver(layout) : null
    ro?.observe(host)
    window.addEventListener('resize', layout)
    if (!pausedRef.current) raf = requestAnimationFrame(render)

    return () => {
      cancelAnimationFrame(raf)
      ro?.disconnect()
      window.removeEventListener('resize', layout)
    }
  }, [paused])

  return (
    <div ref={stageRef} aria-hidden className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
      {/* Pure monochrome studio backdrop — zero purple/cyan neon fog */}
      <div
        className="absolute inset-0 transition-colors duration-300"
        style={{
          background: isDark
            ? 'radial-gradient(ellipse 80% 55% at 50% -10%, rgba(255,255,255,0.055) 0%, transparent 65%), linear-gradient(180deg, #050506 0%, #08090B 55%, #050507 100%)'
            : 'radial-gradient(ellipse 85% 55% at 50% -10%, rgba(0,0,0,0.035) 0%, transparent 65%), linear-gradient(180deg, #F5F5F7 0%, #FAFAFC 55%, #F2F2F5 100%)',
        }}
      />

      {/* Precision fading optical grid — single CSS layer (zero DOM bloat for glass snapshots) */}
      <div
        className="absolute top-0 left-1/2 h-[864px] w-[1728px] -translate-x-1/2"
        style={{
          backgroundImage: isDark
            ? 'linear-gradient(to right, rgba(255,255,255,0.032) 1px, transparent 1px), linear-gradient(to bottom, rgba(255,255,255,0.032) 1px, transparent 1px)'
            : 'linear-gradient(to right, rgba(0,0,0,0.038) 1px, transparent 1px), linear-gradient(to bottom, rgba(0,0,0,0.038) 1px, transparent 1px)',
          backgroundSize: '48px 48px',
          maskImage: 'radial-gradient(ellipse 54% 70% at 50% 18%, #000 12%, transparent 74%)',
          WebkitMaskImage: 'radial-gradient(ellipse 54% 70% at 50% 18%, #000 12%, transparent 74%)',
        }}
      />

      {/* Subtle silver-white trackless meteor canvas */}
      <canvas ref={canvasRef} data-glass-skip="" className="absolute inset-0 h-full w-full" />
    </div>
  )
}
