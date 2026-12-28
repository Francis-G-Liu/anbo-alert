import React, { createContext, useCallback, useContext, useState } from 'react'
import { AlertTriangle, CheckCircle2, Info, X } from 'lucide-react'

type ToastTone = 'success' | 'error' | 'info' | 'warn'

interface ToastItem {
  id: number
  title: string
  detail?: string
  tone: ToastTone
}

interface ToastContextValue {
  push: (title: string, detail?: string, tone?: ToastTone) => void
}

const ToastCtx = createContext<ToastContextValue>({ push: () => {} })

let nextId = 1

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([])

  const push = useCallback((title: string, detail?: string, tone: ToastTone = 'success') => {
    const id = nextId++
    setItems((prev) => [...prev.slice(-3), { id, title, detail, tone }])
    window.setTimeout(() => {
      setItems((prev) => prev.filter((x) => x.id !== id))
    }, 3600)
  }, [])

  return (
    <ToastCtx.Provider value={{ push }}>
      {children}
      <div className="pointer-events-none fixed top-[74px] right-5 z-[100] flex w-[340px] max-w-[calc(100vw-2rem)] flex-col gap-2">
        {items.map((item) => {
          const color =
            item.tone === 'error'
              ? 'var(--danger)'
              : item.tone === 'warn'
                ? 'var(--warn)'
                : item.tone === 'info'
                  ? 'var(--info)'
                  : 'var(--accent-ink)'
          const bg =
            item.tone === 'error'
              ? 'var(--danger-soft)'
              : item.tone === 'warn'
                ? 'var(--warn-soft)'
                : item.tone === 'info'
                  ? 'var(--info-soft)'
                  : 'var(--accent-soft)'
          const Icon = item.tone === 'error' || item.tone === 'warn' ? AlertTriangle : item.tone === 'info' ? Info : CheckCircle2
          return (
            <div
              key={item.id}
              className="surface-card pointer-events-auto flex items-start gap-2.5 p-3 shadow-lg"
              style={{ borderColor: 'var(--border-strong)' }}
            >
              <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-lg" style={{ background: bg, color }}>
                <Icon className="h-3.5 w-3.5" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  {item.title}
                </div>
                {item.detail && (
                  <div className="mt-0.5 break-words text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                    {item.detail}
                  </div>
                )}
              </div>
              <button
                onClick={() => setItems((prev) => prev.filter((x) => x.id !== item.id))}
                className="cursor-pointer rounded p-0.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )
        })}
      </div>
    </ToastCtx.Provider>
  )
}

export function useToast() {
  return useContext(ToastCtx)
}
