/// <reference types="vite/client" />
import { invoke, isTauri } from '@tauri-apps/api/core'
import { useEffect, useRef, useState } from 'react'

export type Profile = {
  id: string
  name: string
  server: string
  port: number
  protocol: string
  transport?: { network: string } | null
  tls?: boolean
  reality_public_key?: string | null
  flow?: string | null
  country?: string
  city?: string
  flag?: string
}
export type Log = { timestamp: string; level: string; message: string }
type Status = 'Disconnected' | 'Connecting' | 'Connected' | 'Disconnecting'
type Snapshot = { status: Status; profileId: string | null; download: number; upload: number }
export type Sample = [number, number]
export const demo = import.meta.env.DEV && !isTauri()
const empty: Snapshot = { status: 'Disconnected', profileId: null, download: 0, upload: 0 }
const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

const examples = !demo
  ? []
  : [
      ['jp', 'Япония', 'Токио', 'Vless', 'xhttp', 'reality'],
      ['nl', 'Нидерланды', 'Амстердам', 'Vless', 'tcp', 'reality'],
      ['de', 'Германия', 'Франкфурт', 'Wireguard', '', ''],
      ['fi', 'Финляндия', 'Хельсинки', 'Trojan', 'grpc', 'tls'],
      ['us', 'США', 'Нью-Йорк', 'Vmess', 'ws', 'tls'],
      ['sg', 'Сингапур', 'Сингапур', 'Hysteria', 'hysteria', 'tls'],
      ['gb', 'Великобритания', 'Лондон', 'Vless', 'tcp', 'tls'],
      ['fr', 'Франция', 'Париж', 'Shadowsocks', 'tcp', ''],
    ].map(
      ([flag, country, city, protocol, network, security]): Profile => ({
        id: flag,
        name: country,
        country,
        city,
        flag,
        server: flag + '.example.org',
        port: 443,
        protocol,
        transport: { network },
        tls: security === 'tls',
        reality_public_key: security === 'reality' ? 'demo' : null,
      }),
    )
const latencies: Record<string, number> = !demo
  ? {}
  : { jp: 38, nl: 54, de: 62, fi: 47, us: 126, sg: 94, gb: 74, fr: 68 }
const labels: Record<string, string> = {
  Vless: 'VLESS',
  Vmess: 'VMess',
  Wireguard: 'WireGuard',
  Hysteria: 'Hysteria 2',
  Masque: 'MASQUE',
  Http: 'HTTP',
  Socks: 'SOCKS5',
  Trojan: 'Trojan',
  Shadowsocks: 'Shadowsocks',
}
export function protocol(p: Profile) {
  return labels[p.protocol] ?? p.protocol
}
export function details(p: Profile) {
  const net = p.transport?.network
  return [
    protocol(p),
    net && !['hysteria', 'masque'].includes(net) && p.protocol !== 'Wireguard' && net.toUpperCase(),
    p.reality_public_key ? 'REALITY' : p.tls && 'TLS',
    p.flow === 'xtls-rprx-vision' ? 'Vision' : p.flow,
  ]
    .filter(Boolean)
    .join(' · ')
}
export function clock(seconds: number) {
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map((n) => String(n).padStart(2, '0'))
    .join(':')
}
export function usePreference<T>(name: string, initial: T) {
  const key = 'tunk.' + (demo ? 'preview.' : '') + name
  const [value, set] = useState<T>(() => {
    try {
      return JSON.parse(localStorage.getItem(key) ?? 'null') ?? initial
    } catch {
      return initial
    }
  })
  useEffect(() => {
    try {
      localStorage.setItem(key, JSON.stringify(value))
    } catch {
      /* ephemeral preferences */
    }
  }, [key, value])
  return [value, set] as const
}
function sample(i: number): Sample {
  const r = (k: number) => Math.abs((Math.sin(k * 13.791) * 43758.54) % 1)
  return [
    Math.round((4.8 + 1.65 * Math.sin(i / 3) + 1.25 * Math.cos(i / 1.51) + 3.4 * r(i)) * 1e6),
    Math.round((0.55 + 1.1 * r(i + 80) + 0.55 * Math.cos(i / 1.9)) * 1e6),
  ]
}
function newLog(message: string): Log {
  return { message, timestamp: new Date().toLocaleTimeString('ru-RU'), level: 'INFO' }
}
const initial: Snapshot = demo ? { ...empty, profileId: 'jp', status: 'Connected' } : empty

export function useClient() {
  const [profiles, setProfiles] = useState<Profile[]>(demo ? examples : [])
  const [snapshot, setSnapshot] = useState(initial)
  const [logs, setLogs] = useState<Log[]>(() =>
    demo ? [newLog('Предпросмотр интерфейса. Сеть устройства не изменена.')] : [],
  )
  const [history, setHistory] = useState<Sample[]>(() =>
    Array.from({ length: 61 }, (_, i) => (demo ? sample(i) : [0, 0])),
  )
  const [seconds, setSeconds] = useState(demo ? 1092 : 0)
  const [pings, setPings] = useState<Record<string, number | null>>(demo ? latencies : {})
  const [testing, setTesting] = useState<string[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const previous = useRef({ ...empty, time: performance.now() })
  const since = useRef(demo ? Date.now() - 1092000 : 0)
  const revision = useRef(0)
  const current = profiles.find((p) => p.id === snapshot.profileId)
  const connected = snapshot.status === 'Connected'
  const locked = busy || snapshot.status === 'Connecting' || snapshot.status === 'Disconnecting'

  useEffect(() => {
    let cancelled = false
    let timer: ReturnType<typeof setTimeout>
    let index = 61
    async function poll() {
      const version = revision.current
      try {
        const [next, entries] = demo
          ? [snapshot, null]
          : await Promise.all([invoke<Snapshot>('get_dashboard'), invoke<Log[]>('get_logs')])
        if (cancelled || revision.current !== version) return
        if (entries) setLogs(entries)
        if (!demo) setSnapshot(next)
        const now = performance.now()
        const last = previous.current
        const elapsed = Math.max(0.1, (now - last.time) / 1000)
        let point: Sample = [0, 0]
        if (next.status === 'Connected') {
          if (!since.current) since.current = Date.now()
          if (demo) point = sample(index++)
          else if (last.status === 'Connected' && last.profileId === next.profileId) {
            point = [
              Math.max(0, next.download - last.download) / elapsed,
              Math.max(0, next.upload - last.upload) / elapsed,
            ]
          }
        } else since.current = 0
        setSeconds(since.current ? Math.floor((Date.now() - since.current) / 1000) : 0)
        previous.current = { ...next, time: now }
        setHistory((old) => [...old.slice(1), point])
      } catch {
        if (!cancelled) setError('Нет связи с приложением TunK. Проверьте, запущен ли клиент.')
      } finally {
        if (!cancelled) timer = setTimeout(poll, 1000)
      }
    }
    if (!demo)
      invoke<Profile[]>('get_profiles')
        .then((list) => {
          if (!cancelled) setProfiles(list)
        })
        .catch(() => {
          if (!cancelled) setError('Не удалось загрузить профили.')
        })
    void poll()
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [demo ? snapshot : null])

  function record(message: string) {
    setLogs((old) => [...old.slice(-99), newLog(message)])
  }
  async function act(task: () => Promise<void>) {
    if (locked) return false
    setBusy(true)
    setError('')
    revision.current++
    try {
      await task()
      return true
    } catch (e) {
      setError(String(e))
      return false
    } finally {
      revision.current++
      setBusy(false)
    }
  }
  async function toggle() {
    return act(async () => {
      if (demo) {
        setSnapshot((old) => ({ ...old, status: connected ? 'Disconnecting' : 'Connecting' }))
        await delay(550)
        record(connected ? 'Демо-сеанс завершён' : 'Демо-сеанс запущен')
      } else await invoke('toggle_vpn', { enable: !connected })
      setSnapshot((old) => ({ ...old, status: connected ? 'Disconnected' : 'Connected' }))
    })
  }
  async function select(p: Profile) {
    return act(async () => {
      if (connected) {
        if (!demo) await invoke('toggle_vpn', { enable: false })
        setSnapshot((old) => ({ ...old, status: 'Disconnected' }))
        since.current = 0
      }
      if (!demo) await invoke('set_profile', { profileId: p.id })
      setSnapshot({ ...empty, profileId: p.id })
      if (demo) record('Выбран сервер — ' + p.name)
      if (connected) {
        if (!demo) await invoke('toggle_vpn', { enable: true })
        else await delay(350)
        setSnapshot({ ...empty, status: 'Connected', profileId: p.id })
      }
    })
  }
  async function importList(url: string) {
    return act(async () => {
      const list = demo ? examples : await invoke<Profile[]>('add_subscription', { url })
      setProfiles(list)
      setPings(demo ? latencies : {})
      setSnapshot(empty)
      if (demo) record('Загружены демонстрационные профили')
    })
  }
  async function test(list: Profile[]) {
    if (testing.length) return
    setTesting(list.map((p) => p.id))
    for (const p of list) {
      let ping: number | null = null
      try {
        if (demo) {
          await delay(260)
          ping = latencies[p.id] + Math.floor(Math.random() * 9) - 4
        } else ping = await invoke<number>('test_profile_connection', { profileId: p.id })
      } catch (e) {
        if (list.length === 1) setError(String(e))
      }
      setPings((old) => ({ ...old, [p.id]: ping }))
      setTesting((old) => old.filter((id) => id !== p.id))
    }
  }
  async function clear() {
    return act(async () => {
      if (!demo) await invoke('clear_logs')
      setLogs([])
    })
  }
  return {
    profiles,
    current,
    connected,
    locked,
    status: snapshot.status,
    logs,
    history,
    seconds,
    pings,
    testing,
    error,
    setError,
    toggle,
    select,
    importList,
    test,
    clear,
  }
}
