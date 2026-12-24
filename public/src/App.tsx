import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  CircleAlert,
  Clock3,
  FileText,
  Globe2,
  LayoutGrid,
  LoaderCircle,
  Moon,
  Plus,
  Power,
  RefreshCw,
  Search,
  Server,
  Settings2,
  ShieldCheck,
  ShieldOff,
  Star,
  Sun,
  Trash2,
  X,
  ArrowUpDown,
  FlaskConical,
  Radio,
} from 'lucide-react'
import { clock, demo, details, protocol, useClient, usePreference, type Profile, type Sample } from './client'
import '@fontsource-variable/nunito'
import '@fontsource/poppins/latin-800.css'
import '@fontsource/space-mono/latin-400.css'
import { countryCode } from './country'
import './style.css'

type Page = 'Обзор' | 'Серверы' | 'Журнал'
const pages = [
  ['Обзор', LayoutGrid],
  ['Серверы', Globe2],
  ['Журнал', FileText],
] as const
const statusText = {
  Connected: 'Подключено',
  Connecting: 'Подключение',
  Disconnecting: 'Отключение',
  Disconnected: 'Отключено',
}
const flagFiles = import.meta.glob('../../node_modules/flag-icons/flags/1x1/{jp,nl,de,fi,us,sg,gb,fr}.svg', {
  eager: true,
  import: 'default',
}) as Record<string, string>
const flags = Object.fromEntries(Object.entries(flagFiles).map(([path, url]) => [path.slice(-6, -4), url]))
const scenes = import.meta.glob('./scenes/*.webp', { eager: true, import: 'default' }) as Record<
  string,
  string
>
function Landscape({ profile }: { profile?: Profile }) {
  const code = profile ? countryCode(profile) : ''
  const image = scenes[`./scenes/${code}.webp`] ?? scenes['./scenes/sea.webp']
  const [layers, setLayers] = useState([image])
  useEffect(() => {
    if (image === layers[layers.length - 1]) return
    const next = new Image()
    next.onload = () => setLayers([layers[layers.length - 1], image])
    next.src = image
    return () => { next.onload = null }
  }, [image, layers])
  return (
    <div aria-hidden className="landscape">
      {layers.map((url) => (
        <div key={url} style={{ backgroundImage: `url("${url}")` }} />
      ))}
    </div>
  )
}

function Flag({ profile }: { profile: Profile }) {
  const code = countryCode(profile)
  return (
    <span className="flag" aria-hidden>
      {flags[code] ? <img alt="" src={flags[code]} /> : <Globe2 size={18} />}
    </span>
  )
}
function name(p: Profile) {
  return p.name.replace(/\p{Regional_Indicator}{2}/gu, '').trim() || p.server
}
function Dialog({ title, close, children }: { title: string; close: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-labelledby="modal-title"
      onCancel={close}
      onClick={(e) => {
        if (e.target === e.currentTarget) close()
      }}
    >
      <div className="modal-body">
        <div className="line">
          <h2 id="modal-title">{title}</h2>
          <button className="icon" aria-label="Закрыть" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  )
}
function Traffic({ history, active }: { history: Sample[]; active: boolean }) {
  const [range, setRange] = useState(60)
  const data = history.slice(-range - 1)
  const max = Math.max(1000, ...data.flat()) * 1.12
  const [cursor, setCursor] = useState<number | null>(null)
  const index = Math.min(range, cursor ?? range)
  const values = cursor !== null || active ? data[index] : [0, 0]
  const paths = [0, 1].map((k) =>
    data
      .map((sample, i) => (i ? 'L' : 'M') + (i * 600) / range + ' ' + (99 - (96 * sample[k]) / max))
      .join(' '),
  )
  return (
    <section className="card traffic">
      <div className="line">
        <h2>Трафик</h2>
        <label className="period">
          <select
            aria-label="Период графика"
            value={range}
            onChange={(e) => {
              setRange(+e.target.value)
              setCursor(null)
            }}
          >
            <option value="60">За минуту</option>
            <option value="30">За 30 секунд</option>
            <option value="15">За 15 секунд</option>
          </select>
          <ChevronDown size={16} />
        </label>
      </div>
      <div className="rates">
        {[ArrowDown, ArrowUp].map((Icon, i) => (
          <div key={i}>
            <span className="arrow">
              <Icon size={18} />
            </span>
            <div>
              <small>{i ? 'Отдача' : 'Загрузка'}</small>
              <strong>
                {((values[i] * 8) / 1e6).toLocaleString('ru-RU', {
                  minimumFractionDigits: 2,
                  maximumFractionDigits: 2,
                })}{' '}
                <span>Мбит/с</span>
              </strong>
            </div>
          </div>
        ))}
      </div>
      <svg
        className="graph"
        role="img"
        aria-label={'Скорость за последние ' + range + ' секунд'}
        viewBox="0 0 600 100"
        preserveAspectRatio="none"
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect()
          setCursor(Math.max(0, Math.round(((e.clientX - r.left) * range) / r.width)))
        }}
        onPointerLeave={() => setCursor(null)}
      >
        {[12, 54, 98].map((y) => (
          <path key={y} d={'M0 ' + y + 'h600'} stroke="var(--line)" strokeDasharray="4 5" />
        ))}
        {paths.map((d, i) => (
          <g key={i} style={{ color: i ? 'var(--violet)' : 'var(--cyan)' }}>
            <defs>
              <linearGradient id={'fade' + i} x1="0" x2="0" y1="0" y2="1">
                <stop stopColor="currentColor" stopOpacity=".23" />
                <stop offset="100%" stopColor="currentColor" stopOpacity=".01" />
              </linearGradient>
            </defs>
            <path d={d + 'L600 100H0Z'} fill={'url(#fade' + i + ')'} />
            <path
              d={d}
              fill="none"
              stroke="currentColor"
              vectorEffect="non-scaling-stroke"
              strokeWidth="2.3"
              strokeLinejoin="round"
            />
          </g>
        ))}
        {cursor !== null && (
          <path d={'M' + (index * 600) / range + ' 0v100'} stroke="currentColor" strokeDasharray="3 3" />
        )}
      </svg>
      <div className="axis">
        <span>−{range} с</span>
        <span>{cursor !== null && index < range ? '−' + (range - index) + ' с' : ''}</span>
        <span>Сейчас</span>
      </div>
    </section>
  )
}

export default function App() {
  const c = useClient()
  const [page, setPage] = useState<Page>('Обзор')
  const [modal, setModal] = useState<'settings' | 'import' | null>(null)
  const [switching, setSwitching] = useState(false)
  const [query, setQuery] = useState('')
  const [onlyStars, setOnlyStars] = useState(false)
  const [stars, setStars] = usePreference<string[]>('stars', demo ? ['jp', 'de'] : [])
  const [sort, setSort] = usePreference('sort', 'list')
  const [dark, setDark] = usePreference('dark', false)
  const [privateMode, setPrivateMode] = usePreference('privacy', false)
  const [level, setLevel] = useState('Все')
  const [input, setInput] = useState('')
  const [logQuery, setLogQuery] = useState('')
  const current = c.current
  const list = c.profiles.filter(
    (p) =>
      (!onlyStars || stars.includes(p.id)) &&
      [p.name, p.city, details(p), privateMode ? '' : p.server]
        .join(' ')
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  )
  if (sort === 'ping') list.sort((a, b) => (c.pings[a.id] ?? Infinity) - (c.pings[b.id] ?? Infinity))
  if (sort === 'name') list.sort((a, b) => a.name.localeCompare(b.name, 'ru'))
  function close() {
    setInput('')
    setModal(null)
    c.setError('')
  }
  function showImport() {
    c.setError('')
    setModal('import')
  }
  async function choose(p: Profile) {
    if (c.locked) return
    if (p.id !== current?.id) {
      setSwitching(c.connected)
      const selected = await c.select(p)
      setSwitching(false)
      if (!selected) return
    }
    setPage('Обзор')
  }
  async function submit() {
    if (await c.importList(input.trim())) {
      setStars([])
      setQuery('')
      setOnlyStars(false)
      close()
    }
  }
  const alert = c.error && (
    <div role="alert" className="error">
      <CircleAlert size={18} />
      <span>{c.error}</span>
      <button aria-label="Скрыть ошибку" className="icon" onClick={() => c.setError('')}>
        <X size={18} />
      </button>
    </div>
  )
  const logs = c.logs
    .filter(
      (item) =>
        (level === 'Все' || item.level === level) &&
        item.message.toLowerCase().includes(logQuery.toLowerCase()),
    )
    .reverse()
  return (
    <div className={'shell' + (dark ? ' dark' : '')}>
      <header>
        <div className="bar">
          <button className="brand" onClick={() => setPage('Обзор')} aria-label="TunK — обзор">
            <svg viewBox="0 0 40 40" width="38" height="38" aria-hidden>
              <rect width="40" height="40" rx="13" fill="#d946ef" />
              <path d="M8 11H34L29 17H22L18 31H11L15 17H6Z" fill="white" />
              <path d="m25 20 7 0-10 11z" fill="#FDE047" />
            </svg>
            TunK
          </button>
          <nav aria-label="Разделы">
            {pages.map(([title, Icon]) => (
              <button
                key={title}
                aria-current={page === title ? 'page' : undefined}
                onClick={() => setPage(title)}
              >
                <Icon size={18} />
                {title}
              </button>
            ))}
          </nav>
          <div className="tools">
            {demo && (
              <span className="demo" title="Тестовые данные. VPN не запускается.">
                <FlaskConical size={16} />
                Демо
              </span>
            )}
            <button
              className="icon"
              aria-label={dark ? 'Светлая тема' : 'Тёмная тема'}
              onClick={() => setDark(!dark)}
            >
              {dark ? <Sun /> : <Moon />}
            </button>
            <button className="icon" aria-label="Настройки" onClick={() => setModal('settings')}>
              <Settings2 />
            </button>
          </div>
        </div>
      </header>
      <main>
        {!modal && alert}
        <div className={page === 'Обзор' ? 'dashboard' : 'single'}>
          {page === 'Обзор' && (
            <div className="left">
              <section className="hero">
                <Landscape profile={current} />
                <div className="line">
                  <span role="status" className={'status' + (!switching && c.connected ? ' on' : '')}>
                    {switching ? <RefreshCw size={18} /> : c.connected ? <ShieldCheck size={18} /> : <ShieldOff size={18} />}
                    {switching ? 'Переключение' : statusText[c.status]}
                  </span>
                  <span className="time">
                    <Clock3 size={16} />
                    {clock(c.seconds)}
                  </span>
                </div>
                <div className="hero-footer">
                  {current ? (
                    <>
                      <div key={current.id} className="destination">
                        <Flag profile={current} />
                        <h1>{current.city || name(current)}</h1>
                      </div>
                      <div key={current.id + '-details'} className="subtitle">
                        {current.country && (
                          <>
                            {current.country}
                            <i />
                          </>
                        )}
                        {details(current)}
                      </div>
                    </>
                  ) : (
                    <>
                      <h1>{c.profiles.length ? 'Выберите сервер' : 'Первое подключение'}</h1>
                      <div className="subtitle">
                        {c.profiles.length
                          ? 'Выберите профиль из списка серверов'
                          : 'Добавьте ссылку или конфигурацию Xray'}
                      </div>
                    </>
                  )}
                  <button
                    className="primary connect"
                    disabled={c.locked}
                    onClick={() =>
                      current || c.connected
                        ? void c.toggle()
                        : c.profiles.length
                          ? setPage('Серверы')
                          : showImport()
                    }
                  >
                    {c.locked ? (
                      <LoaderCircle className="spin" />
                    ) : current ? (
                      <Power size={20} />
                    ) : c.profiles.length ? (
                      <Server />
                    ) : (
                      <Plus />
                    )}
                    {switching ? 'Переключение…' : c.connected
                      ? 'Отключить'
                      : current
                        ? 'Подключить'
                        : c.profiles.length
                          ? 'Выбрать сервер'
                          : 'Добавить сервер'}
                  </button>
                </div>
              </section>
              <Traffic history={c.history} active={c.connected} />
            </div>
          )}
          {page !== 'Журнал' ? (
            <section className="card servers">
              <div className="line">
                <h2>
                  Серверы <span className="count">{c.profiles.length}</span>
                </h2>
                <button className="add" onClick={showImport}>
                  <Plus size={18} />
                  Импорт
                </button>
              </div>
              {c.profiles.length > 0 && (
                <>
                  <label className="search">
                    <Search size={18} />
                    <input
                      aria-label="Поиск серверов"
                      placeholder="Страна, город или протокол"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                    />
                    {query && (
                      <button aria-label="Очистить поиск" onClick={() => setQuery('')}>
                        <X size={18} />
                      </button>
                    )}
                  </label>
                  <div className="filters">
                    <button aria-pressed={!onlyStars} onClick={() => setOnlyStars(false)}>
                      Все
                    </button>
                    <button aria-pressed={onlyStars} onClick={() => setOnlyStars(true)}>
                      <Star size={16} />
                      Избранные
                    </button>
                    <label className="sort icon" title="Сортировка">
                      <ArrowUpDown size={18} />
                      <select
                        aria-label="Сортировка серверов"
                        value={sort}
                        onChange={(e) => setSort(e.target.value)}
                      >
                        <option value="list">По порядку</option>
                        <option value="ping">По задержке</option>
                        <option value="name">По названию</option>
                      </select>
                    </label>
                  </div>
                </>
              )}
              <div className="rows">
                {list.map((p) => {
                  const selected = current?.id === p.id,
                    starred = stars.includes(p.id),
                    ping = c.pings[p.id]
                  return (
                    <div key={p.id} className={'row' + (selected ? ' selected' : '')}>
                      <button
                        className="pick"
                        aria-pressed={selected}
                        onClick={() => choose(p)}
                        disabled={c.locked}
                      >
                        <Flag profile={p} />
                        <span className="info">
                          <strong>
                            {name(p)}
                            {selected && <Check size={16} />}
                          </strong>
                          <small>
                            {p.city && p.city !== p.name ? p.city + ' · ' + protocol(p) : details(p)}
                          </small>
                          {page === 'Серверы' && !privateMode && (
                            <small className="address">
                              {p.server}:{p.port}
                            </small>
                          )}
                        </span>
                      </button>
                      <button
                        className="ping"
                        disabled={!!c.testing.length}
                        onClick={() => void c.test([p])}
                        title="Проверить задержку"
                        aria-label={`Проверить задержку — ${name(p)}${ping != null ? ', ' + ping + ' мс' : ''}`}
                      >
                        {c.testing[0] === p.id ? (
                          <LoaderCircle className="spin" size={16} />
                        ) : ping == null ? (
                          ping === null ? (
                            'Ошибка'
                          ) : (
                            <Radio size={18} />
                          )
                        ) : (
                          <>
                            <span className={'bars ' + (ping < 80 ? 'good' : ping < 150 ? 'fair' : 'poor')}>
                              <i />
                              <i />
                              <i />
                              <i />
                            </span>
                            {ping} мс
                          </>
                        )}
                      </button>
                      <button
                        aria-label={'Избранное — ' + p.name}
                        aria-pressed={starred}
                        className="star icon"
                        onClick={() =>
                          setStars(starred ? stars.filter((id) => id !== p.id) : [...stars, p.id])
                        }
                      >
                        <Star size={18} />
                      </button>
                    </div>
                  )
                })}
                {!list.length && (
                  <div className="empty">
                    <Server size={32} />
                    <strong>
                      {!c.profiles.length
                        ? 'Список серверов пуст'
                        : query
                          ? 'Ничего не найдено'
                          : 'Нет избранных серверов'}
                    </strong>
                    <span>
                      {!c.profiles.length
                        ? 'Импортируйте профили для подключения'
                        : query
                          ? 'Попробуйте другое название'
                          : 'Нажмите звезду рядом с сервером'}
                    </span>
                    {!!c.profiles.length && (
                      <button
                        className="add"
                        onClick={() => {
                          setQuery('')
                          setOnlyStars(false)
                        }}
                      >
                        Показать все
                      </button>
                    )}
                  </div>
                )}
              </div>
              {!!c.profiles.length && (
                <button
                  className="refresh"
                  disabled={!!c.testing.length || !list.length}
                  onClick={() => void c.test(list)}
                >
                  <RefreshCw size={18} />
                  {c.testing.length ? 'Проверка…' : 'Проверить задержку'}
                </button>
              )}
            </section>
          ) : (
            <section className="card journal">
              <div className="line">
                <h2>Журнал событий</h2>
                <button className="add" disabled={!c.logs.length || c.locked} onClick={() => void c.clear()}>
                  <Trash2 size={18} />
                  Очистить
                </button>
              </div>
              <label className="search">
                <Search size={18} />
                <input
                  aria-label="Поиск по журналу"
                  value={logQuery}
                  placeholder="Поиск по журналу"
                  onChange={(e) => setLogQuery(e.target.value)}
                />
              </label>
              <div className="filters">
                {['Все', 'INFO', 'WARN', 'ERROR'].map((l) => (
                  <button key={l} aria-pressed={l === level} onClick={() => setLevel(l)}>
                    {l}
                  </button>
                ))}
              </div>
              {logs.map((l, i) => (
                <div className="log" key={i}>
                  <time>{l.timestamp}</time>
                  <b className={l.level}>{l.level}</b>
                  <span>{l.message}</span>
                </div>
              ))}
              {!logs.length && (
                <div className="empty">
                  <Activity />
                  Нет событий
                </div>
              )}
            </section>
          )}
        </div>
        {demo && <footer>Деморежим · TunK не меняет настройки сети</footer>}
      </main>
      {modal === 'settings' && (
        <Dialog title="Настройки" close={close}>
          <label className="option">
            Тёмная тема
            <input type="checkbox" checked={dark} onChange={() => setDark(!dark)} />
          </label>
          <label className="option">
            Скрывать адреса в списке серверов
            <input type="checkbox" checked={privateMode} onChange={() => setPrivateMode(!privateMode)} />
          </label>
          <p>TunK 0.1.0 · Xray-core 26.12.22</p>
        </Dialog>
      )}
      {modal === 'import' && (
        <Dialog title={demo ? 'Демо-профили' : 'Импорт серверов'} close={close}>
          {c.connected ? (
            <>
              <p>Перед заменой списка серверов отключите текущее соединение.</p>
              <button className="primary" disabled={c.locked} onClick={() => void c.toggle()}>
                Отключить
              </button>
            </>
          ) : (
            <>
              {demo ? (
                <p>
                  Восстановить восемь демопрофилей? Свои ссылки и JSON можно импортировать в приложении
                  Windows.
                </p>
              ) : (
                <label className="field">
                  Ссылки или JSON Xray
                  <textarea
                    autoFocus
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    placeholder="По одной ссылке на строку или JSON с outbounds"
                    spellCheck={false}
                    autoComplete="off"
                  />
                </label>
              )}
              {!!c.profiles.length && <p>Импорт заменит текущий список и сбросит избранное.</p>}
              <div className="actions">
                <button onClick={close}>Отмена</button>
                <button
                  className="primary"
                  disabled={c.locked || !!c.testing.length || (!demo && !input.trim())}
                  onClick={submit}
                >
                  {c.profiles.length ? 'Заменить список' : 'Импортировать'}
                </button>
              </div>
            </>
          )}
          {alert}
        </Dialog>
      )}
    </div>
  )
}
