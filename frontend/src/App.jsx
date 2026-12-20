import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  LayoutDashboard, ShieldCheck, ScanLine, MessageSquareText, Mail,
  History, Settings, LogOut, Sun, Moon, Menu, X, Upload,
  Camera, AlertTriangle, CheckCircle2, Clock3, Trash2, Eye, EyeOff
} from 'lucide-react'
import { Html5Qrcode } from 'html5-qrcode'
import { api, getToken } from './api'

const NAV = [
  ['dashboard', LayoutDashboard, 'Overview'],
  ['url', ScanLine, 'URL Scanner'],
  ['qr', Camera, 'QR Protection'],
  ['message', MessageSquareText, 'Message Scanner'],
  ['screenshot', Upload, 'Screenshot OCR'],
  ['email', Mail, 'Email Scanner'],
  ['history', History, 'Scan History'],
  ['settings', Settings, 'Settings'],
]

function StatusBadge({ status }) {
  const value = status || 'UNVERIFIED'
  return <span className={`badge ${value.toLowerCase()}`}>{value}</span>
}

function ResultCard({ result, title = 'Analysis result' }) {
  if (!result) return null
  const status = result.status || result.overall_status || 'UNVERIFIED'
  return (
    <section className={`result-card ${status.toLowerCase()}`}>
      <div className="result-head">
        <div>
          <p className="eyebrow">{title}</p>
          <StatusBadge status={status} />
        </div>
        {typeof result.risk_score === 'number'
          ? <div className="score"><strong>{result.risk_score}</strong><span>/100 risk</span></div>
          : <div className="score"><strong>—</strong><span>unverified</span></div>}
      </div>
      <div className="reason-list">
        {(result.reasons || []).map((reason, index) => (
          <div className="reason" key={index}><AlertTriangle size={15} /> <span>{reason}</span></div>
        ))}
      </div>
      {result.url_results?.length > 0 && (
        <div className="url-results">
          {result.url_results.map((item, index) => (
            <div key={index}><code>{item.url}</code><StatusBadge status={item.status} /></div>
          ))}
        </div>
      )}
    </section>
  )
}

function AuthScreen({ onAuthenticated }) {
  const [mode, setMode] = useState('login')
  const [showPassword, setShowPassword] = useState(false)
  const [form, setForm] = useState({ name: '', email: '', password: '' })
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  async function submit(event) {
    event.preventDefault()
    setError('')
    setLoading(true)
    try {
      const data = mode === 'login'
        ? await api.login({ email: form.email, password: form.password })
        : await api.register(form)
      localStorage.setItem('mcpd_token', data.access_token)
      localStorage.setItem('mcpd_user', JSON.stringify(data.user))
      onAuthenticated(data.user)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-brand">
        <div className="brand-mark"><ShieldCheck /></div>
        <p className="eyebrow">AI threat intelligence</p>
        <h1>MCPD</h1>
        <p>Multi-Channel Phishing Defender</p>
      </section>
      <section className="auth-panel">
        <div className="auth-tabs">
          <button className={mode === 'login' ? 'active' : ''} onClick={() => setMode('login')}>Sign in</button>
          <button className={mode === 'register' ? 'active' : ''} onClick={() => setMode('register')}>Create account</button>
        </div>
        <form onSubmit={submit}>
          {mode === 'register' && (
            <label>Full name<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required /></label>
          )}
          <label>Email address<input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></label>
          <label>Password
            <div className="password-wrap">
              <input type={showPassword ? 'text' : 'password'} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required minLength={8} />
              <button type="button" onClick={() => setShowPassword(!showPassword)}>{showPassword ? <EyeOff /> : <Eye />}</button>
            </div>
          </label>
          {error && <div className="error-banner">{error}</div>}
          <button className="primary" disabled={loading}>{loading ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}</button>
        </form>
      </section>
    </main>
  )
}

function UrlScanner({ saveResult }) {
  const [url, setUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  async function scan(event) {
    event.preventDefault()
    setError('')
    setResult(null)
    let normalized = url.trim()
    if (!/^https?:\/\//i.test(normalized)) normalized = `https://${normalized}`
    try {
      new URL(normalized)
    } catch {
      setError('Enter a valid HTTP or HTTPS URL.')
      return
    }
    setLoading(true)
    try {
      const data = await api.analyzeUrl(normalized, 'url')
      setResult(data)
      await saveResult({ status: data.status, risk_score: data.risk_score, phishing_probability: data.phishing_probability, reasons: data.reasons, url_results: data.url_results || [data], scanned_urls: [normalized], input_text: normalized, channel: 'url' })
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">Threat analysis</p><h1>URL Scanner</h1></div></header>
      <form className="scanner-form" onSubmit={scan}>
        <label>Website URL</label>
        <div className="scan-input">
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/login" required />
          <button className="primary" disabled={loading}>{loading ? 'Scanning…' : 'Analyze URL'}</button>
        </div>
      </form>
      {loading && <div className="loading-line"><span /></div>}
      {error && <div className="error-banner">{error}</div>}
      <ResultCard result={result} />
    </section>
  )
}

function QrScanner({ saveResult }) {
  const readerRef = useRef(null)
  const scannerRef = useRef(null)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [scanning, setScanning] = useState(false)

  async function startCamera() {
    setError('')
    setScanning(true)
    try {
      scannerRef.current = new Html5Qrcode('qr-reader')
      await scannerRef.current.start(
        { facingMode: 'environment' },
        { fps: 10, qrbox: { width: 250, height: 250 } },
        async (decoded) => {
          await scannerRef.current.stop()
          setScanning(false)
          await analyze(decoded)
        },
      )
    } catch (err) {
      setScanning(false)
      setError('Camera access is unavailable. Upload a QR image instead.')
    }
  }

  async function analyze(url) {
    try {
      const data = await api.analyzeUrl(url, 'qr')
      setResult(data)
      await saveResult({ status: data.status, risk_score: data.risk_score, phishing_probability: data.phishing_probability, reasons: data.reasons, url_results: data.url_results || [data], scanned_urls: [url], input_text: url, channel: 'qr' })
    } catch (err) {
      setError(err.message)
    }
  }

  async function upload(event) {
    const file = event.target.files?.[0]
    if (!file) return
    setError('')
    try {
      const extracted = await api.extractQr(file)
      await analyze(extracted.url)
    } catch (err) {
      setError(err.message)
    }
  }

  useEffect(() => () => {
    if (scannerRef.current?.isScanning) scannerRef.current.stop().catch(() => {})
  }, [])

  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">QR protection</p><h1>Scan QR code</h1></div></header>
      <div className="qr-grid">
        <div className="card qr-card">
          <div id="qr-reader" ref={readerRef} />
          <div className="button-row">
            <button className="primary" onClick={startCamera} disabled={scanning}>{scanning ? 'Scanning…' : 'Open camera'}</button>
            <label className="secondary button"><Upload size={17} /> Upload QR<input type="file" accept="image/*" onChange={upload} /></label>
          </div>
        </div>
        <div>{error && <div className="error-banner">{error}</div>}<ResultCard result={result} /></div>
      </div>
    </section>
  )
}

function TextScanner({ kind, saveResult }) {
  const isEmail = kind === 'email'
  const [subject, setSubject] = useState('')
  const [text, setText] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  async function analyze(event) {
    event.preventDefault()
    setError('')
    setResult(null)
    setLoading(true)
    const message = isEmail ? `Subject: ${subject}\n\n${text}` : text
    try {
      const data = await api.analyzeMessage(message)
      setResult(data)
      await saveResult({ status: data.status, risk_score: data.risk_score, phishing_probability: data.phishing_probability, reasons: data.reasons, url_results: data.url_results || [], scanned_urls: data.scanned_urls || [], input_text: message, channel: kind })
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">{isEmail ? 'Mail safety' : 'Content analysis'}</p><h1>{isEmail ? 'Email Scanner' : 'Message Scanner'}</h1></div></header>
      <form className="text-form" onSubmit={analyze}>
        {isEmail && <label>Subject<input value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="Account security notice" /></label>}
        <label>{isEmail ? 'Email body' : 'Suspicious message'}<textarea value={text} onChange={(e) => setText(e.target.value)} placeholder={isEmail ? 'Paste the email content…' : 'Paste message text; a URL is not required…'} required /></label>
        <button className="primary" disabled={loading}>{loading ? 'Analyzing…' : 'Analyze content'}</button>
      </form>
      {error && <div className="error-banner">{error}</div>}
      <ResultCard result={result} />
    </section>
  )
}

function ScreenshotScanner({ saveResult }) {
  const [text, setText] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [preview, setPreview] = useState('')

  async function analyze(file) {
    setError('')
    setResult(null)
    setLoading(true)
    setPreview(URL.createObjectURL(file))
    let recognized = ''
    try {
      const data = await api.extractScreenshot(file)
      recognized = data.text
    } catch (err) {
      setError(err.message)
    }
    setText(recognized)
    if (recognized) {
      try {
        const data = await api.analyzeMessage(recognized)
        setResult(data)
        await saveResult({ status: data.status, risk_score: data.risk_score, phishing_probability: data.phishing_probability, reasons: data.reasons, url_results: data.url_results || [], scanned_urls: data.scanned_urls || [], input_text: recognized, channel: 'screenshot' })
      } catch (err) {
        setError(err.message)
      }
    }
    setLoading(false)
  }

  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">Visual analysis</p><h1>Screenshot Scanner</h1></div></header>
      <div className="screenshot-grid">
        <div className="card upload-card">
          {preview ? <img src={preview} alt="Screenshot preview" /> : <Upload size={36} />}
          <label className="secondary button">Choose screenshot<input type="file" accept="image/*" onChange={(e) => e.target.files?.[0] && analyze(e.target.files[0])} /></label>
        </div>
        <div>
          {loading && <div className="loading-line"><span /></div>}
          {error && <div className="error-banner">{error}</div>}
          {text && <label className="ocr-text">Recognized text<textarea value={text} onChange={(e) => setText(e.target.value)} /></label>}
          <ResultCard result={result} />
        </div>
      </div>
    </section>
  )
}

function Dashboard({ scans, health }) {
  const counts = useMemo(() => ({
    total: scans.length,
    SAFE: scans.filter((s) => s.status === 'SAFE').length,
    SUSPICIOUS: scans.filter((s) => s.status === 'SUSPICIOUS').length,
    PHISHING: scans.filter((s) => s.status === 'PHISHING').length,
  }), [scans])
  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">Security overview</p><h1>Good morning</h1></div><div className={`health-pill ${health?.model_loaded ? 'online' : ''}`}><span />{health?.model_loaded ? 'AI engine connected' : 'Backend unavailable'}</div></header>
      <div className="stat-grid">
        <div className="stat-card"><span>Total scans</span><strong>{counts.total}</strong><ScanLine /></div>
        <div className="stat-card safe"><span>Safe</span><strong>{counts.SAFE}</strong><CheckCircle2 /></div>
        <div className="stat-card suspicious"><span>Suspicious</span><strong>{counts.SUSPICIOUS}</strong><AlertTriangle /></div>
        <div className="stat-card phishing"><span>Phishing</span><strong>{counts.PHISHING}</strong><ShieldCheck /></div>
      </div>
      <div className="dashboard-grid">
        <section className="card activity-card">
          <div className="card-head"><h2>Recent activity</h2><Clock3 /></div>
          {scans.length === 0 ? <div className="empty-state"><ShieldCheck /><p>No scans yet. Start with a URL or message.</p></div> : scans.slice(0, 6).map((scan) => (
            <div className="activity-row" key={scan.id}>
              <div><strong>{scan.channel}</strong><span>{scan.scanned_urls?.[0] || scan.input_text?.slice(0, 45) || 'Scan result'}</span></div>
              <StatusBadge status={scan.status} />
            </div>
          ))}
        </section>
        <section className="card distribution-card">
          <div className="card-head"><h2>Overall security</h2></div>
          <div className="donut" style={{ '--safe': counts.SAFE, '--total': Math.max(counts.total, 1) }}><strong>{counts.total}</strong><span>scans</span></div>
          <div className="legend"><span><i className="safe-dot" />Safe {counts.SAFE}</span><span><i className="suspicious-dot" />Suspicious {counts.SUSPICIOUS}</span><span><i className="phishing-dot" />Phishing {counts.PHISHING}</span></div>
        </section>
      </div>
    </section>
  )
}

function HistoryPage({ scans, refresh }) {
  const [filter, setFilter] = useState('ALL')
  const [selected, setSelected] = useState(null)
  const visible = filter === 'ALL' ? scans : scans.filter((scan) => scan.status === filter)

  async function remove(id) {
    await api.deleteScan(id)
    await refresh()
  }

  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">Private records</p><h1>Scan History</h1></div></header>
      <div className="filter-row">
        {['ALL', 'SAFE', 'SUSPICIOUS', 'PHISHING', 'UNVERIFIED'].map((item) => <button key={item} className={filter === item ? 'active' : ''} onClick={() => setFilter(item)}>{item}</button>)}
      </div>
      <div className="history-card card">
        {visible.length === 0 ? <div className="empty-state"><History /><p>No matching scans.</p></div> : visible.map((scan) => (
          <div className="history-row" key={scan.id}>
            <div className="history-main"><strong>{scan.channel}</strong><span>{scan.scanned_urls?.[0] || scan.input_text?.slice(0, 70) || 'Saved scan'}</span><small>{new Date(scan.created_at).toLocaleString()}</small></div>
            <StatusBadge status={scan.status} />
            <button className="icon-button" title="View details" onClick={() => setSelected(scan)}><Eye /></button>
            <button className="icon-button danger" title="Delete" onClick={() => remove(scan.id)}><Trash2 /></button>
          </div>
        ))}
      </div>
      {selected && <div className="modal-backdrop" onClick={() => setSelected(null)}><div className="modal" onClick={(e) => e.stopPropagation()}><button className="modal-close" onClick={() => setSelected(null)}><X /></button><ResultCard result={{ status: selected.status, risk_score: selected.risk_score, reasons: selected.reasons, url_results: selected.url_results }} /><pre>{JSON.stringify(selected.url_results || [], null, 2)}</pre></div></div>}
    </section>
  )
}

function SettingsPage({ user, logout, theme, setTheme }) {
  return (
    <section className="page">
      <header className="page-head"><div><p className="eyebrow">Preferences</p><h1>Settings</h1></div></header>
      <div className="settings-grid">
        <section className="card settings-card"><h2>Profile</h2><div className="profile-line"><div className="avatar">{user?.name?.[0]?.toUpper() || 'U'}</div><div><strong>{user?.name || 'MCPD User'}</strong><span>{user?.email}</span></div></div></section>
        <section className="card settings-card"><h2>Appearance</h2><div className="theme-toggle"><button className={theme === 'light' ? 'active' : ''} onClick={() => setTheme('light')}><Sun /> Light</button><button className={theme === 'dark' ? 'active' : ''} onClick={() => setTheme('dark')}><Moon /> Dark</button></div></section>
        <section className="card settings-card"><h2>Privacy</h2><p>Scan content is stored only in the user’s private history. Passwords are salted and hashed by the backend.</p><p>Gmail integration requires explicit authorization and is not enabled for account access.</p></section>
        <section className="card settings-card"><h2>Session</h2><button className="secondary logout-button" onClick={logout}><LogOut /> Sign out</button></section>
      </div>
    </section>
  )
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(Boolean(getToken()))
  const [user, setUser] = useState(() => {
    try { return JSON.parse(localStorage.getItem('mcpd_user')) } catch { return null }
  })
  const [page, setPage] = useState('dashboard')
  const [menuOpen, setMenuOpen] = useState(false)
  const [theme, setTheme] = useState(() => localStorage.getItem('mcpd_theme') || 'dark')
  const [scans, setScans] = useState([])
  const [health, setHealth] = useState(null)

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('mcpd_theme', theme)
  }, [theme])

  async function refresh() {
    if (!getToken()) return
    try {
      const [history, healthData] = await Promise.all([api.scans(), api.health()])
      setScans(history.scans || [])
      setHealth(healthData)
    } catch {
      setHealth({ model_loaded: false })
    }
  }

  useEffect(() => { if (authenticated) refresh() }, [authenticated])

  async function saveResult(body) {
    try {
      await api.saveScan(body)
      await refresh()
    } catch (error) {
      // Local analysis remains visible even if private history is unavailable.
      console.warn(error.message)
    }
  }

  function logout() {
    localStorage.removeItem('mcpd_token')
    localStorage.removeItem('mcpd_user')
    setAuthenticated(false)
  }

  if (!authenticated) return <AuthScreen onAuthenticated={(nextUser) => { setUser(nextUser); setAuthenticated(true) }} />

  function renderPage() {
    if (page === 'dashboard') return <Dashboard scans={scans} health={health} />
    if (page === 'url') return <UrlScanner saveResult={saveResult} />
    if (page === 'qr') return <QrScanner saveResult={saveResult} />
    if (page === 'message') return <TextScanner kind="message" saveResult={saveResult} />
    if (page === 'email') return <TextScanner kind="email" saveResult={saveResult} />
    if (page === 'screenshot') return <ScreenshotScanner saveResult={saveResult} />
    if (page === 'history') return <HistoryPage scans={scans} refresh={refresh} />
    return <SettingsPage user={user} logout={logout} theme={theme} setTheme={setTheme} />
  }

  return (
    <div className="app-shell">
      <aside className={menuOpen ? 'sidebar open' : 'sidebar'}>
        <div className="sidebar-brand"><div className="brand-mark small"><ShieldCheck /></div><div><strong>MCPD</strong><span>Defender</span></div><button className="close-menu" onClick={() => setMenuOpen(false)}><X /></button></div>
        <nav>{NAV.map(([id, Icon, label]) => <button key={id} className={page === id ? 'active' : ''} onClick={() => { setPage(id); setMenuOpen(false) }}><Icon /><span>{label}</span></button>)}</nav>
        <button className="sidebar-profile" onClick={() => setPage('settings')}><div className="avatar">{user?.name?.[0]?.toUpperCase() || 'U'}</div><div><strong>{user?.name || 'User'}</strong><span>{user?.email}</span></div></button>
      </aside>
      <main className="main-area">
        <div className="mobile-head"><button onClick={() => setMenuOpen(true)}><Menu /></button><strong>MCPD</strong></div>
        {renderPage()}
      </main>
    </div>
  )
}
