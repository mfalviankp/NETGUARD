import { lazy, Suspense, useEffect, useState } from 'react'
import { ShieldCheck, LayoutDashboard, Network, Activity, ShieldAlert, FolderSearch, Waypoints, Globe, Settings, Server, CircleAlert, Lock, FileText } from 'lucide-react'
import api, { getHealth, getSystemInfo } from './services/api'
import type { HealthResponse, SystemInfo } from './services/api'
import NetworkAssets from './components/NetworkAssets'
import Incidents from './components/Incidents'

import './App.css'

const TrafficMonitor = lazy(() => import('./components/TrafficMonitor'))
const ThreatDetection = lazy(() => import('./components/ThreatDetection'))
const AnomalyDetection = lazy(() => import('./components/AnomalyDetection'))
const EventCorrelation = lazy(() => import('./components/EventCorrelation'))

const navigation = [
  { name: 'Overview', icon: LayoutDashboard }, { name: 'Network Assets', icon: Network },
  { name: 'Traffic Monitor', icon: Activity }, { name: 'Threat Detection', icon: ShieldAlert },
  { name: 'Anomaly Detection', icon: CircleAlert },
  { name: 'Event Correlation', icon: Waypoints },
  { name: 'Incidents', icon: FolderSearch }, { name: 'Network Topology', icon: Waypoints },
  { name: 'Threat Intelligence', icon: Globe }, { name: 'Firewall', icon: Lock },
  { name: 'Reports', icon: FileText }, { name: 'Settings', icon: Settings },
]

function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [system, setSystem] = useState<SystemInfo | null>(null)
  const [status, setStatus] = useState<'connecting' | 'online' | 'offline'>('connecting')
  const [view, setView] = useState('Overview')
  const [counts, setCounts] = useState<{ assets: number; events: number; incidents: number } | null>(null)

  useEffect(() => {
    let active = true
    let loading = false
    async function fetchData() {
      if (loading) return
      loading = true
      try {
        const [healthData, systemData] = await Promise.all([getHealth(), getSystemInfo()])
        if (!active) return
        setHealth(healthData); setSystem(systemData)
        setStatus(healthData.status === 'healthy' ? 'online' : 'offline')
        const [assets, events, incidents] = await Promise.all([
          api.get<{ total_assets: number }>('/network/assets/summary'),
          api.get<{ total_events: number }>('/security/events/summary'),
          api.get<{ active_incidents: number }>('/incidents/summary'),
        ])
        if (active) setCounts({ assets: assets.data.total_assets, events: events.data.total_events, incidents: incidents.data.active_incidents })
      } catch {
        if (active) { setStatus('offline'); setHealth(null); setSystem(null); setCounts(null) }
      } finally { loading = false }
    }
    void fetchData()
    const timer = window.setInterval(() => void fetchData(), 5000)
    return () => { active = false; window.clearInterval(timer) }
  }, [])

  const modules = Object.entries(system?.modules ?? {})
  return <div className="app-layout">
    <aside className="sidebar">
      <div className="brand"><div className="brand-icon"><ShieldCheck size={28} /></div><div><h1>NETGUARD</h1><span>Security Operations</span></div></div>
      <div className="nav-label">WORKSPACE</div>
      <nav className="navigation">{navigation.map(item => {
        const Icon = item.icon
        const enabled = ['Overview', 'Network Assets', 'Traffic Monitor', 'Threat Detection', 'Anomaly Detection', 'Event Correlation', 'Incidents'].includes(item.name)
        return <button key={item.name} className={'nav-item ' + (view === item.name ? 'active' : '')} disabled={!enabled} onClick={() => setView(item.name)} aria-current={view === item.name ? 'page' : undefined} aria-label={item.name} title={enabled ? item.name : 'Coming soon'}><Icon size={19} /><span>{item.name}</span></button>
      })}</nav>
      <div className="sidebar-footer"><span>NETGUARD v{health?.version ?? '0.1.0'}</span><small>Development Edition</small></div>
    </aside>
    <main className="main-content">
      <header className="header"><div><h2>{view === 'Overview' ? 'Security Overview' : view}</h2><p>Network security and threat monitoring platform</p></div><div className={'connection-status ' + status}><span className="status-dot" />{status === 'online' ? 'Backend Online' : status === 'connecting' ? 'Connecting' : 'Backend Offline'}</div></header>
      {view === 'Network Assets' ? <NetworkAssets /> : view === 'Incidents' ? <Incidents /> : view === 'Threat Detection' ? <Suspense fallback={<section className='panel'><p className='empty-state'>Loading threat detection...</p></section>}><ThreatDetection /></Suspense> : view === 'Anomaly Detection' ? <Suspense fallback={<section className='panel'><p className='empty-state'>Loading anomaly detection...</p></section>}><AnomalyDetection /></Suspense> : view === 'Event Correlation' ? <Suspense fallback={<section className='panel'><p className='empty-state'>Loading event correlation...</p></section>}><EventCorrelation /></Suspense> : view === 'Traffic Monitor' ? <Suspense fallback={<section className='panel'><p className='empty-state'>Loading traffic monitor...</p></section>}><TrafficMonitor /></Suspense> : <>
        <section className="welcome-banner"><div><span className="eyebrow">SECURITY OPERATIONS CENTER</span><h2>Welcome to NETGUARD</h2><p>Monitor, detect, investigate, and respond to network security threats.</p></div><ShieldCheck size={85} /></section>
        <section className="stats-grid">
          <article className="stat-card"><div className="stat-heading"><span>Backend Status</span><Server size={21} /></div><h2 className={status === 'online' ? 'green' : ''}>{status === 'online' ? 'Healthy' : status === 'connecting' ? 'Checking' : 'Offline'}</h2><p>FastAPI service</p></article>
          <article className="stat-card"><div className="stat-heading"><span>Network Assets</span><Network size={21} /></div><h2>{counts?.assets ?? '—'}</h2><p>Saved inventory · lab and manual records</p></article>
          <article className="stat-card"><div className="stat-heading"><span>Recorded Events</span><ShieldAlert size={21} /></div><h2>{counts?.events ?? '—'}</h2><p>{counts ? counts.incidents + ' active incidents · Offline IDS available' : 'Event data unavailable'}</p></article>
          <article className="stat-card"><div className="stat-heading"><span>Response Mode</span><Lock size={21} /></div><h2 className="yellow">{system?.response_mode === 'dry_run' ? 'Dry Run' : system?.response_mode ?? 'Unknown'}</h2><p>Firewall not initialized</p></article>
        </section>
        <section className="panel"><div className="panel-header"><div><h3>Security Modules</h3><p>NETGUARD component readiness</p></div><Activity size={22} /></div>{!modules.length ? <p className="empty-state">Module information is unavailable.</p> : <div className="module-grid">{modules.map(([name, moduleStatus]) => <div className="module-card" key={name}><div className="module-icon"><CircleAlert size={22} /></div><div className="module-info"><h4>{name.replaceAll('_', ' ')}</h4><span>{moduleStatus.replaceAll('_', ' ')}</span></div><span className="module-indicator" /></div>)}</div>}</section>
        <section className="panel"><div className="panel-header"><div><h3>System Information</h3><p>Backend configuration and connectivity</p></div><Server size={22} /></div><div className="system-information"><div><span>Application</span><strong>{system?.application ?? 'Unavailable'}</strong></div><div><span>API Version</span><strong>{health?.version ?? 'Unavailable'}</strong></div><div><span>Environment</span><strong>{health?.environment ?? 'Unavailable'}</strong></div><div><span>Last Health Check</span><strong>{health?.timestamp ? new Date(health.timestamp).toLocaleString() : 'Unavailable'}</strong></div></div></section>
      </>}
      <footer className="main-footer">NETGUARD — Authorized Security Laboratory</footer>
    </main>
  </div>
}
export default App



