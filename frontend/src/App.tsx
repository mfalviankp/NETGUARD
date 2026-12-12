import { useEffect, useState } from 'react'
import {
  ShieldCheck,
  LayoutDashboard,
  Network,
  Activity,
  ShieldAlert,
  FolderSearch,
  Waypoints,
  Globe,
  Settings,
  Server,
  CircleAlert,
  Lock,
  FileText,
} from 'lucide-react'

import { getHealth, getSystemInfo } from './services/api'
import type { HealthResponse, SystemInfo } from './services/api'

import './App.css'

const navigation = [
  { name: 'Overview', icon: LayoutDashboard },
  { name: 'Network Assets', icon: Network },
  { name: 'Traffic Monitor', icon: Activity },
  { name: 'Threat Detection', icon: ShieldAlert },
  { name: 'Incidents', icon: FolderSearch },
  { name: 'Network Topology', icon: Waypoints },
  { name: 'Threat Intelligence', icon: Globe },
  { name: 'Firewall', icon: Lock },
  { name: 'Reports', icon: FileText },
  { name: 'Settings', icon: Settings },
]

function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [system, setSystem] = useState<SystemInfo | null>(null)
  const [status, setStatus] = useState<
    'connecting' | 'online' | 'offline'
  >('connecting')

  useEffect(() => {
    let active = true
    let loading = false

    const fetchData = async () => {
      if (loading) return
      loading = true

      try {
        const [healthData, systemData] = await Promise.all([
          getHealth(),
          getSystemInfo(),
        ])

        if (!active) return

        setHealth(healthData)
        setSystem(systemData)
        setStatus(
          healthData.status === 'healthy' ? 'online' : 'offline'
        )
      } catch {
        if (!active) return

        setStatus('offline')
        setHealth(null)
        setSystem(null)
      } finally {
        loading = false
      }
    }

    void fetchData()

    const interval = window.setInterval(() => {
      void fetchData()
    }, 5000)

    return () => {
      active = false
      window.clearInterval(interval)
    }
  }, [])

  const modules = Object.entries(system?.modules ?? {})

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={28} />
          </div>

          <div>
            <h1>NETGUARD</h1>
            <span>Security Operations</span>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav className="navigation">
          {navigation.map((item, index) => {
            const Icon = item.icon

            return (
              <button
                key={item.name}
                className={`nav-item ${index === 0 ? 'active' : ''}`}
                disabled={index !== 0}
                aria-current={index === 0 ? 'page' : undefined}
                title={index === 0 ? 'Overview' : 'Coming soon'}
              >
                <Icon size={19} />
                <span>{item.name}</span>
              </button>
            )
          })}
        </nav>

        <div className="sidebar-footer">
          <span>NETGUARD v{health?.version ?? '0.1.0'}</span>
          <small>Development Edition</small>
        </div>
      </aside>

      <main className="main-content">
        <header className="header">
          <div>
            <h2>Security Overview</h2>
            <p>Network security and threat monitoring platform</p>
          </div>

          <div className={`connection-status ${status}`}>
            <span className="status-dot" />

            {status === 'online'
              ? 'Backend Online'
              : status === 'connecting'
                ? 'Connecting'
                : 'Backend Offline'}
          </div>
        </header>

        <section className="welcome-banner">
          <div>
            <span className="eyebrow">SECURITY OPERATIONS CENTER</span>
            <h2>Welcome to NETGUARD</h2>
            <p>
              Monitor, detect, investigate, and respond to
              network security threats.
            </p>
          </div>

          <ShieldCheck size={85} />
        </section>

        <section className="stats-grid">
          <article className="stat-card">
            <div className="stat-heading">
              <span>Backend Status</span>
              <Server size={21} />
            </div>

            <h2 className={status === 'online' ? 'green' : ''}>
              {status === 'online'
                ? 'Healthy'
                : status === 'connecting'
                  ? 'Checking'
                  : 'Offline'}
            </h2>

            <p>FastAPI service</p>
          </article>

          <article className="stat-card">
            <div className="stat-heading">
              <span>Network Assets</span>
              <Network size={21} />
            </div>

            <h2>—</h2>
            <p>Discovery not initialized</p>
          </article>

          <article className="stat-card">
            <div className="stat-heading">
              <span>Detected Threats</span>
              <ShieldAlert size={21} />
            </div>

            <h2>—</h2>
            <p>IDS not initialized</p>
          </article>

          <article className="stat-card">
            <div className="stat-heading">
              <span>Response Mode</span>
              <Lock size={21} />
            </div>

            <h2 className="yellow">
              {system?.response_mode === 'dry_run'
                ? 'Dry Run'
                : system?.response_mode ?? 'Unknown'}
            </h2>

            <p>Firewall not initialized</p>
          </article>
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h3>Security Modules</h3>
              <p>NETGUARD component readiness</p>
            </div>

            <Activity size={22} />
          </div>

          {modules.length === 0 ? (
            <p className="empty-state">
              Module information is unavailable.
            </p>
          ) : (
            <div className="module-grid">
              {modules.map(([name, moduleStatus]) => (
                <div className="module-card" key={name}>
                  <div className="module-icon">
                    <CircleAlert size={22} />
                  </div>

                  <div className="module-info">
                    <h4>{name.replaceAll('_', ' ')}</h4>
                    <span>{moduleStatus.replaceAll('_', ' ')}</span>
                  </div>

                  <span className="module-indicator" />
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h3>System Information</h3>
              <p>Backend configuration and connectivity</p>
            </div>

            <Server size={22} />
          </div>

          <div className="system-information">
            <div>
              <span>Application</span>
              <strong>{system?.application ?? 'Unavailable'}</strong>
            </div>

            <div>
              <span>API Version</span>
              <strong>{health?.version ?? 'Unavailable'}</strong>
            </div>

            <div>
              <span>Environment</span>
              <strong>{health?.environment ?? 'Unavailable'}</strong>
            </div>

            <div>
              <span>Last Health Check</span>
              <strong>
                {health?.timestamp
                  ? new Date(health.timestamp).toLocaleString()
                  : 'Unavailable'}
              </strong>
            </div>
          </div>
        </section>

        <footer className="main-footer">
          NETGUARD — Authorized Security Laboratory
        </footer>
      </main>
    </div>
  )
}

export default App