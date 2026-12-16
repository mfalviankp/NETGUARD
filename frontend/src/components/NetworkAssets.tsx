import { useEffect, useState } from 'react'
import { isAxiosError } from 'axios'
import { Network, RefreshCw } from 'lucide-react'
import api from '../services/api'
import './NetworkPanels.css'

interface Address { ip_address: string; family: string; network: string; netmask: string }
interface NetworkInterface { index: number; name: string; description: string; mac_address: string | null; is_up: boolean; interface_type: string; mtu: number; dhcp_enabled: boolean; addresses: Address[]; gateways: string[]; dns_servers: string[] }
interface Configuration { interfaces: NetworkInterface[]; lab: { cidr: string; active_ready: boolean; reason: string }; timestamp: string }
interface Asset { id: number; ip_address: string; mac_address: string | null; hostname: string | null; vendor: string | null; device_type: string; status: string; source: string; first_seen: string; last_seen: string | null; risk_score: number | null }
export interface AssetSummary { total_assets: number; status_counts: Record<string, number>; source_counts: Record<string, number> }
interface DiscoveryResult { mode: string; discovered: number; created: number; updated: number; skipped: number; offline: number; completed_at: string }

function message(error: unknown): string {
  if (isAxiosError(error)) {
    const detail: unknown = error.response?.data?.detail
    return typeof detail === 'string' ? detail : error.message
  }
  return error instanceof Error ? error.message : 'Request failed'
}

export default function NetworkAssets() {
  const [assets, setAssets] = useState<Asset[]>([])
  const [summary, setSummary] = useState<AssetSummary | null>(null)
  const [config, setConfig] = useState<Configuration | null>(null)
  const [loadedKey, setLoadedKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<DiscoveryResult | null>(null)
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('')
  const [source, setSource] = useState('')
  const [page, setPage] = useState(0)
  const [revision, setRevision] = useState(0)
  const requestKey = JSON.stringify([query, status, source, page, revision])
  const loading = loadedKey !== requestKey
  const pageSize = 50

  useEffect(() => {
    const timer = window.setInterval(() => setRevision(value => value + 1), 10000)
    return () => window.clearInterval(timer)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    void Promise.all([
      api.get<Asset[]>('/assets', { params: { q: query || undefined, status: status || undefined, source: source || undefined, offset: page * pageSize, limit: pageSize }, signal: controller.signal }),
      api.get<AssetSummary>('/network/assets/summary', { signal: controller.signal }),
      api.get<Configuration>('/network/configuration', { signal: controller.signal }),
    ]).then(([assetData, summaryData, configuration]) => {
      if (controller.signal.aborted) return
      setAssets(assetData.data)
      setSummary(summaryData.data)
      setConfig(configuration.data)
      setError('')
    }).catch((failure: unknown) => {
      if (!controller.signal.aborted) setError(message(failure))
    }).finally(() => { if (!controller.signal.aborted) setLoadedKey(requestKey) })
    return () => controller.abort()
  }, [query, status, source, page, revision, requestKey])

  async function discover(mode: 'synthetic' | 'active') {
    setBusy(true)
    setError('')
    try {
      const response = await api.post<DiscoveryResult>('/network/discovery', { mode, cidr: '192.168.50.0/24' }, { timeout: 120000 })
      setResult(response.data)
      setPage(0)
      setRevision(value => value + 1)
    } catch (failure) { setError(message(failure)) }
    finally { setBusy(false) }
  }

  return <div className="feature-page">
    <section className="stats-grid">
      {[['Total Assets', summary?.total_assets], ['Online', summary?.status_counts.online], ['Offline', summary?.status_counts.offline], ['Synthetic', summary?.source_counts.synthetic]].map(([name, value]) => <article className="stat-card" key={name}><div className="stat-heading"><span>{name}</span><Network size={19} /></div><h2>{value ?? '—'}</h2><p>Saved inventory</p></article>)}
    </section>
    {error && <div className="feature-notice error" role="alert">{error}. Displayed data may be stale.</div>}
    <section className="panel">
      <div className="panel-header"><div><h3>Authorized Lab Discovery</h3><p>192.168.50.0/24 · Firewall Dry Run</p></div><span className="inventory-badge">{config?.lab.active_ready ? 'Lab ready' : 'Synthetic mode'}</span></div>
      <p>{config?.lab.reason ?? 'Checking local lab configuration...'}</p>
      <div className="feature-toolbar">
        <button onClick={() => void discover('synthetic')} disabled={busy || loading}>Load synthetic lab data</button>
        <button onClick={() => void discover('active')} disabled={busy || loading || !config?.lab.active_ready} title={config?.lab.reason}>Discover isolated lab</button>
        <button onClick={() => setRevision(value => value + 1)} disabled={loading}><RefreshCw size={16} /> Refresh</button>
        <span aria-live="polite">{busy ? 'Synchronizing assets...' : loading ? 'Refreshing...' : config ? 'Updated ' + new Date(config.timestamp).toLocaleTimeString() : ''}</span>
      </div>
      <p className="feature-muted">Synthetic records are labeled and do not send network packets. Device classification uses hostname hints. Unknown vendors remain unknown; the offline OUI map currently covers common virtual adapters.</p>
      {result && <div className="feature-notice" role="status">{result.mode}: {result.discovered} observed · {result.created} created · {result.updated} updated · {result.offline} offline · {result.skipped} preserved.</div>}
    </section>
    <section className="panel">
      <div className="panel-header"><div><h3>Network Assets</h3><p>IP, MAC, identity, source, and last observation</p></div></div>
      <div className="feature-toolbar">
        <input aria-label="Search assets" placeholder="Search IP, hostname, or MAC" value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} />
        <select aria-label="Filter asset status" value={status} onChange={event => { setStatus(event.target.value); setPage(0) }}><option value="">All statuses</option>{['online', 'offline', 'unknown'].map(value => <option key={value}>{value}</option>)}</select>
        <select aria-label="Filter asset source" value={source} onChange={event => { setSource(event.target.value); setPage(0) }}><option value="">All sources</option>{['manual', 'synthetic', 'lab_discovery'].map(value => <option key={value}>{value}</option>)}</select>
      </div>
      <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Device / IP</th><th>MAC / Vendor</th><th>Type</th><th>Status</th><th>Source</th><th>Last Seen</th></tr></thead><tbody>
        {assets.map(asset => <tr key={asset.id}><td><strong>{asset.hostname ?? 'Unknown host'}</strong><small>{asset.ip_address}</small></td><td><code>{asset.mac_address ?? 'Unknown'}</code><small>{asset.vendor ?? 'Unknown vendor'}</small></td><td>{asset.device_type}</td><td><span className={'inventory-badge ' + asset.status}>{asset.status}</span></td><td><span className="inventory-badge">{asset.source}</span></td><td>{asset.last_seen ? new Date(asset.last_seen).toLocaleString() : 'Not observed'}</td></tr>)}
        {!assets.length && <tr><td colSpan={6}>{loading ? 'Loading assets...' : 'No assets match. Load synthetic lab data to test the pipeline.'}</td></tr>}
      </tbody></table></div>
      <div className="feature-toolbar"><button disabled={page === 0 || loading} onClick={() => setPage(value => value - 1)}>Previous</button><span>Page {page + 1} · {assets.length} records</span><button disabled={assets.length < pageSize || loading} onClick={() => setPage(value => value + 1)}>Next</button></div>
      <p className="feature-muted">Offline means no response in the last completed discovery. A failed discovery leaves previous asset statuses unchanged.</p>
    </section>
    <section className="panel"><div className="panel-header"><div><h3>Local Network Interfaces</h3><p>Read-only configuration detection · no Wi-Fi scanning</p></div></div>
      <div className="interface-grid">{config?.interfaces.map(item => <article className="interface-card" key={item.index}><div className="feature-toolbar"><strong>{item.name}</strong><span className={'inventory-badge ' + (item.is_up ? 'online' : 'offline')}>{item.is_up ? 'Up' : 'Down'}</span></div><p>{item.description}</p><dl><dt>Type / MTU</dt><dd>{item.interface_type} / {item.mtu}</dd><dt>MAC</dt><dd>{item.mac_address ?? 'Unavailable'}</dd><dt>Addresses</dt><dd>{item.addresses.map(address => <div key={address.ip_address}>{address.ip_address} · {address.network}</div>)}</dd><dt>Gateway</dt><dd>{item.gateways.join(', ') || 'None'}</dd><dt>DNS</dt><dd>{item.dns_servers.join(', ') || 'None'}</dd><dt>DHCP</dt><dd>{item.dhcp_enabled ? 'Enabled' : 'Disabled'}</dd></dl></article>)}</div>
    </section>
  </div>
}
