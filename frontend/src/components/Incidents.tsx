import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { isAxiosError } from 'axios'
import api from '../services/api'
import IncidentLifecyclePanel from './IncidentLifecyclePanel'
import './NetworkPanels.css'

type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'false_positive'
interface Incident { id: number; title: string; description: string | null; severity: string; status: IncidentStatus; event_ids: number[]; risk_score: number; created_at: string; resolved_at: string | null }
interface SecurityEvent { id: number; title: string; severity: string; source: string }
interface Summary { total_incidents: number; active_incidents: number; status_counts: Record<string, number> }

export default function Incidents() {
  const [items, setItems] = useState<Incident[]>([])
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [summary, setSummary] = useState<Summary | null>(null)
  const [status, setStatus] = useState('')
  const [revision, setRevision] = useState(0)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState('medium')
  const [risk, setRisk] = useState(0)
  const [selected, setSelected] = useState<number[]>([])
  const [detail, setDetail] = useState<SecurityEvent[] | null>(null)
  const [lifecycleIncident, setLifecycleIncident] = useState<number | null>(null)

  function report(failure: unknown) {
    if (isAxiosError(failure)) {
      const reason: unknown = failure.response?.data?.detail
      setError(typeof reason === 'string' ? reason : reason ? JSON.stringify(reason) : failure.message)
    } else setError(failure instanceof Error ? failure.message : 'Request failed')
  }

  useEffect(() => {
    let active = true
    void Promise.all([
      api.get<Incident[]>('/incidents', { params: { status: status || undefined, limit: 100 } }),
      api.get<SecurityEvent[]>('/security/events', { params: { limit: 100 } }),
      api.get<Summary>('/incidents/summary'),
    ]).then(([incidents, eventData, counts]) => {
      if (!active) return
      setItems(incidents.data); setEvents(eventData.data); setSummary(counts.data); setError('')
    }).catch((failure: unknown) => { if (active) report(failure) })
    return () => { active = false }
  }, [revision, status])

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true); setError(''); setNotice('')
    try {
      const response = await api.post<Incident>('/incidents', { title, description: description || null, severity, risk_score: risk, event_ids: selected })
      setNotice('Incident #' + response.data.id + ' created')
      setTitle(''); setDescription(''); setSelected([]); setRisk(0)
      setRevision(value => value + 1)
    } catch (failure) { report(failure) }
    finally { setBusy(false) }
  }

  async function viewEvents(id: number) {
    try { setDetail((await api.get<SecurityEvent[]>('/incidents/' + id + '/events')).data) }
    catch (failure) { report(failure) }
  }

  return <div className="feature-page">
    <section className="stats-grid">{[['Total Incidents', summary?.total_incidents], ['Active', summary?.active_incidents], ['Resolved', summary?.status_counts.resolved], ['False Positive', summary?.status_counts.false_positive]].map(([name, value]) => <article className="stat-card" key={name}><div className="stat-heading"><span>{name}</span></div><h2>{value ?? '—'}</h2><p>Saved incident records</p></article>)}</section>
    {error && <div className="feature-notice error" role="alert">{error}</div>}
    {notice && <div className="feature-notice" role="status">{notice}</div>}
    <section className="panel"><div className="panel-header"><div><h3>Incident Management</h3><p>Latest 100 incidents · manual investigation workflow</p></div></div>
      <div className="feature-toolbar"><select aria-label="Filter incidents" value={status} onChange={event => setStatus(event.target.value)}><option value="">All statuses</option>{['open', 'investigating', 'resolved', 'false_positive'].map(value => <option key={value}>{value}</option>)}</select><button onClick={() => setRevision(value => value + 1)} disabled={busy}>Refresh incidents</button></div>
      <div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Incident</th><th>Severity / Risk</th><th>Events</th><th>Status</th><th>Created</th></tr></thead><tbody>{items.map(item => <tr key={item.id}><td><strong>#{item.id} {item.title}</strong><small>{item.description}</small></td><td><span className={'inventory-badge ' + item.severity}>{item.severity}</span><small>Risk {item.risk_score}/100</small></td><td><button onClick={() => void viewEvents(item.id)}>{item.event_ids.length} linked events</button></td><td>
  <div className="ilp-table-cell">
    <span className={'ilp-badge ilp-' + item.status}>
      {item.status.replaceAll('_', ' ')}
    </span>
    <button
      type="button"
      disabled={busy}
      onClick={() => setLifecycleIncident(item.id)}
    >
      Manage
    </button>
  </div>
</td><td>{new Date(item.created_at).toLocaleString()}{item.resolved_at && <small>Closed {new Date(item.resolved_at).toLocaleString()}</small>}</td></tr>)}{!items.length && <tr><td colSpan={5}>No incidents match this filter.</td></tr>}</tbody></table></div>
      {detail && <div className="feature-notice"><strong>Linked security events</strong>{detail.map(item => <p key={item.id}>#{item.id} {item.title} · {item.severity} · {item.source}</p>)}{!detail.length && <p>No linked events.</p>}<div className="feature-toolbar"><button onClick={() => setDetail(null)}>Close details</button></div></div>}
    </section>
    {lifecycleIncident !== null && (
      <IncidentLifecyclePanel
        key={lifecycleIncident}
        incidentId={lifecycleIncident}
        refreshKey={revision}
        onClose={() => setLifecycleIncident(null)}
        onUpdated={nextStatus => {
          setNotice(
            'Incident #' + lifecycleIncident
            + ' updated to '
            + nextStatus.replaceAll('_', ' ')
          )
          setRevision(value => value + 1)
        }}
      />
    )}

    <section className="panel"><div className="panel-header"><div><h3>Create Incident</h3><p>Link existing security events for investigation. Firewall remains in dry-run.</p></div></div>
      <form onSubmit={event => void create(event)}>
        <div className="feature-form">
          <label className="wide">Title<input required maxLength={255} value={title} onChange={event => setTitle(event.target.value)} /></label>
          <label>Severity<select value={severity} onChange={event => setSeverity(event.target.value)}>{['critical', 'high', 'medium', 'low', 'info'].map(value => <option key={value}>{value}</option>)}</select></label>
          <label>Risk score (0–100)<input type="number" min={0} max={100} required value={risk} onChange={event => setRisk(Number(event.target.value))} /></label>
          <label className="wide">Description<textarea maxLength={4000} value={description} onChange={event => setDescription(event.target.value)} /></label>
          <div className="wide"><p className="feature-muted">Choose from the latest 100 security events ({selected.length} selected)</p><div className="event-picker">{events.map(item => <label key={item.id}><input type="checkbox" checked={selected.includes(item.id)} onChange={event => setSelected(value => event.target.checked ? [...value, item.id] : value.filter(id => id !== item.id))} />#{item.id} {item.title} · {item.severity}</label>)}{!events.length && <p>No events available. An incident can be created without event links.</p>}</div></div>
        </div><div className="feature-toolbar"><button type="submit" disabled={busy || !title.trim()}>{busy ? 'Saving...' : 'Create incident'}</button></div>
      </form>
    </section>
  </div>
}
