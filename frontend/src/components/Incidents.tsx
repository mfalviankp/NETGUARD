import {
  lazy,
  Suspense,
  useEffect,
  useState,
} from 'react'

import type { FormEvent } from 'react'

import { isAxiosError } from 'axios'

import api from '../services/api'

import IncidentLifecyclePanel from './IncidentLifecyclePanel'
import IncidentTimelinePanel from './IncidentTimelinePanel'
import IncidentRiskAssessmentPanel from './IncidentRiskAssessmentPanel'
import IncidentInvestigationNotesPanel from './IncidentInvestigationNotesPanel'

import './NetworkPanels.css'


// ==========================================
// Incident Analytics Dashboard — 8.6.2
// ==========================================

const IncidentDashboard = lazy(
  () => import('./IncidentDashboard')
)


// ==========================================
// Incident types
// ==========================================

type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'resolved'
  | 'false_positive'


interface Incident {

  id: number

  title: string

  description: string | null

  severity: string

  status: IncidentStatus

  event_ids: number[]

  risk_score: number

  created_at: string

  resolved_at: string | null

}


interface SecurityEvent {

  id: number

  title: string

  severity: string

  source: string

}


const incidentStatuses: IncidentStatus[] = [

  'open',

  'investigating',

  'resolved',

  'false_positive',

]


const severityLevels = [

  'critical',

  'high',

  'medium',

  'low',

  'info',

]


// ==========================================
// Main Incident Management component
// ==========================================

export default function Incidents() {


  const [items, setItems] =
    useState<Incident[]>([])

  const [events, setEvents] =
    useState<SecurityEvent[]>([])

  const [status, setStatus] =
    useState('')

  const [revision, setRevision] =
    useState(0)

  const [error, setError] =
    useState('')

  const [notice, setNotice] =
    useState('')

  const [busy, setBusy] =
    useState(false)

  const [title, setTitle] =
    useState('')

  const [description, setDescription] =
    useState('')

  const [severity, setSeverity] =
    useState('medium')

  const [risk, setRisk] =
    useState(0)

  const [selected, setSelected] =
    useState<number[]>([])

  const [detail, setDetail] =
    useState<SecurityEvent[] | null>(null)


  // Investigation panels

  const [lifecycleIncident, setLifecycleIncident] =
    useState<number | null>(null)

  const [timelineIncident, setTimelineIncident] =
    useState<number | null>(null)

  const [riskIncident, setRiskIncident] =
    useState<number | null>(null)

  const [notesIncident, setNotesIncident] =
    useState<number | null>(null)


  // ==========================================
  // Error handling
  // ==========================================

  function report(failure: unknown) {

    if (isAxiosError(failure)) {

      const reason: unknown =
        failure.response?.data?.detail

      setError(

        typeof reason === 'string'

          ? reason

          : reason

            ? JSON.stringify(reason)

            : failure.message,

      )

    } else {

      setError(

        failure instanceof Error

          ? failure.message

          : 'Request failed',

      )
    }
  }


  // ==========================================
  // Load incident data
  // ==========================================

  useEffect(() => {

    let active = true

    void Promise.all([

      api.get<Incident[]>('/incidents', {

        params: {

          status: status || undefined,

          limit: 100,

        },

      }),

      api.get<SecurityEvent[]>('/security/events', {

        params: {

          limit: 100,

        },

      }),

    ])

      .then(([incidents, eventData]) => {

        if (!active) return

        setItems(incidents.data)

        setEvents(eventData.data)

        setError('')

      })

      .catch((failure: unknown) => {

        if (active) {

          report(failure)

        }

      })

    return () => {

      active = false

    }

  }, [revision, status])


  // ==========================================
  // Create manual incident
  // ==========================================

  async function create(

    event: FormEvent<HTMLFormElement>,

  ) {

    event.preventDefault()

    setBusy(true)

    setError('')

    setNotice('')

    try {

      const response = await api.post<Incident>(

        '/incidents',

        {

          title,

          description: description || null,

          severity,

          risk_score: risk,

          event_ids: selected,

        },

      )

      setNotice(

        'Incident #' + response.data.id + ' created',

      )

      setTitle('')

      setDescription('')

      setSelected([])

      setRisk(0)

      setRevision(value => value + 1)

    } catch (failure) {

      report(failure)

    } finally {

      setBusy(false)

    }

  }


  // ==========================================
  // View linked security events
  // ==========================================

  async function viewEvents(id: number) {

    try {

      const response = await api.get<SecurityEvent[]>(

        `/incidents/${id}/events`,

      )

      setDetail(response.data)

    } catch (failure) {

      report(failure)

    }

  }


  // ==========================================
  // Frontend rendering
  // ==========================================

  return (

    <div className="feature-page">


      {/* ======================================
          Incident Analytics Dashboard — 8.6.2
          ====================================== */}

      <Suspense

        fallback={

          <section className="panel">

            <p className="empty-state">

              Loading incident dashboard...

            </p>

          </section>

        }

      >

        <IncidentDashboard

          refreshKey={revision}

        />

      </Suspense>


      {/* Error notifications */}

      {error && (

        <div

          className="feature-notice error"

          role="alert"

        >

          {error}

        </div>

      )}


      {/* Success notifications */}

      {notice && (

        <div

          className="feature-notice"

          role="status"

        >

          {notice}

        </div>

      )}


      {/* ======================================
          Incident Management Table
          ====================================== */}

      <section className="panel">


        <div className="panel-header">

          <div>

            <h3>Incident Management</h3>

            <p>

              Latest 100 incidents · manual investigation
              workflow

            </p>

          </div>

        </div>


        {/* Incident filters */}

        <div className="feature-toolbar">

          <select

            aria-label="Filter incidents"

            value={status}

            onChange={event =>

              setStatus(event.target.value)

            }

          >

            <option value="">

              All statuses

            </option>


            {incidentStatuses.map(value => (

              <option

                key={value}

                value={value}

              >

                {value.replaceAll('_', ' ')}

              </option>

            ))}

          </select>


          <button

            type="button"

            onClick={() =>

              setRevision(value => value + 1)

            }

            disabled={busy}

          >

            Refresh incidents

          </button>

        </div>


        {/* Incident table */}

        <div className="inventory-table-wrap">

          <table className="inventory-table">


            <thead>

              <tr>

                <th>Incident</th>

                <th>Severity / Risk</th>

                <th>Events</th>

                <th>Status & Investigation</th>

                <th>Created</th>

              </tr>

            </thead>


            <tbody>

              {items.map(item => (

                <tr key={item.id}>


                  {/* Incident information */}

                  <td>

                    <strong>

                      #{item.id} {item.title}

                    </strong>


                    <small>

                      {item.description}

                    </small>

                  </td>


                  {/* Severity and risk */}

                  <td>

                    <span

                      className={

                        'inventory-badge ' +

                        item.severity

                      }

                    >

                      {item.severity}

                    </span>


                    <small>

                      Risk {item.risk_score}/100

                    </small>

                  </td>


                  {/* Linked security events */}

                  <td>

                    <button

                      type="button"

                      onClick={() =>

                        void viewEvents(item.id)

                      }

                    >

                      {item.event_ids.length} linked events

                    </button>

                  </td>


                  {/* Investigation actions */}

                  <td>

                    <div className="ilp-table-cell">


                      {/* Incident status */}

                      <span

                        className={

                          'ilp-badge ilp-' +

                          item.status

                        }

                      >

                        {item.status.replaceAll('_', ' ')}

                      </span>


                      {/* Lifecycle management */}

                      <button

                        type="button"

                        disabled={busy}

                        onClick={() =>

                          setLifecycleIncident(item.id)

                        }

                      >

                        Manage

                      </button>


                      {/* Investigation timeline */}

                      <button

                        type="button"

                        disabled={busy}

                        onClick={() =>

                          setTimelineIncident(item.id)

                        }

                      >

                        Timeline

                      </button>


                      {/* Risk assessment */}

                      <button

                        type="button"

                        disabled={busy}

                        onClick={() =>

                          setRiskIncident(item.id)

                        }

                      >

                        Risk Assessment

                      </button>


                      {/* Investigation notes */}

                      <button

                        type="button"

                        disabled={busy}

                        onClick={() =>

                          setNotesIncident(item.id)

                        }

                      >

                        Notes

                      </button>


                    </div>

                  </td>


                  {/* Incident timestamps */}

                  <td>

                    {new Date(

                      item.created_at,

                    ).toLocaleString()}


                    {item.resolved_at && (

                      <small>

                        Closed{' '}

                        {new Date(

                          item.resolved_at,

                        ).toLocaleString()}

                      </small>

                    )}

                  </td>


                </tr>

              ))}


              {/* Empty incident list */}

              {items.length === 0 && (

                <tr>

                  <td colSpan={5}>

                    No incidents match this filter.

                  </td>

                </tr>

              )}


            </tbody>

          </table>

        </div>


        {/* Linked event details */}

        {detail && (

          <div className="feature-notice">


            <strong>

              Linked security events

            </strong>


            {detail.map(item => (

              <p key={item.id}>

                #{item.id} {item.title} ·{' '}

                {item.severity} · {item.source}

              </p>

            ))}


            {detail.length === 0 && (

              <p>

                No linked events.

              </p>

            )}


            <div className="feature-toolbar">

              <button

                type="button"

                onClick={() =>

                  setDetail(null)

                }

              >

                Close details

              </button>

            </div>


          </div>

        )}


      </section>


      {/* ======================================
          Incident Lifecycle — 8.2.3
          ====================================== */}

      {lifecycleIncident !== null && (

        <IncidentLifecyclePanel

          key={`lifecycle-${lifecycleIncident}`}

          incidentId={lifecycleIncident}

          refreshKey={revision}

          onClose={() =>

            setLifecycleIncident(null)

          }

          onUpdated={nextStatus => {

            setNotice(

              'Incident #' +

              lifecycleIncident +

              ' updated to ' +

              nextStatus.replaceAll('_', ' '),

            )

            setRevision(value => value + 1)

          }}

        />

      )}


      {/* ======================================
          Investigation Timeline — 8.3.3
          ====================================== */}

      {timelineIncident !== null && (

        <IncidentTimelinePanel

          key={`timeline-${timelineIncident}`}

          incidentId={timelineIncident}

          refreshKey={revision}

          onClose={() =>

            setTimelineIncident(null)

          }

        />

      )}


      {/* ======================================
          Risk Assessment — 8.4.4
          ====================================== */}

      {riskIncident !== null && (

        <IncidentRiskAssessmentPanel

          key={`risk-${riskIncident}`}

          incidentId={riskIncident}

          refreshKey={revision}

          onClose={() =>

            setRiskIncident(null)

          }

        />

      )}


      {/* ======================================
          Investigation Notes — 8.5.3
          ====================================== */}

      {notesIncident !== null && (

        <IncidentInvestigationNotesPanel

          key={`notes-${notesIncident}`}

          incidentId={notesIncident}

          refreshKey={revision}

          onClose={() =>

            setNotesIncident(null)

          }

          onSaved={() => {

            setRevision(value => value + 1)

          }}

        />

      )}


      {/* ======================================
          Create Manual Incident
          ====================================== */}

      <section className="panel">


        <div className="panel-header">

          <div>

            <h3>Create Incident</h3>

            <p>

              Link existing security events for
              investigation. Firewall remains in dry-run.

            </p>

          </div>

        </div>


        <form

          onSubmit={event => void create(event)}

        >


          <div className="feature-form">


            {/* Incident title */}

            <label className="wide">

              Title

              <input

                required

                maxLength={255}

                value={title}

                onChange={event =>

                  setTitle(event.target.value)

                }

              />

            </label>


            {/* Incident severity */}

            <label>

              Severity

              <select

                value={severity}

                onChange={event =>

                  setSeverity(event.target.value)

                }

              >

                {severityLevels.map(value => (

                  <option

                    key={value}

                    value={value}

                  >

                    {value}

                  </option>

                ))}

              </select>

            </label>


            {/* Manual risk score */}

            <label>

              Risk score (0–100)

              <input

                type="number"

                min={0}

                max={100}

                required

                value={risk}

                onChange={event =>

                  setRisk(Number(event.target.value))

                }

              />

            </label>


            {/* Incident description */}

            <label className="wide">

              Description

              <textarea

                maxLength={4000}

                value={description}

                onChange={event =>

                  setDescription(event.target.value)

                }

              />

            </label>


            {/* Security event selection */}

            <div className="wide">


              <p className="feature-muted">

                Choose from the latest 100 security events

                ({selected.length} selected)

              </p>


              <div className="event-picker">

                {events.map(item => (

                  <label key={item.id}>

                    <input

                      type="checkbox"

                      checked={selected.includes(item.id)}

                      onChange={event =>

                        setSelected(value =>

                          event.target.checked

                            ? [...value, item.id]

                            : value.filter(

                                id => id !== item.id,

                              ),

                        )

                      }

                    />


                    #{item.id} {item.title} ·{' '}

                    {item.severity}

                  </label>

                ))}


                {events.length === 0 && (

                  <p>

                    No events available. An incident can

                    be created without event links.

                  </p>

                )}

              </div>

            </div>


          </div>


          {/* Submit incident */}

          <div className="feature-toolbar">

            <button

              type="submit"

              disabled={busy || !title.trim()}

            >

              {busy ? 'Saving...' : 'Create incident'}

            </button>

          </div>


        </form>


      </section>


    </div>

  )

}