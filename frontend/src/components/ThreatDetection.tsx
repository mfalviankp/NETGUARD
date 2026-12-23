import { useEffect, useState } from "react";

import {
    ShieldAlert,
    Activity,
    Search,
    X,
    FileSearch,
    CircleAlert
} from "lucide-react";

import api from "../services/api";

import "./ThreatDetection.css";


type Severity =
    | "critical"
    | "high"
    | "medium"
    | "low"
    | "info";


interface SecurityEvent {

    id: number;
    title: string;
    description: string | null;
    event_type: string;
    severity: Severity;

    source_ip: string | null;
    destination_ip: string | null;

    source_port: number | null;
    destination_port: number | null;

    protocol: string | null;

    signature_id: number | null;
    signature: string | null;

    source: string;
    status: string;
    risk_score: number | null;

    detected_at: string;
    created_at: string;
}


interface SecuritySummary {

    total_events: number;

    severity_counts: Record<Severity, number>;
}


const SEVERITIES: Severity[] = [
    "critical",
    "high",
    "medium",
    "low",
    "info"
];

const PAGE_SIZE = 10;

const MAX_EVENTS = 500;

const REFRESH_INTERVAL = 5000;


function formatLabel(value: string) {

    return value.replaceAll("_", " ");
}


function formatDate(value: string) {

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return "--";
    }

    return date.toLocaleString("en-GB", {
        dateStyle: "medium",
        timeStyle: "medium",
        timeZone: "UTC"
    });
}


function formatEndpoint(
    ip: string | null,
    port: number | null
) {

    if (!ip) {
        return "--";
    }

    if (port == null) {
        return ip;
    }

    return ip.includes(":")
        ? `[${ip}]:${port}`
        : `${ip}:${port}`;
}


function sourceLabel(source: string) {

    if (source === "manual_test") {
        return "Manual test";
    }

    if (source === "suricata_eve_offline") {
        return "Suricata offline";
    }

    return formatLabel(source);
}


function SeverityBadge({
    severity
}: {
    severity: Severity;
}) {

    return (
        <span className={`td-badge td-${severity}`}>
            {severity}
        </span>
    );
}


function EventDetails({
    event,
    onClose
}: {
    event: SecurityEvent;
    onClose: () => void;
}) {

    const details = [
        ["Event ID", String(event.id)],
        ["Event type", formatLabel(event.event_type)],
        ["Source", sourceLabel(event.source)],
        ["Status", formatLabel(event.status)],
        ["Source endpoint", formatEndpoint(
            event.source_ip,
            event.source_port
        )],
        ["Destination endpoint", formatEndpoint(
            event.destination_ip,
            event.destination_port
        )],
        ["Protocol", event.protocol ?? "--"],
        ["Signature ID", String(
            event.signature_id ?? "--"
        )],
        ["Signature", event.signature ?? "--"],
        ["Risk score", event.risk_score == null
            ? "Not scored"
            : String(event.risk_score)],
        ["Detected at (UTC)", formatDate(
            event.detected_at
        )],
        ["Recorded at (UTC)", formatDate(
            event.created_at
        )]
    ];


    return (
        <section className="td-panel">

            <div className="td-heading">

                <div>
                    <h3>Event Investigation</h3>
                    <p>{event.title}</p>
                </div>

                <button
                    type="button"
                    className="td-button"
                    onClick={onClose}
                    aria-label="Close event details"
                >
                    <X size={18} />
                    Close
                </button>

            </div>

            <div className="td-detail-header">

                <SeverityBadge severity={event.severity} />

                {event.event_type === "lab_validation" && (
                    <span className="td-badge td-lab">
                        Lab validation
                    </span>
                )}

            </div>

            <p className="td-event-description">
                {event.description ?? "No description available."}
            </p>

            <div className="td-detail-grid">

                {details.map(([label, value]) => (

                    <div key={label}>

                        <span>{label}</span>

                        <strong>{value}</strong>

                    </div>

                ))}

            </div>

        </section>
    );
}


export default function ThreatDetection() {

    const [events, setEvents] =
        useState<SecurityEvent[]>([]);

    const [summary, setSummary] =
        useState<SecuritySummary | null>(null);

    const [connection, setConnection] =
        useState<"loading" | "ready" | "error">(
            "loading"
        );

    const [lastUpdated, setLastUpdated] =
        useState<Date | null>(null);

    const [severityFilter, setSeverityFilter] =
        useState("all");

    const [sourceFilter, setSourceFilter] =
        useState("all");

    const [search, setSearch] =
        useState("");

    const [page, setPage] =
        useState(1);

    const [selectedId, setSelectedId] =
        useState<number | null>(null);


    useEffect(() => {

        const controller = new AbortController();

        let busy = false;


        async function fetchEvents() {

            if (busy || controller.signal.aborted) {
                return;
            }

            busy = true;

            try {

                const [
                    eventsResponse,
                    summaryResponse
                ] = await Promise.all([

                    api.get<SecurityEvent[]>(
                        "/security/events",
                        {
                            params: {
                                limit: MAX_EVENTS
                            },
                            signal: controller.signal
                        }
                    ),

                    api.get<SecuritySummary>(
                        "/security/events/summary",
                        {
                            signal: controller.signal
                        }
                    )

                ]);

                if (!controller.signal.aborted) {

                    setEvents(eventsResponse.data);

                    setSummary(summaryResponse.data);

                    setConnection("ready");

                    setLastUpdated(new Date());
                }

            } catch {

                if (!controller.signal.aborted) {

                    setConnection("error");
                }

            } finally {

                busy = false;
            }
        }


        void fetchEvents();

        const interval = window.setInterval(
            () => void fetchEvents(),
            REFRESH_INTERVAL
        );

        return () => {

            controller.abort();

            window.clearInterval(interval);
        };

    }, []);


    const query = search.trim().toLowerCase();

    const filteredEvents = events.filter((event) => {

        if (
            severityFilter !== "all" &&
            event.severity !== severityFilter
        ) {

            return false;
        }

        if (
            sourceFilter !== "all" &&
            event.source !== sourceFilter
        ) {

            return false;
        }

        if (!query) {
            return true;
        }

        const searchable = [

            event.title,
            event.event_type,
            event.source_ip,
            event.destination_ip,
            event.protocol,
            event.signature,
            event.signature_id

        ].join(" ").toLowerCase();

        return searchable.includes(query);
    });


    const totalPages = Math.max(
        1,
        Math.ceil(filteredEvents.length / PAGE_SIZE)
    );

    const currentPage = Math.min(
        page,
        totalPages
    );

    const visibleEvents = filteredEvents.slice(
        (currentPage - 1) * PAGE_SIZE,
        currentPage * PAGE_SIZE
    );


    const selectedEvent = events.find(
        (event) => event.id === selectedId
    );


    const suricataCount = events.filter(
        (event) => event.source === "suricata_eve_offline"
    ).length;

    const labCount = events.filter(
        (event) => event.event_type === "lab_validation"
    ).length;


    return (
        <div className="td-dashboard">

            <section className="td-toolbar">

                <div className="td-toolbar-title">

                    <Activity size={22} />

                    <div>
                        <strong>Security Event Monitoring</strong>

                        <p>
                            Database auto-refresh every 5 seconds.
                            Offline IDS imports only.
                        </p>
                    </div>

                </div>

                <div className={`td-connection ${connection}`}>

                    <span />

                    {connection === "ready"
                        ? "Auto-refresh active"
                        : connection === "loading"
                            ? "Connecting"
                            : "Connection interrupted"}

                </div>

            </section>

            {lastUpdated && (
                <p className="td-update">
                    Last updated: {lastUpdated.toLocaleTimeString()}
                </p>
            )}

            {connection === "error" && (
                <div className="td-notice">
                    The latest database request failed.
                    Previously loaded events may be outdated.
                </div>
            )}

            <section className="stats-grid">

                <article className="stat-card">

                    <div className="stat-heading">
                        <span>Recorded Events</span>
                        <FileSearch size={22} />
                    </div>

                    <h2>{summary?.total_events ?? "--"}</h2>

                    <p>All sources, including test events</p>

                </article>

                <article className="stat-card">

                    <div className="stat-heading">
                        <span>Critical Records</span>
                        <ShieldAlert size={22} />
                    </div>

                    <h2 className="td-critical-text">
                        {summary?.severity_counts.critical ?? "--"}
                    </h2>

                    <p>Assigned severity</p>

                </article>

                <article className="stat-card">

                    <div className="stat-heading">
                        <span>Suricata Records</span>
                        <Activity size={22} />
                    </div>

                    <h2>{lastUpdated ? suricataCount : "--"}</h2>

                    <p>In loaded event window</p>

                </article>

                <article className="stat-card">

                    <div className="stat-heading">
                        <span>Lab Validations</span>
                        <CircleAlert size={22} />
                    </div>

                    <h2>{lastUpdated ? labCount : "--"}</h2>

                    <p>In loaded event window</p>

                </article>

            </section>

            <section className="td-panel">

                <div className="td-heading">

                    <div>
                        <h3>Severity Distribution</h3>
                        <p>All recorded events by assigned severity</p>
                    </div>

                </div>

                <div className="td-severity-grid">

                    {SEVERITIES.map((severity) => (

                        <div
                            className={`td-severity-card td-${severity}`}
                            key={severity}
                        >

                            <span>{severity}</span>

                            <strong>
                                {summary?.severity_counts[severity] ?? "--"}
                            </strong>

                        </div>

                    ))}

                </div>

            </section>

            <section className="td-panel">

                <div className="td-heading">

                    <div>

                        <h3>Security Events</h3>

                        <p>
                            Loaded {events.length} of{" "}
                            {summary?.total_events ?? "--"} records.
                            Showing up to 500 latest detected events.
                        </p>

                    </div>

                </div>

                <div className="td-filters">

                    <label className="td-search">

                        <Search size={17} />

                        <input
                            aria-label="Search security events"
                            placeholder="Search signature, IP or event..."
                            value={search}
                            onChange={(event) => {

                                setSearch(event.target.value);

                                setPage(1);
                            }}
                        />

                    </label>

                    <select
                        aria-label="Filter severity"
                        value={severityFilter}
                        onChange={(event) => {

                            setSeverityFilter(event.target.value);

                            setPage(1);
                        }}
                    >

                        <option value="all">
                            All severities
                        </option>

                        {SEVERITIES.map((severity) => (

                            <option
                                key={severity}
                                value={severity}
                            >
                                {severity}
                            </option>

                        ))}

                    </select>

                    <select
                        aria-label="Filter source"
                        value={sourceFilter}
                        onChange={(event) => {

                            setSourceFilter(event.target.value);

                            setPage(1);
                        }}
                    >

                        <option value="all">
                            All sources
                        </option>

                        <option value="suricata_eve_offline">
                            Suricata offline
                        </option>

                        <option value="manual_test">
                            Manual test
                        </option>

                    </select>

                </div>

                <div className="td-table-wrapper">

                    <table className="td-table">

                        <thead>

                            <tr>
                                <th>Event</th>
                                <th>Severity</th>
                                <th>Source endpoint</th>
                                <th>Destination endpoint</th>
                                <th>Origin</th>
                                <th>Detected (UTC)</th>
                                <th>Action</th>
                            </tr>

                        </thead>

                        <tbody>

                            {visibleEvents.length === 0 && (

                                <tr>

                                    <td
                                        colSpan={7}
                                        className="td-empty"
                                    >

                                        {connection === "loading"
                                            ? "Loading security events..."
                                            : connection === "error" && !lastUpdated ? "Unable to load security events" : "No matching events"}

                                    </td>

                                </tr>

                            )}

                            {visibleEvents.map((event) => (

                                <tr key={event.id}>

                                    <td>

                                        <strong>
                                            {event.title}
                                        </strong>

                                        <small>
                                            {formatLabel(event.event_type)}
                                        </small>

                                        {event.event_type === "lab_validation" && (

                                            <span className="td-badge td-lab">
                                                Lab validation
                                            </span>

                                        )}

                                    </td>

                                    <td>

                                        <SeverityBadge
                                            severity={event.severity}
                                        />

                                    </td>

                                    <td>
                                        {formatEndpoint(
                                            event.source_ip,
                                            event.source_port
                                        )}
                                    </td>

                                    <td>
                                        {formatEndpoint(
                                            event.destination_ip,
                                            event.destination_port
                                        )}
                                    </td>

                                    <td>
                                        {sourceLabel(event.source)}
                                    </td>

                                    <td>
                                        {formatDate(event.detected_at)}
                                    </td>

                                    <td>

                                        <button
                                            type="button"
                                            className="td-button"
                                            onClick={() => {
                                                setSelectedId(event.id);
                                            }}
                                        >
                                            Details
                                        </button>

                                    </td>

                                </tr>

                            ))}

                        </tbody>

                    </table>

                </div>

                <div className="td-pagination">

                    <span>
                        {filteredEvents.length} matching records
                    </span>

                    <div>

                        <button
                            className="td-button"
                            disabled={currentPage <= 1}
                            onClick={() => setPage(currentPage - 1)}
                        >
                            Previous
                        </button>

                        <span>
                            {currentPage} / {totalPages}
                        </span>

                        <button
                            className="td-button"
                            disabled={currentPage >= totalPages}
                            onClick={() => setPage(currentPage + 1)}
                        >
                            Next
                        </button>

                    </div>

                </div>

            </section>

            {selectedEvent && (

                <EventDetails
                    event={selectedEvent}
                    onClose={() => setSelectedId(null)}
                />

            )}

        </div>
    );
}

