import { useEffect, useState } from "react";
import {
    Activity,
    ArrowDown,
    ArrowUp,
    Network,
    RefreshCw,
    Wifi,
    Radio
} from "lucide-react";

import {
    ResponsiveContainer,
    LineChart,
    Line,
    XAxis,
    YAxis,
    CartesianGrid,
    Tooltip,
    BarChart,
    Bar
} from "recharts";

import api from "../services/api";
import { useTrafficTelemetry } from "../hooks/useTrafficTelemetry";

import "./TrafficMonitor.css";


interface HistorySummary {
    source: string;
    bucket: string;
    total_flows: number;
    total_bytes: number;
    total_packets: number;
    series_truncated: boolean;
    series: {
        period: string;
        flows: number;
        bytes: number;
        packets: number;
    }[];
}


const tooltipStyle = {
    backgroundColor: "#111c2e",
    border: "1px solid #26354b",
    borderRadius: "8px",
    color: "#f1f5f9"
};


function formatNumber(value: number | null | undefined) {
    return value == null
        ? "--"
        : value.toLocaleString("en-US");
}


function formatMbps(value: number | null | undefined) {
    if (value == null) {
        return "--";
    }

    return value.toLocaleString("en-US", {
        maximumFractionDigits: 6
    });
}


function formatBytes(value: number) {
    if (value < 1024) {
        return `${value} B`;
    }

    if (value < 1024 ** 2) {
        return `${(value / 1024).toFixed(2)} KiB`;
    }

    if (value < 1024 ** 3) {
        return `${(value / 1024 ** 2).toFixed(2)} MiB`;
    }

    return `${(value / 1024 ** 3).toFixed(2)} GiB`;
}


function Breakdown({
    title,
    values,
    color,
    description
}: {
    title: string;
    values: Record<string, number> | undefined;
    color: string;
    description?: string;
}) {

    const entries = Object.entries(values ?? {})
        .sort((a, b) => b[1] - a[1]);

    const total = entries.reduce(
        (sum, [, count]) => sum + count,
        0
    );

    return (
        <section className="tm-panel">

            <div className="tm-panel-heading">
                <h3>{title}</h3>
            </div>

            {description && (
                <p className="tm-description">
                    {description}
                </p>
            )}

            {entries.length === 0 ? (
                <p className="tm-empty">
                    No telemetry available
                </p>
            ) : (
                <div className="tm-breakdown">

                    {entries.map(([name, count]) => {

                        const percent =
                            total > 0
                                ? count / total * 100
                                : 0;

                        return (
                            <div
                                className="tm-breakdown-item"
                                key={name}
                            >

                                <div className="tm-breakdown-label">
                                    <span>{name}</span>
                                    <strong>
                                        {formatNumber(count)}
                                        {" "}
                                        <small>
                                            ({percent.toFixed(1)}%)
                                        </small>
                                    </strong>
                                </div>

                                <div className="tm-progress">
                                    <div
                                        style={{
                                            width: `${percent}%`,
                                            backgroundColor: color
                                        }}
                                    />
                                </div>

                            </div>
                        );
                    })}

                </div>
            )}

        </section>
    );
}


function FlowHistory() {

    const [source, setSource] =
        useState("synthetic_pcap");

    const [revision, setRevision] = useState(0);

    const [data, setData] =
        useState<HistorySummary | null>(null);

    const [loading, setLoading] = useState(true);

    const [error, setError] =
        useState<string | null>(null);


    useEffect(() => {

        const controller = new AbortController();

        async function fetchHistory() {

            try {

                const response =
                    await api.get<HistorySummary>(
                        "/traffic/history/summary",
                        {
                            params: {
                                source,
                                bucket: "hour"
                            },
                            signal: controller.signal
                        }
                    );

                if (!controller.signal.aborted) {
                    setData(response.data);
                    setError(null);
                }

            } catch {

                if (!controller.signal.aborted) {
                    setError("Traffic history unavailable");
                    setData(null);
                }

            } finally {

                if (!controller.signal.aborted) {
                    setLoading(false);
                }
            }
        }

        void fetchHistory();

        return () => {
            controller.abort();
        };

    }, [source, revision]);


    const chartData = (data?.series ?? []).map(
        (item) => ({
            ...item,
            time: new Date(item.period).toLocaleString(
                "en-GB",
                {
                    day: "2-digit",
                    month: "short",
                    hour: "2-digit",
                    minute: "2-digit"
                }
            )
        })
    );


    function refresh() {
        setLoading(true);
        setError(null);
        setRevision((previous) => previous + 1);
    }


    return (
        <section className="tm-panel">

            <div className="tm-panel-heading">

                <div>
                    <h3>Historical Traffic</h3>
                    <p className="tm-description">
                        Recorded flows grouped by hour.
                        Separate from live OS telemetry.
                    </p>
                </div>

                <div className="tm-controls">

                    <select
                        aria-label="History data source"
                        value={source}
                        onChange={(event) => {
                            setSource(event.target.value);
                            setData(null);
                            setError(null);
                            setLoading(true);
                        }}
                    >
                        <option value="synthetic_pcap">
                            Synthetic PCAP
                        </option>

                        <option value="manual_test">
                            Manual Test
                        </option>
                    </select>

                    <button
                        type="button"
                        onClick={refresh}
                        disabled={loading}
                        aria-label="Refresh traffic history"
                        className="tm-refresh"
                    >
                        <RefreshCw size={16} />
                        Refresh
                    </button>

                </div>

            </div>

            {loading ? (
                <p className="tm-empty">
                    Loading traffic history...
                </p>
            ) : error ? (
                <p className="tm-error">{error}</p>
            ) : data ? (
                <>

                    <div className="tm-history-metrics">

                        <div>
                            <span>Recorded Flows</span>
                            <strong>
                                {formatNumber(data.total_flows)}
                            </strong>
                        </div>

                        <div>
                            <span>Total Data</span>
                            <strong>
                                {formatBytes(data.total_bytes)}
                            </strong>
                        </div>

                        <div>
                            <span>Total Packets</span>
                            <strong>
                                {formatNumber(data.total_packets)}
                            </strong>
                        </div>

                    </div>

                    {chartData.length > 0 ? (
                        <div className="tm-chart">

                            <ResponsiveContainer
                                width="100%"
                                height="100%"
                            >
                                <BarChart data={chartData}>

                                    <CartesianGrid
                                        stroke="#26354b"
                                        strokeDasharray="3 3"
                                        vertical={false}
                                    />

                                    <XAxis
                                        dataKey="time"
                                        stroke="#94a3b8"
                                        fontSize={11}
                                        minTickGap={35}
                                    />

                                    <YAxis
                                        stroke="#94a3b8"
                                        fontSize={11}
                                        tickFormatter={formatBytes}
                                    />

                                    <Tooltip
                                        contentStyle={tooltipStyle}
                                        labelStyle={{
                                            color: "#e2e8f0"
                                        }}
                                    />

                                    <Bar
                                        dataKey="bytes"
                                        name="Bytes"
                                        fill="#38bdf8"
                                        radius={[4, 4, 0, 0]}
                                    />

                                </BarChart>
                            </ResponsiveContainer>

                        </div>
                    ) : (
                        <p className="tm-empty">
                            No flows recorded for this source
                        </p>
                    )}

                    {data.series_truncated && (
                        <p className="tm-description">
                            Only part of the historical
                            time series is displayed.
                        </p>
                    )}

                </>
            ) : null}

        </section>
    );
}


export default function TrafficMonitor() {

    const {
        latest,
        history,
        connectionStatus,
        isConnected
    } = useTrafficTelemetry();

    const [preferredInterface, setPreferredInterface] =
        useState<string | null>(null);


    const interfaces =
        latest?.bandwidth?.interfaces ?? [];

    const selectedInterface =
        interfaces.find(
            (item) =>
                item.interface_name === preferredInterface
        )
        ?? interfaces.find(
            (item) =>
                item.interface_name === "Wi-Fi"
        )
        ?? interfaces.find(
            (item) =>
                item.measurement_status === "ready"
        )
        ?? interfaces[0];

    const interfaceName =
        selectedInterface?.interface_name
        ?? preferredInterface
        ?? "";

    const connections = latest?.connections;


    const chartData = history.map((snapshot) => {

        const item =
            snapshot.bandwidth?.interfaces.find(
                (entry) =>
                    entry.interface_name === interfaceName
            );

        return {
            time: new Date(
                snapshot.timestamp
            ).toLocaleTimeString("en-GB"),
            download: item?.download_mbps ?? null,
            upload: item?.upload_mbps ?? null
        };
    });


    return (
        <div className="tm-dashboard">

            <section className="tm-toolbar">

                <div className="tm-stream">

                    <Radio size={20} />

                    <div>
                        <strong>Local Traffic Telemetry</strong>

                        <p>
                            {latest
                                ? `Last sample: ${new Date(
                                    latest.timestamp
                                ).toLocaleTimeString()}`
                                : "Waiting for telemetry"}
                        </p>
                    </div>

                </div>

                <div
                    className={`tm-stream-status ${connectionStatus}`}
                    role="status"
                >
                    <span />

                    {isConnected
                        ? "Live"
                        : connectionStatus === "reconnecting"
                            ? "Reconnecting"
                            : "Connecting"}
                </div>

            </section>

            {!isConnected && latest && (
                <div className="tm-notice">
                    Connection interrupted.
                    Displaying the last received snapshot.
                </div>
            )}

            {latest && latest.status !== "ready" && (
                <div className="tm-notice">
                    Collector status: {latest.status}.
                    {" "}
                    {latest.errors.join(", ")}
                </div>
            )}

            <section className="tm-metric-grid">

                <article className="tm-metric">

                    <div>
                        <span>Download</span>
                        <ArrowDown size={20} color="#38bdf8" />
                    </div>

                    <strong>
                        {formatMbps(
                            selectedInterface?.download_mbps
                        )}
                    </strong>

                    <small>Mbps</small>

                </article>

                <article className="tm-metric">

                    <div>
                        <span>Upload</span>
                        <ArrowUp size={20} color="#34d399" />
                    </div>

                    <strong>
                        {formatMbps(
                            selectedInterface?.upload_mbps
                        )}
                    </strong>

                    <small>Mbps</small>

                </article>

                <article className="tm-metric">

                    <div>
                        <span>Observed Sockets</span>
                        <Network size={20} color="#a78bfa" />
                    </div>

                    <strong>
                        {formatNumber(
                            connections?.total_connections
                        )}
                    </strong>

                    <small>Local operating system</small>

                </article>

                <article className="tm-metric">

                    <div>
                        <span>Measured Interfaces</span>
                        <Wifi size={20} color="#fbbf24" />
                    </div>

                    <strong>
                        {formatNumber(
                            latest?.bandwidth?.measured_interfaces
                        )}
                        {" / "}
                        {formatNumber(
                            latest?.bandwidth?.total_interfaces
                        )}
                    </strong>

                    <small>Available measurements</small>

                </article>

            </section>

            <section className="tm-panel">

                <div className="tm-panel-heading">

                    <div>
                        <h3>Live Bandwidth</h3>

                        <p className="tm-description">
                            Latest 60 samples, measured in Mbps
                        </p>
                    </div>

                    <select
                        aria-label="Network interface"
                        value={interfaceName}
                        disabled={interfaces.length === 0}
                        onChange={(event) => {
                            setPreferredInterface(
                                event.target.value
                            );
                        }}
                    >

                        {interfaces.length === 0 && (
                            <option value={interfaceName}>
                                Waiting for interfaces
                            </option>
                        )}

                        {interfaces.map((item) => (
                            <option
                                key={item.interface_name}
                                value={item.interface_name}
                            >
                                {item.interface_name}
                            </option>
                        ))}

                    </select>

                </div>

                <div className="tm-chart-legend">
                    <span>
                        <i style={{
                            backgroundColor: "#38bdf8"
                        }} />
                        Download
                    </span>

                    <span>
                        <i style={{
                            backgroundColor: "#34d399"
                        }} />
                        Upload
                    </span>
                </div>

                {chartData.length > 0 ? (
                    <div className="tm-chart tm-live-chart">

                        <ResponsiveContainer
                            width="100%"
                            height="100%"
                        >

                            <LineChart data={chartData}>

                                <CartesianGrid
                                    stroke="#26354b"
                                    strokeDasharray="3 3"
                                    vertical={false}
                                />

                                <XAxis
                                    dataKey="time"
                                    stroke="#94a3b8"
                                    fontSize={11}
                                    minTickGap={30}
                                />

                                <YAxis
                                    stroke="#94a3b8"
                                    fontSize={11}
                                    domain={[0, "auto"]}
                                />

                                <Tooltip
                                    contentStyle={tooltipStyle}
                                    labelStyle={{
                                        color: "#e2e8f0"
                                    }}
                                />

                                <Line
                                    type="linear"
                                    dataKey="download"
                                    name="Download (Mbps)"
                                    stroke="#38bdf8"
                                    strokeWidth={2}
                                    dot={false}
                                    connectNulls={false}
                                    isAnimationActive={false}
                                />

                                <Line
                                    type="linear"
                                    dataKey="upload"
                                    name="Upload (Mbps)"
                                    stroke="#34d399"
                                    strokeWidth={2}
                                    dot={false}
                                    connectNulls={false}
                                    isAnimationActive={false}
                                />

                            </LineChart>

                        </ResponsiveContainer>

                    </div>
                ) : (
                    <div className="tm-empty tm-chart">
                        <Activity size={32} />
                        Waiting for live bandwidth samples
                    </div>
                )}

            </section>

            <div className="tm-distribution-grid">

                <Breakdown
                    title="Transport Protocols"
                    values={connections?.protocol_counts}
                    color="#38bdf8"
                />

                <Breakdown
                    title="Socket Status"
                    values={connections?.status_counts}
                    color="#a78bfa"
                />

                <Breakdown
                    title="Detected Services"
                    values={connections?.service_counts}
                    color="#34d399"
                    description="Port-based hints. Unknown services are not necessarily threats."
                />

            </div>

            <section className="tm-panel">

                <div className="tm-panel-heading">
                    <h3>Network Interfaces</h3>
                </div>

                <div className="tm-table-wrapper">

                    <table className="tm-table">

                        <thead>
                            <tr>
                                <th>Interface</th>
                                <th>Measurement</th>
                                <th>Download (Mbps)</th>
                                <th>Upload (Mbps)</th>
                            </tr>
                        </thead>

                        <tbody>

                            {interfaces.length === 0 && (
                                <tr>
                                    <td colSpan={4}>
                                        No interfaces available
                                    </td>
                                </tr>
                            )}

                            {interfaces.map((item) => (
                                <tr
                                    key={item.interface_name}
                                    className={
                                        item.interface_name ===
                                        interfaceName
                                            ? "tm-selected-row"
                                            : ""
                                    }
                                >

                                    <td>
                                        {item.interface_name}
                                    </td>

                                    <td>
                                        <span
                                            className={
                                                item.measurement_status === "ready"
                                                    ? "tm-ready"
                                                    : "tm-unavailable"
                                            }
                                        >
                                            {item.measurement_status
                                                ?? "unknown"}
                                        </span>
                                    </td>

                                    <td>
                                        {formatMbps(
                                            item.download_mbps
                                        )}
                                    </td>

                                    <td>
                                        {formatMbps(
                                            item.upload_mbps
                                        )}
                                    </td>

                                </tr>
                            ))}

                        </tbody>

                    </table>

                </div>

            </section>

            <FlowHistory />

        </div>
    );
}
