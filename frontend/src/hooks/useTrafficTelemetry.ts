import { useEffect, useState } from "react";

export type TelemetryStatus =
    | "ready"
    | "degraded"
    | "unavailable";

export type ConnectionStatus =
    | "connecting"
    | "connected"
    | "reconnecting";

export interface NetworkInterface {
    interface_name: string;
    status: string | null;
    measurement_status: string | null;
    download_mbps: number | null;
    upload_mbps: number | null;
}

export interface BandwidthTelemetry {
    source: string | null;
    sample_interval_seconds: number | null;
    total_interfaces: number;
    measured_interfaces: number | null;
    interfaces: NetworkInterface[];
}

export interface ConnectionTelemetry {
    source: string | null;
    total_connections: number;
    protocol_counts: Record<string, number>;
    status_counts: Record<string, number>;
    service_counts: Record<string, number>;
    classification_counts: Record<string, number>;
}

export interface TrafficTelemetry {
    type: "traffic.telemetry";
    schema_version: number;
    timestamp: string;
    status: TelemetryStatus;
    bandwidth: BandwidthTelemetry | null;
    connections: ConnectionTelemetry | null;
    errors: string[];
}

const MAX_HISTORY = 60;
const INITIAL_RETRY_DELAY = 1000;
const MAX_RETRY_DELAY = 15000;
const STREAM_TIMEOUT = 15000;

function isRecord(
    value: unknown
): value is Record<string, unknown> {
    return (
        typeof value === "object" &&
        value !== null &&
        !Array.isArray(value)
    );
}

function isNullableText(value: unknown): boolean {
    return value === null || typeof value === "string";
}

function isNumeric(value: unknown): value is number {
    return (
        typeof value === "number" &&
        Number.isFinite(value) &&
        value >= 0
    );
}

function isNullableNumeric(value: unknown): boolean {
    return value === null || isNumeric(value);
}

function isCountMap(value: unknown): boolean {
    return (
        isRecord(value) &&
        Object.values(value).every(isNumeric)
    );
}

function isNetworkInterface(value: unknown): boolean {
    if (!isRecord(value)) {
        return false;
    }

    return (
        typeof value.interface_name === "string" &&
        isNullableText(value.status) &&
        isNullableText(value.measurement_status) &&
        isNullableNumeric(value.download_mbps) &&
        isNullableNumeric(value.upload_mbps)
    );
}

function isBandwidth(value: unknown): boolean {
    if (value === null) {
        return true;
    }

    if (!isRecord(value)) {
        return false;
    }

    return (
        isNullableText(value.source) &&
        isNullableNumeric(value.sample_interval_seconds) &&
        isNumeric(value.total_interfaces) &&
        isNullableNumeric(value.measured_interfaces) &&
        Array.isArray(value.interfaces) &&
        value.interfaces.every(isNetworkInterface)
    );
}

function isConnections(value: unknown): boolean {
    if (value === null) {
        return true;
    }

    if (!isRecord(value)) {
        return false;
    }

    return (
        isNullableText(value.source) &&
        isNumeric(value.total_connections) &&
        isCountMap(value.protocol_counts) &&
        isCountMap(value.status_counts) &&
        isCountMap(value.service_counts) &&
        isCountMap(value.classification_counts)
    );
}

function isTelemetry(
    value: unknown
): value is TrafficTelemetry {

    if (!isRecord(value)) {
        return false;
    }

    return (
        value.type === "traffic.telemetry" &&
        value.schema_version === 1 &&
        typeof value.timestamp === "string" &&
        Number.isFinite(Date.parse(value.timestamp)) &&
        (
            value.status === "ready" ||
            value.status === "degraded" ||
            value.status === "unavailable"
        ) &&
        isBandwidth(value.bandwidth) &&
        isConnections(value.connections) &&
        Array.isArray(value.errors) &&
        value.errors.every(
            (error) => typeof error === "string"
        )
    );
}

export function useTrafficTelemetry() {

    const [latest, setLatest] =
        useState<TrafficTelemetry | null>(null);

    const [history, setHistory] =
        useState<TrafficTelemetry[]>([]);

    const [connectionStatus, setConnectionStatus] =
        useState<ConnectionStatus>("connecting");

    useEffect(() => {

        let socket: WebSocket | null = null;

        let reconnectTimer: number | undefined;

        let retryDelay = INITIAL_RETRY_DELAY;

        let stopped = false;

        let lastMessageAt = Date.now();

        const protocol =
            window.location.protocol === "https:"
                ? "wss:"
                : "ws:";

        const url =
            `${protocol}//${window.location.host}/api/traffic/ws`;

        function connect() {

            if (stopped) {
                return;
            }

            const ws = new WebSocket(url);

            socket = ws;

            lastMessageAt = Date.now();

            ws.onopen = () => {
                lastMessageAt = Date.now();
            };

            ws.onmessage = (event) => {

                if (
                    stopped ||
                    socket !== ws ||
                    typeof event.data !== "string"
                ) {
                    return;
                }

                try {

                    const data: unknown =
                        JSON.parse(event.data);

                    if (!isTelemetry(data)) {
                        console.warn(
                            "Invalid telemetry message"
                        );
                        return;
                    }

                    lastMessageAt = Date.now();

                    retryDelay = INITIAL_RETRY_DELAY;

                    setConnectionStatus("connected");

                    setLatest(data);

                    setHistory((previous) => [
                        ...previous.slice(-(MAX_HISTORY - 1)),
                        data
                    ]);

                } catch {

                    console.warn(
                        "Unable to parse telemetry message"
                    );
                }
            };

            ws.onclose = () => {

                if (stopped || socket !== ws) {
                    return;
                }

                setConnectionStatus("reconnecting");

                reconnectTimer = window.setTimeout(
                    connect,
                    retryDelay
                );

                retryDelay = Math.min(
                    retryDelay * 2,
                    MAX_RETRY_DELAY
                );
            };

            ws.onerror = () => {

                if (
                    ws.readyState === WebSocket.OPEN ||
                    ws.readyState === WebSocket.CONNECTING
                ) {
                    ws.close();
                }
            };
        }

        reconnectTimer = window.setTimeout(connect, 0);

        const watchdog = window.setInterval(() => {

            if (!socket) {
                return;
            }

            const active =
                socket.readyState === WebSocket.OPEN ||
                socket.readyState === WebSocket.CONNECTING;

            if (
                active &&
                Date.now() - lastMessageAt > STREAM_TIMEOUT
            ) {
                socket.close();
            }

        }, 5000);

        return () => {

            stopped = true;

            window.clearTimeout(reconnectTimer);

            window.clearInterval(watchdog);

            if (socket) {

                socket.onopen = null;
                socket.onmessage = null;
                socket.onclose = null;
                socket.onerror = null;

                socket.close();
            }
        };

    }, []);

    return {
        latest,
        history,
        connectionStatus,
        isConnected: connectionStatus === "connected"
    };
}
