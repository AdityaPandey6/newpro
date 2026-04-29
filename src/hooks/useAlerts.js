/**
 * Custom React Hook for Real-Time Alert Management
 * Handles WebSocket connection and alert state management
 */

import { useState, useEffect, useRef, useCallback } from "react";
import io from "socket.io-client";

const SOCKET_URL = process.env.REACT_APP_SOCKET_URL || "http://localhost:5000";
const FILE_ALERTS_URL = process.env.REACT_APP_ALERTS_JSON_URL || "/alerts.json";
const ALERTS_API_URL =
  process.env.REACT_APP_ALERTS_API_URL || `${SOCKET_URL}/api/alerts`;
const SOCKET_ENABLED =
  String(process.env.REACT_APP_ENABLE_SOCKET || "").toLowerCase() === "true";

function buildStatsFromAlerts(alerts) {
  const attackTypes = {};
  let attackAlerts = 0;
  let mlAlerts = 0;
  let sigAlerts = 0;

  alerts.forEach((alert) => {
    const rawType = alert && alert.type ? String(alert.type) : "UNKNOWN";
    const type = rawType.toUpperCase();

    attackTypes[type] = (attackTypes[type] || 0) + 1;
    if (type !== "NORMAL") {
      attackAlerts += 1;
    }

    const engine =
      alert && alert.engine ? String(alert.engine).toUpperCase() : "";
    if (engine === "ML") {
      mlAlerts += 1;
    }
    if (engine === "SIGNATURE") {
      sigAlerts += 1;
    }
  });

  return {
    total_alerts: alerts.length,
    attack_alerts: attackAlerts,
    normal_alerts: alerts.length - attackAlerts,
    ml_engine_detections: mlAlerts,
    signature_engine_detections: sigAlerts,
    attack_types: attackTypes,
  };
}

export const useAlerts = () => {
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({
    total_alerts: 0,
    attack_alerts: 0,
    normal_alerts: 0,
    ml_engine_detections: 0,
    signature_engine_detections: 0,
    attack_types: {},
  });

  const [connectionStatus, setConnectionStatus] = useState("disconnected"); // 'disconnected', 'connecting', 'connected', 'file'
  const [lastUpdate, setLastUpdate] = useState(null);
  const [error, setError] = useState(null);

  const socketRef = useRef(null);
  const reconnectAttemptsRef = useRef(0);
  const MAX_RECONNECT_ATTEMPTS = 5;
  const filePollRef = useRef(null);

  const fetchAlertsViaFile = useCallback(async (options = {}) => {
    const limit = typeof options.limit === "number" ? options.limit : null;

    try {
      const apiUrl = `${ALERTS_API_URL}${limit ? `?limit=${limit}` : ""}`;

      console.log("[FILE] Fetching alerts from backend API", apiUrl);
      const response = await fetch(apiUrl, { cache: "no-store" });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const data = await response.json();
      const apiAlerts = Array.isArray(data) ? data : data.alerts || [];
      const finalAlerts = limit ? apiAlerts.slice(-limit) : apiAlerts;

      setAlerts(finalAlerts);
      setStats(buildStatsFromAlerts(finalAlerts));
      setLastUpdate(new Date().toISOString());

      // If we are not connected to socket, show "file" mode.
      setConnectionStatus((prev) =>
        prev === "connected" || prev === "connecting" ? prev : "file",
      );
      setError(null);
      return finalAlerts;
    } catch (err) {
      console.error("[FILE] Error fetching backend alerts:", err);

      // Optional fallback to the static file only if the backend feed is unavailable.
      try {
        const fileUrl = `${FILE_ALERTS_URL}?ts=${Date.now()}`;
        console.log("[FILE] Falling back to local alerts.json", fileUrl);

        const response = await fetch(fileUrl, { cache: "no-store" });
        if (!response.ok) {
          throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }

        const data = await response.json();
        const fileAlerts = Array.isArray(data) ? data : data.alerts || [];
        const finalAlerts = limit ? fileAlerts.slice(-limit) : fileAlerts;

        setAlerts(finalAlerts);
        setStats(buildStatsFromAlerts(finalAlerts));
        setLastUpdate(new Date().toISOString());
        setConnectionStatus((prev) =>
          prev === "connected" || prev === "connecting" ? prev : "file",
        );
        setError(null);
        return finalAlerts;
      } catch (fileErr) {
        console.error("[FILE] Error fetching local alerts:", fileErr);
        setError(`File alerts error: ${fileErr.message}`);
        return null;
      }
    }
  }, []);

  // Initialize WebSocket connection
  useEffect(() => {
    const connectSocket = () => {
      try {
        console.log("[SOCKET] Attempting to connect to", SOCKET_URL);
        setConnectionStatus("connecting");

        socketRef.current = io(SOCKET_URL, {
          reconnection: true,
          reconnectionDelay: 1000,
          reconnectionDelayMax: 5000,
          reconnectionAttempts: MAX_RECONNECT_ATTEMPTS,
          transports: ["websocket", "polling"],
        });

        // Connection successful
        socketRef.current.on("connect", () => {
          console.log("[SOCKET] Connected to server");
          setConnectionStatus("connected");
          reconnectAttemptsRef.current = 0;
          setError(null);
        });

        // Connection failed
        socketRef.current.on("connect_error", (error) => {
          console.error("[SOCKET] Connection error:", error);
          // For file-mode usage, suppress socket errors in the UI.
          setError(null);
          setConnectionStatus("file");
        });

        // Disconnected
        socketRef.current.on("disconnect", (reason) => {
          console.log("[SOCKET] Disconnected:", reason);
          // If file fallback is active, we'll show "file".
          setConnectionStatus("file");
        });

        // Receive initial alerts on connection
        socketRef.current.on("initial_alerts", (data) => {
          console.log("[SOCKET] Received initial alerts:", data);
          setAlerts(data.alerts || []);
          setStats(data.stats || {});
          setLastUpdate(new Date().toISOString());
        });

        // Receive new alerts in real-time
        socketRef.current.on("new_alerts", (data) => {
          console.log("[SOCKET] Received new alerts:", data);
          setAlerts((prevAlerts) => [...prevAlerts, ...data.alerts]);
          setLastUpdate(new Date().toISOString());

          // Play notification sound if desired
          if (data.alerts.length > 0) {
            playNotificationSound();
          }
        });

        // Receive alert data on request
        socketRef.current.on("alert_data", (data) => {
          console.log("[SOCKET] Received alert data:", data);
          setAlerts(data.alerts || []);
          setStats(data.stats || {});
          setLastUpdate(new Date().toISOString());
        });

        // Receive statistics updates
        socketRef.current.on("stats_update", (data) => {
          console.log("[SOCKET] Received stats update:", data);
          setStats(data.stats);
          setLastUpdate(new Date().toISOString());
        });

        // Handle server errors
        socketRef.current.on("error", (data) => {
          console.error("[SOCKET] Server error:", data);
          setError(data.message || "Server error occurred");
        });
      } catch (err) {
        console.error("[SOCKET] Failed to initialize socket:", err);
        // For file-mode usage, suppress socket errors in the UI.
        setError(null);
        setConnectionStatus("file");
      }
    };

    if (SOCKET_ENABLED) {
      connectSocket();
    } else {
      setConnectionStatus("file");
    }

    // Load from local alerts.json immediately so UI shows counts even without backend.
    fetchAlertsViaFile({ limit: 500 });

    // Cleanup on unmount
    return () => {
      if (filePollRef.current) {
        clearInterval(filePollRef.current);
        filePollRef.current = null;
      }
      if (socketRef.current) {
        socketRef.current.disconnect();
        socketRef.current = null;
      }
    };
  }, [fetchAlertsViaFile]);

  // If socket isn't connected, keep polling /alerts.json for updates.
  useEffect(() => {
    const shouldPollFile = connectionStatus !== "connected";

    if (shouldPollFile && !filePollRef.current) {
      filePollRef.current = setInterval(() => {
        fetchAlertsViaFile({ limit: 500 });
      }, 5000);
    }

    if (!shouldPollFile && filePollRef.current) {
      clearInterval(filePollRef.current);
      filePollRef.current = null;
    }

    return () => {
      // no-op: cleanup happens in unmount cleanup
    };
  }, [connectionStatus, fetchAlertsViaFile]);

  // Emit request for alerts
  const requestAlerts = useCallback(() => {
    if (socketRef.current && socketRef.current.connected) {
      console.log("[SOCKET] Requesting alerts from server");
      socketRef.current.emit("request_alerts");
    }
  }, []);

  // Emit request for statistics
  const requestStats = useCallback(() => {
    if (socketRef.current && socketRef.current.connected) {
      console.log("[SOCKET] Requesting stats from server");
      socketRef.current.emit("request_stats");
    }
  }, []);

  // Fetch alerts via REST API (fallback/complementary method)
  const fetchAlertsViaREST = useCallback(async (params = {}) => {
    try {
      const queryParams = new URLSearchParams(params).toString();
      const url = `${SOCKET_URL}/api/alerts${queryParams ? "?" + queryParams : ""}`;

      console.log("[REST] Fetching alerts from", url);
      const response = await fetch(url);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const data = await response.json();
      setAlerts(data.alerts || []);
      setStats(data.stats || {});
      setLastUpdate(new Date().toISOString());
      setError(null);

      return data;
    } catch (err) {
      console.error("[REST] Error fetching alerts:", err);
      setError(`REST API error: ${err.message}`);
      return null;
    }
  }, []);

  const sendLogsForDetection = useCallback(async (logs = []) => {
    try {
      const response = await fetch(`${SOCKET_URL}/detect`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ data: Array.isArray(logs) ? logs : [] }),
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const data = await response.json();
      const detectedAlerts = data.alerts || [];

      if (detectedAlerts.length > 0) {
        setAlerts((prevAlerts) => {
          const nextAlerts = [...prevAlerts, ...detectedAlerts];
          setStats(buildStatsFromAlerts(nextAlerts));
          return nextAlerts;
        });
      }

      setLastUpdate(new Date().toISOString());
      setError(null);
      return data;
    } catch (err) {
      console.error("[DETECT] Error sending logs:", err);
      setError(`Detection API error: ${err.message}`);
      return null;
    }
  }, []);

  // Fetch latest N alerts via REST API
  const fetchLatestAlerts = useCallback(async (count = 10) => {
    try {
      const url = `${SOCKET_URL}/api/alerts/latest?count=${count}`;
      console.log("[REST] Fetching latest alerts");
      const response = await fetch(url);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      setAlerts(data.alerts || []);
      setLastUpdate(new Date().toISOString());
      setError(null);

      return data;
    } catch (err) {
      console.error("[REST] Error fetching latest alerts:", err);
      setError(`Failed to fetch latest alerts: ${err.message}`);
      return null;
    }
  }, []);

  // Fetch statistics via REST API
  const fetchStatsViaREST = useCallback(async () => {
    try {
      const url = `${SOCKET_URL}/api/alerts/stats`;
      console.log("[REST] Fetching stats");
      const response = await fetch(url);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      setStats(data.stats || {});
      setLastUpdate(new Date().toISOString());
      setError(null);

      return data;
    } catch (err) {
      console.error("[REST] Error fetching stats:", err);
      setError(`Failed to fetch stats: ${err.message}`);
      return null;
    }
  }, []);

  // Clear all alerts (local state only)
  const clearAlerts = useCallback(() => {
    setAlerts([]);
  }, []);

  // Get alerts by type
  const getAlertsByType = useCallback(
    (type) => {
      return alerts.filter((alert) => alert.type === type);
    },
    [alerts],
  );

  // Get recent alerts
  const getRecentAlerts = useCallback(
    (count = 5) => {
      return alerts.slice(-count);
    },
    [alerts],
  );

  return {
    // State
    alerts,
    stats,
    connectionStatus,
    lastUpdate,
    error,

    // Methods
    requestAlerts,
    requestStats,
    fetchAlertsViaREST,
    fetchLatestAlerts,
    fetchStatsViaREST,
    sendLogsForDetection,
    fetchAlertsViaFile,
    clearAlerts,
    getAlertsByType,
    getRecentAlerts,
    isConnected: connectionStatus === "connected",
  };
};

/**
 * Play a notification sound when new alerts arrive
 */
function playNotificationSound() {
  // Create a simple beep sound using Web Audio API
  const audioContext = new (window.AudioContext || window.webkitAudioContext)();
  const oscillator = audioContext.createOscillator();
  const gainNode = audioContext.createGain();

  oscillator.connect(gainNode);
  gainNode.connect(audioContext.destination);

  oscillator.frequency.value = 800; // Hz
  oscillator.type = "sine";

  gainNode.gain.setValueAtTime(0.3, audioContext.currentTime);
  gainNode.gain.exponentialRampToValueAtTime(
    0.01,
    audioContext.currentTime + 0.5,
  );

  oscillator.start(audioContext.currentTime);
  oscillator.stop(audioContext.currentTime + 0.5);
}

export default useAlerts;
