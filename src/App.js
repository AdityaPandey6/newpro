import React, { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  ChevronRight,
  Database,
  Gauge,
  GitBranch,
  Layers3,
  Shield,
  Signal,
  Skull,
  SquareTerminal,
  Waves,
} from "lucide-react";
import {
  Area,
  Bar,
  Cell,
  CartesianGrid,
  ComposedChart,
  PolarAngleAxis,
  RadialBar,
  RadialBarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import useAlerts from "./hooks/useAlerts";

const NAV_ITEMS = [
  { label: "Dashboard", icon: Activity },
  { label: "Alerts", icon: AlertTriangle },
  { label: "Traffic", icon: Waves },
  { label: "Models", icon: Layers3 },
  { label: "Logs", icon: SquareTerminal },
  { label: "Settings", icon: Gauge },
];

const ATTACK_SCORE = {
  NORMAL: 10,
  Attack: 92,
  PORT_SCAN: 74,
  NETWORK_PROBE: 68,
  TELNET_ATTACK: 96,
};

const STATUS_META = {
  connected: { label: "LIVE", tone: "live" },
  connecting: { label: "SYNCING", tone: "sync" },
  file: { label: "LOCAL FEED", tone: "file" },
  disconnected: { label: "DISCONNECTED", tone: "down" },
};

function formatAlert(alert, index) {
  const type = alert.type || "UNKNOWN";
  const engine = alert.engine || "Unknown";
  const sourceIp = alert.source_ip || "0.0.0.0";

  return {
    id: `${alert.time || index}-${sourceIp}-${index}`,
    time: alert.time || `T+${index}`,
    type,
    engine,
    sourceIp,
    severity: ATTACK_SCORE[type] || 54,
    status: type === "NORMAL" ? "observed" : "blocked",
  };
}

function buildStatsFromAlerts(alerts) {
  const attackTypes = {};
  let attackAlerts = 0;
  let mlAlerts = 0;
  let sigAlerts = 0;

  alerts.forEach((alert) => {
    const type = (alert.type || "UNKNOWN").toUpperCase();
    attackTypes[type] = (attackTypes[type] || 0) + 1;

    if (type !== "NORMAL") {
      attackAlerts += 1;
    }

    const engine = (alert.engine || "").toUpperCase();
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

function getSeverityLabel(score) {
  if (score < 25) return "LOW";
  if (score < 50) return "MODERATE";
  if (score < 75) return "HIGH";
  return "CRITICAL";
}

function metricTone(value, max) {
  const ratio = max <= 0 ? 0 : value / max;
  return ratio >= 0.7 ? "critical" : ratio >= 0.4 ? "warning" : "calm";
}

function buildPackets(alerts) {
  return alerts
    .slice(-10)
    .reverse()
    .map((alert, index) => {
      const normalized = formatAlert(alert, index);
      return {
        id: normalized.id,
        line: `${normalized.time}  ::  ${normalized.engine.toUpperCase()}  ::  ${normalized.sourceIp}  ::  ${normalized.type}  ::  ${normalized.status.toUpperCase()}`,
      };
    });
}

function buildTimeline(alerts) {
  return alerts.slice(-16).map((alert, index) => {
    const type = (alert.type || "UNKNOWN").toUpperCase();
    const score = ATTACK_SCORE[type] || (type === "NORMAL" ? 14 : 56);

    return {
      slot: String(index + 1).padStart(2, "0"),
      attackScore: score,
      normalScore: Math.max(0, 100 - score),
      pulse: type === "NORMAL" ? 1 : 2,
      label: type,
    };
  });
}

function buildNetworkNodes(alerts) {
  const suspicious = alerts
    .filter((alert) => (alert.type || "NORMAL") !== "NORMAL")
    .slice(-5)
    .map((alert, index) => ({
      id: `${alert.source_ip || index}`,
      label: alert.source_ip || `Node ${index + 1}`,
      type: (alert.type || "Attack").toUpperCase(),
      x: 72 + index * 24,
      y: 18 + (index % 2) * 36,
      intensity: ATTACK_SCORE[(alert.type || "Attack").toUpperCase()] || 68,
    }));

  return [
    {
      id: "sensor",
      label: "EDGE SENSOR",
      type: "Sensor",
      x: 18,
      y: 50,
      intensity: 36,
    },
    {
      id: "core",
      label: "NIDS CORE",
      type: "Core",
      x: 50,
      y: 50,
      intensity: 100,
    },
    {
      id: "analysis",
      label: "AI ENGINE",
      type: "ML",
      x: 50,
      y: 18,
      intensity: 82,
    },
    {
      id: "contain",
      label: "CONTAINMENT",
      type: "Response",
      x: 82,
      y: 74,
      intensity: 58,
    },
    ...suspicious,
  ];
}

function severityColor(score) {
  if (score < 25) return "#29f6d2";
  if (score < 50) return "#53a7ff";
  if (score < 75) return "#9a5cff";
  return "#ff4d6d";
}

function App() {
  const {
    alerts,
    stats,
    connectionStatus,
    isConnected,
    error,
    fetchAlertsViaREST,
  } = useAlerts();
  const [pulseCount, setPulseCount] = useState(0);

  useEffect(() => {
    if (!isConnected && alerts.length === 0) {
      fetchAlertsViaREST({ limit: 200 });
    }
  }, [isConnected, alerts.length, fetchAlertsViaREST]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setPulseCount((value) => value + 1);
    }, 2400);

    return () => window.clearInterval(timer);
  }, []);

  const fallbackStats = useMemo(() => buildStatsFromAlerts(alerts), [alerts]);
  const derivedAlerts = useMemo(
    () => alerts.map((alert, index) => formatAlert(alert, index)),
    [alerts],
  );
  const recentAlerts = derivedAlerts.slice(-8).reverse();
  const threatPackets = useMemo(() => buildPackets(alerts), [alerts]);
  const timelineData = useMemo(() => buildTimeline(alerts), [alerts]);
  const networkNodes = useMemo(() => buildNetworkNodes(alerts), [alerts]);

  const totalAlerts =
    typeof stats.total_alerts === "number"
      ? stats.total_alerts
      : fallbackStats.total_alerts;
  const attackCount =
    typeof stats.attack_alerts === "number"
      ? stats.attack_alerts
      : fallbackStats.attack_alerts;
  const normalCount =
    typeof stats.normal_alerts === "number"
      ? stats.normal_alerts
      : fallbackStats.normal_alerts;
  const mlCount =
    typeof stats.ml_engine_detections === "number"
      ? stats.ml_engine_detections
      : fallbackStats.ml_engine_detections;
  const sigCount =
    typeof stats.signature_engine_detections === "number"
      ? stats.signature_engine_detections
      : fallbackStats.signature_engine_detections;
  const attackTypesMap =
    stats.attack_types && Object.keys(stats.attack_types).length > 0
      ? stats.attack_types
      : fallbackStats.attack_types;

  const severityScore =
    totalAlerts === 0 ? 0 : Math.round((attackCount / totalAlerts) * 100);
  const severityLabel = getSeverityLabel(severityScore);
  const statusMeta = STATUS_META[connectionStatus] || STATUS_META.disconnected;

  const threatDistribution = Object.entries(attackTypesMap)
    .filter(([type]) => type !== "NORMAL")
    .sort(([, a], [, b]) => b - a)
    .slice(0, 5)
    .map(([type, count]) => ({ name: type, value: count }));

  const engineSplit = [
    { name: "ML", value: mlCount, color: "#49d5ff" },
    { name: "Signature", value: sigCount, color: "#a56bff" },
  ];

  const activeThreat = recentAlerts[0] || {
    time: "--:--:--",
    type: "NORMAL",
    sourceIp: "0.0.0.0",
    engine: "--",
    severity: 12,
    status: "idle",
  };

  const activeTone = metricTone(severityScore, 100);

  return (
    <div className="nids-shell">
      <div className="nids-background" aria-hidden="true">
        <div className="nids-grid" />
        <div className="nids-orb nids-orb-a" />
        <div className="nids-orb nids-orb-b" />
        <div className="nids-orb nids-orb-c" />
      </div>

      <aside className="nids-sidebar">
        <div className="brand-block">
          <div className="brand-mark">
            <Shield size={18} />
          </div>
          <div>
            <div className="brand-kicker">SOC COMMAND</div>
            <div className="brand-title">NIDS Core</div>
          </div>
        </div>

        <div className="sidebar-divider" />

        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.label}
                className={`nav-item ${item.label === "Dashboard" ? "active" : ""}`}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="terminal-card">
            <div className="terminal-head">LIVE CHANNEL</div>
            <div className="terminal-line">/alerts.json sync enabled</div>
            <div className="terminal-line">packets streaming continuously</div>
          </div>
        </div>
      </aside>

      <main className="nids-main">
        <motion.header
          className="topbar"
          initial={{ opacity: 0, y: -18 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55 }}
        >
          <div>
            <div className={`status-pill ${statusMeta.tone}`}>
              <span className="status-dot" />
              {statusMeta.label}
            </div>
            <h1 className="dashboard-title">
              Network Intrusion Detection Command Center
            </h1>
            <p className="dashboard-subtitle">
              AI monitoring traffic, correlating signatures, and projecting
              attack paths in real time.
            </p>
          </div>

          <div className="topbar-metrics">
            <div className="mini-metric">
              <span>Threat Index</span>
              <strong>{severityScore}%</strong>
            </div>
            <div className="mini-metric">
              <span>Alerts</span>
              <strong>{totalAlerts}</strong>
            </div>
            <div className="mini-metric">
              <span>Mode</span>
              <strong>{isConnected ? "WebSocket" : "JSON Feed"}</strong>
            </div>
          </div>
        </motion.header>

        <section className="hero-grid">
          <motion.article
            className="panel threat-meter-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.05 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Threat Level</div>
                <h2>Adaptive escalation meter</h2>
              </div>
              <div className={`severity-badge ${activeTone}`}>
                {severityLabel}
              </div>
            </div>

            <div className="meter-shell">
              <div className="meter-track">
                <motion.div
                  className="meter-fill"
                  animate={{ width: `${Math.max(6, severityScore)}%` }}
                  transition={{ type: "spring", stiffness: 80, damping: 18 }}
                  style={{
                    background: `linear-gradient(90deg, #2ef6d1, #57a5ff, #9c5cff, #ff466a)`,
                  }}
                />
              </div>
              <div className="meter-scale">
                <span>LOW</span>
                <span>MODERATE</span>
                <span>HIGH</span>
                <span>CRITICAL</span>
              </div>
              <div className="meter-readout">
                <strong>{severityScore}</strong>
                <span>Dynamic threat score based on current alerts</span>
              </div>
            </div>

            <div className="status-grid">
              <div className="status-card">
                <span>Detected</span>
                <strong>{attackCount}</strong>
              </div>
              <div className="status-card">
                <span>Cleared</span>
                <strong>{normalCount}</strong>
              </div>
              <div className="status-card">
                <span>Pulse</span>
                <strong>{pulseCount % 999}</strong>
              </div>
            </div>
          </motion.article>

          <motion.article
            className="panel ai-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.1 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Detection Engine</div>
                <h2>ML vs Signature</h2>
              </div>
              <GitBranch size={18} className="panel-icon" />
            </div>

            <div className="engine-bars">
              {engineSplit.map((entry, index) => {
                const total = Math.max(1, mlCount + sigCount);
                const width = `${Math.max(8, Math.round((entry.value / total) * 100))}%`;
                return (
                  <div key={entry.name} className="engine-row">
                    <div className="engine-label">
                      <span>{entry.name}</span>
                      <strong>{entry.value}</strong>
                    </div>
                    <div className="engine-track">
                      <motion.div
                        className="engine-fill"
                        initial={{ width: 0 }}
                        animate={{ width }}
                        transition={{
                          duration: 0.9,
                          delay: 0.2 + index * 0.08,
                        }}
                        style={{
                          background: `linear-gradient(90deg, ${entry.color}, #ffffff22)`,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="signal-row">
              <div>
                <span className="signal-label">AI Confidence</span>
                <strong>
                  {Math.min(99, 62 + Math.round(attackCount * 0.8))}%
                </strong>
              </div>
              <div>
                <span className="signal-label">Realtime Drift</span>
                <strong>{Math.max(1, (alerts.length % 7) + 1)}%</strong>
              </div>
            </div>
          </motion.article>

          <motion.article
            className="panel network-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.15 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Attack Paths</div>
                <h2>Interactive network map</h2>
              </div>
              <Signal size={18} className="panel-icon" />
            </div>

            <div className="network-stage">
              <svg
                className="network-svg"
                viewBox="0 0 100 100"
                preserveAspectRatio="none"
                aria-hidden="true"
              >
                {networkNodes.slice(1).map((node, index) => (
                  <g key={node.id}>
                    <motion.path
                      d={`M 18 50 C ${30 + index * 3} ${34 + index * 5}, ${38 + index * 3} ${32 + index * 2}, 50 50`}
                      className="network-link"
                      initial={{ pathLength: 0, opacity: 0.2 }}
                      animate={{ pathLength: 1, opacity: 1 }}
                      transition={{ duration: 1.4, delay: 0.1 + index * 0.1 }}
                    />
                    <motion.path
                      d={`M 50 50 C ${58 + index * 2} ${45 + index * 3}, ${68 + index * 2} ${38 + index * 2}, ${node.x} ${node.y}`}
                      className="network-path"
                      initial={{ pathLength: 0, opacity: 0.15 }}
                      animate={{ pathLength: 1, opacity: 0.85 }}
                      transition={{ duration: 1.8, delay: 0.2 + index * 0.1 }}
                    />
                  </g>
                ))}
              </svg>

              {networkNodes.map((node, index) => (
                <motion.div
                  key={node.id}
                  className={`network-node ${node.type === "Core" ? "core" : node.type === "ML" ? "analysis" : node.type === "Response" ? "response" : "threat"}`}
                  style={{ left: `${node.x}%`, top: `${node.y}%` }}
                  initial={{ scale: 0.82, opacity: 0 }}
                  animate={{ scale: 1, opacity: 1 }}
                  transition={{ duration: 0.5, delay: 0.12 + index * 0.06 }}
                >
                  <span
                    className="node-glow"
                    style={{
                      background: `radial-gradient(circle, ${severityColor(node.intensity)}aa, transparent 70%)`,
                    }}
                  />
                  <strong>{node.label}</strong>
                  <small>{node.type}</small>
                </motion.div>
              ))}
            </div>
          </motion.article>

          <motion.article
            className="panel feed-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.2 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Real-Time Feed</div>
                <h2>Glowing alert stream</h2>
              </div>
              <Skull size={18} className="panel-icon" />
            </div>

            {error && <div className="inline-error">{error}</div>}

            <div className="alert-feed">
              <AnimatePresence initial={false}>
                {recentAlerts.length === 0 ? (
                  <motion.div
                    key="empty-feed"
                    className="empty-state"
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                  >
                    <div className="empty-icon">
                      <Shield size={20} />
                    </div>
                    <p>No active intrusions. The perimeter is quiet.</p>
                  </motion.div>
                ) : (
                  recentAlerts.map((alert, index) => (
                    <motion.div
                      key={alert.id}
                      className={`alert-item ${alert.status}`}
                      initial={{ opacity: 0, x: 24 }}
                      animate={{ opacity: 1, x: 0 }}
                      exit={{ opacity: 0, x: -24 }}
                      transition={{ duration: 0.32, delay: index * 0.04 }}
                    >
                      <div
                        className="alert-badge"
                        style={{
                          boxShadow: `0 0 18px ${severityColor(alert.severity)}55`,
                          borderColor: severityColor(alert.severity),
                        }}
                      >
                        {alert.type}
                      </div>
                      <div className="alert-body">
                        <strong>{alert.sourceIp}</strong>
                        <span>
                          {alert.time} · {alert.engine}
                        </span>
                      </div>
                      <ChevronRight size={14} className="alert-chevron" />
                    </motion.div>
                  ))
                )}
              </AnimatePresence>
            </div>
          </motion.article>

          <motion.article
            className="panel chart-panel radial-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.25 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Attack Mix</div>
                <h2>Radial threat distribution</h2>
              </div>
              <BarChart3 size={18} className="panel-icon" />
            </div>

            <div className="chart-shell">
              <ResponsiveContainer
                width="100%"
                height="100%"
                minWidth={0}
                minHeight={220}
              >
                <RadialBarChart
                  innerRadius="22%"
                  outerRadius="95%"
                  data={threatDistribution}
                  startAngle={180}
                  endAngle={0}
                >
                  <PolarAngleAxis
                    type="number"
                    domain={[
                      0,
                      Math.max(
                        4,
                        ...threatDistribution.map((entry) => entry.value || 0),
                      ),
                    ]}
                    tick={false}
                  />
                  <RadialBar dataKey="value" cornerRadius={16} clockWise>
                    {threatDistribution.map((entry, index) => (
                      <Cell
                        key={entry.name}
                        fill={index % 2 === 0 ? "#46d9ff" : "#9c5cff"}
                      />
                    ))}
                  </RadialBar>
                  <Tooltip
                    contentStyle={{
                      background: "#08101f",
                      border: "1px solid #173155",
                      color: "#d8f1ff",
                    }}
                  />
                </RadialBarChart>
              </ResponsiveContainer>
            </div>

            <div className="legend-stack">
              {threatDistribution.length === 0 ? (
                <span className="muted-line">
                  No hostile traffic types recorded yet.
                </span>
              ) : (
                threatDistribution.map((entry, index) => (
                  <div className="legend-row" key={entry.name}>
                    <span
                      className="legend-swatch"
                      style={{
                        background: index % 2 === 0 ? "#46d9ff" : "#9c5cff",
                      }}
                    />
                    <span>{entry.name}</span>
                    <strong>{entry.value}</strong>
                  </div>
                ))
              )}
            </div>
          </motion.article>

          <motion.article
            className="panel chart-panel timeline-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.3 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Temporal Pattern</div>
                <h2>Attack timeline pulses</h2>
              </div>
              <Database size={18} className="panel-icon" />
            </div>

            <div className="chart-shell timeline-shell">
              <ResponsiveContainer
                width="100%"
                height="100%"
                minWidth={0}
                minHeight={220}
              >
                <ComposedChart data={timelineData}>
                  <CartesianGrid
                    stroke="rgba(77, 123, 186, 0.18)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="slot"
                    stroke="#74a8ff"
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis stroke="#74a8ff" tickLine={false} axisLine={false} />
                  <Tooltip
                    contentStyle={{
                      background: "#08101f",
                      border: "1px solid #173155",
                      color: "#d8f1ff",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="attackScore"
                    stroke="#ff4d6d"
                    fill="url(#timelineFill)"
                    strokeWidth={2}
                  />
                  <Bar
                    dataKey="pulse"
                    barSize={12}
                    radius={[8, 8, 0, 0]}
                    fill="#49d5ff"
                  />
                </ComposedChart>
              </ResponsiveContainer>
              <svg width="0" height="0" aria-hidden="true">
                <defs>
                  <linearGradient id="timelineFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ff4d6d" stopOpacity="0.65" />
                    <stop
                      offset="100%"
                      stopColor="#ff4d6d"
                      stopOpacity="0.02"
                    />
                  </linearGradient>
                </defs>
              </svg>
            </div>
          </motion.article>

          <motion.article
            className="panel packet-panel"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.35 }}
          >
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">Packet Inspection</div>
                <h2>Terminal-style streaming logs</h2>
              </div>
              <SquareTerminal size={18} className="panel-icon" />
            </div>

            <div className="packet-console">
              {threatPackets.length === 0 ? (
                <div className="console-empty">
                  Awaiting packet capture from the sensor mesh.
                </div>
              ) : (
                threatPackets.map((packet, index) => (
                  <motion.div
                    key={packet.id}
                    className="packet-line"
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.24, delay: index * 0.03 }}
                  >
                    <span className="packet-time">
                      {packet.line.split("  ::  ")[0]}
                    </span>
                    <span className="packet-engine">
                      {packet.line.split("  ::  ")[1]}
                    </span>
                    <span className="packet-ip">
                      {packet.line.split("  ::  ")[2]}
                    </span>
                    <span className="packet-type">
                      {packet.line.split("  ::  ")[3]}
                    </span>
                    <span className="packet-status">
                      {packet.line.split("  ::  ")[4]}
                    </span>
                  </motion.div>
                ))
              )}
            </div>
          </motion.article>
        </section>

        <section className="footer-strip">
          <div className="footer-card glass-card">
            <div className="footer-label">System State</div>
            <strong>
              {isConnected
                ? "Sensors online, correlating live events"
                : "Polling local alerts.json for updates"}
            </strong>
          </div>
          <div className="footer-card glass-card">
            <div className="footer-label">Active Engine Split</div>
            <strong>
              {mlCount} ML / {sigCount} Signature
            </strong>
          </div>
          <div className="footer-card glass-card">
            <div className="footer-label">Current Threat</div>
            <strong>
              {activeThreat.type} · {activeThreat.sourceIp}
            </strong>
          </div>
        </section>
      </main>
    </div>
  );
}

export default App;
