/**
 * Updated NIDS Dashboard with Real-Time Alerts
 * Integrates WebSocket and REST API for live alert streaming
 */

import React, { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import {
  PieChart,
  Pie,
  Tooltip,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  LineChart,
  Line,
  ResponsiveContainer
} from 'recharts';
import useAlerts from './hooks/useAlerts';
import AlertsPanel from './components/AlertsPanel';

const COLORS = {
  attack: '#ef4444',
  normal: '#10b981',
  mlEngine: '#3b82f6',
  sigEngine: '#8b5cf6'
};

function AppRealTime() {
  const {
    alerts,
    stats,
    connectionStatus,
    lastUpdate,
    error,
    isConnected,
    requestAlerts,
    fetchAlertsViaREST,
    fetchAlertsViaFile
  } = useAlerts();

  const [timeSeriesData, setTimeSeriesData] = useState([]);

  useEffect(() => {
    const fetchAlerts = () => {
      fetchAlertsViaREST({ limit: 500 });
    };

    fetchAlerts();
    const intervalId = setInterval(fetchAlerts, 3000);

    return () => clearInterval(intervalId);
  }, [fetchAlertsViaREST]);

  const toMinuteLabel = (t) => {
    if (!t) return null;
    const s = String(t);

    // Common format in alerts.json: "HH:MM:SS" or "HH:MM"
    if (/^\d{2}:\d{2}/.test(s)) {
      return s.slice(0, 5);
    }

    const d = new Date(s);
    if (!Number.isFinite(d.getTime())) return null;
    return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
  };

  // Build timeline buckets from actual alert events (not running totals)
  useEffect(() => {
    if (!alerts || alerts.length === 0) {
      setTimeSeriesData([]);
      return;
    }

    const buckets = new Map();

    for (const alert of alerts) {
      const label = toMinuteLabel(alert && alert.time);
      if (!label) continue;

      const upperType = String(alert && alert.type ? alert.type : '').toUpperCase();
      const isNormal = upperType === 'NORMAL';

      const hh = Number(label.slice(0, 2));
      const mm = Number(label.slice(3, 5));
      const minuteKey = Number.isFinite(hh) && Number.isFinite(mm) ? (hh * 60 + mm) : 0;

      const existing = buckets.get(label) || { time: label, attacks: 0, normal: 0, _k: minuteKey };
      if (isNormal) existing.normal += 1;
      else existing.attacks += 1;
      buckets.set(label, existing);
    }

    const maxPoints = 12;
    const series = Array.from(buckets.values())
      .sort((a, b) => (a._k - b._k))
      .slice(-maxPoints)
      .map(({ _k, ...rest }) => rest);

    setTimeSeriesData(series);
  }, [alerts]);

  const trafficData = [
    { name: 'Attack', value: stats.attack_alerts || 0 },
    { name: 'Normal', value: stats.normal_alerts || 0 }
  ];

  const engineData = [
    { name: 'ML Engine', value: stats.ml_engine_detections || 0 },
    { name: 'Signature Engine', value: stats.signature_engine_detections || 0 }
  ];

  const attackTypeData = Object.entries(stats.attack_types || {})
    .filter(([type]) => type !== 'NORMAL')
    .map(([type, count]) => ({ type, count }))
    .slice(0, 5);

  return (
    <div style={{
      padding: '30px',
      minHeight: '100vh',
      background: 'radial-gradient(circle at top, #020617, #020617)',
      fontFamily: 'sans-serif',
      color: '#e5e7eb'
    }}>
      {/* Header */}
      <motion.div
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.6 }}
        style={{ marginBottom: '40px' }}
      >
        <h1 style={{
          fontSize: '32px',
          fontWeight: '700',
          marginBottom: '10px',
          background: 'linear-gradient(135deg, #38bdf8, #06b6d4)',
          WebkitBackgroundClip: 'text',
          WebkitTextFillColor: 'transparent',
          backgroundClip: 'text'
        }}>
          🛡️ Network Intrusion Detection System
        </h1>
        <p style={{ color: '#9ca3af', fontSize: '14px' }}>
          Real-time threat monitoring with ML & Signature-based detection
        </p>
      </motion.div>

      {/* Connection Status & Manual Refresh */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.2 }}
        style={{
          display: 'flex',
          gap: '15px',
          marginBottom: '30px',
          justifyContent: 'flex-end'
        }}
      >
        <button
          onClick={requestAlerts}
          style={{
            padding: '10px 20px',
            background: isConnected ? '#10b981' : '#ef4444',
            color: 'white',
            border: 'none',
            borderRadius: '8px',
            cursor: isConnected ? 'pointer' : 'not-allowed',
            fontWeight: '600',
            fontSize: '14px',
            opacity: isConnected ? 1 : 0.6,
            transition: 'all 0.3s'
          }}
          onMouseEnter={(e) => {
            if (isConnected) {
              e.target.style.transform = 'scale(1.05)';
              e.target.style.boxShadow = '0 0 12px rgba(16,185,129,0.6)';
            }
          }}
          onMouseLeave={(e) => {
            e.target.style.transform = 'scale(1)';
            e.target.style.boxShadow = 'none';
          }}
          disabled={!isConnected}
        >
          {isConnected ? '🔄 Refresh Alerts' : '⚠️ Disconnected'}
        </button>

        <button
          onClick={() => fetchAlertsViaFile({ limit: 500 })}
          style={{
            padding: '10px 20px',
            background: '#0ea5e9',
            color: 'white',
            border: 'none',
            borderRadius: '8px',
            cursor: 'pointer',
            fontWeight: '600',
            fontSize: '14px',
            transition: 'all 0.3s'
          }}
          onMouseEnter={(e) => {
            e.target.style.transform = 'scale(1.05)';
            e.target.style.boxShadow = '0 0 12px rgba(14,165,233,0.6)';
          }}
          onMouseLeave={(e) => {
            e.target.style.transform = 'scale(1)';
            e.target.style.boxShadow = 'none';
          }}
        >
          📄 Load alerts.json
        </button>

        <button
          onClick={() => fetchAlertsViaREST({ limit: 50 })}
          style={{
            padding: '10px 20px',
            background: '#3b82f6',
            color: 'white',
            border: 'none',
            borderRadius: '8px',
            cursor: 'pointer',
            fontWeight: '600',
            fontSize: '14px',
            transition: 'all 0.3s'
          }}
          onMouseEnter={(e) => {
            e.target.style.transform = 'scale(1.05)';
            e.target.style.boxShadow = '0 0 12px rgba(59,130,246,0.6)';
          }}
          onMouseLeave={(e) => {
            e.target.style.transform = 'scale(1)';
            e.target.style.boxShadow = 'none';
          }}
        >
          📊 Load via REST
        </button>
      </motion.div>

      {/* Real-Time Alerts Panel */}
      <AlertsPanel
        alerts={alerts}
        stats={stats}
        connectionStatus={connectionStatus}
        lastUpdate={lastUpdate}
        error={error}
        isConnected={isConnected}
      />

      {/* Analytics Dashboard */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.4 }}
        style={{
          marginTop: '40px',
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))',
          gap: '20px'
        }}
      >
        {/* Traffic Classification Pie Chart */}
        {trafficData.some(d => d.value > 0) && (
          <Card title="Traffic Classification">
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={trafficData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={(entry) => `${entry.name}: ${entry.value}`}
                  outerRadius={100}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {trafficData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={index === 0 ? COLORS.attack : COLORS.normal} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </Card>
        )}

        {/* Detection Engine Breakdown */}
        {engineData.some(d => d.value > 0) && (
          <Card title="Detection Engine Breakdown">
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={engineData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="name" stroke="#9ca3af" />
                <YAxis stroke="#9ca3af" />
                <Tooltip contentStyle={{ background: '#1e293b', border: 'none', borderRadius: '8px' }} />
                <Bar dataKey="value" fill="#3b82f6" radius={[8, 8, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </Card>
        )}

        {/* Time Series */}
        {timeSeriesData.some(d => d.attacks > 0 || d.normal > 0) && (
          <Card title="Alert Timeline" span={2}>
            <ResponsiveContainer width="100%" height={300}>
              <LineChart data={timeSeriesData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="time" stroke="#9ca3af" />
                <YAxis stroke="#9ca3af" />
                <Tooltip contentStyle={{ background: '#1e293b', border: 'none', borderRadius: '8px' }} />
                <Line type="monotone" dataKey="attacks" stroke={COLORS.attack} strokeWidth={2} dot={{ r: 4 }} />
                <Line type="monotone" dataKey="normal" stroke={COLORS.normal} strokeWidth={2} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </Card>
        )}

        {/* Attack Types */}
        {attackTypeData.length > 0 && (
          <Card title="Top Attack Types">
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={attackTypeData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis type="number" stroke="#9ca3af" />
                <YAxis dataKey="type" type="category" stroke="#9ca3af" width={100} />
                <Tooltip contentStyle={{ background: '#1e293b', border: 'none', borderRadius: '8px' }} />
                <Bar dataKey="count" fill={COLORS.attack} radius={[0, 8, 8, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </Card>
        )}
      </motion.div>

      {/* Footer */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.6 }}
        style={{
          marginTop: '40px',
          padding: '20px',
          textAlign: 'center',
          color: '#6b7280',
          fontSize: '12px',
          borderTop: '1px solid #334155',
          paddingTop: '20px'
        }}
      >
        <p>
          NIDS Dashboard | Real-time threat monitoring | 
          {isConnected
            ? ' ✓ Live WebSocket Connection'
            : (connectionStatus === 'file' ? ' 📄 Local alerts.json' : ' ⚠️ Disconnected')}
          | 
          {lastUpdate && ` Last update: ${new Date(lastUpdate).toLocaleTimeString()}`}
        </p>
      </motion.div>
    </div>
  );
}

const Card = ({ title, children, span }) => (
  <motion.div
    whileHover={{ scale: 1.02 }}
    initial={{ opacity: 0, y: 20 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.4 }}
    style={{
      background: '#0f172a',
      padding: '20px',
      borderRadius: '16px',
      boxShadow: '0 0 15px rgba(56,189,248,0.15)',
      gridColumn: span ? `span ${span}` : 'auto'
    }}
  >
    <h3 style={{ marginBottom: '12px', color: '#38bdf8' }}>{title}</h3>
    {children}
  </motion.div>
);

export default AppRealTime;
