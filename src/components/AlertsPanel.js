/**
 * Real-Time Alerts Display Panel
 * Shows live alerts with WebSocket integration
 */

import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

const AlertsPanel = ({ alerts, stats, connectionStatus, lastUpdate, error, isConnected }) => {
  const [displayAlerts, setDisplayAlerts] = useState([]);
  const [autoScroll, setAutoScroll] = useState(true);

  // Keep display in sync with new alerts
  useEffect(() => {
    setDisplayAlerts(alerts);
  }, [alerts]);

  const getAlertColor = (type) => {
    const colors = {
      'Attack': '#ef4444',
      'PORT_SCAN': '#f59e0b',
      'NETWORK_PROBE': '#eab308',
      'TELNET_ATTACK': '#dc2626',
      'NORMAL': '#10b981'
    };
    return colors[type] || '#6b7280';
  };

  const getAlertSeverity = (alert) => {
    if (alert && alert.severity) return String(alert.severity).toUpperCase();

    const type = alert && alert.type ? String(alert.type).toUpperCase() : '';
    if (type === 'NORMAL') return 'LOW';
    if (type.includes('DDOS') || type.includes('ANOMALY')) return 'HIGH';
    return 'MEDIUM';
  };

  const getSeverityColor = (severity) => {
    const colors = {
      LOW: '#10b981',
      MEDIUM: '#f59e0b',
      HIGH: '#ef4444'
    };
    return colors[severity] || '#6b7280';
  };

  const getAlertTimestamp = (alert) => {
    if (alert && typeof alert.timestamp === 'number') {
      const milliseconds = alert.timestamp > 1000000000000 ? alert.timestamp : alert.timestamp * 1000;
      return new Date(milliseconds).toLocaleString();
    }

    return (alert && alert.timestamp) || (alert && alert.time) || '--';
  };

  const getConnectionStatusColor = () => {
    switch (connectionStatus) {
      case 'connected':
        return '#10b981';
      case 'connecting':
        return '#f59e0b';
      case 'file':
        return '#3b82f6';
      case 'disconnected':
      default:
        return '#ef4444';
    }
  };

  const getConnectionStatusText = () => {
    switch (connectionStatus) {
      case 'connected':
        return '● Connected';
      case 'connecting':
        return '◐ Connecting...';
      case 'file':
        return '● Local alerts.json';
      case 'disconnected':
      default:
        return '● Disconnected';
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
      style={{
        background: '#0f172a',
        borderRadius: '16px',
        padding: '20px',
        boxShadow: '0 0 15px rgba(56,189,248,0.15)',
        color: '#e5e7eb'
      }}
    >
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
        <h2 style={{ color: '#38bdf8', margin: 0 }}>🚨 Real-Time Alerts</h2>
        <div style={{ display: 'flex', gap: '15px', alignItems: 'center' }}>
          {/* Connection Status */}
          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '8px 12px',
            background: `${getConnectionStatusColor()}20`,
            borderRadius: '8px',
            borderLeft: `3px solid ${getConnectionStatusColor()}`
          }}>
            <span style={{ color: getConnectionStatusColor(), fontSize: '12px', fontWeight: '600' }}>
              {getConnectionStatusText()}
            </span>
          </div>

          {/* Alert Count Badge */}
          <motion.div
            key={displayAlerts.length}
            initial={{ scale: 0.8 }}
            animate={{ scale: 1 }}
            style={{
              background: '#ef4444',
              color: 'white',
              padding: '6px 12px',
              borderRadius: '20px',
              fontWeight: '700',
              fontSize: '14px'
            }}
          >
            {displayAlerts.length}
          </motion.div>
        </div>
      </div>

      {/* Statistics Bar */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
        gap: '12px',
        marginBottom: '20px',
        padding: '15px',
        background: '#1e293b',
        borderRadius: '8px'
      }}>
        <StatBox label="Total" value={stats.total_alerts} color="#38bdf8" />
        <StatBox label="Attacks" value={stats.attack_alerts} color="#ef4444" />
        <StatBox label="Normal" value={stats.normal_alerts} color="#10b981" />
        <StatBox label="ML Detections" value={stats.ml_engine_detections} color="#3b82f6" />
        <StatBox label="Signature Detections" value={stats.signature_engine_detections} color="#8b5cf6" />
      </div>

      {/* Error Message */}
      {error && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          style={{
            background: '#ef444420',
            border: '1px solid #ef4444',
            color: '#fecaca',
            padding: '12px',
            borderRadius: '8px',
            marginBottom: '15px',
            fontSize: '13px'
          }}
        >
          ⚠️ {error}
        </motion.div>
      )}

      {/* Last Update Info */}
      {lastUpdate && (
        <div style={{
          fontSize: '12px',
          color: '#9ca3af',
          marginBottom: '12px',
          display: 'flex',
          justifyContent: 'space-between'
        }}>
          <span>Last updated: {new Date(lastUpdate).toLocaleTimeString()}</span>
          <label style={{ display: 'flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              style={{ width: '14px', height: '14px', cursor: 'pointer' }}
            />
            Auto-scroll
          </label>
        </div>
      )}

      {/* Alerts Table */}
      <div style={{
        maxHeight: '600px',
        overflowY: 'auto',
        borderRadius: '8px',
        border: '1px solid #334155'
      }}>
        {displayAlerts.length === 0 ? (
          <div style={{
            padding: '40px',
            textAlign: 'center',
            color: '#6b7280'
          }}>
            <div style={{ fontSize: '32px', marginBottom: '10px' }}>✓</div>
            <p>No alerts detected. Network is secure.</p>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            {/* Table Header */}
            <div style={{
              display: 'grid',
              gridTemplateColumns: '160px 110px 160px 1fr',
              gap: '15px',
              padding: '12px 15px',
              background: '#1e293b',
              borderBottom: '1px solid #334155',
              fontSize: '12px',
              fontWeight: '600',
              color: '#94a3b8',
              position: 'sticky',
              top: 0
            }}>
              <div>Type</div>
              <div>Severity</div>
              <div>Source IP</div>
              <div>Timestamp</div>
            </div>

            {/* Table Rows */}
            <AnimatePresence>
              {displayAlerts.map((alert, index) => {
                const severity = getAlertSeverity(alert);
                const severityColor = getSeverityColor(severity);

                return (
                  <motion.div
                    key={`${alert.timestamp || alert.time}-${index}`}
                    initial={{ opacity: 0, x: -20 }}
                    animate={{ opacity: 1, x: 0 }}
                    exit={{ opacity: 0, x: 20 }}
                    transition={{ duration: 0.3 }}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: '160px 110px 160px 1fr',
                      gap: '15px',
                      padding: '12px 15px',
                      borderBottom: '1px solid #1e293b',
                      alignItems: 'center',
                      background: index % 2 === 0 ? '#0f172a' : '#1a1f35',
                      transition: 'background 0.2s'
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = '#1e293b';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = index % 2 === 0 ? '#0f172a' : '#1a1f35';
                    }}
                  >
                    <motion.div
                      style={{
                        display: 'inline-block',
                        padding: '4px 10px',
                        background: `${getAlertColor(alert.type)}30`,
                        color: getAlertColor(alert.type),
                        borderRadius: '6px',
                        fontSize: '12px',
                        fontWeight: '600',
                        whiteSpace: 'nowrap'
                      }}
                      initial={{ scale: 0.8 }}
                      animate={{ scale: 1 }}
                    >
                      {alert.type}
                    </motion.div>

                    <div style={{
                      display: 'inline-block',
                      padding: '4px 8px',
                      background: `${severityColor}30`,
                      color: severityColor,
                      borderRadius: '4px',
                      fontSize: '12px',
                      fontWeight: '600'
                    }}>
                      {severity}
                    </div>

                    <div style={{
                      fontSize: '12px',
                      color: '#e0e7ff',
                      fontFamily: 'monospace',
                      padding: '4px 8px',
                      background: '#1e293b',
                      borderRadius: '4px'
                    }}>
                      {alert.source_ip}
                    </div>

                    <div style={{ fontSize: '12px', color: '#cbd5e1' }}>
                      {getAlertTimestamp(alert)}
                    </div>
                  </motion.div>
                );
              })}
            </AnimatePresence>
          </div>
        )}
      </div>
    </motion.div>
  );
};

const StatBox = ({ label, value, color }) => (
  <div style={{ textAlign: 'center' }}>
    <div style={{ fontSize: '14px', color: '#9ca3af', marginBottom: '6px' }}>
      {label}
    </div>
    <motion.div
      key={value}
      initial={{ scale: 0.8 }}
      animate={{ scale: 1 }}
      style={{
        fontSize: '24px',
        fontWeight: '700',
        color: color
      }}
    >
      {value}
    </motion.div>
  </div>
);

export default AlertsPanel;
