/*
  Simulate an external VM sending traffic logs to the backend /detect endpoint.

  Usage:
    node scripts/simulate-vm-traffic.js
    node scripts/simulate-vm-traffic.js --url http://localhost:5000/detect --interval 3000 --cycles 20
    node scripts/simulate-vm-traffic.js --mode normal --cycles 20
    node scripts/simulate-vm-traffic.js --mode severe --cycles 1 --batch 1
*/

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");

const args = process.argv.slice(2);

function getArg(name, fallback) {
  const index = args.indexOf(`--${name}`);
  if (index === -1 || !args[index + 1]) return fallback;
  return args[index + 1];
}

const DETECT_URL = getArg("url", "http://localhost:5000/detect");
const INTERVAL_MS = Number(getArg("interval", "3000"));
const MAX_CYCLES = Math.max(1, Number(getArg("cycles", "20")));
const BATCH_SIZE = Math.max(1, Number(getArg("batch", "6")));
const MODE = getArg("mode", "mixed").toLowerCase();
const DATASET_PATH = getArg(
  "dataset",
  path.join(__dirname, "..", "Data", "traffic_300_balanced.csv"),
);

function randomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function makeIp() {
  return `192.168.56.${randomInt(10, 240)}`;
}

function parseCsvLine(line) {
  return line.split(",").map((value) => value.replace(/^"|"$/g, ""));
}

function loadDatasetRows(datasetPath) {
  const raw = fs.readFileSync(datasetPath, "utf8").trim();
  const [headerLine, ...lines] = raw.split(/\r?\n/);
  const headers = parseCsvLine(headerLine);

  return lines.map((line) => {
    const values = parseCsvLine(line);
    const row = {};

    headers.forEach((header, index) => {
      row[header] = values[index];
    });

    return row;
  });
}

function pickRandom(rows) {
  return rows[randomInt(0, rows.length - 1)];
}

const datasetRows = loadDatasetRows(DATASET_PATH);
const normalRows = datasetRows.filter((row) => row.label === "Normal");
const attackRows = datasetRows.filter((row) => row.label !== "Normal");

function makeLog() {
  if (MODE === "severe") {
    return {
      src_ip: makeIp(),
      dst_ip: makeIp(),
      dst_port: 80,
      protocol: "UDP",
      packet_size: 64,
      flow_duration: 0,
      packet_rate: 1400,
      flag: "SF",
      payload_size: 64,
      timestamp: Date.now() / 1000,
      simulated_type: "SEVERE_ATTACK",
    };
  }

  // Send ~10% attack traffic (90% normal) when not in explicit 'normal' mode
  const shouldSendAttack = MODE !== "normal" && Math.random() < 0.1;
  const source = shouldSendAttack
    ? pickRandom(attackRows)
    : pickRandom(normalRows);

  if (!source) {
    throw new Error("Dataset must contain both Normal and Attack rows");
  }

  return {
    src_ip: source.src_ip || makeIp(),
    dst_ip: source.dst_ip,
    dst_port: Number(source.dst_port || 0),
    protocol: source.protocol,
    packet_size: Number(source.packet_size || 0),
    flow_duration: Number(source.flow_duration || 0),
    packet_rate: Number(source.packet_rate || 0),
    flag: source.flag,
    payload_size: Number(source.payload_size || 0),
    timestamp: Date.now() / 1000,
    simulated_type: source.label === "Normal" ? "NORMAL" : "ATTACK",
  };
}

function postJson(urlString, payload) {
  const url = new URL(urlString);
  const body = JSON.stringify(payload);
  const transport = url.protocol === "https:" ? https : http;

  const options = {
    method: "POST",
    hostname: url.hostname,
    port: url.port,
    path: `${url.pathname}${url.search}`,
    headers: {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(body),
    },
  };

  return new Promise((resolve, reject) => {
    const request = transport.request(options, (response) => {
      let data = "";

      response.on("data", (chunk) => {
        data += chunk;
      });

      response.on("end", () => {
        if (response.statusCode < 200 || response.statusCode >= 300) {
          reject(new Error(`HTTP ${response.statusCode}: ${data}`));
          return;
        }

        try {
          resolve(JSON.parse(data));
        } catch (err) {
          reject(new Error(`Invalid JSON response: ${data}`));
        }
      });
    });

    request.on("error", reject);
    request.write(body);
    request.end();
  });
}

async function sendBatch(cycle) {
  const data = Array.from({ length: BATCH_SIZE }, () => {
    return makeLog();
  });
  const normalCount = data.filter(
    (log) => log.simulated_type === "NORMAL",
  ).length;
  const attackCount = data.length - normalCount;

  const response = await postJson(DETECT_URL, { data });
  const alerts = response.alerts || [];

  console.log(
    `[simulator] cycle ${cycle}/${MAX_CYCLES}: sent ${data.length} logs (${normalCount} normal, ${attackCount} attack-like), received ${alerts.length} events`,
  );
}

async function main() {
  console.log(`[simulator] sending fake VM logs to ${DETECT_URL}`);
  console.log(`[simulator] dataset=${DATASET_PATH}`);
  console.log(
    `[simulator] interval=${INTERVAL_MS}ms cycles=${MAX_CYCLES} batch=${BATCH_SIZE} mode=${MODE}`,
  );

  let cycle = 1;
  let timer = null;

  const run = async () => {
    try {
      await sendBatch(cycle);
    } catch (err) {
      console.error(`[simulator] ${err.message}`);
      console.error(
        "[simulator] make sure backend_server.py is running on port 5000",
      );
    }

    if (cycle >= MAX_CYCLES) {
      console.log("[simulator] completed");
      if (timer) clearInterval(timer);
      return;
    }

    cycle += 1;
  };

  await run();
  timer = setInterval(run, INTERVAL_MS);
}

main();
