const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve frontend (if you place frontend next to backend folder)
app.use('/', express.static(path.join(__dirname, '..', 'frontend')));

// Attendance CSV (auto-created)
const CSV_PATH = path.join(__dirname, 'attendance.csv');

// Rotating code settings
const CODE_WINDOW_MS = 15 * 1000; // 15 seconds
const SECRET = process.env.ROTATING_SECRET || 'replace-with-long-random-secret';

// RSSI threshold (clients with RSSI lower (more negative) than this are rejected)
const RSSI_THRESHOLD = -70; // adjust as needed; -70 dBm is approx. a few meters

// Track device tokens used for the current code window to enforce one device-token per session
let currentWindowId = getWindowId(Date.now());
let usedDeviceTokens = new Set();

// Utility: compute window id
function getWindowId(timestampMs) {
  return Math.floor(timestampMs / CODE_WINDOW_MS);
}

// Generate a deterministic code for a given window using HMAC (6 digits)
function generateCode(windowId) {
  const hmac = crypto.createHmac('sha256', SECRET);
  hmac.update(String(windowId));
  const digest = hmac.digest('hex');
  // Take last 6 hex chars then convert to decimal-like (keep numeric)
  const slice = digest.slice(-8); // 8 hex chars
  const num = parseInt(slice, 16);
  const code = String(num % 1000000).padStart(6, '0');
  return code;
}

// Validate submitted code, allow current and previous window to account for slight clock/network skew
function isValidCode(submittedCode) {
  const now = Date.now();
  const win = getWindowId(now);
  const acceptedWindows = [win, win - 1]; // accept current and previous
  for (const w of acceptedWindows) {
    if (generateCode(w) === submittedCode) return true;
  }
  return false;
}

// Ensure CSV exists with header
function ensureCsv() {
  if (!fs.existsSync(CSV_PATH)) {
    const header = 'timestamp,studentId,code,deviceToken,beaconUUID,rssi\n';
    fs.writeFileSync(CSV_PATH, header);
  }
}

// Append record to CSV
function appendCsv(record) {
  const line = [
    record.timestamp,
    `"${String(record.studentId).replace(/"/g, '""')}"`,
    record.code,
    `"${String(record.deviceToken).replace(/"/g, '""')}"`,
    `"${String(record.beaconUUID || '').replace(/"/g, '""')}"`,
    record.rssi
  ].join(',') + '\n';
  fs.appendFileSync(CSV_PATH, line);
}

// Periodically clear usedDeviceTokens when window rotates
setInterval(() => {
  const win = getWindowId(Date.now());
  if (win !== currentWindowId) {
    currentWindowId = win;
    usedDeviceTokens = new Set();
    // Note: you could also rotate the SECRET for extra security, but then clients would need the new secret.
  }
}, 1000);

// Endpoint: return current code (for debugging/testing). In production you might not expose this.
app.get('/code', (req, res) => {
  const win = getWindowId(Date.now());
  const code = generateCode(win);
  const windowStartsAt = new Date(win * CODE_WINDOW_MS).toISOString();
  const windowEndsAt = new Date((win + 1) * CODE_WINDOW_MS).toISOString();
  res.json({ code, windowStartsAt, windowEndsAt, windowLengthSeconds: CODE_WINDOW_MS / 1000 });
});

// Endpoint: submit attendance
// Body: { studentId, code, deviceToken, beaconUUID (optional), rssi (optional numeric) }
app.post('/attendance/submit', (req, res) => {
  ensureCsv();

  const { studentId, code, deviceToken, beaconUUID, rssi } = req.body;

  if (!studentId || !code || !deviceToken) {
    return res.status(400).json({ success: false, message: 'studentId, code and deviceToken are required.' });
  }

  // Enforce one deviceToken per code window (session)
  // If deviceToken already used in this window reject
  const nowWin = getWindowId(Date.now());
  // If window changed, rotate set immediately
  if (nowWin !== currentWindowId) {
    currentWindowId = nowWin;
    usedDeviceTokens = new Set();
  }

  if (usedDeviceTokens.has(deviceToken)) {
    return res.status(409).json({ success: false, message: 'This device has already submitted attendance for the current session.' });
  }

  // Validate code (allow current and previous window)
  if (!isValidCode(code)) {
    return res.status(400).json({ success: false, message: 'Invalid or expired code.' });
  }

  // RSSI proximity check (if provided)
  if (typeof rssi !== 'undefined' && rssi !== null && rssi !== '') {
    const numericRssi = Number(rssi);
    if (Number.isNaN(numericRssi)) {
      return res.status(400).json({ success: false, message: 'rssi must be a number if provided.' });
    }
    if (numericRssi < RSSI_THRESHOLD) {
      return res.status(403).json({ success: false, message: `Device appears too far (rssi ${numericRssi}). Must be >= ${RSSI_THRESHOLD}.` });
    }
  }

  // Passed checks -> record attendance
  const timestamp = new Date().toISOString();
  const record = { timestamp, studentId, code, deviceToken, beaconUUID: beaconUUID || '', rssi: typeof rssi !== 'undefined' ? rssi : '' };
  try {
    appendCsv(record);
    usedDeviceTokens.add(deviceToken);
    return res.json({ success: true, message: 'Attendance recorded.', record });
  } catch (err) {
    console.error('Error writing attendance:', err);
    return res.status(500).json({ success: false, message: 'Failed to save attendance.' });
  }
});

// Endpoint: return attendance records as JSON
app.get('/attendance', (req, res) => {
  ensureCsv();
  const text = fs.readFileSync(CSV_PATH, 'utf8');
  const lines = text.trim().split('\n');
  const header = lines.shift().split(',');
  const records = lines.map(line => {
    // naive CSV parse (fields not expected to contain commas except quoted studentId/device token)
    // split respecting simple quoted fields
    const parts = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"' && line[i+1] === '"') {
        cur += '"';
        i++;
        continue;
      }
      if (ch === '"') {
        inQuotes = !inQuotes;
        continue;
      }
      if (ch === ',' && !inQuotes) {
        parts.push(cur);
        cur = '';
        continue;
      }
      cur += ch;
    }
    parts.push(cur);
    return {
      timestamp: parts[0],
      studentId: parts[1],
      code: parts[2],
      deviceToken: parts[3],
      beaconUUID: parts[4],
      rssi: parts[5]
    };
  });
  res.json({ count: records.length, records });
});

// Health
app.get('/health', (req, res) => res.json({ ok: true }));

app.listen(PORT, () => {
  ensureCsv();
  console.log(`Attendance backend running on http://localhost:${PORT}`);
  console.log('Serving frontend from ../frontend if present.');
});
