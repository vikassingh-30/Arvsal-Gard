const { app, BrowserWindow, Tray, Menu, ipcMain, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();

const janitor = require('./src/sentinel/janitor');
const scanner = require('./src/sentinel/scanner');
const { startWatcher } = require('./src/sentinel/watcher');

app.commandLine.appendSwitch('high-dpi-support', '1');
app.commandLine.appendSwitch('force-device-scale-factor', '1');

let mainWindow;
let tray = null;

/* ---------------- PATH RESOLUTION ---------------- */

const userDataPath = app.getPath('userData');
const dbDir = path.join(userDataPath, 'database');
const dbPath = path.join(dbDir, 'scanLogs.db');

if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}

/* ---------------- DATABASE ---------------- */

const db = new sqlite3.Database(dbPath, (err) => {
  if (err) console.error("Database Error:", err.message);
  else console.log(">>> [SUCCESS] Connected to DB:", dbPath);
});

db.serialize(() => {
  db.run(`
        CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        path TEXT,
        status TEXT,
        findings TEXT,
        date TEXT
    )`);
});

function logToDatabase(filename, filePath, status, findings) {
  try {
    db.run(
      "INSERT INTO logs (filename, path, status, findings, date) VALUES (?, ?, ?, ?, ?)",
      [filename, filePath, status, findings, new Date().toLocaleString()],
      function (err) {
        if (err) console.error("DB Write Error:", err.message);
      }
    );
  } catch (e) {
    console.error("DB logging failed:", e);
  }
}

/* ---------------- WINDOW ---------------- */

function createWindow() {

  mainWindow = new BrowserWindow({
    width: 1000,
    height: 700,
    frame: false,
    transparent: true,
    resizable: false,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: false
    }
  });

  mainWindow.once('ready-to-show', () => {
    if (!mainWindow) return;
    mainWindow.show();
  });

  mainWindow.setMenu(null);

  mainWindow.loadFile(path.join(__dirname, 'src', 'dashboard', 'index.html'));
  mainWindow.webContents.on('did-fail-load', (e, code, desc) => {
    console.error("Renderer failed:", code, desc);
  });
}

/* ---------------- TRAY ---------------- */

function createTray() {

  try {

    const iconPath = path.join(__dirname, 'src', 'assets', 'images', 'icon.ico');

    if (!fs.existsSync(iconPath)) return;

    tray = new Tray(iconPath);

    const contextMenu = Menu.buildFromTemplate([
      {
        label: 'Open HUD',
        click: () => {
          if (mainWindow) mainWindow.show();
        }
      },
      { type: 'separator' },
      {
        label: 'Shutdown Guard',
        click: () => {
          app.quit();
        }
      }
    ]);

    tray.setToolTip('Arvsal Guard: Active');
    tray.setContextMenu(contextMenu);

  } catch (e) {
    console.error("Tray Error:", e);
  }
}

/* ---------------- WATCHER ---------------- */

function initializeWatcher() {

  try {

    startWatcher(async (result, filePath) => {

      if (!mainWindow || mainWindow.isDestroyed()) return;

      try {

        if (!result.safe) {
          mainWindow.show();
          mainWindow.focus();
        }

        mainWindow.webContents.send('scanner:auto-result', { result, filePath });

        logToDatabase(
          path.basename(filePath),
          filePath,
          result.safe ? "SAFE" : "THREAT_NEUTRALIZED",
          result.findings ? result.findings.join(', ') : "None"
        );

        if (!result.safe) {
          janitor.quarantineFile(filePath).catch(console.error);
        }

      } catch (err) {
        console.error("Watcher callback error:", err);
      }

    });

  } catch (e) {
    console.error("Watcher failed:", e);
  }
}

/* ---------------- APP READY ---------------- */

app.whenReady().then(() => {
  createWindow();
  createTray();
  initializeWatcher();
});

/* ---------------- UTIL ---------------- */

function withTimeout(promise, ms, fallback) {

  return Promise.race([
    promise,
    new Promise(resolve => setTimeout(() => resolve(fallback), ms))
  ]);

}

/* ---------------- IPC ---------------- */

ipcMain.on('minimize-app', () => {
  if (mainWindow) mainWindow.minimize();
});

ipcMain.on('close-app', () => {
  if (mainWindow) mainWindow.hide();
});

/* -------- JUNK SIZE -------- */

ipcMain.handle('guard:getJunkSize', async () => {

  try {
    return await withTimeout(janitor.calculateJunk(), 10000, "Processing");
  } catch {
    return "0.00";
  }

});

/* -------- CLEANUP -------- */

ipcMain.handle('guard:cleanup', async () => {

  try {

    const result = await withTimeout(
      janitor.performCleanup(),
      20000,
      "Processing"
    );

    return result;

  } catch (e) {
    console.error("Cleanup Error:", e);
    return 0;
  }

});

/* -------- FOLDER PICKER -------- */

ipcMain.handle('dialog:selectFolder', async () => {

  try {

    const result = await dialog.showOpenDialog({
      properties: ['openDirectory']
    });

    return result.canceled ? null : result.filePaths[0];

  } catch {
    return null;
  }

});

/* -------- FULL SCAN -------- */

ipcMain.handle('scan:runFullScan', async (event, folderPath) => {

  try {

    const scanPromise = scanner.scanDirectory(folderPath, (data) => {

      if (!mainWindow || mainWindow.isDestroyed()) return;

      mainWindow.webContents.send('scan:progress', data);

      if (data.isThreat) {
        logToDatabase(
          path.basename(data.currentFilePath),
          data.currentFilePath,
          "THREAT_DETECTED",
          "Full Scan Pattern"
        );
      }

    });

    return await withTimeout(
      scanPromise,
      60000,
      { status: "Processing", message: "Scan running in background" }
    );

  } catch (e) {

    console.error("Full Scan Error:", e);
    return { error: true, message: e.message };

  }

});

/* -------- FILE SCAN -------- */

ipcMain.handle('guard:scanFile', async (event, filePath) => {

  try {

    const result = await withTimeout(
      scanner.scanFile(filePath),
      20000,
      { status: "Processing" }
    );

    if (!result.safe) {
      result.quarantined = await janitor.quarantineFile(filePath);
    }

    logToDatabase(
      path.basename(filePath),
      filePath,
      result.safe ? "SAFE" : "THREAT_QUARANTINED",
      result.findings ? result.findings.join(', ') : "Manual Scan"
    );

    return result;

  } catch (err) {

    console.error("Scan Error:", err);
    return { error: true, message: err.message };

  }

});

/* -------- MANUAL QUARANTINE -------- */

ipcMain.handle('guard:quarantineSpecific', async (event, filePath) => {

  try {

    const success = await janitor.quarantineFile(filePath);

    if (success) {

      logToDatabase(
        path.basename(filePath),
        filePath,
        "MANUAL_QUARANTINE",
        "User Initiated"
      );

    }

    return success;

  } catch (err) {

    console.error("Manual Quarantine Error:", err);
    return false;

  }

});

/* ---------------- SINGLE INSTANCE ---------------- */

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {

  app.on('second-instance', () => {

    if (!mainWindow) return;

    if (mainWindow.isMinimized()) mainWindow.restore();

    mainWindow.show();
    mainWindow.focus();

  });

}




