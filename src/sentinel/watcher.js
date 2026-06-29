/* ---------------- RANSOMWARE BEHAVIOR DETECTION ---------------- */

const modificationTracker = new Map();

const RANSOMWARE_THRESHOLD = 25;
const TIME_WINDOW = 10000;




const chokidar = require('chokidar');
const scanner = require('./scanner');
const path = require('path');
const os = require('os');
const fs = require('fs-extra');

let currentWatcher = null;

/* prevent duplicate scans */
const recentScans = new Map();

/* scan cooldown (ms) */
const SCAN_COOLDOWN = 10000;

/* directories we want to monitor */
function getWatchTargets() {

    const home = os.homedir();

    return [
        path.join(home, 'Downloads'),
        path.join(home, 'Desktop'),
        path.join(home, 'Documents'),
        os.tmpdir()
    ];

}

/* directories to ignore */
function shouldIgnoreDirectory(filePath) {

    const ignore = [
        'node_modules',
        '.git',
        '.cache',
        '.vscode',
        'My Music',
        'My Videos',
        'My Pictures',
        'AppData',
        'Program Files',
        'ProgramData'
    ];

    return ignore.some(dir => filePath.includes(dir));

}

/* skip temporary / browser files */
function shouldSkip(filePath) {

    const lower = filePath.toLowerCase();

    if (
        lower.endsWith('.tmp') ||
        lower.endsWith('.crdownload') ||
        lower.endsWith('.download') ||
        lower.endsWith('.part') ||
        lower.endsWith('.log')
    ) return true;

    if (shouldIgnoreDirectory(filePath)) return true;

    return false;

}

function detectRansomwareActivity(filePath) {

    const now = Date.now();

    const folder = path.dirname(filePath);

    const safeExt = [
        '.tmp',
        '.log',
        '.cache',
        '.ini'
    ];

    const ext = path.extname(filePath).toLowerCase();

    if (safeExt.includes(ext)) return false;

    if (!modificationTracker.has(folder)) {
        modificationTracker.set(folder, []);
    }

    const events = modificationTracker.get(folder);

    events.push(now);

    /* remove old events */
    const recentEvents = events.filter(
        time => now - time < TIME_WINDOW
    );

    if (recentEvents.length === 0) {
        modificationTracker.delete(folder);
    } else {
        modificationTracker.set(folder, recentEvents);
    }

    if (recentEvents.length > RANSOMWARE_THRESHOLD) {

        console.warn(
            "[RANSOMWARE ALERT] Suspicious file activity in:",
            folder
        );

        return true;
    }

    return false;
}

/* ensure file finished writing */
async function isFileStable(filePath) {

    try {

        const stat1 = await fs.stat(filePath);

        await new Promise(r => setTimeout(r, 1000));

        const stat2 = await fs.stat(filePath);

        return stat1.size === stat2.size;

    } catch {

        return false;

    }

}

function startWatcher(callback) {

    if (currentWatcher) {
        currentWatcher.close();
    }

    const targets = getWatchTargets();

    currentWatcher = chokidar.watch(targets, {

        persistent: true,

        ignoreInitial: true,

        depth: 5,

        awaitWriteFinish: {
            stabilityThreshold: 2000,
            pollInterval: 100
        }

    });

    currentWatcher.on('add', async (filePath) => {

        try {

            if (shouldSkip(filePath)) return;

            const now = Date.now();

            if (recentScans.has(filePath)) {

                const lastScan = recentScans.get(filePath);

                if (now - lastScan < SCAN_COOLDOWN) {
                    return;
                }

            }

            recentScans.set(filePath, now);

            const stable = await isFileStable(filePath);

            if (!stable) return;

            console.log(`[Arvsal Guard] Target Identified: ${filePath}`);

            const result = await scanner.scanFile(filePath);

            if (callback) {
                callback(result, filePath);
            }

        } catch (err) {

            console.error(`[Watcher Error] Failed to scan ${filePath}:`, err);

        }

    });

    /* monitor file changes */

    currentWatcher.on('change', (filePath) => {

        if (shouldSkip(filePath)) return;

        const suspicious = detectRansomwareActivity(filePath);

        if (suspicious) {

            if (callback) {

                callback(
                    {
                        safe: false,
                        findings: ["Possible ransomware behavior detected"]
                    },
                    filePath
                );

            }

        }

    });

    currentWatcher.on('unlink', (filePath) => {

        if (shouldSkip(filePath)) return;

        const suspicious = detectRansomwareActivity(filePath);

        if (suspicious && callback) {

            callback(
                {
                    safe: false,
                    findings: ["Possible ransomware mass file deletion"]
                },
                filePath
            );

        }

    });

    currentWatcher.on('error', (err) => {

        if (err.code === 'EPERM' || err.code === 'EACCES') {
            return;
        }

        console.error("Watcher failure:", err);

    });

    console.log("SENTINEL WATCHER: Active on targets:");

    targets.forEach(t => console.log(" - " + t));

    return currentWatcher;

}

function stopWatcher() {

    if (currentWatcher) {

        currentWatcher.close();

        currentWatcher = null;

        console.log("SENTINEL WATCHER: Offline");

    }

}

setInterval(() => {

    modificationTracker.clear();

}, 60000);

module.exports = { startWatcher, stopWatcher };

