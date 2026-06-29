const { spawn } = require('child_process');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs-extra');
const { app } = require('electron');
const { Worker } = require('worker_threads');
const os = require('os');
const AdmZip = require('adm-zip');

class Scanner {

    constructor() {

        const isPackaged = app ? app.isPackaged : false;

        const base = isPackaged
            ? process.resourcesPath
            : path.join(__dirname, '..', '..');

        this.rulesPath = path.join(base, 'src', 'database', 'rules.yar');
        this.dbPath = path.join(base, 'src', 'database', 'signatures.json');

        this.pyBinary = isPackaged
            ? path.join(process.resourcesPath, 'src', 'sentinel', 'dissector.exe')
            : path.join(__dirname, 'dissector.exe');

        this.signatureCache = null;
    }

    /* ---------------- SIGNATURE CACHE ---------------- */

    async loadSignatureDB() {

        if (this.signatureCache) return this.signatureCache;

        try {

            const db = await fs.readJson(this.dbPath);

            this.signatureCache = new Set(db.malware_signatures || []);

        } catch {

            this.signatureCache = new Set();

        }

        return this.signatureCache;
    }

    /* ---------------- STREAM HASHING ---------------- */

    async getFileHash(filePath) {

        return new Promise((resolve) => {

            try {

                const hash = crypto.createHash('sha256');

                const stream = fs.createReadStream(filePath);

                stream.on('data', (data) => hash.update(data));

                stream.on('end', () => {
                    resolve(hash.digest('hex'));
                });

                stream.on('error', () => resolve(null));

            } catch {

                resolve(null);

            }

        });

    }

    /* ---------------- FILE SCAN ---------------- */

    async scanFile(filePath, depth = 0){

        const hash = await this.getFileHash(filePath);

        if (!hash) {
            return { safe: true, score: 0, findings: [], path: filePath };
        }

        /* --- Signature Database --- */

        try {

            const signatures = await this.loadSignatureDB();

            if (signatures.has(hash)) {

                return {
                    safe: false,
                    score: 100,
                    findings: ["Known Malware Signature"],
                    path: filePath
                };

            }

        } catch { }

        /* --- ENTROPY ANALYSIS --- */

        const suspiciousExtensions = [
            '.exe',
            '.dll',
            '.bin',
            '.scr',
            '.sys'
        ];

        const ext = path.extname(filePath).toLowerCase();

        /* --- ARCHIVE DETECTION --- */

        const archiveExtensions = ['.zip', '.jar'];

        if (archiveExtensions.includes(ext) && depth < 3) {
            return this.scanArchive(filePath, depth + 1);
        }

        if (!suspiciousExtensions.includes(ext)) {
            return this.runYaraScan(filePath);
        }

        try {

            const stat = await fs.stat(filePath);

            if (stat.size > 50 * 1024 && stat.size < 20 * 1024 * 1024) {

                const fd = await fs.open(filePath, 'r');

                const buffer = Buffer.alloc(512 * 1024);

                const bytesToRead = Math.min(buffer.length, stat.size);

                await fs.read(fd, buffer, 0, bytesToRead, 0);

                await fs.close(fd);

                const entropy = this.calculateEntropy(buffer.slice(0, bytesToRead));

                if (entropy > 7.2) {

                    return {
                        safe: false,
                        score: 85,
                        findings: ["High Entropy (Packed/Obfuscated Binary)"],
                        path: filePath
                    };

                }

            }

        } catch {}

        /* --- YARA / Dissector --- */

        return this.runYaraScan(filePath);

    }

    /* ---------------- DIRECTORY SCAN ---------------- */

    async scanDirectory(dirPath, progressCallback) {

        const stats = {
            scanned: 0,
            threats: [],
            totalFiles: 0
        };

        const files = [];

        const walk = async (dir) => {

            let list;

            try {
                list = await fs.readdir(dir);
            } catch {
                return;
            }

            for (const file of list) {

                const fullPath = path.join(dir, file);

                let stat;

                try {
                    stat = await fs.stat(fullPath);
                } catch {
                    continue;
                }

                if (stat.isDirectory()) {

                    await walk(fullPath);

                } else {

                    files.push(fullPath);

                }

            }

        };

        await walk(dirPath);

        stats.totalFiles = files.length;

        const cpuCount = os.cpus().length;
        const workerCount = Math.min(4, Math.max(2, cpuCount - 1));

        let fileIndex = 0;

        const runWorker = () => {

            return new Promise((resolve) => {

                const worker = new Worker(
                    path.join(__dirname, 'scanWorker.js')
                );

                worker.on('message', ({ filePath, result }) => {

                    stats.scanned++;

                    if (result && !result.safe) {

                        stats.threats.push({
                            name: path.basename(filePath),
                            path: filePath,
                            reason: (result.findings || []).join(', ')
                        });

                    }

                    if (progressCallback) {

                        progressCallback({
                            scanned: stats.scanned,
                            total: stats.totalFiles,
                            currentFilePath: filePath,
                            isThreat: result ? !result.safe : false
                        });

                    }

                    if (fileIndex < files.length) {

                        worker.postMessage({
                            filePath: files[fileIndex++],
                            pyBinary: this.pyBinary,
                            rulesPath: this.rulesPath
                        });

                    } else {

                        worker.terminate();
                        resolve();

                    }

                });

                worker.on('error', () => {
                    worker.terminate();
                    resolve();
                });

                worker.on('exit', () => {
                    worker.terminate();
                    resolve();
                });

                if (fileIndex < files.length) {

                    worker.postMessage({
                        filePath: files[fileIndex++],
                        pyBinary: this.pyBinary,
                        rulesPath: this.rulesPath
                    });

                }

            });

        };

        const workers = [];

        for (let i = 0; i < workerCount; i++) {
            workers.push(runWorker());
        }

        await Promise.all(workers);

        return stats;

    }

    calculateEntropy(buffer) {

        const freq = new Array(256).fill(0);

        for (let i = 0; i < buffer.length; i++) {
            freq[buffer[i]]++;
        }

        let entropy = 0;

        for (let i = 0; i < 256; i++) {

            if (freq[i] === 0) continue;

            const p = freq[i] / buffer.length;

            entropy -= p * Math.log2(p);
        }

        return entropy;
    }

    runYaraScan(filePath) {

        return new Promise((resolve) => {

            let finished = false;

            const py = spawn(this.pyBinary, [filePath, this.rulesPath]);

            let output = "";

            const killTimer = setTimeout(() => {

                if (!finished) {

                    finished = true;
                    py.kill();

                    resolve({
                        safe: true,
                        score: 0,
                        findings: [],
                        path: filePath
                    });

                }

            }, 10000);

            py.stdout.on('data', (data) => {
                output += data.toString();
            });
            py.stderr.on('data', () => {});

            py.on('error', () => {

                if (finished) return;

                finished = true;
                clearTimeout(killTimer);

                resolve({
                    safe: true,
                    score: 0,
                    findings: [],
                    path: filePath
                });

            });

            py.on('close', () => {

                if (finished) return;

                finished = true;
                clearTimeout(killTimer);

                try {

                    const result = JSON.parse(output.trim());

                    const detected =
                        result.findings && result.findings.length > 0;

                    resolve({
                        safe: !detected,
                        score: result.score || (detected ? 100 : 0),
                        findings: result.findings || [],
                        path: filePath
                    });

                } catch {

                    resolve({
                        safe: true,
                        score: 0,
                        findings: [],
                        path: filePath
                    });

                }

            });

        });

    }

    async scanArchive(filePath, depth) {

        const tempDir = path.join(os.tmpdir(), 'arvsal_archive_scan');

        try {

            await fs.ensureDir(tempDir);

            const zip = new AdmZip(filePath);

            const stat = await fs.stat(filePath);

            if (stat.size > 200 * 1024 * 1024) {
                return {
                    safe: true,
                    score: 0,
                    findings: [],
                    path: filePath
                };
            }

            const entries = zip.getEntries().slice(0, 200);

            let threats = [];

            for (const entry of entries) {

                if (entry.isDirectory) continue;

                if (entry.header.size > 50 * 1024 * 1024) continue;

                const safeName = path.basename(entry.entryName);

                const uniqueName =
                    Date.now() +
                    "_" +
                    Math.random().toString(36).slice(2) +
                    "_" +
                    safeName;

                const extractedPath = path.join(tempDir, uniqueName);

                await fs.ensureDir(path.dirname(extractedPath));

                fs.writeFileSync(extractedPath, entry.getData());

                const result = await this.scanFile(extractedPath, depth);

                if (!result.safe) {

                    threats.push({
                        name: entry.entryName,
                        reason: result.findings
                    });

                }

            }

            if (threats.length > 0) {

                await fs.emptyDir(tempDir);

                return {
                    safe: false,
                    score: 95,
                    findings: ["Malware inside archive"],
                    archiveThreats: threats,
                    path: filePath
                };

            }

            await fs.emptyDir(tempDir);

            return {
                safe: true,
                score: 0,
                findings: [],
                path: filePath
            };

        } catch {

            return {
                safe: true,
                score: 0,
                findings: [],
                path: filePath
            };

        }

    }

}

module.exports = new Scanner();






