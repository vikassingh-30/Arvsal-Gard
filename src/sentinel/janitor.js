const fs = require('fs-extra');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { app } = require('electron');

class Janitor {

    constructor() {

        this.targets = [
            os.tmpdir()
        ];

        const isPackaged = app ? app.isPackaged : false;

        this.projectRoot = isPackaged
            ? process.resourcesPath
            : path.join(__dirname, '..', '..');

        this.quarantineDir = path.join(this.projectRoot, 'quarantine');
    }

    /* ---------------- JUNK SIZE ---------------- */

    async calculateJunk() {

        let totalSize = 0;

        for (const target of this.targets) {

            try {

                if (!(await fs.pathExists(target))) continue;

                const files = await fs.readdir(target);

                const chunkSize = 200;

                for (let i = 0; i < files.length; i += chunkSize) {

                    const chunk = files.slice(i, i + chunkSize);

                    const stats = await Promise.allSettled(

                        chunk.map(async (file) => {

                            try {

                                const filePath = path.join(target, file);

                                const stat = await Promise.race([
                                    fs.stat(filePath),
                                    new Promise((_, reject) =>
                                        setTimeout(() => reject(new Error('timeout')), 800)
                                    )
                                ]);

                                return stat.size;

                            } catch {
                                return 0;
                            }

                        })

                    );

                    for (const s of stats) {

                        if (s.status === "fulfilled") {
                            totalSize += s.value;
                        }

                    }

                }

            } catch { }

        }

        return (totalSize / (1024 * 1024)).toFixed(2);
    }

    /* ---------------- CLEANUP ---------------- */

    async performCleanup() {

        let count = 0;

        for (const target of this.targets) {

            try {

                if (!(await fs.pathExists(target))) continue;

                const files = await fs.readdir(target);

                const chunkSize = 50;

                for (let i = 0; i < files.length; i += chunkSize) {

                    const chunk = files.slice(i, i + chunkSize);

                    const removals = await Promise.allSettled(

                        chunk.map(async (file) => {

                            try {

                                const filePath = path.join(target, file);

                                await Promise.race([
                                    fs.remove(filePath),
                                    new Promise((_, reject) =>
                                        setTimeout(() => reject(new Error('timeout')), 1500)
                                    )
                                ]);

                                return 1;

                            } catch {
                                return 0;
                            }

                        })

                    );

                    for (const r of removals) {

                        if (r.status === "fulfilled") {
                            count += r.value;
                        }

                    }

                }

            } catch { }

        }

        return count;
    }

    /* ---------------- QUARANTINE ---------------- */

    async quarantineFile(filePath) {

        try {

            await fs.ensureDir(this.quarantineDir);

            const baseName = path.basename(filePath);

            /* create unique filename */

            const uniqueId = crypto
                .randomBytes(6)
                .toString('hex');

            const safeName = baseName.replace(/[^\w.-]/g, "_");

            const lockedName =
                `${safeName}_${uniqueId}.arvsal_lock`;

            const destination =
                path.join(this.quarantineDir, lockedName);

            /* copy malware */

            await fs.copy(filePath, destination, { overwrite: false });

            /* remove original */

            await fs.remove(filePath);

            /* forensic report */

            const report = `
Original Path: ${filePath}
Quarantine File: ${lockedName}
Timestamp: ${new Date().toISOString()}
Engine: ARVSAL Guard
            `;

            await fs.writeFile(destination + ".report", report);

            console.log(`[VAULT] Stored threat: ${lockedName}`);

            return true;

        } catch (e) {

            console.error("Quarantine Failure:", e.message);

            return false;

        }

    }

}

module.exports = new Janitor();






