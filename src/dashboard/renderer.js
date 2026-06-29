// --- INITIALIZATION ---
updateJunkSize();

// Utility helpers
function safeName(p) {
    if (!p) return "Unknown File";
    const parts = p.split(/[/\\]/);
    return parts[parts.length - 1];
}

function safeText(id, text) {
    const el = document.getElementById(id);
    if (el) el.innerText = text;
}

// --- REALTIME AUTO SCAN RESULTS ---
window.arvsalAPI.onAutoResult((data) => {
    if (!data || !data.result) return;

    const ticker = document.getElementById('ticker');
    const ring = document.getElementById('main-status-ring');

    const fileName = safeName(data.filePath);

    if (data.result.safe) {
        typeWriter(ticker, `AUTO-SCAN: ${fileName} is SAFE // `);
        safeText("status-text", "SAFE");
        ring.classList.remove('danger');
        setTimeout(resetHUD, 3000);
    } else {
        typeWriter(ticker, `THREAT DETECTED: ${fileName} !! // `);
        ring.style.borderColor = 'var(--neon-red)';
        ring.style.boxShadow = '0 0 30px var(--neon-red)';
        safeText("status-text", "DANGER");
        ring.classList.add('danger');
        setTimeout(resetHUD, 10000);
    }
});

// --- CORE FUNCTIONS ---

async function updateJunkSize() {
    try {
        const size = await window.arvsalAPI.getJunkSize();

        if (size === "Processing") {
            safeText('junk-size', 'CALC...');
            return;
        }

        if (!size || size.error) {
            safeText('junk-size', '0.00');
            return;
        }

        safeText('junk-size', size);
    } catch {
        safeText('junk-size', '0.00');
    }
}

async function performCleanup() {

    const purgeBtn = document.getElementById('purge-btn');

    if (purgeBtn) purgeBtn.disabled = true;

    safeText("status-text", "CLEANING...");

    let safetyHalt = setTimeout(() => {
        safeText("status-text", "TIMEOUT");
        if (purgeBtn) purgeBtn.disabled = false;
        resetHUD();
    }, 15000);

    try {

        const response = await window.arvsalAPI.runCleanup();

        clearTimeout(safetyHalt);

        if (response === "Processing") {
            safeText("status-text", "BKGND PURGE");
        } else {
            safeText("status-text", (response === 0) ? "SKIPPED" : "PURGED");
        }

    } catch {
        safeText("status-text", "ERROR");
    }

    setTimeout(() => {
        resetHUD();
        updateJunkSize();
        if (purgeBtn) purgeBtn.disabled = false;
    }, 2000);
}

async function handleFileScan(event) {

    const file = event?.target?.files?.[0];
    if (!file) return;

    const scanStatus = document.getElementById('scan-status');
    const ring = document.getElementById('main-status-ring');

    safeText("scan-status", "ANALYZING BINARY...");
    safeText("status-text", "SCANNING");

    const filePath = file.path || file.name;

    let result;

    try {
        result = await window.arvsalAPI.scanFile(filePath);
    } catch {
        safeText("scan-status", "SCAN FAILED");
        safeText("status-text", "ERROR");
        return;
    }

    if (!result) {
        safeText("scan-status", "NO RESPONSE");
        return;
    }

    if (result.status === "Processing") {
        safeText("scan-status", "BACKGROUND SCAN");
        safeText("status-text", "WORKING");
        setTimeout(resetHUD, 5000);
        return;
    }

    if (result.error) {
        ring.style.borderColor = 'var(--neon-red)';
        safeText("status-text", "ERROR");
        safeText("scan-status", "ACCESS DENIED");
        ring.classList.add('danger');
        setTimeout(resetHUD, 5000);
        return;
    }

    if (result.safe) {

        safeText("scan-status", "SAFE");
        ring.style.borderColor = '#00ff88';
        safeText("status-text", "SECURE");
        ring.classList.remove('danger');

        setTimeout(resetHUD, 5000);

    } else {

        safeText("scan-status", `THREAT NEUTRALIZED (Score: ${result.score})`);
        ring.style.borderColor = 'var(--neon-red)';
        safeText("status-text", "LOCKED");
        ring.classList.add('danger');

        const ticker = document.getElementById('ticker');

        const message = result.quarantined
            ? `CRITICAL: ${result.findings.join(' | ')} moved to Vault.`
            : `WARNING: ${result.findings.join(' | ')} detected. Manual action!`;

        typeWriter(ticker, message + " // ");

        setTimeout(() => {
            resetHUD();
            updateJunkSize();
        }, 8000);
    }
}

// --- UI UTILITIES ---

function resetHUD() {

    const ring = document.getElementById('main-status-ring');

    ring.style.borderColor = 'var(--neon-blue)';
    ring.style.boxShadow = '0 0 20px var(--neon-blue)';
    ring.classList.remove('danger');

    safeText("status-text", "SECURE");
    safeText("scan-status", "READY");

    const ticker = document.getElementById('ticker');

    typeWriter(
        ticker,
        "SENTINEL ACTIVE // REAL-TIME PROTECTION ENGAGED // ",
        30
    );
}

// --- FULL SYSTEM SCAN ---

document.getElementById('full-scan-btn').addEventListener('click', async () => {

    const folderPath = await window.arvsalAPI.selectFolder();
    if (!folderPath) return;

    const progressContainer = document.getElementById('scan-progress-container');
    const progressBar = document.getElementById('scan-progress-bar');
    const currentFileDisplay = document.getElementById('current-file-display');

    safeText("scan-status", "FULL SYSTEM SCAN...");
    safeText("status-text", "SCANNING");

    progressContainer.style.display = 'block';
    currentFileDisplay.style.display = 'block';
    progressBar.style.width = '0%';

    let result;

    try {
        result = await window.arvsalAPI.runFullScan(folderPath);
    } catch {
        progressContainer.style.display = 'none';
        currentFileDisplay.style.display = 'none';
        safeText("scan-status", "SCAN FAILED");
        return;
    }

    if (result?.status === "Processing") {
        safeText("scan-status", "PROC BKGND...");
        typeWriter(
            document.getElementById('ticker'),
            "FULL SCAN OFF-LOADED TO BACKGROUND // "
        );
        return;
    }

    progressContainer.style.display = 'none';
    currentFileDisplay.style.display = 'none';

    showResultsOverlay(result);
});

function showResultsOverlay(result) {

    if (!result) return;

    const overlay = document.getElementById('scan-results-overlay');
    const resultsList = document.getElementById('scan-results-list');
    const summaryInfo = document.getElementById('scan-summary-info');
    const selectAllContainer = document.getElementById('scan-select-all-label');
    const neutralizeBtn = document.getElementById('scan-neutralize-btn');

    let cleanFiles = result.totalFiles - result.threats.length;

    summaryInfo.innerHTML = `
        <p>Total Files: ${result.totalFiles}</p>
        <p style="color:#00ff88;">Clean: ${cleanFiles}</p>
        <p style="color:${result.threats.length ? 'var(--neon-red)' : '#00ff88'};">
            Threats: ${result.threats.length}
        </p>
    `;

    resultsList.innerHTML = '';

    if (result.threats.length > 0) {

        selectAllContainer.style.display = 'flex';
        neutralizeBtn.style.display = 'block';

        result.threats.forEach((t, index) => {

            const item = document.createElement('div');

            item.innerHTML = `
                <input type="checkbox" class="threat-checkbox"
                    value="${t.path}" id="threat-${index}" checked>

                <label for="threat-${index}">
                    <strong style="color:var(--neon-red);">${t.name}</strong>
                    <span style="font-size:0.85em;opacity:0.7;">${t.path}</span>
                </label>
            `;

            resultsList.appendChild(item);
        });

        neutralizeBtn.onclick = async () => {

            const checkedBoxes =
                document.querySelectorAll('.threat-checkbox:checked');

            if (!checkedBoxes.length) return;

            neutralizeBtn.innerText = "NEUTRALIZING...";
            neutralizeBtn.disabled = true;

            for (const cb of checkedBoxes) {
                await window.arvsalAPI.quarantineSpecific(cb.value);
            }

            neutralizeBtn.innerText = "SUCCESS";

            setTimeout(() => {
                overlay.style.display = 'none';
                resetHUD();
                updateJunkSize();
            }, 2000);
        };

    } else {

        selectAllContainer.style.display = 'none';
        neutralizeBtn.style.display = 'none';

        resultsList.innerHTML =
            '<p style="color:#00ff88;text-align:center;">System Clean!</p>';
    }

    overlay.style.display = 'flex';
}

// --- PROGRESS LISTENER ---

window.arvsalAPI.onScanProgress(({ scanned, total, currentFilePath, isThreat }) => {

    const progressBar = document.getElementById('scan-progress-bar');
    const currentFileDisplay = document.getElementById('current-file-display');

    if (total && progressBar) {
        const percent = (scanned / total) * 100;
        progressBar.style.width = `${percent}%`;
    }

    if (currentFileDisplay) {
        let displayPath =
            currentFilePath.length > 50
                ? '...' + currentFilePath.slice(-47)
                : currentFilePath;

        currentFileDisplay.innerText = `Scanning: ${displayPath}`;
        currentFileDisplay.style.color =
            isThreat ? 'var(--neon-red)' : 'var(--neon-blue)';
    }
});

document.getElementById('scan-done-btn').addEventListener('click', () => {
    document.getElementById('scan-results-overlay').style.display = 'none';
    resetHUD();
});

// --- TYPEWRITER EFFECT ---

function typeWriter(element, text, speed = 20) {

    if (!element) return;

    element.innerText = '';

    let i = 0;

    function type() {
        if (i < text.length) {
            element.innerText += text.charAt(i);
            i++;
            setTimeout(type, speed);
        }
    }

    type();
}



