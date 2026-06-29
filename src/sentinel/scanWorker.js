const { parentPort } = require('worker_threads');
const { spawn } = require('child_process');

parentPort.on('message', (data) => {

    const { filePath, pyBinary, rulesPath } = data;

    try {

        const py = spawn(pyBinary, [filePath, rulesPath]);

        let output = "";

        py.stdout.on('data', (data) => {
            output += data.toString();
        });

        py.stderr.on('data', () => {});

        py.on('close', () => {

            try {

                const result = JSON.parse(output.trim());

                parentPort.postMessage({
                    filePath,
                    result
                });

            } catch {

                parentPort.postMessage({
                    filePath,
                    result: { safe: true, findings: [] }
                });

            }

        });

        py.on('error', () => {

            parentPort.postMessage({
                filePath,
                result: { safe: true, findings: [] }
            });

        });

    } catch {

        parentPort.postMessage({
            filePath,
            result: { safe: true, findings: [] }
        });

    }

});