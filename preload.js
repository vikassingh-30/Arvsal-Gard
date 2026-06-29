const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('arvsalAPI', {

    minimize: () => ipcRenderer.send('minimize-app'),

    close: () => ipcRenderer.send('close-app'),

    runCleanup: () => ipcRenderer.invoke('guard:cleanup'),

    getJunkSize: () => ipcRenderer.invoke('guard:getJunkSize'),

    scanFile: (filePath) =>
        ipcRenderer.invoke('guard:scanFile', filePath),

    selectFolder: () =>
        ipcRenderer.invoke('dialog:selectFolder'),

    runFullScan: (folderPath) =>
        ipcRenderer.invoke('scan:runFullScan', folderPath),

    quarantineSpecific: (filePath) =>
        ipcRenderer.invoke('guard:quarantineSpecific', filePath),

    onAutoResult: (callback) => {
        ipcRenderer.removeAllListeners('scanner:auto-result');
        ipcRenderer.on('scanner:auto-result', (_event, data) => {
            callback(data);
        });
    },

    onScanProgress: (callback) => {
        ipcRenderer.removeAllListeners('scan:progress');
        ipcRenderer.on('scan:progress', (_event, data) => {
            callback(data);
        });
    }

});




