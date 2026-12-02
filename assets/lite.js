/* Manual local operations. No frontend hooks or remote provider requests. */
document.addEventListener('DOMContentLoaded', () => {
    'use strict';
    const root = document.getElementById('rms-backup-output');
    if (!root) return;
    const message = document.getElementById('rms-backup-message');
    const buttons = [...root.closest('.wrap').querySelectorAll('button')];
    const labels = rmsBackup.i18n;
    const cancelled = Symbol('restore-cancelled');
    const upload = document.getElementById('rms-backup-upload');
    document.getElementById('rms-backup-choose-files').addEventListener('click', () => upload.click());
    upload.addEventListener('change', () => {
        document.getElementById('rms-backup-selected-files').textContent = upload.files.length ? [...upload.files].map(file => file.name).join(', ') : labels.noFiles;
    });
    const request = async (action, values = {}) => {
        const body = values instanceof FormData ? values : new URLSearchParams(values);
        body.set('action', 'wpbp_' + action); body.set('nonce', rmsBackup.nonce);
        let response, result;
        try {
            response = await fetch(rmsBackup.url, {method: 'POST', body, credentials: 'same-origin'});
            result = await response.json();
        } catch (_) { throw new Error(labels.networkError); }
        if (!result || typeof result !== 'object' || typeof result.success !== 'boolean') throw new Error(labels.networkError);
        if (!response.ok || !result.success) throw new Error(typeof result.data === 'string' ? result.data : labels.failed);
        return result.data;
    };
    const run = async (task) => {
        buttons.forEach(button => { button.disabled = true; });
        message.className = 'notice notice-info'; message.textContent = labels.working; root.textContent = '';
        try {
            const result = await task();
            if (result === cancelled) { message.className = 'notice notice-info'; message.textContent = labels.cancelled; return; }
            root.textContent = JSON.stringify(result, null, 2);
            message.className = result && result.partial ? 'notice notice-warning' : 'notice notice-success';
            message.textContent = result && result.partial ? (result.message || labels.incomplete) : labels.completed;
        }
        catch (error) { message.className = 'notice notice-error'; message.textContent = error.message; }
        finally { buttons.forEach(button => { button.disabled = false; }); }
    };
    const values = () => ({id: document.getElementById('rms-backup-id').value.trim(), passphrase: document.getElementById('rms-backup-passphrase').value});
    document.getElementById('rms-backup-start').addEventListener('click', () => run(async () => {
        let state = await request('start_backup', {scope: document.getElementById('rms-backup-scope').value});
        document.getElementById('rms-backup-id').value = state.job_id;
        while (!state.done) { message.textContent = state.message; state = await request('step_backup', {job_id: state.job_id}); }
        return state;
    }));
    document.getElementById('rms-backup-list').addEventListener('click', () => run(async () => {
        const data = await request('get_backups');
        const old = document.getElementById('rms-backup-archives');
        if (old) old.remove();
        const table = document.createElement('table'); table.id = 'rms-backup-archives'; table.className = 'widefat striped';
        const heading = table.createTHead().insertRow();
        for (const text of [labels.backup, labels.size, labels.download]) { const th = document.createElement('th'); th.scope = 'col'; th.textContent = text; heading.append(th); }
        const body = table.createTBody();
        for (const backup of data.backups) {
            const row = body.insertRow(); row.insertCell().textContent = backup.id; row.insertCell().textContent = backup.size;
            const downloads = row.insertCell();
            for (const part of [...backup.part_files, 'manifest.json']) {
                const link = document.createElement('a');
                const url = new URL(rmsBackup.url); url.search = new URLSearchParams({action: 'wpbp_download_part', nonce: rmsBackup.nonce, id: backup.id, part});
                link.href = url.href; link.textContent = part; downloads.append(link, document.createTextNode(' '));
            }
        }
        root.before(table); return data;
    }));
    document.getElementById('rms-backup-verify').addEventListener('click', () => run(() => request('verify_backup', values())));
    document.getElementById('rms-backup-restore').addEventListener('click', () => {
        const selected = values();
        run(async () => {
            const details = await request('get_restore_details', selected);
            if (!details || typeof details !== 'object' || details.backup_id !== selected.id || ('incremental_warning' in details && typeof details.incremental_warning !== 'string')) throw new Error(labels.failed);
            const warning = typeof details.incremental_warning === 'string' ? details.incremental_warning : labels.incrementalUnknown;
            const notice = warning ? '\n\n' + warning : '';
            if (!window.confirm(rmsBackup.confirm + notice)) return cancelled;
            return request('restore_backup', selected);
        });
    });
    document.getElementById('rms-backup-import').addEventListener('click', () => run(() => {
        const files = document.getElementById('rms-backup-upload').files;
        if (!files.length) throw new Error(labels.chooseFiles);
        const body = new FormData();
        for (const file of files) body.append('backup_zip[]', file);
        return request('upload_backup', body);
    }));
});
