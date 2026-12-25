function renderAlertDetail(grid, data) {
    var html = '';

    function addItem(label, value, wide) {
        if (value === undefined || value === null || value === '') return;
        var cls = wide ? ' style="grid-column:1/-1"' : '';
        html += '<div class="detail-item"' + cls + '>' +
            '<div class="detail-label">' + escHtml(label) + '</div>' +
            '<div class="detail-value">' + escHtml(String(value)) + '</div></div>';
    }

    function escHtml(s) {
        var d = document.createElement('div');
        d.textContent = s;
        return d.innerHTML;
    }

    // Core fields
    addItem('Source IP', data.src_host);
    addItem('Source Port', data.src_port);
    addItem('Destination IP', data.dst_host);
    addItem('Destination Port', data.dst_port);
    addItem('Node ID', data['node_id']);
    addItem('Log Type', data.logtype);
    addItem('Local Time', data.local_time_adjusted || data.local_time);
    addItem('UTC Time', data.utc_time);

    // Log data — this is where the juicy stuff lives (usernames, passwords, etc.)
    var logdata = data.logdata || {};
    if (typeof logdata === 'string') {
        try { logdata = JSON.parse(logdata); } catch(e) { logdata = {}; }
    }

    // Common logdata fields
    addItem('Username', logdata.USERNAME);
    addItem('Password', logdata.PASSWORD);
    addItem('Session', logdata.SESSION);
    addItem('Fingerprint', logdata.FINGERPRINT);
    addItem('Path', logdata.PATH || logdata.FILENAME);
    addItem('User Agent', logdata.USERAGENT);
    addItem('Hostname', logdata.HOSTNAME);
    addItem('Domain', logdata.DOMAIN);
    addItem('Skin', logdata.SKIN);

    // Any remaining logdata keys we haven't shown
    var shown = ['USERNAME','PASSWORD','SESSION','FINGERPRINT','PATH','FILENAME','USERAGENT','HOSTNAME','DOMAIN','SKIN'];
    for (var k in logdata) {
        if (shown.indexOf(k) === -1 && logdata[k] !== null && logdata[k] !== '') {
            var val = logdata[k];
            if (typeof val === 'object') val = JSON.stringify(val, null, 2);
            addItem(k, val);
        }
    }

    if (!html) {
        html = '<div class="detail-item" style="grid-column:1/-1"><div class="detail-value text-muted">No additional detail available for this event.</div></div>';
    }

    grid.innerHTML = html;
}
