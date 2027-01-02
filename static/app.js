/*
 * Shared Web UI helpers: Dialogs, polling, lists, push status and the
 * Entrance_Animation.
 *
 * Loaded in <head> so inline page scripts can use `ui`. Nothing here needs
 * Bootstrap or <body> until a helper is called. Every value is set with
 * textContent, so text from devices, feeds, honeypots and users is never
 * read as markup.
 */
(function () {
    'use strict';

    function el(tag, className, attrs) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        for (var name in attrs) node.setAttribute(name, attrs[name]);
        return node;
    }

    // ── Confirmation Dialog ─────────────────────────────────────────────
    var dialog = null;

    function buildDialog() {
        var root = el('div', 'modal fade', {
            id: 'uiConfirm', tabindex: '-1', role: 'dialog', 'aria-hidden': 'true',
            'aria-labelledby': 'uiConfirmTitle', 'aria-describedby': 'uiConfirmMessage'
        });
        var frame = el('div', 'modal-dialog modal-dialog-centered');
        var content = el('div', 'modal-content');
        var header = el('div', 'modal-header');
        var title = el('h5', 'modal-title', {id: 'uiConfirmTitle'});
        var close = el('button', 'btn-close', {type: 'button', 'data-bs-dismiss': 'modal', 'aria-label': 'Close'});
        var message = el('div', 'modal-body ui-dialog-message', {id: 'uiConfirmMessage'});
        var footer = el('div', 'modal-footer');
        var cancel = el('button', 'btn btn-secondary', {type: 'button', 'data-bs-dismiss': 'modal'});
        var ok = el('button', 'btn', {type: 'button'});
        cancel.textContent = 'Cancel';
        header.append(title, close);
        footer.append(cancel, ok);
        content.append(header, message, footer);
        frame.append(content);
        root.append(frame);
        document.body.append(root);

        var d = {root: root, title: title, message: message, ok: ok, opener: null, accepted: false, resolve: null};
        d.modal = new bootstrap.Modal(root);
        ok.addEventListener('click', function () {
            d.accepted = true;
            d.modal.hide();
        });
        // Cancel is focused first, so Enter alone never confirms.
        root.addEventListener('shown.bs.modal', function () { cancel.focus(); });
        // OK, Cancel, close, backdrop and Escape all end here.
        root.addEventListener('hidden.bs.modal', function () {
            var resolve = d.resolve;
            d.resolve = null;
            restoreFocus(d.opener);
            resolve(d.accepted);
        });
        return d;
    }

    function restoreFocus(opener) {
        if (opener && opener.isConnected && opener !== document.body) {
            opener.focus();
            return;
        }
        // A refresh may have redrawn the row that held the opener.
        var main = document.querySelector('.main-content');
        if (main) {
            main.setAttribute('tabindex', '-1');
            main.focus({preventScroll: true});
        }
    }

    /**
     * Ask the user to confirm. Resolves true only when the OK button is used.
     * Options: title, okLabel, okClass (a Bootstrap button class).
     */
    function confirm(message, options) {
        options = options || {};
        if (!dialog) dialog = buildDialog();
        // Only one question at a time; a second one counts as cancelled.
        if (dialog.resolve) return Promise.resolve(false);
        dialog.title.textContent = options.title || 'Please confirm';
        dialog.message.textContent = message;
        dialog.ok.textContent = options.okLabel || 'OK';
        dialog.ok.className = 'btn ' + (options.okClass || 'btn-danger');
        dialog.opener = document.activeElement;
        dialog.accepted = false;
        return new Promise(function (resolve) {
            dialog.resolve = resolve;
            dialog.modal.show();
        });
    }

    // data-reload on a button: reload the page.
    document.addEventListener('click', function (event) {
        if (event.target.closest('[data-reload]')) window.location.reload();
    });

    // ── data-confirm on forms and submit buttons ────────────────────────
    var approved = new WeakSet();

    // Capture phase: page handlers must not run before the user has answered.
    document.addEventListener('submit', function (event) {
        var form = event.target;
        var button = event.submitter;
        var source = button && button.hasAttribute('data-confirm') ? button
            : form.hasAttribute('data-confirm') ? form : null;
        if (!source || approved.has(form)) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        confirm(source.getAttribute('data-confirm')).then(function (ok) {
            if (!ok) return;
            approved.add(form);
            // requestSubmit fires `submit` before it returns, and sends the
            // button's name and value with the form.
            form.requestSubmit(button);
            approved.delete(form);
        });
    }, true);

    // ── Subscription preview (Requirement 23) ───────────────────────────
    var questions = Promise.resolve();

    function previewMessage(name, data) {
        var lines = [name + ' contains ' + data.count + ' entries.'];
        if (data.errors && data.errors.length) {
            lines.push('', 'Not available:');
            lines.push.apply(lines, data.errors);
        }
        if (data.warn) {
            lines.push('', 'Warning: this Subscription may affect device performance, and some devices have hard entry limits.');
            data.limits.forEach(function (l) { lines.push(l.label + ': ' + l.limit + ' entries'); });
        }
        if (data.devices_over.length) {
            lines.push('', 'With this Subscription the blocklist would exceed the limit of:');
            data.devices_over.forEach(function (d) { lines.push(d.name + ' (limit ' + d.limit + ')'); });
        }
        lines.push('', 'Continue?');
        return lines.join('\n');
    }

    /**
     * Preview a Subscription and ask the user to confirm it. `request` holds
     * the fetch `body` and `headers`. Resolves true only after confirmation; a
     * failed preview shows the reason and resolves false. `beforeAsk` runs
     * before the Dialog opens and may return a promise.
     */
    function previewConfirm(url, request, name, beforeAsk) {
        return fetch(url, {method: 'POST', headers: request.headers, body: request.body})
            .then(function (response) {
                return response.json().catch(function () {
                    throw new Error('Reload the page and try again (HTTP ' + response.status + ').');
                });
            })
            .then(function (data) {
                if (!data.success) throw new Error(data.message || 'Unknown error');
                // One Dialog at a time: a later preview waits for its turn.
                var answer = questions.then(function () {
                    return Promise.resolve(beforeAsk && beforeAsk()).then(function () {
                        var risky = data.warn || data.devices_over.length;
                        return confirm(previewMessage(name, data), {
                            title: 'Confirm Subscription',
                            okLabel: risky ? 'Proceed Anyway' : 'Confirm',
                            okClass: risky ? 'btn-warning' : 'btn-primary'
                        });
                    });
                });
                questions = answer.catch(function () {});
                return answer;
            })
            .catch(function (error) {
                toast('Preview failed: ' + error.message, {type: 'error'});
                return false;
            });
    }

    // Close the Dialog holding the form, so that only one Dialog is open.
    function hideModal(root) {
        return new Promise(function (resolve) {
            root.addEventListener('hidden.bs.modal', resolve, {once: true});
            bootstrap.Modal.getOrCreateInstance(root).hide();
        });
    }

    // data-preview="<route>" on a form: preview and confirm before it is sent.
    // With data-preview-field, only a changed value of that field needs it.
    document.addEventListener('submit', function (event) {
        var form = event.target;
        var url = form.getAttribute('data-preview');
        if (!url || approved.has(form)) return;
        var watched = form.getAttribute('data-preview-field');
        if (watched) {
            var field = form.elements.namedItem(watched);
            var value = field.value.trim();
            if (!value || value === field.defaultValue) return;
        }
        event.preventDefault();
        event.stopImmediatePropagation();
        if (form.getAttribute('aria-busy') === 'true') return;
        var button = event.submitter;
        var modal = form.closest('.modal');
        var hidden = false;
        var name = form.elements.namedItem('name') || form.elements.namedItem('domain');
        form.setAttribute('aria-busy', 'true');
        if (button) button.disabled = true;
        previewConfirm(url, {body: new FormData(form)}, (name && name.value.trim()) || 'This Subscription', function () {
            if (!modal || !modal.classList.contains('show')) return;
            hidden = true;
            return hideModal(modal);
        }).then(function (ok) {
            form.removeAttribute('aria-busy');
            if (button) button.disabled = false;
            if (!ok) {
                // Back to the form with what the user typed.
                if (hidden) bootstrap.Modal.getOrCreateInstance(modal).show();
                else if (button) button.focus();
                return;
            }
            approved.add(form);
            form.requestSubmit(button);
            approved.delete(form);
        });
    }, true);

    // ── Toasts ──────────────────────────────────────────────────────────
    var regions = null;

    // Screen readers announce changes only in live regions that already exist.
    function toastRegions() {
        if (!regions) {
            var container = el('div', 'toast-container position-fixed bottom-0 end-0 p-3');
            regions = {
                polite: el('div', 'ui-toast-region', {'aria-live': 'polite'}),
                assertive: el('div', 'ui-toast-region', {'aria-live': 'assertive'})
            };
            container.append(regions.polite, regions.assertive);
            document.body.append(container);
        }
        return regions;
    }
    document.addEventListener('DOMContentLoaded', toastRegions);

    /**
     * Show a message. Options: type ('info', 'success' or 'error').
     * Error toasts stay until the user closes them.
     */
    function toast(message, options) {
        var type = (options && options.type) || 'info';
        var isError = type === 'error';
        var colour = {info: 'text-bg-primary', success: 'text-bg-success', error: 'text-bg-danger'}[type];
        var node = el('div', 'toast ' + colour);
        var row = el('div', 'd-flex');
        var body = el('div', 'toast-body ui-dialog-message');
        var close = el('button', 'btn-close btn-close-white me-2 m-auto',
            {type: 'button', 'data-bs-dismiss': 'toast', 'aria-label': 'Close'});
        row.append(body, close);
        node.append(row);
        toastRegions()[isError ? 'assertive' : 'polite'].append(node);
        body.textContent = message;
        node.addEventListener('hidden.bs.toast', function () { node.remove(); });
        new bootstrap.Toast(node, {autohide: !isError, delay: 5000}).show();
        return node;
    }

    // ── Polling ─────────────────────────────────────────────────────────
    var polls = {};

    /**
     * Run `task` now and every `interval` ms, with one request of this `kind`
     * in flight at most. `task` returns a promise. The returned function asks
     * for a refresh: while a request is outstanding it schedules one more run
     * after it, so the page does not miss a change the user just made.
     */
    function poll(kind, task, interval) {
        if (polls[kind]) return polls[kind];
        var running = null;
        var again = false;

        function run() {
            if (running) {
                again = true;
                return running;
            }
            running = Promise.resolve().then(task)
                .catch(function () {})  // the next tick retries
                .then(function () {
                    running = null;
                    if (again) {
                        again = false;
                        return run();
                    }
                });
            return running;
        }

        setInterval(function () { if (!running) run(); }, interval);
        run();
        polls[kind] = run;
        return run;
    }

    // ── Paged lists ─────────────────────────────────────────────────────
    var PAGE_SIZES = [25, 50, 100, 500];
    var SEARCH_DELAY = 300;

    function text(tag, className, content, attrs) {
        var node = el(tag, className, attrs);
        node.textContent = content;
        return node;
    }

    function choices(select, options, value) {
        options.forEach(function (option) {
            select.append(text('option', '', option.label, {value: option.value}));
        });
        select.value = value;
    }

    /**
     * Draw a list in `container` from a route that answers with
     * {items, total, page, page_size, pages}. Options:
     *   url      route to load
     *   columns  [{label, key, render(item) -> Node or text, sort, className}];
     *            `sort` is the sort name the route accepts
     *   filters  [{name, label, options: [{value, label}]}]
     *   search   placeholder of the search box; omit for no search
     *   sort     initial sort name, with a leading "-" for descending
     *   pageSize initial page size (default 50)
     *   rowId    item -> id; adds a selection checkbox to each row
     *   empty    text for a list without items
     *   data     first page embedded in the HTML, drawn without a request
     *   expand   {id(item), render(item, node)}: a click on a row shows a detail
     *            row; open rows stay open across refreshes
     *   onData(data), onSelect(ids)
     *
     * Returns {refresh, selected, clearSelection}. `refresh` reloads and keeps
     * the page, search, filters, sort and selection; give it to ui.poll.
     */
    function list(container, options) {
        var state = {page: 1, pageSize: options.pageSize || 50, search: '', sort: options.sort || '', filters: {}};
        var columns = options.columns;
        var span = columns.length + (options.rowId ? 1 : 0);
        var selected = new Map();  // String(id) -> id
        var expanded = new Set();  // String(id) of open detail rows
        var data = null;
        var shown = null;          // URL of the drawn page
        var running = null;
        var again = false;
        var timer = null;

        var toolbar = el('div', 'd-flex flex-wrap gap-2 mb-3 align-items-center');
        var busy = el('span', 'spinner-border spinner-border-sm d-none', {role: 'status', 'aria-label': 'Loading'});
        var error = el('div', 'alert alert-danger py-2 small d-none', {role: 'alert'});
        var wrap = el('div', 'table-responsive');
        var table = el('table', 'table table-hover align-middle mb-0');
        var headRow = el('tr');
        var thead = el('thead');
        var tbody = el('tbody');
        var footer = el('div', 'd-flex flex-wrap gap-2 align-items-center justify-content-between py-2');
        var sizeLabel = el('label', 'd-flex align-items-center gap-2 small text-muted');
        var size = el('select', 'form-select form-select-sm w-auto');
        var pager = el('div', 'd-flex flex-wrap gap-1 align-items-center justify-content-end');
        var selectAll = null;
        var sortHeaders = [];

        // A new query starts at the first page.
        function change(update) {
            update();
            state.page = 1;
            refresh();
        }

        (options.filters || []).forEach(function (filter) {
            var select = el('select', 'form-select form-select-sm w-auto', {'aria-label': filter.label});
            choices(select, [{value: '', label: filter.label + ': all'}].concat(filter.options), '');
            select.addEventListener('change', function () {
                change(function () { state.filters[filter.name] = select.value; });
            });
            toolbar.append(select);
        });
        if (options.search) {
            var search = el('input', 'form-control form-control-sm w-auto ms-auto',
                {type: 'search', placeholder: options.search, 'aria-label': options.search});
            search.addEventListener('input', function () {
                clearTimeout(timer);
                timer = setTimeout(function () {
                    change(function () { state.search = search.value; });
                }, SEARCH_DELAY);
            });
            toolbar.append(search);
        }
        toolbar.append(busy);

        if (options.rowId) {
            var allCell = el('th');
            selectAll = el('input', 'form-check-input', {type: 'checkbox', 'aria-label': 'Select all on this page'});
            selectAll.addEventListener('change', function () {
                data.items.forEach(function (item) { select(options.rowId(item), selectAll.checked); });
                tbody.querySelectorAll('input[type=checkbox]').forEach(function (box) { box.checked = selectAll.checked; });
                selectionChanged();
            });
            allCell.append(selectAll);
            headRow.append(allCell);
        }
        columns.forEach(function (column) {
            var th = el('th', column.className, {scope: 'col'});
            if (column.sort) {
                var button = el('button', 'btn btn-link btn-sm p-0 text-reset text-decoration-none fw-semibold', {type: 'button'});
                var icon = el('i', 'bi ms-1', {'aria-hidden': 'true'});
                button.append(column.label, icon);
                button.addEventListener('click', function () {
                    change(function () {
                        state.sort = state.sort === column.sort ? '-' + column.sort : column.sort;
                        drawSort();
                    });
                });
                th.append(button);
                sortHeaders.push({name: column.sort, th: th, icon: icon});
            } else {
                th.textContent = column.label;
            }
            headRow.append(th);
        });

        function drawSort() {
            sortHeaders.forEach(function (header) {
                var up = state.sort === header.name;
                var down = state.sort === '-' + header.name;
                header.th.setAttribute('aria-sort', up ? 'ascending' : down ? 'descending' : 'none');
                header.icon.className = 'bi ms-1' + (up ? ' bi-caret-up-fill' : down ? ' bi-caret-down-fill' : '');
            });
        }

        var sizes = PAGE_SIZES.indexOf(state.pageSize) < 0 ? PAGE_SIZES.concat(state.pageSize) : PAGE_SIZES;
        choices(size, sizes.map(function (n) { return {value: n, label: n}; }), state.pageSize);
        size.addEventListener('change', function () {
            change(function () { state.pageSize = Number(size.value); });
        });
        sizeLabel.append('Show', size, 'per page');

        thead.append(headRow);
        table.append(thead, tbody);
        wrap.append(table);
        footer.append(sizeLabel, pager);
        container.replaceChildren(toolbar, error, wrap, footer);
        drawSort();

        function select(id, on) {
            if (on) selected.set(String(id), id);
            else selected.delete(String(id));
        }

        function selectedIds() { return Array.from(selected.values()); }

        function drawSelectAll() {
            if (!selectAll) return;
            var items = data ? data.items : [];
            var count = items.filter(function (item) { return selected.has(String(options.rowId(item))); }).length;
            selectAll.disabled = !items.length;
            selectAll.checked = count > 0 && count === items.length;
            selectAll.indeterminate = count > 0 && count < items.length;
        }

        function selectionChanged() {
            drawSelectAll();
            if (options.onSelect) options.onSelect(selectedIds());
        }

        function message(content, loading) {
            var row = el('tr');
            var cell = el('td', 'ui-state text-center text-muted', {colspan: span});
            // Decoration only: the text says the same.
            cell.append(el('span', loading ? 'spinner-border spinner-border-sm me-2' : 'bi bi-inbox ui-state-icon',
                {'aria-hidden': 'true'}), content);
            row.append(cell);
            tbody.replaceChildren(row);
        }

        function drawRow(item) {
            var row = el('tr');
            if (options.rowId) {
                var id = options.rowId(item);
                var cell = el('td');
                var box = el('input', 'form-check-input', {type: 'checkbox', 'aria-label': 'Select ' + id, 'data-focus': 'row ' + id});
                box.checked = selected.has(String(id));
                box.addEventListener('change', function () {
                    select(id, box.checked);
                    selectionChanged();
                });
                cell.append(box);
                row.append(cell);
            }
            columns.forEach(function (column) {
                var value = column.render ? column.render(item) : item[column.key];
                var cell = el('td', column.className);
                cell.append(value === null || value === undefined ? '' : value);  // strings become text nodes
                row.append(cell);
            });
            return row;
        }

        // The row of an item and its detail row, hidden until the row is clicked.
        function expandable(row, item) {
            var id = String(options.expand.id(item));
            var detail = el('tr', 'd-none');
            var cell = el('td', '', {colspan: span});
            detail.append(cell);
            row.classList.add('alert-row');
            row.setAttribute('tabindex', '0');
            row.setAttribute('data-focus', 'expand ' + id);
            function show(open) {
                if (open && !cell.firstChild) {
                    var node = el('div', 'detail-grid');
                    cell.append(node);
                    options.expand.render(item, node);
                }
                detail.classList.toggle('d-none', !open);
                row.classList.toggle('expanded', open);
                row.setAttribute('aria-expanded', String(open));
            }
            function toggle(event) {
                if (event.target !== row && event.target.closest('a, button, input, select, label')) return;
                if (!expanded.delete(id)) expanded.add(id);
                show(expanded.has(id));
            }
            row.addEventListener('click', toggle);
            row.addEventListener('keydown', function (event) {
                if (event.target !== row || (event.key !== 'Enter' && event.key !== ' ')) return;
                event.preventDefault();
                toggle(event);
            });
            show(expanded.has(id));
            return [row, detail];
        }

        function pageButton(label, page, name, disabled) {
            var current = page === data.page && name === 'page ' + page;
            var button = text('button', 'btn btn-sm ' + (current ? 'btn-primary' : 'btn-outline-secondary'), label,
                {type: 'button', 'data-focus': name, 'aria-label': name});
            if (current) button.setAttribute('aria-current', 'page');
            button.disabled = disabled;
            button.addEventListener('click', function () {
                state.page = page;
                refresh();
            });
            return button;
        }

        function drawPager() {
            pager.replaceChildren();
            if (!data || !data.total) return;
            var page = data.page;
            var pages = data.pages;
            var first = (page - 1) * data.page_size + 1;
            var last = first + data.items.length - 1;
            if (pages > 1) {
                pager.append(pageButton('‹', page - 1, 'Previous page', page <= 1));
                var previous = 0;
                [1, page - 1, page, page + 1, pages].forEach(function (n) {
                    if (n <= previous || n > pages) return;
                    if (n > previous + 1) pager.append(text('span', 'px-1 text-muted', '…'));
                    pager.append(pageButton(String(n), n, 'page ' + n, false));
                    previous = n;
                });
                pager.append(pageButton('›', page + 1, 'Next page', page >= pages));
            }
            pager.append(text('span', 'small text-muted ms-2', 'Showing ' + first + '–' + last + ' of ' + data.total));
        }

        function draw() {
            var active = document.activeElement;
            var focus = container.contains(active) && active.getAttribute('data-focus');
            if (data.items.length) {
                tbody.replaceChildren.apply(tbody, [].concat.apply([], data.items.map(function (item) {
                    var row = drawRow(item);
                    return options.expand ? expandable(row, item) : [row];
                })));
            }
            else message(options.empty || 'No items found.');
            drawPager();
            drawSelectAll();
            if (focus) {
                container.querySelectorAll('[data-focus]').forEach(function (node) {
                    if (node.getAttribute('data-focus') === focus) node.focus({preventScroll: true});
                });
            }
        }

        function url() {
            var params = new URLSearchParams({page: state.page, page_size: state.pageSize});
            if (state.search) params.set('search', state.search);
            if (state.sort) params.set('sort', state.sort);
            for (var name in state.filters) {
                if (state.filters[name]) params.set(name, state.filters[name]);
            }
            return options.url + (options.url.indexOf('?') < 0 ? '?' : '&') + params;
        }

        function accept(result, from) {
            data = result;
            shown = from;
            error.classList.add('d-none');
            draw();
            if (options.onData) options.onData(data);
        }

        function fail(reason, from) {
            error.textContent = reason;
            error.classList.remove('d-none');
            // A failed refresh keeps the rows; rows of another query must go.
            if (from !== shown) {
                data = shown = null;
                message('Could not load the list.');
                drawPager();
                drawSelectAll();
            }
        }

        function load() {
            var from = url();
            if (from !== shown) busy.classList.remove('d-none');
            return fetch(from, {headers: {Accept: 'application/json'}})
                .then(function (response) {
                    return response.json().then(function (body) {
                        if (!response.ok || !Array.isArray(body.items)) throw new Error(body.message);
                        return body;
                    });
                })
                .then(function (body) {
                    if (from !== url()) return;  // the user has moved on
                    if (body.page > body.pages) {  // the last page emptied
                        state.page = body.pages;
                        again = true;
                        return;
                    }
                    accept(body, from);
                })
                .catch(function (reason) {
                    if (from !== url()) return;
                    // SyntaxError and TypeError texts mean nothing to the user.
                    fail(reason.name === 'Error' && reason.message || 'Could not load the list.', from);
                });
        }

        // One request at a time; changes made meanwhile are loaded after it.
        function refresh() {
            if (running) {
                again = true;
                return running;
            }
            running = load().then(function () {
                running = null;
                busy.classList.add('d-none');
                if (again) {
                    again = false;
                    return refresh();
                }
            });
            return running;
        }

        if (options.data) {
            state.page = options.data.page;
            state.pageSize = options.data.page_size;
            size.value = state.pageSize;
            accept(options.data, url());
        } else {
            message('Loading...', true);
            refresh();
        }

        return {
            refresh: refresh,
            selected: selectedIds,
            clearSelection: function () {
                selected.clear();
                tbody.querySelectorAll('input[type=checkbox]').forEach(function (box) { box.checked = false; });
                selectionChanged();
            }
        };
    }

    // ── Adaptive status ─────────────────────────────────────────────────
    var CATEGORIES = [
        {key: 'succeeded', label: 'Succeeded', colour: 'success'},
        {key: 'failed', label: 'Failed', colour: 'danger'},
        {key: 'pending', label: 'Pending', colour: 'warning'},
        {key: 'waiting', label: 'Waiting for offline device', colour: 'info'},
        {key: 'cancelled', label: 'Cancelled', colour: 'secondary'}
    ];
    var BADGE_COLOURS = {success: 'success', failed: 'danger', in_progress: 'info', pending: 'warning'};

    function deviceBadges(root, badges) {
        badges.forEach(function (item) {
            var name = item.friendly_name || item.hostname || item.device;
            var vendor = (window.VENDOR_TYPES || {})[item.device_type];
            var kind = vendor ? vendor.label + ', ' + vendor.stage : item.device_type;
            var tip = item.status === 'failed' && item.error_message
                || (item.hostname || name) + (kind ? ' (' + kind + ')' : '');
            // A skipped add has status success; nothing was sent to the device.
            var skipped = item.status === 'success' && item.skip_reason;
            // A staged change is not in force until the device's deploy step is run.
            var staged = item.status === 'success' && String(item.note || '').indexOf('staged: ') === 0;
            root.append(text('span', 'badge text-bg-' + (!skipped && !staged && BADGE_COLOURS[item.status] || 'secondary'),
                name + ': ' + (skipped ? 'skipped' : staged ? 'staged' : item.status), {title: tip}));
            if (skipped) root.append(text('small', 'text-body-secondary', item.skip_reason));
            // A noted add has status success, so it counts as synced.
            if (staged) {
                root.append(text('small', 'text-body-secondary', item.note));
            } else if (item.status === 'success' && item.note) {
                root.append(text('small', 'text-body-secondary', 'Already blocked by a manual route', {title: item.note}));
            }
        });
    }

    // "Skipped on 2: covers gateway 192.0.2.1", or '' when nothing was skipped.
    function skipText(skips) {
        if (!skips || !skips.count) return '';
        return 'Skipped on ' + skips.count + ': ' + skips.reasons.join(', ');
    }

    function statusCounts(root, counts, options) {
        var shown = CATEGORIES.filter(function (category) { return counts[category.key] > 0; });
        if (!shown.length) return;
        var total = shown.reduce(function (sum, category) { return sum + counts[category.key]; }, 0);
        // The counts below say the same in words, so screen readers skip the bar.
        var bar = el('div', 'progress-stacked w-100', {'aria-hidden': 'true'});
        bar.style.height = '0.5rem';
        root.append(bar);
        shown.forEach(function (category) {
            var segment = el('div', 'progress');
            segment.style.width = (100 * counts[category.key] / total) + '%';
            segment.style.height = '100%';
            segment.append(el('div', 'progress-bar bg-' + category.colour));
            bar.append(segment);

            var label = category.label + ': ' + counts[category.key];
            var className = 'badge text-bg-' + category.colour;
            if (!options.onSelect) {
                root.append(text('span', className, label));
                return;
            }
            var button = text('button', className + ' border-0', label,
                {type: 'button', 'data-focus': 'status ' + (options.id || '') + ' ' + category.key});
            button.addEventListener('click', function () { options.onSelect(category.key); });
            root.append(button);
        });
    }

    /**
     * Return a node that shows push status, in the shape the server chose:
     *   {badges: [{hostname|device, friendly_name, device_type, status, error_message, note, skip_reason}]}
     *   {counts: {succeeded, failed, pending, waiting, cancelled}}
     * Options:
     *   onSelect(category)  opens the drill-down; makes each count a button
     *   id                  tells rows apart, so ui.list keeps focus on a count
     *   empty               text when there is nothing to show (default "No devices")
     */
    function status(data, options) {
        options = options || {};
        var root = el('div', 'ui-status d-flex flex-wrap gap-1 align-items-center');
        if (data.counts) statusCounts(root, data.counts, options);
        else deviceBadges(root, data.badges || []);
        if (!root.firstChild) root.append(text('span', 'text-muted small', options.empty || 'No devices'));
        return root;
    }

    // ── Form labels ─────────────────────────────────────────────────────

    // Tie a label that sits just before its field to that field, so a click on
    // the label focuses it and screen readers announce it.
    var labelled = 0;
    function linkLabels() {
        document.querySelectorAll('label.form-label:not([for])').forEach(function (label) {
            var next = label.nextElementSibling;
            if (next && next.classList.contains('input-group')) next = next.querySelector('input, select, textarea');
            if (!next || !next.matches('input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea')) return;
            if (!next.id) next.id = 'ui-field-' + (++labelled);
            label.htmlFor = next.id;
        });
    }
    document.addEventListener('DOMContentLoaded', linkLabels);

    // ── Entrance_Animation ────────────────────────────────────────

    // Used on first load and tab show only. Polls must not call it.
    function enter(node, delay) {
        if (document.documentElement.getAttribute('data-animations') !== 'on') return;
        // A hidden or fixed block would animate later, or lose its own transform.
        if (!node.getClientRects().length || getComputedStyle(node).position === 'fixed') return;
        function done(event) {
            if (event.target !== node) return;  // bubbled up from a child
            // Removed so that hiding and showing the block does not replay it.
            node.classList.remove('fade-in-up');
            node.style.animationDelay = '';
            node.removeEventListener('animationend', done);
            node.removeEventListener('animationcancel', done);
        }
        node.addEventListener('animationend', done);
        node.addEventListener('animationcancel', done);
        node.style.animationDelay = delay + 's';
        node.classList.add('fade-in-up');
    }

    document.addEventListener('DOMContentLoaded', function () {
        document.querySelectorAll('.main-content > *').forEach(function (node, index) {
            enter(node, Math.min(index * 0.05, 0.3));
        });
    });
    document.addEventListener('shown.bs.tab', function (event) {
        var tab = event.target;
        var pane = document.querySelector(tab.getAttribute('data-bs-target') || tab.getAttribute('href'));
        if (pane) enter(pane, 0);
    });

    window.ui = {confirm: confirm, previewConfirm: previewConfirm, toast: toast, poll: poll, list: list, status: status, skipText: skipText};
})();
