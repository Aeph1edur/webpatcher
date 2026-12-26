/* ICF editor page */
(function (window, document) {
"use strict";

const ICF = window.ICF;
const $ = id => document.getElementById(id);
const STORE = 'icfmodel';

let model = ICF.newModel();
let notes = [];
let textError = ''; // a text box holds something that couldn't be applied

function el(tag, props, ...children) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children);
    return node;
}

function message(text, bad) {
    $('message').textContent = text;
    $('message').className = bad ? 'error' : 'success';
}

function download(data, name, type = 'application/octet-stream') {
    window.saveAs(new Blob([data], { type }), name);
}

/** Entries that followed the old system version (or had none) follow the new one */
function followSystem(entries, from, to) {
    for (const e of entries) {
        if (e.type === 'Option' || e.type === 'Unknown') continue;
        for (const key of ['reqSys', 'sourceReqSys']) {
            if (e[key] === from || e[key] === '0.00.00') e[key] = to;
        }
    }
}

// --- rendering -------------------------------------------------------------

function field(label, entry, key, props) {
    const input = el('input', Object.assign({ type: 'text', spellcheck: false }, props));
    const isDate = props === dateProps;
    // stored as 2024-01-31T23:59:00, shown with a space
    input.value = isDate ? entry[key].replace('T', ' ') : entry[key];
    input.addEventListener('input', () => {
        if (isDate) entry[key] = input.value.trim().replace(' ', 'T');
        else entry[key] = input.type === 'number' ? Number(input.value) : input.value;
        refresh();
    });
    if (entry.type === 'System' && key === 'version') {
        let before = entry.version;
        input.addEventListener('change', () => {
            if (!ICF.validVersion(entry.version)) return;
            followSystem(model.entries, before, entry.version);
            before = entry.version;
            render();
        });
    }
    return el('label', { className: 'field' }, el('span', { textContent: label }), input);
}

// a text box, because the browser's date picker may show 12-hour time
const dateProps = { placeholder: 'YYYY-MM-DD HH:mm:ss', size: 20, maxLength: 19 };
const versionProps = { placeholder: '1.00.00', size: 9 };

function entryCard(entry, index) {
    const move = step => {
        model.entries.splice(index, 1);
        model.entries.splice(index + step, 0, entry);
        render();
    };
    const tool = (text, title, disabled, onclick) =>
        el('button', { type: 'button', className: 'quiet', textContent: text, title, disabled, onclick });

    const head = el('div', { className: 'entry-head' },
        el('span', { className: 'badge ' + entry.type.toLowerCase(), textContent: entry.type }),
        el('code', { className: 'filename' }),
        tool('↑', 'Move up', index === 0, () => move(-1)),
        tool('↓', 'Move down', index === model.entries.length - 1, () => move(1)),
        tool('✕', 'Remove', false, () => { model.entries.splice(index, 1); render(); }));
    const card = el('div', { className: 'entry' }, head);
    if (entry.type === 'Unknown') return card;

    const fields = el('div', { className: 'fields' });
    if (entry.type === 'Option') fields.append(field('Option ID', entry, 'optionId', { maxLength: 4, size: 5 }));
    else fields.append(field('Version', entry, 'version', versionProps));
    fields.append(field('Date', entry, 'datetime', dateProps));
    if (entry.type === 'App' || entry.type === 'Patch') {
        fields.append(field('Required system', entry, 'reqSys', versionProps));
    }
    if (entry.type === 'Patch') {
        fields.append(field('Sequence', entry, 'seq', { type: 'number', min: 1, max: 255 }),
            field('Source version', entry, 'sourceVersion', versionProps),
            field('Source date', entry, 'sourceDatetime', dateProps),
            field('Source required system', entry, 'sourceReqSys', versionProps));
    }
    const pre = el('input', { type: 'checkbox', checked: entry.prerelease });
    pre.addEventListener('change', () => { entry.prerelease = pre.checked; refresh(); });
    fields.append(el('label', { className: 'check' }, pre, ' Prerelease'));
    card.append(fields);
    return card;
}

function showProblems() {
    const errors = ICF.validate(model);
    if (textError) errors.unshift(textError);
    $('problems').replaceChildren(
        ...errors.map(t => el('li', { className: 'error', textContent: t })),
        ...notes.map(t => el('li', { className: 'warn', textContent: `${t} (fixed when saved)` })));
    for (const id of ['save', 'saveDecrypted', 'saveJson']) $(id).disabled = errors.length > 0;
}

/** Update everything derived from the model without rebuilding inputs */
function refresh(source) {
    document.querySelectorAll('#entries .filename').forEach((node, i) => {
        node.textContent = ICF.filename(model, model.entries[i]);
    });

    textError = '';
    showProblems();
    $('saveName').placeholder = ICF.defaultName(model);

    if (source !== 'list') {
        const header = model.appId + model.platformId + model.platformGen;
        $('list').value = [header, ...model.entries.map(e => ICF.filename(model, e))].join('\n');
    }
    if (source !== 'dump') renderDump();
    try { window.localStorage.setItem(STORE, JSON.stringify(model)); } catch (e) { /* storage unavailable */ }
}

function renderDump() {
    if (!$('dumpBox').open) return;
    let data = ICF.serialize(model);
    if (!$('decrypted').checked) data = ICF.crypt(data, true);
    $('dump').value = ICF.xxdEncode(data);
}

function render(source) {
    for (const key of ['appId', 'platformId', 'platformGen']) $(key).value = model[key];
    $('entries').replaceChildren(...model.entries.map(entryCard));
    $('empty').hidden = model.entries.length > 0;
    refresh(source);
}

function setModel(next, nextNotes = [], source) {
    model = next;
    notes = nextNotes;
    render(source);
}

// --- loading ---------------------------------------------------------------

/** Run a load action, showing any error instead of throwing */
function attempt(action, success) {
    try {
        action();
        message(success || '');
    } catch (e) {
        message(e.message, true);
        return e.message;
    }
    return '';
}

/** Apply a text box; saving stays blocked while it can't be read */
function applyText(label, action) {
    const error = attempt(action);
    textError = error && `${label}: ${error}`;
    showProblems();
}

function generateFrom(files) {
    const names = files.map(f => f.name);
    attempt(() => setModel(ICF.generate(names)), `Generated from ${names.length} file names`);
}

async function openFiles(files) {
    if (!files.length) return;
    if (files.every(f => /\.(pack|app|opt)$/i.test(f.name))) return generateFrom(files);
    const file = files[0];
    if (file.size > 0x100000) return message('File is too large to be an ICF', true);
    if (/\.json$/i.test(file.name)) {
        const text = await file.text();
        attempt(() => setModel(ICF.fromJSON(JSON.parse(text))), `Imported ${file.name}`);
    } else {
        const bytes = new Uint8Array(await file.arrayBuffer());
        attempt(() => {
            const result = ICF.load(bytes);
            setModel(result.model, result.notes);
        }, `Opened ${file.name}`);
    }
}

/** Filenames box: first line is the header, then one file per line */
function applyList() {
    const lines = $('list').value.split('\n').map(l => l.trim()).filter(Boolean);
    applyText('File name list', () => {
        const head = /^(\S{4})(\S{3})(\d{1,3})$/.exec(lines[0] || '');
        if (!head) throw new Error('First line must be a header such as SDHDACA0');
        const next = { appId: head[1], platformId: head[2], platformGen: +head[3], entries: [] };
        // keep details that file names cannot express
        const known = new Map(model.entries.map(e => [ICF.filename(model, e), e]));
        const unknown = model.entries.filter(e => e.type === 'Unknown');
        const system = model.entries.find(e => e.type === 'System');
        for (const line of lines.slice(1)) {
            if (line.startsWith('!')) {
                if (unknown.length) next.entries.push(unknown.shift());
                continue;
            }
            const old = known.get(line);
            const parsed = ICF.parseFilename(line);
            if (!old && !parsed) throw new Error(`Unrecognised file name: ${line}`);
            if (parsed) ICF.checkId(line, parsed, next);
            const entry = old ? { ...old } : parsed.entry;
            if (!old && entry.type === 'Patch') {
                const base = next.entries.find(e => e.version === entry.sourceVersion && e.type !== 'System');
                if (base) entry.sourceDatetime = base.datetime;
            }
            next.entries.push(entry);
        }
        const newSystem = next.entries.find(e => e.type === 'System');
        if (newSystem) followSystem(next.entries, system && system.version, newSystem.version);
        setModel(next, notes, 'list');
    });
}

function applyDump() {
    applyText('Hex dump', () => {
        let data = ICF.xxdDecode($('dump').value);
        if (!data) throw new Error('Malformed hex dump');
        const result = ICF.load(data);
        setModel(result.model, result.notes, 'dump');
    });
}

// --- events ----------------------------------------------------------------

for (const key of ['appId', 'platformId', 'platformGen']) {
    $(key).addEventListener('input', () => {
        model[key] = key === 'platformGen' ? Number($(key).value) : $(key).value;
        refresh();
    });
}

document.querySelectorAll('[data-add]').forEach(button => {
    button.addEventListener('click', () => {
        const type = button.dataset.add;
        const system = model.entries.find(e => e.type === 'System');
        const last = [...model.entries].reverse().find(e => e.type === 'App' || e.type === 'Patch');
        const values = {};
        if (system && type !== 'Option') values.reqSys = values.sourceReqSys = system.version;
        if (type === 'Patch' && last) {
            values.sourceVersion = last.version;
            values.sourceDatetime = last.datetime;
            values.seq = model.entries.filter(e => e.type === 'Patch').length + 1;
        }
        const added = ICF.newEntry(type, values);
        model.entries.push(added);
        if (type === 'System') followSystem(model.entries, null, added.version);
        render();
    });
});

$('open').addEventListener('change', () => { openFiles([...$('open').files]); $('open').value = ''; });
$('generate').addEventListener('change', () => { generateFrom([...$('generate').files]); $('generate').value = ''; });
$('new').addEventListener('click', () => {
    if (model.entries.length && !window.confirm('Unsaved edits will be lost. Start over?')) return;
    setModel(ICF.newModel());
    message('');
});

const outputName = () => $('saveName').value.trim() || ICF.defaultName(model);
$('save').addEventListener('click', () => download(ICF.crypt(ICF.serialize(model), true), outputName()));
$('saveDecrypted').addEventListener('click', () => download(ICF.serialize(model), outputName() + '.dec'));
$('saveJson').addEventListener('click', () =>
    download(JSON.stringify(ICF.toJSON(model), null, 2), outputName() + '.json', 'application/json'));

$('list').addEventListener('change', applyList);
$('dump').addEventListener('change', applyDump);
$('decrypted').addEventListener('change', renderDump);
$('dumpBox').addEventListener('toggle', renderDump);

const isFileDrag = e => e.dataTransfer.types.includes('Files');
document.addEventListener('dragover', e => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    document.body.classList.add('dropping');
});
document.addEventListener('dragleave', e => {
    if (!e.relatedTarget) document.body.classList.remove('dropping');
});
document.addEventListener('drop', e => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    document.body.classList.remove('dropping');
    openFiles([...e.dataTransfer.files]);
});

// --- restore previous session ----------------------------------------------

try {
    const saved = window.localStorage.getItem(STORE);
    const legacy = window.localStorage.getItem('icfdata'); // previous editor
    if (saved) model = JSON.parse(saved);
    else if (legacy) model = ICF.parse(ICF.hex2bin(legacy)).model;
    render();
} catch (e) {
    model = ICF.newModel();
    render();
}

})(window, document);
