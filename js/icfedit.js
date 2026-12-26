/* ICF format logic (no DOM). Features follow beerpsi/icf-reader:
 * https://gitea.tendokyu.moe/beerpsi/icf-reader
 */
(function (window) {
"use strict";

const ENTRY = 0x40;
const BLOCK = 4096;

function hex2bin(text) {
    const out = new Uint8Array(text.length >> 1);
    for (let i = 0; i < out.length; i++) {
        const v = parseInt(text.substr(i * 2, 2), 16);
        if (Number.isNaN(v)) return null;
        out[i] = v;
    }
    return out;
}

function bin2hex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

const KEY = hex2bin('09ca5efd30c9aaef3804d0a7e3fa7120');
const IV = hex2bin('b155c22c2e7f0491fa7f0fdc217aff90');

const CRC_TABLE = new Uint32Array(256).map((_, i) => {
    for (let k = 0; k < 8; k++) i = (i & 1) ? (i >>> 1) ^ 0xEDB88320 : i >>> 1;
    return i;
});

function crc32(data) {
    let c = 0xffffffff;
    for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
}

// The first 16 bytes of every 4096 byte block are XORed with the block offset
function xorOffset(block, offset) {
    const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
    for (const at of [0, 8]) view.setUint32(at, (view.getUint32(at, true) ^ offset) >>> 0, true);
}

function crypt(data, encrypt) {
    if (!data.length || data.length % 16) throw new Error('Length is not a multiple of 16 bytes');
    const out = new Uint8Array(data.length);
    for (let off = 0; off < data.length; off += BLOCK) {
        const block = data.slice(off, off + BLOCK);
        const cbc = new window.aesjs.ModeOfOperation.cbc(KEY, IV);
        if (encrypt) xorOffset(block, off);
        const result = encrypt ? cbc.encrypt(block) : cbc.decrypt(block);
        if (!encrypt) xorOffset(result, off);
        out.set(result, off);
    }
    return out;
}

const pad = (n, len = 2) => String(n).padStart(len, '0');

function parseVersion(text) {
    const m = /^(\d{1,5})\.(\d{1,3})\.(\d{1,3})$/.exec(String(text).trim());
    if (!m) return null;
    const v = { major: +m[1], minor: +m[2], build: +m[3] };
    return v.major > 0xffff || v.minor > 0xff || v.build > 0xff ? null : v;
}

const formatVersion = v => `${v.major}.${pad(v.minor)}.${pad(v.build)}`;
const normalVersion = text => formatVersion(parseVersion(text) || { major: 0, minor: 0, build: 0 });

function readVersion(view, at) {
    return formatVersion({
        build: view.getUint8(at),
        minor: view.getUint8(at + 1),
        major: view.getUint16(at + 2, true),
    });
}

function writeVersion(view, at, text) {
    const v = parseVersion(text) || { major: 0, minor: 0, build: 0 };
    view.setUint8(at, v.build);
    view.setUint8(at + 1, v.minor);
    view.setUint16(at + 2, v.major, true);
}

// datetimes are "YYYY-MM-DDTHH:mm:ss"
function readDate(view, at) {
    const b = i => pad(view.getUint8(at + i));
    return `${pad(view.getUint16(at, true), 4)}-${b(2)}-${b(3)}T${b(4)}:${b(5)}:${b(6)}`;
}

function parseDate(text) {
    const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?$/.exec(text || '');
    return m ? m.slice(1).map(x => +(x || 0)) : null;
}

/** A real calendar date with a 24-hour time */
function validDate(text) {
    const p = parseDate(text);
    if (!p) return false;
    const [y, mo, d, h, mi, s] = p;
    return mo >= 1 && mo <= 12 && d >= 1 && d <= new Date(Date.UTC(y, mo, 0)).getUTCDate() &&
        h < 24 && mi < 60 && s < 60;
}

// Not editable: a System pack requires its own version, an Option requires none
function requiredSystem(e) {
    if (e.type === 'System') return e.version;
    return e.type === 'Option' ? '0.00.00' : e.reqSys;
}

function writeDate(view, at, text, ms) {
    const [y, mo, d, h, mi, s] = parseDate(text) || [0, 0, 0, 0, 0, 0];
    view.setUint16(at, y, true);
    [mo, d, h, mi, s, ms || 0].forEach((x, i) => view.setUint8(at + 2 + i, x));
}

const ascii = bytes => String.fromCharCode(...bytes).replace(/\0+$/, '');
function writeAscii(data, at, text, len) {
    for (let i = 0; i < len; i++) data[at + i] = i < text.length ? text.charCodeAt(i) & 0xff : 0;
}

const EPOCH = '2000-01-01T00:00:00';

function newEntry(type, values) {
    return Object.assign({
        type, prerelease: false,
        version: '1.00.00', datetime: EPOCH, reqSys: '0.00.00', ms: 0,
        optionId: 'A001', seq: 1,
        sourceVersion: '1.00.00', sourceDatetime: EPOCH, sourceReqSys: '0.00.00', sourceMs: 0,
    }, values);
}

const newModel = () => ({ appId: 'SXXX', platformId: 'ACA', platformGen: 0, entries: [] });

/** Parse decrypted bytes. Returns {model, notes}; notes list problems fixed on save. */
function parse(data) {
    if (data.length < ENTRY || data.length % ENTRY) throw new Error('Bad length: not a multiple of 64 bytes');
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    if (data.subarray(8, 16).some(b => b)) throw new Error('Not an ICF file (or wrong encryption)');

    const notes = [];
    const count = data.length / ENTRY - 1;
    if (view.getUint32(4, true) !== data.length) notes.push('Wrong file size in header');
    if (view.getUint32(16, true) !== count) notes.push('Wrong entry count in header');
    if (view.getUint32(0, true) !== crc32(data.subarray(4))) notes.push('Wrong file CRC');

    const model = newModel();
    model.appId = ascii(data.subarray(24, 28));
    model.platformId = ascii(data.subarray(28, 31));
    model.platformGen = data[31];

    let containerCrc = 0;
    for (let i = 1; i <= count; i++) {
        const at = i * ENTRY;
        const raw = data.slice(at, at + ENTRY);
        if (raw[0] === 2 && raw[1] === 1) containerCrc = (containerCrc ^ crc32(raw)) >>> 0;

        const sig = view.getUint32(at, true);
        const kind = view.getUint32(at + 4, true);
        const seq = (kind >>> 8) & 0xff;
        let type = ['System', 'App', 'Option'][kind];
        if (!type && (kind & 1) && seq) type = 'Patch';
        if ((sig !== 0x0102 && sig !== 0x0201) || !type) {
            model.entries.push({ type: 'Unknown', raw: bin2hex(raw), prerelease: false });
            continue;
        }

        const entry = newEntry(type, {
            prerelease: sig === 0x0201,
            datetime: readDate(view, at + 0x24),
            ms: raw[0x2b],
            reqSys: readVersion(view, at + 0x2c),
        });
        if (type === 'Option') entry.optionId = ascii(raw.subarray(0x20, 0x24));
        else entry.version = readVersion(view, at + 0x20);
        if (type === 'Patch') {
            entry.seq = seq;
            entry.sourceVersion = readVersion(view, at + 0x30);
            entry.sourceDatetime = readDate(view, at + 0x34);
            entry.sourceMs = raw[0x3b];
            entry.sourceReqSys = readVersion(view, at + 0x3c);
        }
        model.entries.push(entry);
    }
    if (view.getUint32(32, true) !== containerCrc) notes.push('Wrong entry CRC');
    return { model, notes };
}

/** Build decrypted bytes, recalculating size, count and both CRCs. */
function serialize(model) {
    const data = new Uint8Array((model.entries.length + 1) * ENTRY);
    const view = new DataView(data.buffer);
    let containerCrc = 0;

    model.entries.forEach((e, index) => {
        const at = (index + 1) * ENTRY;
        if (e.type === 'Unknown') {
            data.set(hex2bin(e.raw), at);
        } else {
            view.setUint32(at, e.prerelease ? 0x0201 : 0x0102, true);
            const kind = { System: 0, App: 1, Option: 2, Patch: 1 | (e.seq << 8) }[e.type];
            view.setUint32(at + 4, kind, true);
            if (e.type === 'Option') writeAscii(data, at + 0x20, e.optionId, 4);
            else writeVersion(view, at + 0x20, e.version);
            writeDate(view, at + 0x24, e.datetime, e.ms);
            writeVersion(view, at + 0x2c, requiredSystem(e));
            if (e.type === 'Patch') {
                writeVersion(view, at + 0x30, e.sourceVersion);
                writeDate(view, at + 0x34, e.sourceDatetime, e.sourceMs);
                writeVersion(view, at + 0x3c, e.sourceReqSys);
            }
        }
        const raw = data.subarray(at, at + ENTRY);
        if (raw[0] === 2 && raw[1] === 1) containerCrc = (containerCrc ^ crc32(raw)) >>> 0;
    });

    view.setUint32(4, data.length, true);
    view.setUint32(16, model.entries.length, true);
    writeAscii(data, 24, model.appId, 4);
    writeAscii(data, 28, model.platformId, 3);
    data[31] = model.platformGen;
    view.setUint32(32, containerCrc, true);
    view.setUint32(0, crc32(data.subarray(4)), true);
    return data;
}

/** Load a file that may be encrypted or already decrypted. */
function load(bytes) {
    const looksPlain = bytes.length >= ENTRY && !bytes.subarray(8, 16).some(b => b);
    return parse(looksPlain ? bytes : crypt(bytes, false));
}

const stamp = text => (parseDate(text) || [0, 0, 0, 0, 0, 0]).map((x, i) => pad(x, i ? 2 : 4)).join('');
const unstamp = s => `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}`;

function filename(model, e) {
    const tail = `${stamp(e.datetime)}`;
    if (e.type === 'System') {
        const v = normalVersion(e.version).split('.');
        return `${model.platformId}_${pad(v[0], 4)}.${v[1]}.${v[2]}_${tail}_0.pack`;
    }
    if (e.type === 'App') return `${model.appId}_${normalVersion(e.version)}_${tail}_0.app`;
    if (e.type === 'Option') return `${model.appId}_${e.optionId}_${tail}_0.opt`;
    if (e.type === 'Patch') return `${model.appId}_${normalVersion(e.version)}_${tail}_${e.seq}_${normalVersion(e.sourceVersion)}.app`;
    return '! unknown entry';
}

/** Parse one game file name into {id, entry}, or null. */
function parseFilename(name) {
    const m = /^([A-Z0-9]+)_([^_]+)_(\d{14})_(\d+)(?:_([^_]+))?\.(pack|app|opt)$/i.exec(name.trim());
    if (!m) return null;
    const [, id, middle, time, part, source, ext] = m;
    const values = { datetime: unstamp(time) };
    let type = { pack: 'System', opt: 'Option', app: source ? 'Patch' : 'App' }[ext.toLowerCase()];
    if (type === 'Option') {
        if (middle.length !== 4 || source) return null;
        values.optionId = middle;
    } else {
        if (!parseVersion(middle)) return null;
        values.version = normalVersion(middle);
    }
    if (type === 'Patch') {
        if (!parseVersion(source) || +part < 1 || +part > 255) return null;
        values.seq = +part;
        values.sourceVersion = normalVersion(source);
    } else if (source) {
        return null;
    }
    return { id, entry: newEntry(type, values) };
}

/** A file name starts with the Game ID (System packs: the Platform ID) */
function checkId(name, { id, entry }, model) {
    const system = entry.type === 'System';
    const expected = system ? model.platformId : model.appId;
    if (id !== expected) {
        const label = system ? 'Platform ID' : 'Game ID';
        throw new Error(`${label} mismatch: ${name} starts with ${id}, expected ${expected}`);
    }
}

/** Like `icf-reader generate`: keeps the latest patch and latest copy of each option. */
function generate(names) {
    const parsed = names.filter(n => /\.(pack|app|opt)$/i.test(n)).map(n => {
        const result = parseFilename(n);
        if (!result) throw new Error(`Unrecognised file name: ${n}`);
        return { name: n, ...result };
    });
    const of = type => parsed.filter(p => p.entry.type === type);
    const [systems, apps] = [of('System'), of('App')];
    if (systems.length !== 1) throw new Error(`Need exactly one .pack file, found ${systems.length}`);
    if (apps.length !== 1) throw new Error(`Need exactly one base .app file, found ${apps.length}`);

    const ids = { appId: apps[0].id, platformId: systems[0].id };
    parsed.forEach(p => checkId(p.name, p, ids));

    const system = systems[0].entry;
    const app = apps[0].entry;
    const rank = v => { const p = parseVersion(v); return p.major * 65536 + p.minor * 256 + p.build; };
    const patch = of('Patch').map(p => p.entry).sort((a, b) => rank(b.version) - rank(a.version))[0];
    if (patch) patch.sourceDatetime = app.datetime;

    const options = new Map();
    for (const { entry } of of('Option')) {
        const old = options.get(entry.optionId);
        if (!old || old.datetime < entry.datetime) options.set(entry.optionId, entry);
    }

    const entries = [system, app, ...(patch ? [patch] : []), ...options.values()];
    for (const e of entries) {
        e.reqSys = e.type === 'Option' ? '0.00.00' : system.version;
        e.sourceReqSys = system.version;
    }
    entries.sort((a, b) => a.datetime.localeCompare(b.datetime));
    return { appId: apps[0].id, platformId: systems[0].id, platformGen: 0, entries };
}

function defaultName(model) {
    const best = model.entries.filter(e => e.type === 'Option').map(e => e.optionId).sort().pop();
    return best ? `ICF1_${best}` : 'ICF1';
}

// JSON layout is the one used by `icf-reader decode` / `encode`
function toJSON(model) {
    return model.entries.filter(e => e.type !== 'Unknown').map(e => {
        const common = { is_prerelease: e.prerelease };
        if (e.type === 'Option') return { type: e.type, option_id: e.optionId, datetime: e.datetime, ...common };
        if (e.type === 'Patch') {
            return {
                type: e.type, sequence_number: e.seq,
                source_version: e.sourceVersion, source_datetime: e.sourceDatetime,
                source_required_system_version: e.sourceReqSys,
                target_version: e.version, target_datetime: e.datetime,
                target_required_system_version: e.reqSys, ...common,
            };
        }
        return {
            type: e.type, id: e.type === 'System' ? model.platformId : model.appId,
            version: e.version, required_system_version: requiredSystem(e), datetime: e.datetime, ...common,
        };
    });
}

function fromJSON(list) {
    if (!Array.isArray(list)) throw new Error('JSON must be an array of entries');
    const version = (v, field) => {
        const text = v && typeof v === 'object' ? `${v.major}.${v.minor}.${v.build}` : v;
        if (!parseVersion(text)) throw new Error(`Bad or missing version "${field}"`);
        return normalVersion(text);
    };
    const date = (d, field) => {
        if (!parseDate(d)) throw new Error(`Bad or missing datetime "${field}"`);
        return unstamp(stamp(d));
    };
    const model = newModel();
    const appIds = new Set(list.filter(j => j.type === 'App').map(j => j.id));
    if (appIds.size > 1) throw new Error(`Game ID mismatch between App entries: ${[...appIds].join(', ')}`);
    model.entries = list.map(j => {
        const values = { prerelease: !!j.is_prerelease };
        if (j.type === 'System' || j.type === 'App') {
            model[j.type === 'System' ? 'platformId' : 'appId'] = String(j.id || '');
            values.version = version(j.version, 'version');
            values.reqSys = version(j.required_system_version, 'required_system_version');
            values.datetime = date(j.datetime, 'datetime');
        } else if (j.type === 'Option') {
            values.optionId = String(j.option_id || '');
            values.datetime = date(j.datetime, 'datetime');
        } else if (j.type === 'Patch') {
            values.seq = Number(j.sequence_number);
            values.version = version(j.target_version, 'target_version');
            values.datetime = date(j.target_datetime, 'target_datetime');
            values.reqSys = version(j.target_required_system_version, 'target_required_system_version');
            values.sourceVersion = version(j.source_version, 'source_version');
            values.sourceDatetime = date(j.source_datetime, 'source_datetime');
            values.sourceReqSys = version(j.source_required_system_version, 'source_required_system_version');
        } else {
            throw new Error(`Unknown entry type: ${j.type}`);
        }
        return newEntry(j.type, values);
    });
    return model;
}

/** Every problem returned here blocks saving */
function validate(model) {
    const errors = [];
    if (!/^[\x21-\x7e]{4}$/.test(model.appId)) errors.push('Game ID must be 4 characters');
    if (!/^[\x21-\x7e]{3}$/.test(model.platformId)) errors.push('Platform ID must be 3 characters');
    if (!(Number.isInteger(model.platformGen) && model.platformGen >= 0 && model.platformGen <= 255)) errors.push('Generation must be 0-255');

    const count = type => model.entries.filter(e => e.type === type).length;
    for (const type of ['System', 'App']) {
        if (count(type) === 0) errors.push(`No ${type} entry`);
        if (count(type) > 1) errors.push(`More than one ${type} entry`);
    }
    const system = model.entries.find(e => e.type === 'System');
    const options = new Set();
    const versions = new Set();
    let seq = 0;

    model.entries.forEach((e, i) => {
        const where = `Entry ${i + 1} (${e.type})`;
        if (e.type === 'Unknown') { errors.push(`${where}: unrecognised data, remove it to save`); return; }
        if (!validDate(e.datetime)) errors.push(`${where}: date must look like 2024-01-31 23:59:00`);
        if (e.type !== 'Option' && !parseVersion(e.version)) errors.push(`${where}: version must look like 1.00.00`);
        if (!parseVersion(requiredSystem(e)) && e.type !== 'System') errors.push(`${where}: required system version must look like 1.00.00`);
        if (e.type === 'Option') {
            if (!/^[\x21-\x7e]{4}$/.test(e.optionId)) errors.push(`${where}: option ID must be 4 characters`);
            if (options.has(e.optionId)) errors.push(`${where}: duplicate option ${e.optionId}`);
            options.add(e.optionId);
        }
        if (e.type === 'Patch') {
            if (!(Number.isInteger(e.seq) && e.seq >= 1 && e.seq <= 255)) errors.push(`${where}: sequence must be 1-255`);
            if (!parseVersion(e.sourceVersion)) errors.push(`${where}: source version must look like 1.00.00`);
            if (!parseVersion(e.sourceReqSys)) errors.push(`${where}: source required system version must look like 1.00.00`);
            if (!validDate(e.sourceDatetime)) errors.push(`${where}: source date must look like 2024-01-31 23:59:00`);
            // gaps are fine: generating keeps only the latest patch
            if (e.seq <= seq) errors.push(`${where}: patch sequence out of order`);
            seq = e.seq;
            if (!versions.has(e.sourceVersion)) errors.push(`${where}: no earlier App with version ${e.sourceVersion}`);
        }
        if (e.type === 'App' || e.type === 'Patch') {
            versions.add(e.version);
            if (system && e.reqSys !== system.version) errors.push(`${where}: requires system ${e.reqSys}, ICF has ${system.version}`);
        }
    });
    return errors;
}

function xxdEncode(bytes) {
    let out = '';
    for (let p = 0; p < bytes.length; p += 16) {
        const row = bytes.subarray(p, p + 16);
        const hex = bin2hex(row).replace(/.{4}/g, '$& ');
        const text = Array.from(row, c => (c >= 0x20 && c <= 0x7e) ? String.fromCharCode(c) : '.').join('');
        out += `${p.toString(16).padStart(8, '0')}: ${hex.padEnd(40)} ${text}\n`;
    }
    return out;
}

function xxdDecode(text) {
    let hex = '';
    for (const line of text.split('\n')) {
        if (!line.trim()) continue;
        const m = /^[^:]*:\s*((?:(?:[0-9a-f]{2}){1,2} ?){1,16})/i.exec(line);
        if (!m) return null;
        hex += m[1].replace(/ /g, '');
    }
    return hex2bin(hex);
}

window.ICF = {
    hex2bin, bin2hex, crc32, crypt, parse, serialize, load, newEntry, newModel,
    validVersion: text => !!parseVersion(text),
    checkId, filename, parseFilename, generate, defaultName, toJSON, fromJSON, validate,
    xxdEncode, xxdDecode,
};

})(window);
