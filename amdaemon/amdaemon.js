// Checks an amdaemontest.txt log. Everything runs in the browser.
(function() {
    'use strict';

    const errorWords = /\b(error|errors|failed|failure|fail|cannot|unable|exception|denied|not recognized|cannot find|not found)\b/i;

    const dongleError = /Disconnect dongle|amSerialIdConvert\(\)/i;

    // Built here and saved as a binary file, so the browser does not preview it
    const configHook = JSON.stringify({
        allnet_auth: { type: '1.0' },
        net_delivery: { use_aws_signature: false },
    }, null, 4).replace(/\n/g, '\r\n') + '\r\n';

    // amdaemontest.bat, built here for the same reason. Windows needs CRLF line endings.
    const testBat = String.raw`@echo off
cls
cd /d "%~dp0"
echo Attempting to run AM Daemon ...
echo Window should close after 30 seconds
echo Log will be generated at amdaemontest.txt
call :sub >amdaemontest.txt 2>&1
echo Replacing your keychip ID in the log with a dummy ...
powershell -NoProfile -Command "$e=[Text.Encoding]::GetEncoding(28591); $f='amdaemontest.txt'; for($i=0; $i -lt 20; $i++){ try { $t=[IO.File]::ReadAllText($f,$e); $t=$t -creplace '41 3\d 3\d (45|58) 3\d 3\d 4[0-9a-f] 3\d 3\d 3\d 3\d','41 36 37 45 30 31 41 31 32 33 34' -creplace '41 3\d 3\d (45|58) [0-9a-f]{2} 4[0-9a-f] [0-9a-f]{2} [0-9a-f]{2}(?![0-9a-f])','41 36 37 45 01 41 12 34' -creplace 'A\d\d[EX]\.[A-Z]..','A67E.A.4' -creplace 'A\d\d[EX]-?\d\d[A-Z]\d{4,8}','A67E01A1234'; [IO.File]::WriteAllText($f,$t,$e); exit 0 } catch { Start-Sleep 1 } }; exit 1"
if errorlevel 1 (
    echo WARNING: could not replace the keychip ID. Do not share amdaemontest.txt.
    pause
)
exit /b

:sub
set OPENSSL_ia32cap=:~0x20000000
pushd %~dp0
start /b "amdaemon.exe" inject_x64 -d -k chusanhook_x64.dll amdaemon.exe -c config_common.json config_server.json config_client.json config_cvt.json config_sp.json config_hook.json
ping 127.0.0.1 -n 31 > nul && taskkill /im amdaemon.exe`.replace(/\r?\n/g, '\r\n') + '\r\n';

    // AM Daemon errors, mostly from the SEGAguide FAQ
    // https://gitea.tendokyu.moe/Dniel97/SEGAguide/wiki/FAQ
    const knownErrors = [
        [dongleError, 'Keychip missing or in the wrong format', 'Under [keychip] in segatools.ini, set enable=1 (make sure there is no enable=0) and an id in the format AXXX-XXXXXXXXXXX, starting with A. Fix this first: the other errors in this log may be caused by it.'],
        [/allnet_auth\.type.*net_delivery\.use_aws_signature.*inconsistent/i, 'allnet_auth and net_delivery settings do not match', 'Use this config_hook.json temporarily, until segatools fixes it. Download it into your bin folder and replace the old file (back it up first).', 'warn', 'config_hook.json'],
        [/Unknown ioctl 0x22e2c0\b/i, 'Unknown security ioctl 0x22e2c0', 'Make sure config_hook.json is loaded (it must be listed after -c in your launch.bat) and contains "allnet_auth": { "type": "1.0" }.', 'warn', 'config_hook.json'],
        [/unitIndex.{0,3} is out of range/i, 'OpenSSL crash on newer Intel CPUs', 'Update segatools (fixed in the 2025-11-04 release).'],
        [/CreateFileMappingW failed/i, 'CreateFileMappingW failed', 'Your Windows user name is the same as the PC name. Change the PC name in Windows settings.'],
        [/Cannot get accounting info/i, 'Cannot get accounting info (error 0800)', 'The Windows user name has non-English characters. Change it, or add set USERPROFILE=<folder with an English path> as the first line of launch.bat.'],
        [/ampdGd1232a01aInit\(\).*-4\b/i, 'Invalid VFD port', 'Update segatools, or make the VFD port match the config*.json files.'],
        [/amAppImageInit\(\).*-5\b/i, 'amfs path too long', 'Move the game to a shorter path, so that the full amfs path is short (the FAQ says under 16 characters on newer AM Daemon).'],
        [/RegCreateKeyExW\(\).*-5\b/i, 'Registry write failed', 'Update segatools, or run launch.bat as administrator.'],
        [/amSysFileInitEx\(\).*-5\b/i, 'Cannot write sysfile.dat', 'Check that the amfs folder can be read and written.'],
        [/amGfetcherInit\(\).*-1\b/i, 'ICF file missing', 'The amfs folder needs a correct ICF1 and ICF2 for this game.'],
    ];

    // AM Daemon writes its own trace log as hex dumps. Records starting with
    // 0x81 carry a text message in bytes 7 to 39.
    function traceMessages(lines) {
        const messages = [];
        let record = null;
        const flush = () => {
            if(record && record[0] === 0x81) {
                const text = String.fromCharCode(...record.slice(7, 40)).replace(/\0/g, '').trim();
                if(text && messages[messages.length - 1] !== text) messages.push(text);
            }
            record = null;
        };
        for(const line of lines) {
            const match = line.match(/^\s*([0-9a-f]{8}):((?: [0-9a-f]{2}){1,16})/i);
            if(!match) continue;
            if(parseInt(match[1], 16) === 0) {
                flush();
                record = [];
            }
            if(record) record.push(...match[2].trim().split(' ').map(b => parseInt(b, 16)));
        }
        flush();
        return messages;
    }

    // full (A69E-01A88888888) or shortened (A69E01A8888) keychip id
    const keychipId = /\bA\d{2}[A-Z]-?\d{2}[A-Z]?\d{4,9}\b/g;

    // amdaemontest.bat writes this in place of the real id
    const dummyId = 'A67E01A1234';

    function maskKeychip(text) {
        return text.replace(keychipId, id => id === dummyId ? id : 'AXXXXXXXXXX');
    }

    function analyze(source) {
        const lines = source.split(/\r?\n/);
        const has = pattern => lines.some(line => pattern.test(line));
        const checks = [];
        const add = (status, title, detail, download) => checks.push({ status, title, detail, download });

        const trace = traceMessages(lines);
        const result = { checks, trace, flagged: [] };

        if(!has(/chusan_pre_startup|Netenv:|Security:|amdaemon/i)) {
            add('bad', 'Not an AM Daemon log', 'Upload the amdaemontest.txt made by amdaemontest.bat. If that file is empty, the bat could not start AM Daemon: check that it sits in the game\'s bin folder next to amdaemon.exe.');
            return result;
        }

        for(const [pattern, title, advice, status = 'bad', download] of knownErrors) {
            if(has(pattern)) add(status, title, advice, download);
        }

        const begin = has(/Begin chusan_pre_startup/);
        const end = has(/End\s+chusan_pre_startup/);
        if(begin && end) {
            add('ok', 'Hook started', 'chusanhook finished its startup.');
        } else if(begin) {
            add('bad', 'Hook startup did not finish', 'chusanhook began loading but never finished. Check segatools.ini (amfs and appdata under [vfs] must not be empty) and the last lines of the log.');
        } else {
            add('bad', 'Hook did not load', 'No chusanhook startup messages. Check that inject_x64.exe and chusanhook_x64.dll are in the bin folder and not blocked or removed by antivirus.');
        }

        // CVT runs at 60FPS only, SP at 60 or 120FPS
        const value = pattern => (lines.map(line => line.match(pattern)).find(Boolean) || [])[1];
        const fps = value(/System: Monitor Type:\s*(\d+)FPS/i);
        const cabinet = (value(/System: Cabinet Type:\s*(\w+)/i) || '').toUpperCase();
        if(fps === '120' && cabinet === 'CVT') {
            add('bad', 'Wrong monitor setting: CVT at 120FPS', 'This can cause error 3400 / 3401. Under [system] in segatools.ini, set dipsw2=1 (60FPS) for a CVT cabinet, or dipsw3=0 if you meant to use SP. Correct combinations: CVT 60FPS, SP 120FPS or SP 60FPS.');
        } else if(fps && cabinet) {
            add('ok', 'Monitor setting', cabinet + ' cabinet at ' + fps + 'FPS.');
        }

        if(has(/process "amdaemon\.exe".*not found/i)) {
            add('bad', 'AM Daemon exited early', 'It was no longer running after 30 seconds, so it crashed or closed itself.');
        } else if(has(/Sent termination signal to the process "amdaemon\.exe"/i)) {
            add('ok', 'AM Daemon stayed running', 'It was still alive after 30 seconds and the test closed it.');
        } else {
            add('warn', 'Could not confirm AM Daemon stayed running', 'The closing message is missing. Run the test again and leave the window open until it closes by itself.');
        }

        if(has(/Security: Opened handle/)) {
            if(!has(dongleError)) add('ok', 'Keychip emulation', 'AM Daemon opened the security device.');
        } else {
            add('bad', 'Keychip was never opened', 'Check the [keychip] section of segatools.ini. The id should look like A69E-01A88888888.');
        }

        if(trace.some(m => m.includes(dummyId))) {
            add('ok', 'Keychip ID is a dummy', 'amdaemontest.bat replaced your keychip ID with ' + dummyId + ' to prevent leaks. Your own keychip in segatools.ini is unchanged.');
        } else if(trace.some(m => m.match(keychipId))) {
            add('warn', 'Real keychip ID in this log', 'Do not share this file. Make a new log with the latest amdaemontest.bat, which replaces the ID with a dummy.');
        }

        const afterKeychip = checks.length;
        const ip = lines.map(line => line.match(/Netenv: Interface IP\s*:\s*([\d. ]+)/)).find(Boolean);
        if(ip) {
            add('ok', 'Virtual network', 'Interface IP ' + ip[1].replace(/ /g, ''));
        } else {
            add('warn', 'No virtual network messages', 'Check that [netenv] has enable=1 in segatools.ini.');
        }

        const devices = [
            ['I/O board', /USB I\/O: Device opened/, '[io4]'],
            ['Card reader', /NFC Assembly: Starting backend|NFC 00: Reset/, '[aime]'],
            ['VFD display', /VFD: Open/, '[vfd]'],
            ['Hardware monitor', /Hwmon: Opened device/, null],
        ];
        for(const [name, pattern, section] of devices) {
            // a CVT cabinet has no VFD display
            if(cabinet === 'CVT' && section === '[vfd]') continue;
            if(has(pattern)) {
                add('ok', name, 'Opened.');
            } else {
                add('warn', name + ' not seen', section ? 'Check the ' + section + ' section of segatools.ini.' : 'AM Daemon never opened it.');
            }
        }

        const lastOk = trace.map(m => /Auth OK/i.test(m)).lastIndexOf(true);
        const lastBad = trace.map(m => /Auth.*(retry|NG|fail|err)/i.test(m)).lastIndexOf(true);
        if(lastOk >= 0 && lastBad < lastOk) {
            add('ok', 'Server authentication', 'Sys Auth OK.');
        } else if(lastOk >= 0) {
            add('warn', 'Authentication retried', 'It succeeded once, then reported "' + trace[lastBad] + '". The server connection may be unstable.');
        } else if(lastBad >= 0) {
            add('bad', 'Server authentication failed', 'AM Daemon reported "' + trace[lastBad] + '". Check [dns] default= (localhost and 127.0.0.1 are rejected by the game) and the keychip id in segatools.ini, and that your server accepts them.');
        } else if(!trace.length && has(/Clock: Blocked system time update/i)) {
            // with accounting disabled there is no trace log to read the result from
            add('ok', 'Server connection (assumed OK)', 'There is no trace log, so accounting is probably disabled. The clock update message suggests the server connected. Enable accounting ("allnet_accounting" in config_hook.json) and test again, to be sure this is not a false positive.');
        } else {
            add('warn', 'No authentication result', 'The log never reached server authentication. Check [dns] default= and your internet connection.');
        }

        // with a bad keychip, missing network, devices and authentication are expected
        if(has(dongleError)) {
            checks.push(...checks.splice(afterKeychip).filter(check => check.status !== 'warn'));
        }

        // repeated lines are listed once, with a count
        const seen = new Map();
        lines.forEach((line, i) => {
            // hex dumps hold arbitrary text, so they are not scanned
            if(/^\s*[0-9a-f]{8}:/i.test(line)) return;
            // AM Daemon puts the cause on the "Message:" line, not the "exception occurred" one
            if(/exception occurred\./i.test(line)) return;
            if(!/^Message:/.test(line) && !errorWords.test(line)) return;
            const text = maskKeychip(line.trim());
            if(seen.has(text)) {
                seen.get(text).count++;
            } else {
                seen.set(text, { line: i + 1, text, count: 1 });
            }
        });
        result.flagged = [...seen.values()];
        if(result.flagged.length) {
            add('warn', 'Error messages', result.flagged.length + ' different one(s), listed below.');
        } else {
            add('ok', 'No error messages', 'No line in the log mentions an error or failure.');
        }

        return result;
    }

    function fill(id, items, render) {
        const list = document.getElementById(id);
        list.textContent = '';
        for(const item of items) {
            const li = document.createElement('li');
            render(li, item);
            list.appendChild(li);
        }
        document.getElementById(id + 'Box').hidden = !items.length;
    }

    function binaryUrl(content) {
        return URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
    }

    function hiddenId(id) {
        const button = document.createElement('button');
        const hidden = 'AXXXXXXXXXX (click to show)';
        button.type = 'button';
        button.className = 'reveal';
        button.textContent = hidden;
        button.addEventListener('click', () => {
            button.textContent = button.textContent === hidden ? id : hidden;
        });
        return button;
    }

    function show(name, source) {
        const result = analyze(source);
        const count = status => result.checks.filter(c => c.status === status).length;
        const bad = count('bad');
        const warn = count('warn');
        const summary = document.getElementById('summary');
        summary.className = bad ? 'bad' : warn ? 'warn' : 'ok';
        summary.textContent = name + ': ' + (bad || warn ? bad + ' problem(s), ' + warn + ' warning(s)' : 'all checks passed');

        fill('checks', result.checks, (li, check) => {
            li.className = check.status;
            const title = document.createElement('strong');
            title.textContent = { ok: '✔ ', warn: '⚠ ', bad: '✘ ' }[check.status] + check.title;
            const detail = document.createElement('div');
            detail.textContent = check.detail;
            li.append(title, detail);
            if(check.download) {
                const link = document.createElement('a');
                link.href = binaryUrl(configHook);
                link.download = check.download;
                link.textContent = 'Download ' + check.download;
                li.append(link);
            }
        });
        fill('trace', result.trace, (li, message) => {
            // text between the ids, with a button in place of each id
            const ids = message.match(keychipId) || [];
            message.split(keychipId).forEach((part, i) => {
                li.append(part);
                if(i >= ids.length) return;
                li.append(ids[i] === dummyId ? dummyId + ' (dummy keychip)' : hiddenId(ids[i]));
            });
        });
        fill('flagged', result.flagged.slice(0, 100), (li, entry) => {
            li.textContent = 'Line ' + entry.line + ': ' + entry.text + (entry.count > 1 ? ' (×' + entry.count + ')' : '');
        });
    }

    function load(file) {
        if(!file) return;
        file.text().then(text => show(file.name, text));
    }

    window.addEventListener('DOMContentLoaded', function() {
        document.getElementById('batDownload').href = binaryUrl(testBat);
        const input = document.getElementById('logFile');
        input.addEventListener('change', () => {
            load(input.files[0]);
            input.value = '';
        });
        document.addEventListener('dragover', e => e.preventDefault());
        document.addEventListener('drop', e => {
            e.preventDefault();
            load(e.dataTransfer.files[0]);
        });
    });
})();
