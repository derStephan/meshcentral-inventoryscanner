/**
 * @file lib/tasksched.js
 * @brief Scheduled tasks and cron jobs on managed devices (issue #13, v5.10.0): list what is scheduled on a
 * device, and create, change, enable, disable, run or delete it - Windows Task Scheduler and Linux cron.
 *
 * This engine stores a COMMAND that a device will execute later, on a schedule, without anybody watching.
 * That is a different risk class from everything else in this plugin, so the rules are explicit:
 *  - Listing is read-only and separate from applying; the panel always lists before it can change anything.
 *  - Creating, changing, deleting and running need the DEVICE NAME TYPED (the same rule as PC reset, force
 *    restart, profile deletion and the network engine). Enable/disable ask for a plain confirmation.
 *  - Nothing is scheduled by the plugin itself and nothing runs automatically here: there is no switch, no
 *    interval and no sweep. A run exists only because an administrator pressed a button for one device.
 *  - OPERATING-SYSTEM TASKS ARE TABOO: anything under `\Microsoft\` (Windows) is refused for every mutation,
 *    server-side from the stored listing AND again on the device, because a stale view must not be able to
 *    disable Windows Update or a servicing task. `/etc/crontab`, user crontabs and systemd timers are
 *    READ-ONLY on Linux - the plugin only ever writes files it can fully account for in `/etc/cron.d`.
 *  - The command text is a deliberate exception to the "no caller text reaches a device" rule, because a
 *    scheduled task IS a command. It is still never interpolated into the generated script: it travels base64
 *    inside the operation blob and is handed to the cmdlets/cron file as a value. Control characters are
 *    stripped and the lengths are capped server-side; on Linux `%` is escaped as cron requires.
 *  - The command is NOT written to the plugin log. It can contain a secret (a token in a curl call), and the
 *    task itself is the durable record - the log names the operation, the task, the confirmations and the
 *    actor.
 *
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-tsk-<node>` on the routeAgentCommand hook, marker @@INVTSK@@.
 * A node with a task run in flight is skipped by every other pump and refuses every other dispatch.
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin; see ../inventoryscanner.js
 * for the module list and the attach order. Every member is attached to the shared plugin
 * object, so cross-module calls go through obj.name(...) and stay replaceable at runtime.
 */

"use strict";

const fs = require('fs');
const path = require('path');

/**
 * @brief Attach this module's members to one plugin instance.
 * @param {object} obj - The plugin object created by the entry point.
 */
module.exports.attach = function (obj) {
    /** @brief marker of the one-line JSON answer of a scheduled-task script. */
    obj.TSK_MARKER = '@@INVTSK@@';

    /** @brief session/responseid prefix of a scheduled-task command. */
    obj.TSK_SESSION_PREFIX = 'invscanner-tsk-';

    /** @type {number} registering a task is fast, but a slow device must not be cut off. */
    obj.TSK_TIMEOUT_MS = 6 * 60 * 1000;

    /** @type {number} caps: one request can neither build a giant script nor return a giant answer. */
    obj.TSK_MAX_OPS = 20;
    obj.TSK_MAX_TASKS = 200;
    obj.TSK_MAX_CRONS = 200;
    obj.TSK_MAX_TIMERS = 100;
    obj.TSK_MAX_NAME = 60;
    obj.TSK_MAX_CMD = 300;
    obj.TSK_MAX_ARGS = 500;
    obj.TSK_MAX_RESULTS = 20;

    /** @brief the Windows task folder that belongs to the operating system - never mutated. */
    obj.TSK_PROTECTED_PATH = '\\Microsoft\\';

    /** @brief the only Linux directory this engine writes to. */
    obj.TSK_CRON_DIR = '/etc/cron.d';

    /** @brief the operations this engine knows, and which of them need the typed device name. */
    obj.TSK_OPS = ['enable', 'disable', 'delete', 'run', 'create', 'change'];
    obj.TSK_CONFIRM_OPS = ['delete', 'run', 'create', 'change'];

    /** @brief trigger kinds the plugin can create on Windows (mapped to the cmdlet's own vocabulary). */
    obj.TSK_TRIGGERS = ['none', 'logon', 'startup', 'daily', 'weekly', 'once'];
    obj.TSK_DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.tskPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (scheduled-tasks.json). */
    obj.tskResults = {};

    // ---- validation ----

    /**
     * @brief Validate a task name. On Windows it becomes a ScheduledTask name (no path separator allowed -
     * the plugin always creates in the root folder); on Linux it becomes a file name inside /etc/cron.d, so
     * it must satisfy cron's own naming rule (no dot, no slash).
     * @param {string} v - The name.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.tskValidName = function (v, platform) {
        var s = String(v || '');
        if (s.length < 1 || s.length > obj.TSK_MAX_NAME) { return false; }
        if (platform === 'linux') { return /^[A-Za-z0-9_-]+$/.test(s); }
        // A Windows task name is free text - localized names exist ("Backup nächtlich") - and it never
        // becomes script text: it travels in the base64 op blob and is used as a cmdlet parameter. What must
        // be impossible is a path separator (this plugin only ever creates in the root folder), a control
        // character (it would break the encoding) and a character that could break out of quoting.
        if (/[\u0000-\u001f\u007f"'`\\|;$\/*?\[\]]/.test(s)) { return false; }
        return /[A-Za-z0-9]/.test(s);
    };

    /**
     * @brief Validate a command line. The maintainer's decision is that an administrator may schedule a free
     * command (MeshCentral's own terminal already allows more), so the charset is NOT restricted - but the
     * value must stay a single line of bounded length, because it travels inside a tab-separated/base64 blob
     * and lands in a cron file where a newline would mean a second entry.
     * @param {string} v - The command.
     * @param {number} max - The length cap.
     * @returns {string|null} the cleaned command, or null when it is unusable.
     */
    obj.tskCleanCommand = function (v, max) {
        var s = String(v == null ? '' : v);
        // strip control characters (they would break the tab-separated encoding and the cron line format)
        s = s.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s.length < 1 || s.length > (max || obj.TSK_MAX_CMD)) { return null; }
        return s;
    };

    /** @brief A run-as account: empty/SYSTEM, or a user name (DOMAIN\user and user@domain are both used). */
    obj.tskValidRunAs = function (v) {
        var s = String(v || '');
        if (s === '') { return true; }
        return /^[A-Za-z0-9 ._\-\\@]{1,80}$/.test(s);
    };

    /** @brief A working directory: a path, no control characters, bounded. */
    obj.tskValidWorkdir = function (v) {
        var s = String(v || '');
        if (s === '') { return true; }
        if (s.length > 200) { return false; }
        return !/[\u0000-\u001f\u007f"']/.test(s);
    };

    /**
     * @brief Validate a Windows trigger definition. The day names and the cmdlet vocabulary are built HERE
     * from validated numbers, so the device script never receives free text for a schedule.
     * @param {object} t - { kind, at, time, days }.
     * @returns {object|null}
     */
    obj.tskSanitizeTrigger = function (t) {
        t = t || {};
        var kind = String(t.kind || 'none');
        if (obj.TSK_TRIGGERS.indexOf(kind) < 0) { return null; }
        var out = { kind: kind };
        if (kind === 'none' || kind === 'logon' || kind === 'startup') { return out; }
        if (kind === 'once') {
            var a = String(t.at || '');
            if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(a)) { return null; }
            out.at = a;
            return out;
        }
        if (kind === 'daily') {
            var tm = String(t.time || '');
            if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(tm)) { return null; }
            out.time = tm;
            return out;
        }
        // weekly: a list of weekday numbers 0..6 plus a time
        var raw = Array.isArray(t.days) ? t.days : String(t.days || '').split(/[\s,;]+/);
        var days = [];
        for (var i = 0; i < raw.length; i++) {
            var d = parseInt(raw[i], 10);
            if (isNaN(d) || d < 0 || d > 6 || String(d) !== String(raw[i]).trim()) { return null; }
            if (days.indexOf(obj.TSK_DAYS[d]) < 0) { days.push(obj.TSK_DAYS[d]); }
        }
        if (days.length === 0) { return null; }
        var tw = String(t.time || '');
        if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(tw)) { return null; }
        out.days = days;
        out.time = tw;
        return out;
    };

    /**
     * @brief Validate ONE cron time field (minute/hour/day/month/weekday): `*`, a number, a range, a step or
     * a comma list of those - nothing else, so a cron line can never smuggle text into the schedule columns.
     * @param {string} v - The field.
     * @param {number} max - The highest allowed number.
     * @returns {boolean}
     */
    obj.tskValidCronField = function (v, max) {
        var s = String(v || '');
        if (s.length < 1 || s.length > 40) { return false; }
        var parts = s.split(',');
        for (var i = 0; i < parts.length; i++) {
            var p = parts[i];
            var step = p.split('/');
            if (step.length > 2) { return false; }
            if (step.length === 2 && !/^\d{1,3}$/.test(step[1])) { return false; }
            var body = step[0];
            if (body === '*') { continue; }
            var range = body.split('-');
            if (range.length > 2) { return false; }
            for (var j = 0; j < range.length; j++) {
                if (!/^\d{1,3}$/.test(range[j])) { return false; }
                if (parseInt(range[j], 10) > max) { return false; }
            }
        }
        return true;
    };

    /**
     * @brief Validate a five-field cron schedule. The plugin stores it as five separate columns so a command
     * can never move into the schedule part of the line.
     * @param {Array<string>|string} sched - Five fields.
     * @returns {Array<string>|null}
     */
    obj.tskSanitizeSchedule = function (sched) {
        var f = Array.isArray(sched) ? sched.slice() : String(sched || '').trim().split(/\s+/);
        if (f.length !== 5) { return null; }
        var maxes = [59, 23, 31, 12, 7];
        var out = [];
        for (var i = 0; i < 5; i++) {
            var v = String(f[i] || '').trim();
            if (!obj.tskValidCronField(v, maxes[i])) { return null; }
            out.push(v);
        }
        return out;
    };

    /**
     * @brief Validate and normalize one operation object. Returns a clean op or null. The command and its
     * arguments are DATA here: they are cleaned and capped, never parsed, and they are the one field this
     * engine deliberately passes through (a scheduled task IS a command).
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.tskSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        if (obj.TSK_OPS.indexOf(op) < 0) { return null; }
        var name = String(r.name || '');
        if (!obj.tskValidName(name, platform)) { return null; }
        var base = { op: op, name: name };

        if (op === 'run' && platform === 'linux') { return null; }   // honest refusal, see tskApplyHandler

        if (op === 'create' || op === 'change') {
            var cmd = obj.tskCleanCommand(r.command, obj.TSK_MAX_CMD);
            if (cmd == null) { return null; }
            base.command = cmd;
            var args = String(r.args == null ? '' : r.args);
            if (args !== '') {
                var ca = obj.tskCleanCommand(args, obj.TSK_MAX_ARGS);
                if (ca == null) { return null; }
                base.args = ca;
            }
            var ra = String(r.runAs == null ? '' : r.runAs).trim();
            if (!obj.tskValidRunAs(ra)) { return null; }
            if (ra !== '') { base.runAs = ra; }
            if (platform === 'windows') {
                var wd = String(r.workdir == null ? '' : r.workdir).trim();
                if (!obj.tskValidWorkdir(wd)) { return null; }
                if (wd !== '') { base.workdir = wd; }
                var trig = obj.tskSanitizeTrigger(r.trigger);
                if (trig == null) { return null; }
                base.trigger = trig;
            } else {
                var sched = obj.tskSanitizeSchedule(r.schedule);
                if (sched == null) { return null; }
                base.schedule = sched;
                // the user the cron line runs as: root by default, otherwise a plain account name
                var cu = String(r.user == null ? 'root' : r.user).trim();
                if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(cu)) { return null; }
                base.user = cu;
            }
            return base;
        }
        return base;
    };

    /**
     * @brief Validate a whole operation list. Refuses the ENTIRE list when one op is unusable - half a change
     * to a device's schedule is worse to explain than a refused one.
     * @param {Array<object>} ops - Raw operations.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.tskSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.TSK_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var c = obj.tskSanitizeOp(ops[i], platform);
            if (c == null) { return null; }
            out.push(c);
        }
        return out;
    };

    /** @brief True when an operation needs the device name typed before it is dispatched. */
    obj.tskNeedsConfirm = function (op) { return obj.TSK_CONFIRM_OPS.indexOf(op) >= 0; };

    /**
     * @brief True when a task is protected: on Windows everything under \Microsoft\ belongs to the operating
     * system. Checked against the STORED listing before anything is dispatched (the device checks again).
     * @param {string} nodeid - The node id.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} the name of the first protected task, or '' when none is targeted.
     */
    obj.tskProtectedTarget = function (nodeid, ops) {
        var rec = obj.tskResults[obj.safeNodeDir(nodeid)];
        if (!rec || !Array.isArray(rec.tasks)) { return ''; }
        for (var i = 0; i < ops.length; i++) {
            for (var j = 0; j < rec.tasks.length; j++) {
                var t = rec.tasks[j];
                if (t.name === ops[i].name && t.isProtected === true) { return String(t.name); }
            }
        }
        return '';
    };

    // ---- generated device scripts ----

    /**
     * @brief Read-only Windows listing: every scheduled task with its state, first action, trigger kinds,
     * principal and the last/next run. Trigger kinds come from the CIM class name, which is locale
     * independent (measured on a German Windows 11: MSFT_TaskDailyTrigger, MSFT_TaskLogonTrigger, ...).
     * Tasks outside \Microsoft\ are reported FIRST, because those are the ones an admin came here for.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.tskBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ tasks = @(); crons = @(); timers = @(); results = @(); total = 0; error = '' }",
            "$invKind = { param($c) $invC = [string]$c; switch -Regex ($invC) { 'Logon' { return 'logon' } 'Boot' { return 'startup' } 'Daily' { return 'daily' } 'Weekly' { return 'weekly' } 'Monthly' { return 'monthly' } 'TimeTrigger' { return 'once' } 'Event' { return 'event' } 'Idle' { return 'idle' } 'Registration' { return 'registration' } 'SessionState' { return 'session' } 'Custom' { return 'custom' } }; $invK = $invC -replace '^MSFT_Task', '' -replace 'Trigger$', ''; if ($invK -eq '') { return 'generic' }; return $invK.ToLower() }",
            "$invActKind = { param($a) $invC2 = [string]$a.CimClass.CimClassName; if ($invC2 -match 'ComHandler') { return 'com-handler' }; if ($invC2 -match 'Email') { return 'send-email' }; if ($invC2 -match 'Exec') { return 'execute' }; $invK2 = $invC2 -replace '^MSFT_Task', '' -replace 'Action$', ''; if ($invK2 -eq '') { return 'action' }; return $invK2.ToLower() }",
            // a timestamp in ONE format: [string] on a DateTime renders in the device locale, which no
            // panel can parse reliably; the pre-2000 sentinels mean "never ran" / "never scheduled"
            "$invTs = { param($v) try { if ($null -eq $v) { return '' }; $invD = [datetime]$v; if ($invD.Year -lt 2000) { return '' }; return $invD.ToString('yyyy-MM-dd HH:mm') } catch { return '' } }",
            "try { $invSorted = @(Get-ScheduledTask | Sort-Object @{ Expression = { if (([string]$_.TaskPath).StartsWith('" + obj.TSK_PROTECTED_PATH + "')) { 1 } else { 0 } } }, TaskPath, TaskName); $invOut.total = $invSorted.Count; $invAll = @($invSorted | Select-Object -First " + obj.TSK_MAX_TASKS + ") } catch { $invOut.error = 'task list failed'; $invAll = @() }",
            "try { $invInfos = @($invAll | Get-ScheduledTaskInfo) } catch { $invInfos = @() }",
            "foreach ($invT in $invAll) { $invP = [string]$invT.TaskPath; $invAct = ''; $invArgs = ''; $invWd = ''; $invAK = ''; $invActN = 0",
            "try { $invActs = @($invT.Actions); $invActN = $invActs.Count; if ($invActN -gt 0) { $invAct = [string]$invActs[0].Execute; $invArgs = [string]$invActs[0].Arguments; $invWd = [string]$invActs[0].WorkingDirectory; $invAK = & $invActKind $invActs[0] } } catch { }",
            "$invTr = ''; $invSb = ''",
            "try { foreach ($invX in $invT.Triggers) { if ($invTr -ne '') { $invTr = $invTr + ',' }; $invTr = $invTr + (& $invKind $invX.CimClass.CimClassName); $invB = [string]$invX.StartBoundary; if (($invSb -eq '') -and ($invB -match '^(\\d{4}-\\d{2}-\\d{2})T(\\d{2}:\\d{2})')) { $invSb = $Matches[1] + ' ' + $Matches[2] } } } catch { }",
            "$invUid = ''; $invLt = ''; $invRl = ''",
            "try { if ($null -ne $invT.Principal) { $invUid = [string]$invT.Principal.UserId; $invLt = [string]$invT.Principal.LogonType; $invRl = [string]$invT.Principal.RunLevel } } catch { }",
            "$invLast = ''; $invNext = ''; $invRes = ''; $invMiss = 0",
            "try { $invI = $invInfos | Where-Object { ([string]$_.TaskName -eq [string]$invT.TaskName) -and ([string]$_.TaskPath -eq $invP) } | Select-Object -First 1; if ($null -ne $invI) { $invLast = & $invTs $invI.LastRunTime; $invNext = & $invTs $invI.NextRunTime; $invRes = [string]$invI.LastTaskResult; $invMiss = [int]$invI.NumberOfMissedRuns } } catch { }",
            "$invOut.tasks += @{ name = [string]$invT.TaskName; path = $invP; state = [string]$invT.State; enabled = ([string]$invT.State -ne 'Disabled'); isProtected = $invP.StartsWith('" + obj.TSK_PROTECTED_PATH + "'); action = $invAct; kind = $invAK; args = $invArgs; workdir = $invWd; actions = $invActN; runAs = $invUid; logonType = $invLt; runLevel = $invRl; triggers = $invTr; startBoundary = $invSb; lastRun = $invLast; nextRun = $invNext; lastResult = $invRes; missed = $invMiss } }",
            // v5.8.1 transport: base64 of the UTF-8 JSON - task names, paths and commands are user text.
            obj.wgAnswerPs(obj.TSK_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Windows run. Every mutation re-checks on the device that the task is not an operating
     * system task, because the server-side view can be stale. The command and its arguments travel in the
     * base64 operation blob and are handed to the cmdlets as VALUES - they never become script text.
     * @param {Array<object>} ops - obj.tskSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.tskBuildWinApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        // this engine stores no secret (the command text lives in the task itself), so the client transcript
        // is written like in every other engine - and the answer line still comes before Stop-Transcript
        var head = obj.psTranscriptLines('invscanner-tasksched.log');
        var lines = head.concat([
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ tasks = @(); crons = @(); timers = @(); results = @(); error = '' }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            // a task the plugin itself created is recognised by this description, so the panel can say so
            "$invDesc = 'Created by the MeshCentral Inventory Scanner plugin'",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invKind = [string]$invOp.op; $invTg = [string]$invOp.name; try {",
            "$invT = $null; try { $invT = Get-ScheduledTask -TaskName $invTg -ErrorAction Stop | Select-Object -First 1 } catch { $invT = $null }",
            "if (($null -ne $invT) -and ([string]$invT.TaskPath).StartsWith('\\Microsoft\\')) { $invErr = 'refused by the device: tasks under \\Microsoft\\ belong to the operating system' }",
            "elseif ($invKind -eq 'enable') { if ($null -eq $invT) { $invErr = 'no such task on this device' } else { Enable-ScheduledTask -TaskName $invTg -TaskPath ([string]$invT.TaskPath) -ErrorAction Stop | Out-Null; $invOk = $true } }",
            "elseif ($invKind -eq 'disable') { if ($null -eq $invT) { $invErr = 'no such task on this device' } else { Disable-ScheduledTask -TaskName $invTg -TaskPath ([string]$invT.TaskPath) -ErrorAction Stop | Out-Null; $invOk = $true } }",
            "elseif ($invKind -eq 'run') { if ($null -eq $invT) { $invErr = 'no such task on this device' } else { Start-ScheduledTask -TaskName $invTg -TaskPath ([string]$invT.TaskPath) -ErrorAction Stop; $invOk = $true } }",
            "elseif ($invKind -eq 'delete') { if ($null -eq $invT) { $invErr = 'no such task on this device' } else { Unregister-ScheduledTask -TaskName $invTg -TaskPath ([string]$invT.TaskPath) -Confirm:$false -ErrorAction Stop; $invOk = $true } }",
            "elseif ($invKind -eq 'change') { if ($null -eq $invT) { $invErr = 'no such task on this device' } else { $invA = @{ Execute = [string]$invOp.command }; if ([string]$invOp.args -ne '') { $invA.Argument = [string]$invOp.args }; if ([string]$invOp.workdir -ne '') { $invA.WorkingDirectory = [string]$invOp.workdir }; $invAct2 = New-ScheduledTaskAction @invA; Set-ScheduledTask -TaskName $invTg -TaskPath ([string]$invT.TaskPath) -Action $invAct2 -ErrorAction Stop | Out-Null; $invOk = $true } }",
            "elseif ($invKind -eq 'create') { if ($null -ne $invT) { $invErr = 'a task with that name already exists on this device' } else { $invA2 = @{ Execute = [string]$invOp.command }; if ([string]$invOp.args -ne '') { $invA2.Argument = [string]$invOp.args }; if ([string]$invOp.workdir -ne '') { $invA2.WorkingDirectory = [string]$invOp.workdir }; $invAct3 = New-ScheduledTaskAction @invA2; $invTk = $(if ($null -ne $invOp.trigger) { [string]$invOp.trigger.kind } else { 'none' }); $invTrg = $null",
            "if ($invTk -eq 'logon') { $invTrg = New-ScheduledTaskTrigger -AtLogOn } elseif ($invTk -eq 'startup') { $invTrg = New-ScheduledTaskTrigger -AtStartup } elseif ($invTk -eq 'daily') { $invTrg = New-ScheduledTaskTrigger -Daily -At ([datetime][string]$invOp.trigger.time) } elseif ($invTk -eq 'weekly') { $invTrg = New-ScheduledTaskTrigger -Weekly -DaysOfWeek ([string[]]$invOp.trigger.days) -At ([datetime][string]$invOp.trigger.time) } elseif ($invTk -eq 'once') { $invTrg = New-ScheduledTaskTrigger -Once -At ([datetime][string]$invOp.trigger.at) }",
            "$invRu = [string]$invOp.runAs; $invPrin = $(if ($invRu -eq '') { New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest } else { New-ScheduledTaskPrincipal -UserId $invRu -LogonType S4U -RunLevel Highest })",
            "$invReg = @{ TaskName = $invTg; Action = $invAct3; Principal = $invPrin; Description = $invDesc }; if ($null -ne $invTrg) { $invReg.Trigger = $invTrg }; Register-ScheduledTask @invReg -ErrorAction Stop | Out-Null; $invOk = $true } }",
            "else { $invErr = 'unknown operation' }",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invKind; target = $invTg; ok = $invOk; error = $invErr } }"
        ]);
        lines.push(obj.wgAnswerPs(obj.TSK_MARKER, '$invOut', 6));
        lines.push('Stop-Transcript | Out-Null');
        return lines.join(String.fromCharCode(10));
    };

    /**
     * @brief Read-only Linux listing: /etc/crontab, every file in /etc/cron.d, the user crontabs and the
     * systemd timers. Only the /etc/cron.d entries are marked editable - everything else is reported and
     * deliberately left alone (a user's crontab is not this plugin's to rewrite).
     * @returns {string} POSIX shell source.
     */
    obj.tskBuildLinuxListScript = function () {
        return [
            'inv_clean() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            'inv_crons=""; inv_timers=""',
            // /etc/cron.d: one entry per file (cron runs every non-comment line of it)
            'for inv_f in ' + obj.TSK_CRON_DIR + '/*; do',
            '  [ -f "$inv_f" ] || continue',
            '  inv_nm=$(basename "$inv_f")',
            '  inv_en=true; case "$inv_nm" in *.disabled) inv_en=false;; esac',
            '  inv_line=$(grep -v \'^[[:space:]]*#\' "$inv_f" 2>/dev/null | grep -v \'^[[:space:]]*$\' | head -n 1)',
            '  [ -n "$inv_line" ] || continue',
            '  inv_sch=$(printf "%s" "$inv_line" | awk \'{print $1, $2, $3, $4, $5}\')',
            '  inv_usr=$(printf "%s" "$inv_line" | awk \'{print $6}\')',
            '  inv_cmd=$(printf "%s" "$inv_line" | cut -d\\  -f7-)',
            '  inv_crons="$inv_crons,{\\"name\\":\\""$(inv_clean "$inv_nm")"\\",\\"source\\":\\"cron.d\\",\\"user\\":\\""$(inv_clean "$inv_usr")"\\",\\"schedule\\":\\""$(inv_clean "$inv_sch")"\\",\\"command\\":\\""$(inv_clean "$inv_cmd")"\\",\\"enabled\\":$inv_en,\\"editable\\":true}"',
            'done',
            // /etc/crontab: read-only
            'if [ -r /etc/crontab ]; then',
            '  while read -r inv_l; do',
            '    case "$inv_l" in \\#*|\'\') continue;; esac',
            '    inv_s2=$(printf "%s" "$inv_l" | awk \'{print $1, $2, $3, $4, $5}\')',
            '    inv_u2=$(printf "%s" "$inv_l" | awk \'{print $6}\')',
            '    inv_c2=$(printf "%s" "$inv_l" | cut -d\\  -f7-)',
            '    [ -n "$inv_c2" ] || continue',
            '    inv_crons="$inv_crons,{\\"name\\":\\"etc-crontab\\",\\"source\\":\\"crontab\\",\\"user\\":\\""$(inv_clean "$inv_u2")"\\",\\"schedule\\":\\""$(inv_clean "$inv_s2")"\\",\\"command\\":\\""$(inv_clean "$inv_c2")"\\",\\"enabled\\":true,\\"editable\\":false}"',
            '  done < /etc/crontab',
            'fi',
            // user crontabs: read-only, both spool layouts
            'for inv_d in /var/spool/cron/crontabs /var/spool/cron; do',
            '  [ -d "$inv_d" ] || continue',
            '  for inv_f in "$inv_d"/*; do',
            '    [ -f "$inv_f" ] || continue',
            '    inv_un=$(basename "$inv_f")',
            '    while read -r inv_l; do',
            '      case "$inv_l" in \\#*|\'\') continue;; esac',
            '      inv_s3=$(printf "%s" "$inv_l" | awk \'{print $1, $2, $3, $4, $5}\')',
            '      inv_c3=$(printf "%s" "$inv_l" | cut -d\\  -f6-)',
            '      [ -n "$inv_c3" ] || continue',
            '      inv_crons="$inv_crons,{\\"name\\":\\""$(inv_clean "$inv_un")"\\",\\"source\\":\\"user crontab\\",\\"user\\":\\""$(inv_clean "$inv_un")"\\",\\"schedule\\":\\""$(inv_clean "$inv_s3")"\\",\\"command\\":\\""$(inv_clean "$inv_c3")"\\",\\"enabled\\":true,\\"editable\\":false}"',
            '    done < "$inv_f"',
            '  done',
            'done',
            // systemd timers: read-only (a timer is a unit file, not a cron line)
            'if command -v systemctl >/dev/null 2>&1; then',
            '  while read -r inv_n inv_l inv_t inv_x; do',
            '    [ -n "$inv_n" ] || continue',
            '    inv_timers="$inv_timers,{\\"name\\":\\""$(inv_clean "$inv_n")"\\",\\"last\\":\\""$(inv_clean "$inv_l")"\\",\\"next\\":\\""$(inv_clean "$inv_t")"\\",\\"comment\\":\\""$(inv_clean "$inv_x")"\\"}"',
            '  done <<INVTSKT',
            '$(systemctl list-timers --all --no-pager --plain 2>/dev/null | tail -n +2 | grep -v \'^$\' | grep -v \' timers listed\' | head -n ' + obj.TSK_MAX_TIMERS + ' | awk \'{printf "%s %s %s ", $1, $2, $3; for (i=7; i<=NF; i++) printf "%s ", $i; printf "\\n"}\')',
            'INVTSKT',
            'fi',
            'inv_ansJson=$(printf \'{"tasks":[],"crons":[%s],"timers":[%s],"results":[],"error":""}\' "${inv_crons#,}" "${inv_timers#,}")',
            obj.wgAnswerSh(obj.TSK_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run for /etc/cron.d ONLY. Create writes a new file (refusing to overwrite an
     * existing one), change rewrites a file in that directory, delete removes it, disable renames it to
     * `<name>.disabled` (cron ignores names containing a dot) and enable renames it back. Nothing outside
     * /etc/cron.d is ever touched, and `run` is refused: executing a cron command on demand is what a shell
     * is for, not this engine.
     * @param {Array<object>} ops - obj.tskSanitizeOps output.
     * @returns {string} POSIX shell source.
     */
    obj.tskBuildLinuxApplyScript = function (ops) {
        var lines = (ops || []).map(function (o) {
            var sched = Array.isArray(o.schedule) ? o.schedule.join(' ') : '';
            // unit separator, not tab: POSIX read collapses empty TAB fields (an empty command shifted every
            // later field), and U+001F cannot occur in any field - tskCleanCommand strips control characters
            return [o.op, o.name || '', o.command || '', o.args || '', o.user || 'root', sched].join(String.fromCharCode(31));
        }).join(String.fromCharCode(10));
        var opsB64 = Buffer.from(lines, 'utf8').toString('base64');
        return [
            'inv_opsb64="' + opsB64 + '"',
            'inv_res=""',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            // cron treats a bare % as "newline into the command's stdin", so it must be escaped in the file
            'inv_pct() { printf "%s" "$1" | sed \'s/%/\\\\%/g\'; }',
            'inv_dir="' + obj.TSK_CRON_DIR + '"',
            'inv_safe() { case "$1" in */*|.*|\'\') return 1;; esac; printf "%s" "$1" | grep -Eq \'^[A-Za-z0-9_-]+$\' || return 1; return 0; }',
            'inv_one() {',
            '  inv_op="$1"; inv_n="$2"; inv_cmd="$3"; inv_args="$4"; inv_usr="$5"; inv_sch="$6"; inv_ok=false; inv_err=""',
            '  if ! inv_safe "$inv_n"; then inv_err="unusable task name for a cron.d file"',
            '  elif [ ! -d "$inv_dir" ]; then inv_err="this device has no ' + obj.TSK_CRON_DIR + ' directory"',
            '  else',
            '    inv_f="$inv_dir/$inv_n"; inv_d="$inv_f.disabled"',
            '    if [ "$inv_op" = "create" ]; then if [ -e "$inv_f" ] || [ -e "$inv_d" ]; then inv_err="a cron job with that name already exists"; else printf "%s\\n" "# Created by the MeshCentral Inventory Scanner plugin" "$inv_sch $inv_usr $(inv_pct "$inv_cmd") $(inv_pct "$inv_args")" > "$inv_f" 2>/dev/null && chown root:root "$inv_f" 2>/dev/null; chmod 0644 "$inv_f" 2>/dev/null; if [ -s "$inv_f" ]; then inv_ok=true; else inv_err="the cron file could not be written"; rm -f -- "$inv_f" 2>/dev/null; fi; fi',
            '    elif [ "$inv_op" = "change" ]; then if [ ! -e "$inv_f" ]; then inv_err="no such cron.d file on this device (user crontabs and /etc/crontab are read-only here)"; else printf "%s\\n" "# Created by the MeshCentral Inventory Scanner plugin" "$inv_sch $inv_usr $(inv_pct "$inv_cmd") $(inv_pct "$inv_args")" > "$inv_f" 2>/dev/null && chmod 0644 "$inv_f" 2>/dev/null && inv_ok=true || inv_err="the cron file could not be rewritten"; fi',
            '    elif [ "$inv_op" = "delete" ]; then if [ -e "$inv_f" ] || [ -e "$inv_d" ]; then rm -f -- "$inv_f" "$inv_d" 2>/dev/null; if [ ! -e "$inv_f" ] && [ ! -e "$inv_d" ]; then inv_ok=true; else inv_err="the cron file could not be removed"; fi; else inv_err="no such cron.d file on this device"; fi',
            '    elif [ "$inv_op" = "disable" ]; then if [ -e "$inv_f" ] && mv -- "$inv_f" "$inv_d" 2>/dev/null; then inv_ok=true; else inv_err="the cron job could not be disabled (is it already disabled, or not a cron.d file?)"; fi',
            '    elif [ "$inv_op" = "enable" ]; then if [ -e "$inv_d" ] && mv -- "$inv_d" "$inv_f" 2>/dev/null; then inv_ok=true; else inv_err="the cron job could not be enabled (is it already enabled, or not a cron.d file?)"; fi',
            '    else inv_err="unknown operation"; fi',
            '  fi',
            '  inv_res="$inv_res,{\\"op\\":\\""$(inv_q "$inv_op")"\\",\\"target\\":\\""$(inv_q "$inv_n")"\\",\\"ok\\":$inv_ok,\\"error\\":\\""$(inv_q "$inv_err")"\\"}"',
            '}',
            // here-doc, not a pipe: a pipeline would run the loop in a subshell and lose inv_res
            'inv_dec=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_us=$(printf \'\\037\')',
            'while IFS="$inv_us" read -r inv_o1 inv_o2 inv_o3 inv_o4 inv_o5 inv_o6; do',
            '  [ -n "$inv_o1" ] || continue',
            '  inv_one "$inv_o1" "$inv_o2" "$inv_o3" "$inv_o4" "$inv_o5" "$inv_o6"',
            'done <<INVTSKEOF',
            '$inv_dec',
            'INVTSKEOF',
            'inv_ansJson=$(printf \'{"tasks":[],"crons":[],"timers":[],"results":[%s],"error":""}\' "${inv_res#,}")',
            obj.wgAnswerSh(obj.TSK_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the task log (rotated ~5 MB). Records operations, NEVER a command line. */
    obj.tskLog = function (line) {
        try {
            var dir = path.dirname(obj.tskLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.tskLogPath) && (fs.statSync(obj.tskLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.tskLogPath, obj.tskLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.tskLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.tskLoadResults = function () {
        obj.tskResults = {};
        try {
            if (fs.existsSync(obj.tskResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.tskResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.tskResults = d; }
            }
        } catch (e) { obj.tskResults = {}; }
    };
    obj.tskSaveResults = function () {
        try { fs.writeFileSync(obj.tskResultsPath, JSON.stringify(obj.tskResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a task script to one online, idle node of a supported platform.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.tskDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.tskPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) || (obj.staPending != null && obj.staPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null)) ||
                (obj.luPending != null && obj.luPending[nodeid] != null) || (obj.syPending != null && obj.syPending[nodeid] != null) ||
                (obj.licPending != null && obj.licPending[nodeid] != null) || (obj.rbPending != null && obj.rbPending[nodeid] != null) ||
                (obj.wuPending != null && obj.wuPending[nodeid] != null) || (obj.devPending != null && obj.devPending[nodeid] != null) ||
                (obj.wgPending != null && obj.wgPending[nodeid] != null) || (obj.osPending != null && obj.osPending[nodeid] != null) ||
                (obj.swPending != null && obj.swPending[nodeid] != null)) { return { busy: true }; }
            var sid = obj.TSK_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
            entry.timer = setTimeout(function () { obj.tskTimeout(entry); }, obj.TSK_TIMEOUT_MS);
            obj.tskPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.tskPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a task run in flight. */
    obj.tskIsBusy = function (nodeid) { return (nodeid != null) && (obj.tskPending != null) && (obj.tskPending[nodeid] != null); };

    /** @brief Shape one stored answer into the bounded record this plugin keeps. */
    obj.tskShape = function (data, entry) {
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var b = function (v) { return v === true; };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = 'unparsable';
            rec.tasks = []; rec.crons = []; rec.timers = []; rec.results = [];
            return rec;
        }
        rec.tasks = Array.isArray(data.tasks) ? data.tasks.slice(0, obj.TSK_MAX_TASKS).map(function (t) {
            return {
                name: s(t && t.name, 120), path: s(t && t.path, 200), state: s(t && t.state, 20), enabled: (t && t.enabled) !== false, kind: s(t && t.kind, 30),
                isProtected: b(t && t.isProtected), action: s(t && t.action, 300), args: s(t && t.args, 500),
                workdir: s(t && t.workdir, 200), actions: (t && t.actions != null) ? parseInt(t.actions, 10) : 0,
                runAs: s(t && t.runAs, 80), logonType: s(t && t.logonType, 30), runLevel: s(t && t.runLevel, 20),
                triggers: s(t && t.triggers, 120), startBoundary: s(t && t.startBoundary, 40),
                lastRun: s(t && t.lastRun, 40), nextRun: s(t && t.nextRun, 40), lastResult: s(t && t.lastResult, 20),
                missed: (t && t.missed != null) ? parseInt(t.missed, 10) : 0
            };
        }) : [];
        rec.crons = Array.isArray(data.crons) ? data.crons.slice(0, obj.TSK_MAX_CRONS).map(function (c) {
            return {
                name: s(c && c.name, 120), source: s(c && c.source, 30), user: s(c && c.user, 40),
                schedule: s(c && c.schedule, 60), command: s(c && c.command, 500),
                enabled: (c && c.enabled) !== false, editable: b(c && c.editable)
            };
        }) : [];
        rec.timers = Array.isArray(data.timers) ? data.timers.slice(0, obj.TSK_MAX_TIMERS).map(function (m) {
            return { name: s(m && m.name, 160), last: s(m && m.last, 60), next: s(m && m.next, 60), comment: s(m && m.comment, 200) };
        }) : [];
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.TSK_MAX_RESULTS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 120), ok: b(r && r.ok), error: s(r && r.error, 240) };
        }) : [];
        rec.total = (data.total != null) ? parseInt(data.total, 10) : rec.tasks.length;
        if (data.error) { rec.error = s(data.error, 200); }
        return rec;
    };

    /** @brief Answer of a task session (consumed by lib/collector.js). */
    obj.tskHandleResponse = function (nodeid, command) {
        var entry = obj.tskPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.tskPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.TSK_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.TSK_MARKER); }
        var rec = obj.tskShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = (text.indexOf(obj.TSK_MARKER) >= 0) ? 'unparsable' : 'no-marker'; }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // An APPLY run answers no listing - it must not wipe the last one (same rule as local users and the
        // network engine): an admin who listed, disabled a task and then wanted to delete another one must not
        // be told to read the device again.
        var prev = obj.tskResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') {
            rec.listTime = rec.time;
        } else if (prev) {
            rec.tasks = prev.tasks || []; rec.crons = prev.crons || []; rec.timers = prev.timers || [];
            if (prev.total != null) { rec.total = prev.total; }
            rec.listTime = prev.listTime || prev.time;
        } else {
            rec.listTime = '';
        }
        obj.tskResults[obj.safeNodeDir(nodeid)] = rec;
        obj.tskSaveResults();
        // the command text is NOT logged: a scheduled command can carry a token, and the task itself is the record
        obj.tskLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + rec.tasks.length + ' task(s), ' + rec.crons.length +
            ' cron job(s), ' + rec.timers.length + ' timer(s), ' + okCount + '/' + rec.results.length + ' operation(s) ok' +
            (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Scheduled tasks: ' + (entry.kind === 'list'
            ? (rec.tasks.length + ' task(s) and ' + rec.crons.length + ' cron job(s) listed.')
            : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.')));
    };

    /** @brief Watchdog for a task session that never answered. */
    obj.tskTimeout = function (entry) {
        if ((entry == null) || (obj.tskPending[entry.nodeid] !== entry)) { return; }
        delete obj.tskPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), tasks: [], crons: [], timers: [], results: [], error: 'timeout' };
        // a watchdog answers no listing - it keeps the last one and says it timed out
        var prev = obj.tskResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.tasks = prev.tasks || []; rec.crons = prev.crons || []; rec.timers = prev.timers || [];
            rec.total = prev.total || 0; rec.listTime = prev.listTime || prev.time || '';
        }
        obj.tskResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.tskSaveResults();
        obj.tskLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a task run may target: windows or linux, nothing else. */
    obj.tskPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST tsk_list: dispatch the read-only listing on one device. */
    obj.tskListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.tskPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Scheduled tasks are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.tskBuildLinuxListScript() : obj.tskBuildWinListScript();
            var r = obj.tskDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.tskPending[nodeid]) { obj.tskPending[nodeid].kind = 'list'; obj.tskPending[nodeid].platform = pf; }
            obj.tskLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST tsk_apply: run a validated data-only op list on ONE device. Creating, changing, deleting and
     * running need the device name typed (re-checked here, not only in the browser); operating-system tasks
     * are refused before anything is dispatched, and the device refuses them again.
     */
    obj.tskApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var rawOps = body.ops;
        if (typeof rawOps === 'string') { try { rawOps = JSON.parse(rawOps); } catch (e) { return send({ error: 'The operation list is not valid JSON.' }); } }
        var confirmName = String(body.confirm == null ? '' : body.confirm).trim();
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            var pf = obj.tskPlatformOf(node);
            if (!pf) { return send({ error: 'Scheduled tasks are managed on Windows and Linux devices.' }); }
            // a refusal with a REASON beats a generic one: running a cron job on demand is not offered at all
            if (pf === 'linux' && Array.isArray(rawOps) && rawOps.some(function (o) { return !!o && String(o.op) === 'run'; })) {
                return send({ error: 'Running a cron job on demand is not offered: that would execute its command immediately, outside its schedule. Use the device terminal for that.' });
            }
            var ops = obj.tskSanitizeOps(rawOps, pf);
            if (ops == null) { return send({ error: 'The operation list is unusable - nothing was sent to the device.' }); }
            var needs = ops.some(function (o) { return obj.tskNeedsConfirm(o.op); });
            var devName = String((typeof node.name === 'string' && node.name.trim()) ? node.name.trim() : (obj.getHostName(node) || ''));
            if (needs && confirmName.toLowerCase() !== devName.toLowerCase()) {
                return send({ error: 'Confirmation does not match the device name - nothing was sent. Type "' + devName + '" to change what runs on it.' });
            }
            var prot = obj.tskProtectedTarget(nodeid, ops);
            if (prot !== '') {
                return send({ error: 'Refused: "' + prot + '" is an operating-system task (under \\Microsoft\\). This plugin never changes those.' });
            }
            var script = (pf === 'linux') ? obj.tskBuildLinuxApplyScript(ops) : obj.tskBuildWinApplyScript(ops);
            var r = obj.tskDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.tskPending[nodeid]) { obj.tskPending[nodeid].kind = 'apply'; obj.tskPending[nodeid].platform = pf; }
            obj.tskLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') + ': ' +
                ops.map(function (o) { return o.op + ' ' + o.name; }).join(',') + (needs ? ' (device name confirmed)' : '') + ' (command text not logged)');
            send({ started: true, ops: ops.length });
        });
    };

    /** @brief POST tsk_get: the STORED listing of one device - no device traffic. */
    obj.tskGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.tskResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.tskPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /** @brief POST tsk_status: every supported device with counts of its stored listing and pending state. */
    obj.tskStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            obj.db.GetAllType('mesh', function (merr, meshes) {
                var meshNames = {};
                if (!merr && meshes) { for (var mi = 0; mi < meshes.length; mi++) { var mm = meshes[mi]; if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = mm.name || mm._id; } } }
                obj.db.GetAllType('node', function (nerr, nodes) {
                    var ws = obj.meshServer.webserver, devices = [];
                    if (!nerr && nodes) {
                        for (var i = 0; i < nodes.length && devices.length < 2000; i++) {
                            var nd = nodes[i];
                            if ((nd == null) || (nd._id == null) || (nd.deleted != null)) { continue; }
                            var pf = obj.tskPlatformOf(nd);
                            if (!pf) { continue; }
                            var e = obj.tskResults[obj.safeNodeDir(nd._id)];
                            var own = 0, dis = 0, failed = 0;
                            if (e && Array.isArray(e.tasks)) {
                                for (var t = 0; t < e.tasks.length; t++) {
                                    var one = e.tasks[t];
                                    if (one.isProtected !== true) { own++; }
                                    if (one.enabled === false) { dis++; }
                                    // 0 = S_OK, 0x41301/267011 = "task is currently running", 0x41303 = "has not run yet"
                                    if (one.lastResult && one.lastResult !== '0' && one.lastResult !== '267011' && one.lastResult !== '267009') { failed++; }
                                }
                            }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time, tasks: (e.tasks || []).length, total: (e.total != null ? e.total : (e.tasks || []).length), own: own,
                                    disabled: dis, failed: failed, crons: (e.crons || []).length, timers: (e.timers || []).length,
                                    ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.tskPending[nd._id] ? { since: obj.tskPending[nd._id].since, kind: obj.tskPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.tskPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };
};
