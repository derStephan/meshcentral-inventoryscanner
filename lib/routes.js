/**
 * @file lib/routes.js
 * @brief pluginadmin.ashx GET/POST dispatch, the site-admin gate, the X-InvScanner-Request cross-site guard, the panel render, the location list and the log tailing for the UI.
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
    /** @brief Tail the last lines of one whitelisted log file. */
    obj.tailLogFile = function (file) {
        try {
            if (!fs.existsSync(file)) { return { lines: [], note: 'No log file yet.' }; }
            var st = fs.statSync(file);
            var fd = fs.openSync(file, 'r');
            var len = Math.min(st.size, 256 * 1024);
            var buf = Buffer.alloc(len);
            fs.readSync(fd, buf, 0, len, Math.max(0, st.size - len));
            fs.closeSync(fd);
            var lines = buf.toString('utf8').split(String.fromCharCode(10));
            if (lines.length > 0 && lines[lines.length - 1] === '') { lines.pop(); }
            if (len < st.size) { lines.shift(); }
            return { lines: lines.slice(-300), size: st.size };
        } catch (ex) { return { lines: [], note: 'Could not read the log: ' + ex.message }; }
    };

    /**
     * @brief POST get_log: tail a plugin log for the UI. type is whitelisted.
     * @param {object} req - body.type: 'nvd' | 'winget' | 'os'.
     */
    obj.getLogHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var t = String((req.body && req.body.type) || '');
        if (t === 'nvd') { var n = obj.tailLogFile(path.join(obj.nvdDataPath, 'nvd-download.log')); n.file = 'nvd/nvd-download.log'; return send(n); }
        if (t === 'winget') { var w = obj.tailLogFile(obj.wingetLogPath); w.file = 'plugins/inventoryscanner/winget-update.log'; return send(w); }
        if (t === 'os') { var o = obj.tailLogFile(obj.osLogPath); o.file = 'plugins/inventoryscanner/os-update.log'; return send(o); }
        if (t === 'deploy') { var s = obj.tailLogFile(obj.swLogPath); s.file = 'plugins/inventoryscanner/software-deploy.log'; return send(s); }
        if (t === 'reset') { var r = obj.tailLogFile(obj.devLogPath); r.file = 'plugins/inventoryscanner/device-reset.log'; return send(r); }
        if (t === 'wu') { var u = obj.tailLogFile(obj.wuLogPath); u.file = 'plugins/inventoryscanner/wu-troubleshoot.log'; return send(u); }
        if (t === 'reboot') { var rb = obj.tailLogFile(obj.rbLogPath); rb.file = 'plugins/inventoryscanner/device-reboot.log'; return send(rb); }
        if (t === 'license') { var li = obj.tailLogFile(obj.licenseLogPath); li.file = 'plugins/inventoryscanner/license-collection.log'; return send(li); }
        if (t === 'users') { var lu = obj.tailLogFile(obj.luLogPath); lu.file = 'plugins/inventoryscanner/local-users.log'; return send(lu); }
        if (t === 'syslog') { var sy = obj.tailLogFile(obj.syLogPath); sy.file = 'plugins/inventoryscanner/syslog-collection.log'; return send(sy); }
        if (t === 'net') { var net = obj.tailLogFile(obj.netLogPath); net.file = 'plugins/inventoryscanner/network-settings.log'; return send(net); }
        if (t === 'tasks') { var tsk = obj.tailLogFile(obj.tskLogPath); tsk.file = 'plugins/inventoryscanner/scheduled-tasks.log'; return send(tsk); }
        if (t === 'startup') { var sta = obj.tailLogFile(obj.staLogPath); sta.file = 'plugins/inventoryscanner/startup-programs.log'; return send(sta); }
        if (t === 'services') { var svc = obj.tailLogFile(obj.svcLogPath); svc.file = 'plugins/inventoryscanner/services.log'; return send(svc); }
        if (t === 'shares') { var sh = obj.tailLogFile(obj.shLogPath); sh.file = 'plugins/inventoryscanner/shared-folders.log'; return send(sh); }
        if (t === 'policies') { var gp = obj.tailLogFile(obj.gpLogPath); gp.file = 'plugins/inventoryscanner/group-policies.log'; return send(gp); }
        if (t === 'restrictions') { var sr = obj.tailLogFile(obj.srLogPath); sr.file = 'plugins/inventoryscanner/software-restrictions.log'; return send(sr); }
        if (t === 'templates') { var dt = obj.tailLogFile(obj.dtLogPath); dt.file = 'plugins/inventoryscanner/device-templates.log'; return send(dt); }
        if (t === 'printers') { var pr = obj.tailLogFile(obj.prLogPath); pr.file = 'plugins/inventoryscanner/printers.log'; return send(pr); }
        if (t === 'collections') { var ic = obj.tailLogFile(obj.icLogPath); ic.file = 'plugins/inventoryscanner/info-collection.log'; return send(ic); }
        if (t === 'byname') { var bn = obj.tailLogFile(obj.bnLogPath); bn.file = 'plugins/inventoryscanner/by-name.log'; return send(bn); }
        if (t === 'asset') { var as = obj.tailLogFile(obj.asLogPath); as.file = 'plugins/inventoryscanner/asset-sync.log'; return send(as); }
        send({ error: 'Unknown log type (nvd|winget|os|deploy|reset|wu|reboot|license|users|syslog|asset|templates|printers|collections|byname).' });
    };

    /**
     * @brief Authorization rule for every route and the toolbar hook (OWASP A01).
     * The plugin works server-wide (all devices of all domains, one assessments file), so it is
     * restricted to full site administrators of the DEFAULT domain (user.domain === ''); in a
     * multi-domain (multi-tenant) server a sub-domain administrator must not see other tenants'
     * inventory (v3.0.1). Single-domain servers are unaffected.
     * @param {object} user - The authenticated MeshCentral user.
     * @returns {boolean} true when allowed.
     */
    obj.isAuthorizedAdmin = function (user) {
        return (user != null) && (user.siteadmin === 0xFFFFFFFF) && ((user.domain == null) || (user.domain === ''));
    };

    /**
     * @brief MeshCentral admin GET handler for the vulnerability assessment panel.
     * All routes are gated on full site admin.
     * <code>action=show</code> renders the assessment view;
     * <code>action=scan</code> returns the aggregated CVEs of a mesh as JSON.
     * @param {object} req - The Express request.
     * @param {object} res - The Express response.
     * @param {object} user - The authenticated user.
     */
    obj.handleAdminReq = function (req, res, user) {
        if (!obj.isAuthorizedAdmin(user)) { res.sendStatus(401); return; }
        // MeshCentral's plugin list (goPlugin) opens '/pluginadmin.ashx?pin=<name>' WITHOUT an
        // action - that is the panel, not a 404 (v4.3.2).
        var action = (req.query.action == null || req.query.action === '') ? 'show' : req.query.action;
        if (action === 'show') { return obj.showAssessmentPanel(req, res, user); }
        if (action === 'scan') { return obj.assessmentScan(req, res, user); }
        if (action === 'show_cpe') { return obj.showCustomCpe(req, res, user); }
        if (action === 'report') { return obj.vulnerabilityReport(req, res, user); }
        if (action === 'deviceReport') { return obj.deviceReport(req, res, user); }
        if (action === 'export') { return obj.exportCsv(req, res, user); }
        res.sendStatus(404);
    };

    /**
     * @brief Request-origin check for every state-changing POST (OWASP A01 / CWE-352).
     * MeshCentral authenticates pluginadmin.ashx by session cookie only (no CSRF token);
     * its default SameSite=lax already keeps the cookie off cross-site POSTs, but that is a
     * server setting (sessionsamesite) the plugin cannot rely on. Every POST must therefore
     * carry the custom header <code>X-InvScanner-Request: 1</code>: a cross-site page cannot
     * add a custom header without a CORS preflight, and MeshCentral never answers one with
     * Access-Control-Allow-* headers (OWASP "custom request header" defence). Origin/Host are
     * deliberately NOT compared - reverse proxies that rewrite Host would break the panel.
     * @param {object} req - The Express request.
     * @returns {boolean} true when the request may proceed.
     */
    obj.isSameOriginRequest = function (req) {
        var h = (req && req.headers) ? req.headers : {};
        return String(h['x-invscanner-request'] || '') === '1';
    };

    /**
     * @brief MeshCentral admin POST handler (urlencoded body): site-admin gate, request-origin
     * header check, then dispatch by <code>action</code> to the handler of the owning module
     * (assessments, CPE table, NVD, logs, winget, OS updates, software deploy, settings).
     * @param {object} req - The Express request.
     * @param {object} res - The Express response.
     * @param {object} user - The authenticated user.
     */
    obj.handleAdminPostReq = function (req, res, user) {
        if (!obj.isAuthorizedAdmin(user)) { res.sendStatus(401); return; }
        if (!obj.isSameOriginRequest(req)) { res.sendStatus(403); return; }
        if ((req.body == null) || (typeof req.body !== 'object')) { res.sendStatus(400); return; }
        if (req.body.action === 'save_assessment') { return obj.saveAssessmentHandler(req, res, user); }
        if (req.body.action === 'flag_false_positive') { return obj.flagFalsePositiveHandler(req, res, user); }
        if (req.body.action === 'unflag_false_positive') { return obj.unflagFalsePositiveHandler(req, res, user); }
        if (req.body.action === 'add_cpe') { return obj.addCpeHandler(req, res, user); }
        if (req.body.action === 'remove_cpe') { return obj.removeCpeHandler(req, res, user); }
        if (req.body.action === 'get_locations') { return obj.getLocationsHandler(req, res, user); }
        if (req.body.action === 'get_cpe_table') { return obj.getCpeTableHandler(req, res, user); }
        if (req.body.action === 'get_nvdlog') { return obj.getNvdLogHandler(req, res, user); }
        if (req.body.action === 'update_nvd') { return obj.updateNvdHandler(req, res, user); }
        if (req.body.action === 'get_log') { return obj.getLogHandler(req, res, user); }
        if (req.body.action === 'wg_get_config') { return obj.wgGetConfigHandler(req, res, user); }
        if (req.body.action === 'wg_save_config') { return obj.wgSaveConfigHandler(req, res, user); }
        if (req.body.action === 'wg_toggle_exclude') { return obj.wgToggleExcludeHandler(req, res, user); }
        if (req.body.action === 'wg_toggle_ignore') { return obj.wgToggleIgnoreHandler(req, res, user); }
        if (req.body.action === 'wg_run') { return obj.wgRunHandler(req, res, user); }
        if (req.body.action === 'wg_status') { return obj.wgStatusHandler(req, res, user); }
        if (req.body.action === 'wg_programs') { return obj.wgProgramsHandler(req, res, user); }
        if (req.body.action === 'os_run') { return obj.osRunHandler(req, res, user); }
        if (req.body.action === 'os_status') { return obj.osStatusHandler(req, res, user); }
        if (req.body.action === 'dr_status') { return obj.devResetStatusHandler(req, res, user); }
        if (req.body.action === 'dr_probe') { return obj.devProbeHandler(req, res, user); }
        if (req.body.action === 'dr_reset') { return obj.devResetHandler(req, res, user); }
        if (req.body.action === 'wu_diag') { return obj.wuDiagHandler(req, res, user); }
        if (req.body.action === 'wu_repair') { return obj.wuRepairHandler(req, res, user); }
        if (req.body.action === 'reboot_now') { return obj.rbRebootHandler(req, res, user); }
        if (req.body.action === 'reboot_notify') { return obj.rbNotifyHandler(req, res, user); }
        if (req.body.action === 'lic_status') { return obj.licStatusHandler(req, res, user); }
        if (req.body.action === 'lic_collect') { return obj.licCollectHandler(req, res, user); }
        if (req.body.action === 'get_license_table') { return obj.getLicenseTableHandler(req, res, user); }
        if (req.body.action === 'add_license') { return obj.addLicenseHandler(req, res, user); }
        if (req.body.action === 'remove_license') { return obj.removeLicenseHandler(req, res, user); }
        if (req.body.action === 'lu_status') { return obj.luStatusHandler(req, res, user); }
        if (req.body.action === 'lu_list') { return obj.luListHandler(req, res, user); }        if (req.body.action === 'lu_get') { return obj.luGetHandler(req, res, user); }
        if (req.body.action === 'lg_list') { return obj.lgListHandler(req, res, user); }
        if (req.body.action === 'lg_apply') { return obj.lgApplyHandler(req, res, user); }
        if (req.body.action === 'lu_apply') { return obj.luApplyHandler(req, res, user); }
        if (req.body.action === 'lu_setpw') { return obj.luSetPwHandler(req, res, user); }
        if (req.body.action === 'lu_delprofiles') { return obj.luDelProfilesHandler(req, res, user); }
        if (req.body.action === 'sy_status') { return obj.syStatusHandler(req, res, user); }
        if (req.body.action === 'sy_collect') { return obj.syCollectHandler(req, res, user); }
        if (req.body.action === 'sy_get') { return obj.syGetHandler(req, res, user); }
        if (req.body.action === 'sy_search') { return obj.sySearchHandler(req, res, user); }
        if (req.body.action === 'sy_correlate') { return obj.syCorrelateHandler(req, res, user); }
        if (req.body.action === 'sy_custom_get') { return obj.syCustomGetHandler(req, res, user); }
        if (req.body.action === 'sy_custom_save') { return obj.syCustomSaveHandler(req, res, user); }
        if (req.body.action === 'net_status') { return obj.netStatusHandler(req, res, user); }
        if (req.body.action === 'net_list') { return obj.netListHandler(req, res, user); }
        if (req.body.action === 'net_get') { return obj.netGetHandler(req, res, user); }
        if (req.body.action === 'net_apply') { return obj.netApplyHandler(req, res, user); }
        if (req.body.action === 'tsk_status') { return obj.tskStatusHandler(req, res, user); }
        if (req.body.action === 'tsk_list') { return obj.tskListHandler(req, res, user); }
        if (req.body.action === 'tsk_get') { return obj.tskGetHandler(req, res, user); }
        if (req.body.action === 'tsk_apply') { return obj.tskApplyHandler(req, res, user); }
        if (req.body.action === 'sta_status') { return obj.staStatusHandler(req, res, user); }
        if (req.body.action === 'sta_list') { return obj.staListHandler(req, res, user); }
        if (req.body.action === 'sta_get') { return obj.staGetHandler(req, res, user); }
        if (req.body.action === 'sta_apply') { return obj.staApplyHandler(req, res, user); }
        if (req.body.action === 'svc_status') { return obj.svcStatusHandler(req, res, user); }
        if (req.body.action === 'svc_list') { return obj.svcListHandler(req, res, user); }
        if (req.body.action === 'svc_get') { return obj.svcGetHandler(req, res, user); }
        if (req.body.action === 'svc_apply') { return obj.svcApplyHandler(req, res, user); }
        if (req.body.action === 'sh_status') { return obj.shStatusHandler(req, res, user); }
        if (req.body.action === 'sh_list') { return obj.shListHandler(req, res, user); }
        if (req.body.action === 'sh_get') { return obj.shGetHandler(req, res, user); }
        if (req.body.action === 'sh_apply') { return obj.shApplyHandler(req, res, user); }
        if (req.body.action === 'gp_status') { return obj.gpStatusHandler(req, res, user); }
        if (req.body.action === 'gp_list') { return obj.gpListHandler(req, res, user); }
        if (req.body.action === 'gp_secedit') { return obj.gpSecHandler(req, res, user); }
        if (req.body.action === 'gp_audit') { return obj.gpAuditHandler(req, res, user); }
        if (req.body.action === 'gp_sec_set') { return obj.gpSecSetHandler(req, res, user); }
        if (req.body.action === 'gp_get') { return obj.gpGetHandler(req, res, user); }
        if (req.body.action === 'gp_admx') { return obj.gpAdmxHandler(req, res, user); }
        if (req.body.action === 'gp_gpo') { return obj.gpGpoHandler(req, res, user); }
        if (req.body.action === 'gp_apply') { return obj.gpApplyHandler(req, res, user); }
        if (req.body.action === 'gp_update') { return obj.gpUpdateHandler(req, res, user); }
        if (req.body.action === 'gp_bulk_apply') { return obj.gpBulkApplyHandler(req, res, user); }
        if (req.body.action === 'gp_bulk_update') { return obj.gpBulkUpdateHandler(req, res, user); }
        if (req.body.action === 'pe_get') { return obj.policyEnforceGetHandler(req, res, user); }
        if (req.body.action === 'pe_save') { return obj.policyEnforceSaveHandler(req, res, user); }
        if (req.body.action === 'pe_bulk_write') { return obj.peBulkWriteHandler(req, res, user); }
        if (req.body.action === 'pe_tree') { return obj.peTreeHandler(req, res, user); }
        if (req.body.action === 'pe_read_all') { return obj.peReadAllHandler(req, res, user); }
        if (req.body.action === 'pb_list') { return obj.pbListHandler(req, res, user); }
        if (req.body.action === 'pb_save') { return obj.pbSaveHandler(req, res, user); }
        if (req.body.action === 'pb_delete') { return obj.pbDeleteHandler(req, res, user); }
        if (req.body.action === 'pb_check') { return obj.pbCheckHandler(req, res, user); }
        if (req.body.action === 'pb_apply') { return obj.pbApplyHandler(req, res, user); }
        if (req.body.action === 'pe_export') { return obj.peExportHandler(req, res, user); }
        if (req.body.action === 'pe_import') { return obj.peImportHandler(req, res, user); }
        if (req.body.action === 'pe_state') { return obj.peStateHandler(req, res, user); }
        if (req.body.action === 'pe_domain') { return obj.peDomainHandler(req, res, user); }
        if (req.body.action === 'pe_multi_write') { return obj.peMultiWriteHandler(req, res, user); }
        if (req.body.action === 'sr_status') { return obj.srStatusHandler(req, res, user); }
        if (req.body.action === 'sr_list') { return obj.srListHandler(req, res, user); }
        if (req.body.action === 'sr_get') { return obj.srGetHandler(req, res, user); }
        if (req.body.action === 'sr_test') { return obj.srTestHandler(req, res, user); }
        if (req.body.action === 'sr_apply') { return obj.srApplyHandler(req, res, user); }
        if (req.body.action === 'sr_bulk_apply') { return obj.srBulkApplyHandler(req, res, user); }
        if (req.body.action === 'sr_bulk_test') { return obj.srBulkTestHandler(req, res, user); }
        if (req.body.action === 'dt_list') { return obj.dtListHandler(req, res, user); }
        if (req.body.action === 'dt_get') { return obj.dtGetHandler(req, res, user); }
        if (req.body.action === 'dt_save') { return obj.dtSaveHandler(req, res, user); }
        if (req.body.action === 'dt_add_op') { return obj.dtAddOpHandler(req, res, user); }
        if (req.body.action === 'dt_remove_op') { return obj.dtRemoveOpHandler(req, res, user); }
        if (req.body.action === 'dt_delete') { return obj.dtDeleteHandler(req, res, user); }
        if (req.body.action === 'dt_apply') { return obj.dtApplyHandler(req, res, user); }
        if (req.body.action === 'dt_status') { return obj.dtStatusHandler(req, res, user); }
        if (req.body.action === 'pr_list') { return obj.prListHandler(req, res, user); }
        if (req.body.action === 'pr_get') { return obj.prGetHandler(req, res, user); }
        if (req.body.action === 'pr_apply') { return obj.prApplyHandler(req, res, user); }
        if (req.body.action === 'pr_status') { return obj.prStatusHandler(req, res, user); }
        if (req.body.action === 'pr_bulk_apply') { return obj.prBulkApplyHandler(req, res, user); }
        if (req.body.action === 'fw_status') { return obj.fwStatusHandler(req, res, user); }
        if (req.body.action === 'fw_get') { return obj.fwGetHandler(req, res, user); }
        if (req.body.action === 'fw_apply') { return obj.fwApplyHandler(req, res, user); }
        if (req.body.action === 'ic_status') { return obj.icStatusHandler(req, res, user); }
        if (req.body.action === 'ic_run') { return obj.icRunHandler(req, res, user); }
        if (req.body.action === 'ic_release_hold') { return obj.icReleaseHoldHandler(req, res, user); }
        if (req.body.action === 'bn_index') { return obj.bnIndexHandler(req, res, user); }
        if (req.body.action === 'bn_details') { return obj.bnDetailsHandler(req, res, user); }
        if (req.body.action === 'bn_apply') { return obj.bnApplyHandler(req, res, user); }
        if (req.body.action === 'pv_status') { return obj.pvStatusHandler(req, res, user); }
        if (req.body.action === 'pv_get') { return obj.pvGetHandler(req, res, user); }
        if (req.body.action === 'pv_check') { return obj.pvCheckHandler(req, res, user); }
        if (req.body.action === 'pv_apply') { return obj.pvApplyHandler(req, res, user); }
        if (req.body.action === 'pv_browse') { return obj.pvBrowseHandler(req, res, user); }
        if (req.body.action === 'pv_set') { return obj.pvSetHandler(req, res, user); }
        if (req.body.action === 'pe_register') { return obj.peRegisterHandler(req, res, user); }
        if (req.body.action === 'pe_copy_start') { return obj.peCopyStartHandler(req, res, user); }
        if (req.body.action === 'sw_fleet') { return obj.swFleetHandler(req, res, user); }
        if (req.body.action === 'dev_details') { return obj.devDetailsHandler(req, res, user); }
        if (req.body.action === 'dev_task') { return obj.devTaskHandler(req, res, user); }
        if (req.body.action === 'client_log') { return obj.clStartHandler(req, res, user); }
        if (req.body.action === 'client_log_get') { return obj.clGetHandler(req, res, user); }
        if (req.body.action === 'client_log_all') { return obj.clAllHandler(req, res, user); }
        if (req.body.action === 'sw_details') { return obj.swDetailsHandler(req, res, user); }
        if (req.body.action === 'as_get_config') { return obj.asGetConfigHandler(req, res, user); }
        if (req.body.action === 'as_save_config') { return obj.asSaveConfigHandler(req, res, user); }
        if (req.body.action === 'as_status') { return obj.asStatusHandler(req, res, user); }
        if (req.body.action === 'as_test') { return obj.asTestHandler(req, res, user); }
        if (req.body.action === 'as_push') { return obj.asPushHandler(req, res, user); }
        if (req.body.action === 'sw_files') { return obj.swFilesHandler(req, res, user); }
        if (req.body.action === 'sw_upload') { return obj.swUploadHandler(req, res, user); }
        if (req.body.action === 'sw_delete_file') { return obj.swDeleteFileHandler(req, res, user); }
        if (req.body.action === 'sw_rescan_library') { return obj.swRescanLibraryHandler(req, res, user); }
        if (req.body.action === 'sw_serverfiles') { return obj.swServerFilesHandler(req, res, user); }
        if (req.body.action === 'sw_devices') { return obj.swDevicesHandler(req, res, user); }
        if (req.body.action === 'sw_create_task') { return obj.swCreateTaskHandler(req, res, user); }
        if (req.body.action === 'sw_status') { return obj.swStatusHandler(req, res, user); }
        if (req.body.action === 'sw_retry_task') { return obj.swRetryTaskHandler(req, res, user); }
        if (req.body.action === 'sw_cancel_task') { return obj.swCancelTaskHandler(req, res, user); }
        if (req.body.action === 'delete_cpe_table') { return obj.deleteCpeTableHandler(req, res, user); }
        if (req.body.action === 'get_settings') { return obj.getSettingsHandler(req, res, user); }
        if (req.body.action === 'save_settings') { return obj.saveSettingsHandler(req, res, user); }
        if (req.body.action === 'revert_setting') { return obj.revertSettingHandler(req, res, user); }
        res.sendStatus(404);
    };

    /**
     * @brief Render the vulnerability assessment panel view.
     * @param {object} req - The Express request.
     * @param {object} res - The Express response.
     * @param {object} user - The authenticated user.
     */
    obj.showAssessmentPanel = function (req, res, user) {
        obj.meshServer.db.GetAllType('mesh', function (err, meshes) {
            var meshList = [];
            if (!err && meshes) {
                for (var i = 0; i < meshes.length; i++) {
                    var m = meshes[i];
                    if ((m != null) && (m._id != null) && (m.deleted == null)) {
                        meshList.push({ id: m._id, name: (m.name != null) ? m.name : m._id });
                    }
                }
                meshList.sort(function (a, b) { return a.name.localeCompare(b.name); });
            }
            res.render('assessment', {
                shortName: obj.shortName,
                meshList: meshList,
                lastUpdate: obj.lastUpdate || '',
                lastScan: obj.lastScan || '',
                scanIntervalHours: obj.scannerConfig().intervalHours,
                totalCves: obj.allCves.length,
                version: obj.PLUGIN_VERSION
            });
        });
    };

    /**
     * @brief Get all unique locations (mesh groups) for the location filter.
     * @param {object} req - The Express request.
     * @param {object} res - The Express response.
     * @param {object} user - The authenticated user.
     */
    obj.getLocationsHandler = function (req, res, user) {
        obj.meshServer.db.GetAllType('mesh', function (err, meshes) {
            if (err) { res.type('json'); res.json({ error: err.message }); return; }
            var locations = [];
            if (meshes) {
                for (var i = 0; i < meshes.length; i++) {
                    var m = meshes[i];
                    if ((m != null) && (m._id != null) && (m.deleted == null)) {
                        locations.push({ id: m._id, name: (m.name != null) ? m.name : m._id });
                    }
                }
            }
            locations.sort(function (a, b) { return a.name.localeCompare(b.name); });
            res.type('json'); res.json({ locations: locations });
        });
    };

    /**
     * @brief Parse a comma-separated list of mesh ids from a request field.
     * @param {*} value - The raw field value (one or more comma-separated mesh ids).
     * @returns {Array<string>} The valid, unique mesh ids (<code>mesh/&lt;domain&gt;/&lt;name&gt;</code>).
     */
    obj.parseMeshIds = function (value) {
        var out = [];
        var parts = String(value || '').split(',');
        for (var i = 0; i < parts.length; i++) {
            var id = parts[i].trim();
            // Validate meshId format (prevents key-poisoning in assessments.json).
            if (id && /^mesh\/[^:]+$/.test(id) && (out.indexOf(id) < 0)) { out.push(id); }
        }
        return out;
    };
};
