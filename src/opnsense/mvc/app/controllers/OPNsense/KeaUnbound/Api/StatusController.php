<?php

/*
 * Copyright (c) 2026 James (JameZUK)
 * BSD-2-Clause
 */

namespace OPNsense\KeaUnbound\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\KeaUnbound\General;
use OPNsense\Kea\KeaDdns;

/**
 * Read-only status for the Status page: listener health, record count, TSIG
 * state, the registration scope, whether we manage Kea's DDNS, and recent log lines.
 */
class StatusController extends ApiControllerBase
{
    private const INCLUDE_FILE = '/usr/local/etc/unbound.opnsense.d/keaunbound.conf';
    private const LOGFILE = '/var/log/keaunbound/keaunbound.log';

    public function getAction()
    {
        $general = new General();
        $kdns = new KeaDdns();

        // listener health via configd (portable; no posix extension needed)
        $running = false;
        try {
            $statusOut = (string)(new Backend())->configdRun('keaunbound status');
            $running = stripos($statusOut, 'not running') === false
                && stripos($statusOut, 'running') !== false;
        } catch (\Exception $e) {
            $running = false;
        }

        // count local-data records in our include file
        $records = 0;
        if (is_file(self::INCLUDE_FILE)) {
            foreach (@file(self::INCLUDE_FILE) ?: [] as $line) {
                if (strpos(ltrim($line), 'local-data:') === 0) {
                    $records++;
                }
            }
        }

        $tsig = (string)$general->general->tsig_enabled === '1'
            ? (string)$general->general->tsig_algorithm : 'off';

        // resolve the effective qualifying suffix: when blank, Kea/D2 falls back
        // to the firewall's system domain, so surface that actual domain here.
        $suffix = trim((string)$general->general->qualifying_suffix);
        $suffixIsDefault = false;
        if ($suffix === '') {
            $suffixIsDefault = true;
            $cfg = Config::getInstance()->object();
            if (isset($cfg->system->domain)) {
                $suffix = (string)$cfg->system->domain;
            }
        }

        // registration scope: DHCPv6 on/off and the selected Kea subnets, labelled
        // as in the settings form. A selected UUID that is no longer among the
        // field's options belongs to a deleted (or recreated) Kea subnet: nothing
        // registers for it, so count it for a warning.
        $subnetField = $general->general->register_subnets;
        $subnetOptions = $subnetField->getNodeData();
        $subnets = [];
        $subnetsMissing = 0;
        foreach ($subnetField->getValues() as $uuid) {
            if (isset($subnetOptions[$uuid])) {
                $subnets[] = preg_replace('/\s+/', ' ', trim((string)$subnetOptions[$uuid]['value']));
            } else {
                $subnetsMissing++;
            }
        }

        return [
            'enabled' => (string)$general->general->enabled,
            'register_v6' => (string)$general->general->register_v6 === '1',
            'register_subnets' => $subnets,
            'register_subnets_missing' => $subnetsMissing,
            'listener_running' => $running,
            'listener_port' => (string)$general->general->listener_port,
            'records' => $records,
            'tsig' => $tsig,
            'qualifying_suffix' => $suffix,
            'qualifying_suffix_is_default' => $suffixIsDefault,
            'kea_ddns_enabled' => (string)$kdns->general->enabled,
            'kea_ddns_managed' => (string)$general->general->manage_kea_ddns,
        ];
    }

    /**
     * Recent activity for the Status page. Returns the last `count` log lines
     * (default 200, capped 20000), spanning rotated archives via the `log`
     * configd action so the UI can progressively "load more" history.
     */
    public function logAction()
    {
        // accept count from the query string or a JSON POST body (the Status page
        // posts it via ajaxCall, which sends an application/json body).
        $count = (int)$this->request->get('count', null, 0);
        if ($count < 1) {
            $body = $this->request->getJsonRawBody(true);
            if (is_array($body) && isset($body['count'])) {
                $count = (int)$body['count'];
            }
        }
        if ($count < 1) {
            $count = 200;
        }
        if ($count > 20000) {
            $count = 20000;
        }
        $lines = [];
        try {
            $out = (string)(new Backend())->configdpRun('keaunbound log', [(string)$count]);
            $out = rtrim($out, "\n");
            if ($out !== '') {
                $lines = explode("\n", $out);
            }
        } catch (\Exception $e) {
            $lines = [];
        }
        return [
            'lines' => $lines,
            'returned' => count($lines),
            'requested' => $count,
            // if we got as many as asked for, older history likely remains
            'more' => count($lines) >= $count,
        ];
    }
}
