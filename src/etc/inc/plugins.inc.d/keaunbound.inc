<?php

/*
 * Copyright (c) 2026 James (JameZUK)
 * BSD-2-Clause
 *
 * Plugin registration for os-kea-unbound (DDNS edition).
 *
 * Registers the listener as a supervised service, starts/stops it on boot, and
 * hooks the events that regenerate Kea's config so our DDNS settings are injected
 * into the fresh files:
 *   - `kea_sync` (`pluginctl -c kea_sync`, run before every Kea start and on apply),
 *     after kea.inc's kea_configure_do has regenerated all daemon configs;
 *   - `kea_generate_dhcpv6`, which kea_prefix_renew.py fires on every IPv6
 *     renewal of the WAN (new delegated prefix, reconnect) to rewrite
 *     kea-dhcp6.conf before it reloads Kea DHCPv6. Without this hook that reload
 *     loads the unpatched file and DHCPv6 DDNS stops until the next Kea restart.
 * plugins_configure() runs one event's hooks in plugin file order (kea sorts
 * before keaunbound), so our injection always lands on the regenerated file.
 */

function keaunbound_enabled()
{
    $mdl = new \OPNsense\KeaUnbound\General();
    return (string)$mdl->general->enabled === '1';
}

function keaunbound_services()
{
    $services = [];
    if (keaunbound_enabled()) {
        $services[] = [
            'description' => gettext('Kea Unbound DDNS listener'),
            'configd' => [
                'restart' => ['keaunbound restart'],
                'start' => ['keaunbound start'],
                'stop' => ['keaunbound stop'],
            ],
            'name' => 'keaunbound',
            'pidfile' => '/var/run/keaunbound/kea-unbound-ddns.pid',
        ];
    }
    return $services;
}

function keaunbound_configure()
{
    return [
        'bootup' => ['keaunbound_configure_do'],
        'kea_sync' => ['keaunbound_kea_sync'],
        'kea_generate_dhcpv6' => ['keaunbound_kea_sync'],
    ];
}

function keaunbound_configure_do($verbose = false)
{
    $backend = new \OPNsense\Core\Backend();
    if (keaunbound_enabled()) {
        $backend->configdRun('keaunbound start');
    } else {
        $backend->configdRun('keaunbound stop');
    }
}

/**
 * kea_sync and kea_generate_dhcpv6 hook: inject our DDNS settings into the
 * just-regenerated Kea configs. Runs after kea.inc's kea_configure_do (kea_sync)
 * or kea_generate_dhcpv6_do (kea_generate_dhcpv6) in the same pluginctl pass.
 * The injector writes only files that need a change and never reloads Kea; on
 * kea_generate_dhcpv6, kea_prefix_renew.py reloads Kea DHCPv6 right after.
 * No-op when the plugin is disabled (the injector self-checks config.xml). The
 * command is fixed (no user input); mwexecf escapes the argument regardless.
 */
function keaunbound_kea_sync($verbose = false)
{
    mwexecf('/usr/local/bin/python3 %s', '/usr/local/opnsense/scripts/keaunbound/kea-config-sync.py');
}
