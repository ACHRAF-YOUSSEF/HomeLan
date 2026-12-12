-- 004_categories_and_service_seeds.sql — Phase 2 (commit L): category
-- vocabulary + service-name seeds.
--
-- Two changes, one table rebuild:
--
--  1. devices.category gains the Phase 2 vocabulary (network, server, nas,
--     camera, media, game_console alongside the original six). SQLite cannot
--     ALTER a CHECK constraint in place, so the table is rebuilt with the
--     documented procedure: new table → copy → drop old → rename. The child
--     tables (device_identities, device_events, device_group_members) must
--     survive the parent's drop — runMigrations therefore applies every
--     migration with foreign keys OFF and verifies foreign_key_check before
--     committing; this rebuild relies on that (with FK enforcement on, the
--     DROP would cascade and silently destroy identity data).
--
--  2. service_seeds: well-known port → service-name/description pairs used
--     to label open ports in the UI. Labels only — a seed is a hint for the
--     operator, never proof of what runs on a port, and seeds never
--     categorize a device by themselves.
--
-- The category list here must stay in sync with DEVICE_CATEGORIES in
-- web/src/shared/types.ts (the API/UI single source of truth).

CREATE TABLE devices_new (
  id                 TEXT PRIMARY KEY,                   -- UUID (permanent identity, commit J)
  ip                 TEXT NOT NULL UNIQUE,
  hostname           TEXT,
  mac                TEXT,
  vendor             TEXT,
  mac_local          INTEGER NOT NULL DEFAULT 0,         -- commit I: IEEE locally-administered bit
  identity_ambiguous INTEGER NOT NULL DEFAULT 0,         -- commit J: flag, never a verdict
  name               TEXT,                               -- admin overlay fields live on the device row
  category           TEXT NOT NULL DEFAULT 'unknown' CHECK (category IN ('computer', 'smartphone', 'tablet', 'printer', 'iot', 'router', 'network', 'server', 'nas', 'camera', 'media', 'game_console', 'unknown')),
  trusted            INTEGER NOT NULL DEFAULT 0,
  first_seen_at      TEXT,                               -- NULL until a scan actually observed the device
  last_seen_at       TEXT,
  reachable          INTEGER NOT NULL DEFAULT 0,
  connection_status  TEXT NOT NULL DEFAULT 'never_seen' CHECK (connection_status IN ('online', 'offline', 'never_seen')),
  internet_access    TEXT NOT NULL DEFAULT 'unknown' CHECK (internet_access IN ('unknown', 'online', 'blocked')),
  block_reason       TEXT,
  open_ports         TEXT,                               -- JSON array from the last explicit port scan
  last_scan_subnet   TEXT
);

-- Explicit column lists on both sides: robust against column order drift
-- between the old table and the rebuild.
INSERT INTO devices_new (
  id, ip, hostname, mac, vendor, mac_local, identity_ambiguous, name, category,
  trusted, first_seen_at, last_seen_at, reachable, connection_status,
  internet_access, block_reason, open_ports, last_scan_subnet
)
SELECT
  id, ip, hostname, mac, vendor, mac_local, identity_ambiguous, name, category,
  trusted, first_seen_at, last_seen_at, reachable, connection_status,
  internet_access, block_reason, open_ports, last_scan_subnet
FROM devices;

DROP TABLE devices;

ALTER TABLE devices_new RENAME TO devices;
CREATE INDEX idx_devices_last_seen ON devices(last_seen_at);

-- Well-known service seeds (labels only — see header). The port-scan surface
-- is TCP-only today, so TCP rows drive the UI labels; UDP rows are kept for
-- future discovery/flow work and honest reference.
CREATE TABLE service_seeds (
  port        INTEGER NOT NULL,
  protocol    TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (port, protocol)
);

INSERT INTO service_seeds (port, protocol, name, description) VALUES
  -- TCP: well-known services
  (21,    'tcp', 'ftp',          'File Transfer Protocol (plaintext credentials)'),
  (22,    'tcp', 'ssh',          'Secure Shell remote administration'),
  (23,    'tcp', 'telnet',       'Telnet remote login (plaintext; a risk finding in itself)'),
  (25,    'tcp', 'smtp',         'Simple Mail Transfer Protocol (mail relay)'),
  (53,    'tcp', 'dns',          'Domain Name System (TCP fallback for large responses)'),
  (80,    'tcp', 'http',         'Web server (plaintext HTTP)'),
  (110,   'tcp', 'pop3',         'Mail retrieval (plaintext)'),
  (111,   'tcp', 'rpcbind',      'ONC RPC portmapper (supports NFS)'),
  (123,   'tcp', 'ntp',          'Network Time Protocol'),
  (135,   'tcp', 'msrpc',        'Microsoft RPC endpoint mapper (Windows)'),
  (139,   'tcp', 'netbios-ssn',  'NetBIOS session service (legacy Windows sharing)'),
  (143,   'tcp', 'imap',         'Mail access (plaintext)'),
  (389,   'tcp', 'ldap',         'Directory services (plaintext)'),
  (443,   'tcp', 'https',        'Web server (HTTP over TLS)'),
  (445,   'tcp', 'smb',          'SMB / Microsoft-DS file & printer sharing'),
  (465,   'tcp', 'smtps',        'Mail submission over TLS (legacy)'),
  (515,   'tcp', 'lp',           'Line Printer Daemon (Unix printing)'),
  (548,   'tcp', 'afp',          'Apple Filing Protocol (legacy macOS sharing)'),
  (554,   'tcp', 'rtsp',         'Streaming control (IP cameras, media servers)'),
  (587,   'tcp', 'submission',   'Mail submission (STARTTLS)'),
  (623,   'tcp', 'ipmi',         'Server out-of-band management (BMC)'),
  (636,   'tcp', 'ldaps',        'Directory services over TLS'),
  (853,   'tcp', 'dns-tls',      'DNS over TLS resolver'),
  (990,   'tcp', 'ftps',         'FTP over TLS'),
  (993,   'tcp', 'imaps',        'Mail access over TLS'),
  (995,   'tcp', 'pop3s',        'Mail retrieval over TLS'),
  (1433,  'tcp', 'mssql',        'Microsoft SQL Server'),
  (1521,  'tcp', 'oracle',       'Oracle Database listener'),
  (1723,  'tcp', 'pptp',         'PPTP VPN (legacy, weak crypto)'),
  (1883,  'tcp', 'mqtt',         'MQTT broker (IoT messaging, often plaintext)'),
  (2049,  'tcp', 'nfs',          'Network File System share'),
  (2375,  'tcp', 'docker',       'Docker daemon API (plaintext, unauthenticated by default — treat an open port as a finding)'),
  (3000,  'tcp', 'grafana',      'Grafana dashboards (also common for Node dev servers — verify)'),
  (3128,  'tcp', 'squid',        'Squid proxy cache (or another proxy service)'),
  (32400, 'tcp', 'plex',         'Plex Media Server'),
  (3306,  'tcp', 'mysql',        'MySQL / MariaDB'),
  (3389,  'tcp', 'rdp',          'Remote Desktop Protocol (Windows)'),
  (5060,  'tcp', 'sip',          'SIP signalling (VoIP)'),
  (5432,  'tcp', 'postgres',     'PostgreSQL'),
  (5672,  'tcp', 'amqp',         'AMQP message broker (RabbitMQ et al.)'),
  (5900,  'tcp', 'vnc',          'VNC remote desktop'),
  (8080,  'tcp', 'http-alt',     'Alternate HTTP (dev servers, admin panels)'),
  (8443,  'tcp', 'https-alt',    'Alternate HTTPS (TLS services on non-443)'),
  (8883,  'tcp', 'mqtt-tls',     'MQTT over TLS'),
  (27017, 'tcp', 'mongodb',      'MongoDB (check authentication — often misconfigured to listen openly)'),
  -- UDP: well-known services
  (53,    'udp', 'dns',          'Domain Name System queries'),
  (67,    'udp', 'dhcp-server',  'DHCP server (BOOTP/DHCP)'),
  (69,    'udp', 'tftp',         'Trivial File Transfer Protocol (no authentication)'),
  (123,   'udp', 'ntp',          'Network Time Protocol'),
  (137,   'udp', 'netbios-ns',   'NetBIOS name service'),
  (138,   'udp', 'netbios-dgm',  'NetBIOS datagram service'),
  (161,   'udp', 'snmp',         'Simple Network Management Protocol (queries)'),
  (162,   'udp', 'snmp-trap',    'SNMP traps'),
  (500,   'udp', 'isakmp',       'IKE / IPsec key exchange'),
  (514,   'udp', 'syslog',       'Syslog (plaintext)'),
  (1194,  'udp', 'openvpn',      'OpenVPN control channel'),
  (1701,  'udp', 'l2tp',         'L2TP tunnel control'),
  (1812,  'udp', 'radius',       'RADIUS authentication'),
  (1900,  'udp', 'ssdp',         'SSDP / UPnP discovery (device announcements)'),
  (5353,  'udp', 'mdns',         'mDNS / Bonjour (local name resolution)');