<?php

// Installed by the panel's setup. Changes here are overwritten.
// What differs between servers is in local.php beside this file.

$config = require __DIR__ . '/local.php';

// Each mailbox has a file of its own for contacts, settings and sessions. It goes
// with the mailbox, and a mistake in the program cannot mix up two of them.
$store = $_SERVER['PANELKEEL_STORE'] ?? getenv('PANELKEEL_STORE');
if (!preg_match('/^[0-9a-f]{64}$/D', (string) $store)) {
    exit('No mailbox.');
}
$config['db_dsnw'] = "sqlite:////var/lib/panelkeel-webmail/data/{$store}.db?mode=0600";

$config['plugins'] = ['panelkeel', 'archive', 'markasjunk', 'zipdownload'];
$config['product_name'] = 'Webmail';
$config['enable_installer'] = false;

// The servers are on this machine, so the name in their certificate says nothing.
$config['imap_auth_type'] = 'PLAIN';
$config['imap_delimiter'] = '.';
$config['smtp_auth_type'] = 'PLAIN';
$config['smtp_helo_host'] = 'localhost';
$config['smtp_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];
$config['login_rate_limit'] = 0;

$config['drafts_mbox'] = 'INBOX.Drafts';
$config['sent_mbox'] = 'INBOX.Sent';
$config['trash_mbox'] = 'INBOX.Trash';
$config['junk_mbox'] = 'INBOX.spam';
$config['archive_mbox'] = 'INBOX.Archive';

$config['cipher_method'] = 'AES-256-CBC';
$config['request_path'] = 'PANELKEEL_PATH';
// Like the panel's own cookie: it never reaches a website on the same name.
$config['session_path'] = $_SERVER['PANELKEEL_PATH'] ?? null;
$config['session_samesite'] = 'Strict';
$config['session_lifetime'] = 30;

$config['log_dir'] = '/var/log/panelkeel-webmail/';
$config['temp_dir'] = '/var/lib/panelkeel-webmail/temp/';
$config['temp_dir_ttl'] = '13h';
$config['mime_types'] = '/etc/mime.types';
$config['max_message_size'] = '50M';
$config['http_client'] = ['allow_redirects' => false, 'timeout' => 1];
$config['keyservers'] = [];
$config['default_charset'] = 'UTF-8';
