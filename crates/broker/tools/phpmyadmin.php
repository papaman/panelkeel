<?php
// Written by the panel. Changes here are overwritten.
// Only for the panel's own PHP processes, which set these variables. Another
// installation of phpMyAdmin on this server keeps its settings.
$panelkeel = getenv('PANELKEEL_ACCOUNT');
if (is_string($panelkeel) && $panelkeel !== '') {
    // Set if the databases are on another machine.
    $panelkeelHost = getenv('PANELKEEL_DB_HOST');
    $panelkeelFar = is_string($panelkeelHost) && $panelkeelHost !== '';
    $cfg['Servers'] = [
        1 => [
            'auth_type' => 'config',
            'host' => $panelkeelFar ? $panelkeelHost : 'localhost',
            'port' => $panelkeelFar ? getenv('PANELKEEL_DB_PORT') : '',
            'socket' => $panelkeelFar ? '' : getenv('PANELKEEL_DB_SOCKET'),
            // The server on this machine knows the system user that runs this, so there is no password.
            'user' => $panelkeel,
            'password' => $panelkeelFar ? getenv('PANELKEEL_DB_PASSWORD') : '',
            'AllowNoPassword' => !$panelkeelFar,
            'compress' => false,
            'hide_db' => '^(information_schema|performance_schema)$',
            // No storage of settings in a database.
            'controluser' => '',
            'controlpass' => '',
            'pmadb' => '',
        ],
    ];
    $i = 1;
    $cfg['ServerDefault'] = 1;
    $cfg['AllowArbitraryServer'] = false;
    $cfg['PmaNoRelation_DisableWarning'] = true;
    $cfg['ZeroConf'] = false;
    $cfg['UploadDir'] = '';
    $cfg['SaveDir'] = '';
    $cfg['TempDir'] = getenv('PANELKEEL_DB_TEMP');
    // It would ask its makers' website.
    $cfg['VersionCheck'] = false;
    $cfg['SendErrorReports'] = 'never';
    // The panel does these, and keeps its record.
    $cfg['ShowCreateDb'] = false;
    $cfg['ShowChgPassword'] = false;
    $cfg['AllowUserDropDatabase'] = false;
    $cfg['ShowPhpInfo'] = false;
}
