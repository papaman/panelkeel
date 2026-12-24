<?php
// Written by the panel. Changes here are overwritten.
// Opens Adminer for one account's PostgreSQL databases, without a sign-in form:
// the database server knows the system user that runs this.
$account = getenv('PANELKEEL_ACCOUNT');
if (!is_string($account) || $account === '') {
    http_response_code(404);
    exit;
}
// One server and one user. Adminer would connect anywhere else that the address names.
foreach (['server', 'sqlite', 'sqlite2', 'oracle', 'mssql', 'mongo', 'elastic', 'auth'] as $other) {
    unset($_GET[$other], $_POST[$other]);
}
$_GET['pgsql'] = '';
$_GET['username'] = $account;

function adminer_object()
{
    class PanelKeelAdminer extends Adminer
    {
        function __construct()
        {
            $_SESSION['pwds']['pgsql'][''][$_GET['username']] = '';
        }

        function name()
        {
            return 'PostgreSQL';
        }

        function credentials()
        {
            return [getenv('PANELKEEL_PG_SERVER'), getenv('PANELKEEL_ACCOUNT'), ''];
        }

        function login($login, $password)
        {
            return true;
        }

        function serverName($server)
        {
            return 'PostgreSQL';
        }

        // Only what the account can open. The server would list every name.
        function databases($flush = true)
        {
            return get_vals("SELECT datname FROM pg_database WHERE datallowconn AND has_database_privilege(datname, 'CONNECT') ORDER BY datname");
        }

        function head()
        {
            // Adminer would ask its makers' website for new versions.
            echo script('verifyVersion = function () {};');
            // Leaving is done in the panel.
            echo '<style>.logout { display: none; }</style>';
            return true;
        }

        function importServerPath()
        {
            return false;
        }
    }

    return new PanelKeelAdminer();
}

// Its own files name their version, and load without a database.
if (!isset($_GET['file']) && (!isset($_GET['db']) || $_GET['db'] === '')) {
    http_response_code(404);
    exit('Open a database in the panel.');
}
require '/usr/share/adminer/adminer.php';
