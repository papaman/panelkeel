<?php
/**
 * Sells hosting accounts on servers with PanelKeel.
 *
 * Written from the public documentation for module developers. What each
 * function has to do: https://developers.whmcs.com/provisioning-modules/
 *
 * @license MIT
 */

if (!defined('WHMCS')) {
    die('This file cannot be opened directly.');
}

require_once __DIR__ . '/lib/Client.php';

use WHMCS\Database\Capsule;
use WHMCS\Module\Server\CustomAction;
use WHMCS\Module\Server\CustomActionCollection;
use WHMCS\Module\Server\Panelkeel\Client;
use WHMCS\Module\Server\Panelkeel\Problem;

/** What a token needs to sell hosting accounts. */
const PANELKEEL_PRIVILEGES = [
    'create-acct', 'create-user-session', 'kill-acct', 'list-accts', 'list-pkgs', 'passwd', 'suspend-acct', 'upgrade-account',
];

/** What it needs besides to sell reseller accounts. The server's own privilege, much less than “all”. */
const PANELKEEL_RESELLERS = 'panelkeel-resellers';
/** And to know the traffic. */
const PANELKEEL_TRAFFIC = 'show-bandwidth';

const PANELKEEL_MB = 1048576;

function panelkeel_MetaData()
{
    return [
        'DisplayName' => 'PanelKeel',
        'APIVersion' => '1.1',
        'RequiresServer' => true,
        'DefaultSSLPort' => (string) Client::PORT,
        'ServiceSingleSignOnLabel' => 'Open the hosting panel',
        'AdminSingleSignOnLabel' => 'Open PanelKeel',
        'ListAccountsUniqueIdentifierDisplayName' => 'User name',
        'ListAccountsUniqueIdentifierField' => 'username',
        'ListAccountsProductField' => 'configoption1',
    ];
}

/** The position of an option is its name in $params: the first is configoption1. */
function panelkeel_ConfigOptions()
{
    return [
        'Package' => [
            'Type' => 'text',
            'Size' => '25',
            'Loader' => 'panelkeel_Packages',
            'SimpleMode' => true,
            'Description' => 'A package of the server. It sets the limits of the account.',
        ],
        'Reseller privileges' => [
            'Type' => 'text',
            'Size' => '25',
            'Loader' => 'panelkeel_PrivilegeLists',
            'SimpleMode' => true,
            'Description' => 'Only for reseller accounts: a list of privileges that was saved on the server.',
        ],
        'Reseller accounts' => [
            'Type' => 'text',
            'Size' => '10',
            'SimpleMode' => true,
            'Description' => 'How many accounts a reseller may have. Empty for no limit.',
        ],
        'Reseller disk space' => [
            'Type' => 'text',
            'Size' => '10',
            'SimpleMode' => true,
            'Description' => 'MB for all accounts of a reseller together. Empty for no limit.',
        ],
        'Reseller traffic' => [
            'Type' => 'text',
            'Size' => '10',
            'SimpleMode' => true,
            'Description' => 'MB in a month for all accounts of a reseller together. Needed together with the disk space.',
        ],
        'Reseller overselling' => [
            'Type' => 'yesno',
            'SimpleMode' => true,
            'Description' => 'Count what the accounts of a reseller use, not what their packages promise.',
        ],
        'Remove customers of a reseller' => [
            'Type' => 'yesno',
            'SimpleMode' => true,
            'Description' => 'When a reseller account is terminated, DELETE all accounts that the reseller made, with their files, mail and databases. Otherwise a reseller who still has accounts is not removed.',
        ],
    ];
}

/** The choices for the option “Package”. */
function panelkeel_Packages(array $params)
{
    $names = array_column((new Client($params))->call('listpkgs')['pkg'] ?? [], 'name');
    return array_combine($names, $names);
}

/** The choices for the option “Reseller privileges”. A token that sells no resellers cannot read them. */
function panelkeel_PrivilegeLists(array $params)
{
    $client = new Client($params);
    $names = panelkeel_may($client, PANELKEEL_RESELLERS) ? array_column($client->call('listacls')['acl'] ?? [], 'name') : [];
    return ['' => 'None'] + array_combine($names, $names);
}

function panelkeel_TestConnection(array $params)
{
    try {
        $missing = array_diff(PANELKEEL_PRIVILEGES, panelkeel_privileges(new Client($params)));
        if ($missing) {
            throw new Problem('The connection works, but the token lacks these privileges: ' . implode(', ', $missing) . '.');
        }
        return ['success' => true, 'error' => ''];
    } catch (\Exception $e) {
        return ['success' => false, 'error' => $e->getMessage()];
    }
}

function panelkeel_CreateAccount(array $params)
{
    return panelkeel_run('CreateAccount', $params, function ($call) use ($params) {
        $package = panelkeel_package($params);
        $reseller = panelkeel_sells_reseller($params) ? panelkeel_reseller_settings($params) : null;
        if ($reseller) {
            panelkeel_check_list($call, $reseller['list']);
        }
        $call('createacct', [
            'username' => $params['username'],
            'domain' => $params['domain'],
            'password' => $params['password'],
            'contactemail' => $params['clientsdetails']['email'] ?? '',
            'plan' => $package,
            'showpass' => 0,
        ], 300);
        if (!$reseller) {
            return;
        }
        try {
            $call('setupreseller', ['user' => $params['username']]);
            panelkeel_apply($call, $params['username'], $reseller);
        } catch (\Exception $e) {
            // This order made the account a moment ago, so nothing of anybody is in it.
            try {
                $call('removeacct', ['username' => $params['username']], 300);
            } catch (\Exception $again) {
                throw new Problem("{$e->getMessage()} The account “{$params['username']}” is on the server, but it is not complete and could not be removed: {$again->getMessage()}");
            }
            throw new Problem("{$e->getMessage()} The account was removed again.");
        }
    });
}

function panelkeel_SuspendAccount(array $params)
{
    return panelkeel_run('SuspendAccount', $params, function ($call) use ($params) {
        $user = $params['username'];
        $reason = trim($params['suspendreason'] ?? '') ?: 'Suspended by the billing system';
        if (panelkeel_is_reseller($call, $params)) {
            // The name marks the accounts that are closed because of the reseller, see UnsuspendAccount.
            $call('suspendreseller', ['user' => $user, 'reason' => "{$reason} (reseller {$user})"], 900);
        } else {
            $call('suspendacct', ['user' => $user, 'reason' => $reason]);
        }
    });
}

function panelkeel_UnsuspendAccount(array $params)
{
    return panelkeel_run('UnsuspendAccount', $params, function ($call) use ($params) {
        $user = $params['username'];
        $failed = [];
        if (panelkeel_is_reseller($call, $params)) {
            // Not “unsuspendreseller”: it also opens customers whom the reseller had suspended before.
            $why = panelkeel_account($call, $user)['suspendreason'];
            $all = $call('listaccts', ['searchtype' => 'owner', 'searchmethod' => 'exact', 'search' => $user], 300)['acct'] ?? [];
            foreach ($all as $account) {
                if ($account['owner'] !== $user || $account['user'] === $user || empty($account['suspended']) || $account['suspendreason'] !== $why) {
                    continue;
                }
                try {
                    $call('unsuspendacct', ['user' => $account['user']]);
                } catch (\Exception $e) {
                    $failed[] = "{$account['user']}: {$e->getMessage()}";
                }
            }
        }
        // The reseller comes last, so that a run that broke off can be repeated.
        $call('unsuspendacct', ['user' => $user]);
        if ($failed) {
            throw new Problem('The reseller is active again, but not every customer: ' . implode(' ', $failed));
        }
    });
}

function panelkeel_TerminateAccount(array $params)
{
    return panelkeel_run('TerminateAccount', $params, function ($call) use ($params) {
        $user = $params['username'];
        if (!panelkeel_on($params, 7) || !panelkeel_is_reseller($call, $params)) {
            // The server refuses this for a reseller who has customers.
            $call('removeacct', ['username' => $user], 300);
            return;
        }
        // Deletes many websites, so it must be the account that was sold and not one with the same name.
        $domain = panelkeel_account($call, $user)['domain'];
        if (strcasecmp($domain, trim($params['domain'] ?? '')) !== 0) {
            throw new Problem("The account “{$user}” on the server has the domain {$domain}, not the one of this service. Nothing was removed.");
        }
        $rows = $call('terminatereseller', ['user' => $user, 'terminatereseller' => 1], 900)['acct'] ?? [];
        // The call as a whole succeeds even if some accounts stay.
        $failed = array_filter($rows, function ($row) {
            return empty($row['result']);
        });
        if ($failed || !$rows) {
            throw new Problem('Not everything was removed. ' . implode(' ', array_map(function ($row) {
                return "{$row['user']}: {$row['reason']}";
            }, $failed)));
        }
    });
}

function panelkeel_ChangePassword(array $params)
{
    return panelkeel_run('ChangePassword', $params, function ($call) use ($params) {
        $call('passwd', ['user' => $params['username'], 'password' => $params['password']]);
    });
}

/** Also after a change from one product to another, which can be of another type. */
function panelkeel_ChangePackage(array $params)
{
    return panelkeel_run('ChangePackage', $params, function ($call) use ($params) {
        $user = $params['username'];
        $package = panelkeel_package($params);
        if (panelkeel_sells_reseller($params)) {
            $reseller = panelkeel_reseller_settings($params);
            panelkeel_check_list($call, $reseller['list']);
            if (!panelkeel_is_reseller($call, $params)) {
                $call('setupreseller', ['user' => $user]);
            }
            panelkeel_apply($call, $user, $reseller);
        } elseif (!empty($call('myprivs')['privileges'][0][PANELKEEL_RESELLERS]) && in_array($user, $call('listresellers')['reseller'] ?? [], true)) {
            // Customers of the reseller would be left with nobody, or the rights would stay for nothing.
            throw new Problem("“{$user}” is a reseller on the server. Take that status away there first, then change to a product for hosting.");
        }
        $call('changepackage', ['user' => $user, 'pkg' => $package]);
    });
}

/** For customers, and for administrators who help them. A reseller comes to the management of the customers. */
function panelkeel_ServiceSingleSignOn(array $params)
{
    // Chooses between the two buttons of panelkeel_ClientArea. It opens nothing that the service does not have.
    $own = ($_GET['panelkeel'] ?? '') === 'account';
    return panelkeel_sells_reseller($params) && !$own ? panelkeel_ManageCustomers($params) : panelkeel_OpenAccount($params);
}

function panelkeel_OpenAccount(array $params)
{
    return panelkeel_session($params, (string) ($params['username'] ?? ''), 'cpaneld');
}

function panelkeel_ManageCustomers(array $params)
{
    return panelkeel_session($params, (string) ($params['username'] ?? ''), 'whostmgrd');
}

/** The page of the service, where the billing system shows no button of its own for signing in. */
function panelkeel_ClientArea(array $params)
{
    if (($params['status'] ?? 'Active') !== 'Active') {
        return '';
    }
    $address = panelkeel_address($params);
    $reseller = panelkeel_sells_reseller($params);
    return ['templatefile' => 'clientarea', 'vars' => [
        'panelkeel_address' => $reseller ? "{$address}&panelkeel=account" : $address,
        'panelkeel_customers' => $reseller ? $address : '',
    ]];
}

/** The same button on the customer's home page. Older versions do not have it. */
function panelkeel_CustomActions(array $params)
{
    $actions = new CustomActionCollection();
    $add = function ($label, $function) use ($actions, $params) {
        $actions->add(CustomAction::factory('panelkeel', $label, $function, [$params], ['productsso'], true));
    };
    if (panelkeel_sells_reseller($params)) {
        $add('Manage your customers', 'panelkeel_ManageCustomers');
    }
    $add(panelkeel_MetaData()['ServiceSingleSignOnLabel'], 'panelkeel_OpenAccount');
    return $actions;
}

/** The billing system's own page that calls panelkeel_ServiceSingleSignOn. */
function panelkeel_address(array $params)
{
    return 'clientarea.php?action=productdetails&id=' . (int) ($params['serviceid'] ?? 0) . '&dosinglesignon=1';
}

function panelkeel_AdminSingleSignOn(array $params)
{
    try {
        return panelkeel_session($params, (new Client($params))->user(), 'whostmgrd');
    } catch (\Exception $e) {
        return ['success' => false, 'errorMsg' => $e->getMessage()];
    }
}

/** Daily: what each account of the server uses, in megabytes. A limit of 0 means none. */
function panelkeel_UsageUpdate(array $params)
{
    $note = function ($text) use ($params) {
        logModuleCall('panelkeel', 'UsageUpdate', ['server' => $params['serverid'] ?? ''], $text, '', []);
    };
    try {
        $client = new Client($params);
        $has = panelkeel_privileges($client);
        $usage = [];
        foreach ($client->call('listaccts', [], 300)['acct'] ?? [] as $account) {
            // The user name stays the same when a customer changes the domain.
            $usage[$account['user']] = [
                'owner' => $account['owner'],
                'diskusage' => (int) $account['diskused'],
                'disklimit' => (int) $account['disklimit'],
            ];
        }
        $traffic = in_array(PANELKEEL_TRAFFIC, $has, true);
        if ($traffic) {
            // In bytes, for this month.
            foreach ($client->call('showbw', [], 300)['acct'] ?? [] as $account) {
                if (isset($usage[$account['user']])) {
                    $usage[$account['user']]['bwusage'] = (int) round($account['totalbytes'] / PANELKEEL_MB);
                    $usage[$account['user']]['bwlimit'] = (int) round($account['limit'] / PANELKEEL_MB);
                }
            }
        } else {
            $note('The traffic is not known, because the token lacks the privilege “' . PANELKEEL_TRAFFIC . '”.');
        }
        $resellers = in_array(PANELKEEL_RESELLERS, $has, true) ? $client->call('listresellers')['reseller'] ?? [] : [];
        $rows = $usage;
        foreach (array_intersect($resellers, array_keys($usage)) as $reseller) {
            $limits = $client->call('panelkeel_reseller', ['user' => $reseller])['reseller']['resources'] ?? null;
            $rows[$reseller] = panelkeel_sum($usage, $reseller, $limits);
        }
        foreach ($rows as $user => $row) {
            unset($row['owner']);
            Capsule::table('tblhosting')->where('server', $params['serverid'])->where('username', $user)
                ->update($row + ['lastupdate' => Capsule::raw('now()')]);
        }
    } catch (\Exception $e) {
        $note($e->getMessage());
    }
}

/**
 * A reseller uses what the own account and those of the customers use. The
 * limit is that of the own package and what the reseller has for customers.
 */
function panelkeel_sum(array $usage, $reseller, $limits)
{
    $own = $usage[$reseller];
    $sum = $own;
    foreach ($usage as $user => $row) {
        if ($row['owner'] === $reseller && $user !== $reseller) {
            $sum['diskusage'] += $row['diskusage'];
            if (isset($sum['bwusage'], $row['bwusage'])) {
                $sum['bwusage'] += $row['bwusage'];
            }
        }
    }
    foreach (['disklimit' => 'disk_mb', 'bwlimit' => 'bandwidth_mb'] as $column => $limit) {
        if (isset($own[$column])) {
            // Without one of the two there is no limit. An account that owns itself counts among the customers.
            $mine = $own['owner'] === $reseller ? 0 : $own[$column];
            $sum[$column] = $limits && ($mine || $own['owner'] === $reseller) ? $mine + (int) $limits[$limit] : 0;
        }
    }
    return $sum;
}

/** For the comparison of the server with the billing system. */
function panelkeel_ListAccounts(array $params)
{
    try {
        $client = new Client($params);
        // Accounts of a reseller's customers are not services here. The comparison would offer to import them.
        $all = array_filter($client->call('listaccts', [], 300)['acct'] ?? [], function ($account) use ($client) {
            return in_array($account['owner'], [$client->user(), $account['user']], true);
        });
        $accounts = array_map(function ($account) {
            $active = empty($account['suspended']);
            return [
                'email' => $account['email'],
                'username' => $account['user'],
                'domain' => $account['domain'],
                'uniqueIdentifier' => $account['user'],
                'product' => $account['plan'],
                'primaryip' => $account['ip'],
                'created' => date('Y-m-d H:i:s', (int) $account['unix_startdate']),
                'status' => $active ? \WHMCS\Service\Status::ACTIVE : \WHMCS\Service\Status::SUSPENDED,
            ];
        }, array_values($all));
        return ['success' => true, 'accounts' => $accounts];
    } catch (\Exception $e) {
        return ['success' => false, 'error' => $e->getMessage()];
    }
}

// ---- resellers ----

function panelkeel_sells_reseller(array $params)
{
    return ($params['producttype'] ?? '') === 'reselleraccount';
}

/** Whether this is a service for a reseller, and the account still one on the server. */
function panelkeel_is_reseller(callable $call, array $params)
{
    return panelkeel_sells_reseller($params) && in_array($params['username'], $call('listresellers')['reseller'] ?? [], true);
}

/** What the product says about its resellers. */
function panelkeel_reseller_settings(array $params)
{
    $number = function ($option, $name) use ($params) {
        $text = trim((string) ($params["configoption{$option}"] ?? ''));
        // “0” could mean none or no limit.
        if ($text !== '' && !preg_match('/^[1-9][0-9]{0,11}$/', $text)) {
            throw new Problem("“{$name}” in the module settings of the product must be a whole number above 0, or empty for no limit.");
        }
        return $text;
    };
    $settings = [
        'list' => trim((string) ($params['configoption2'] ?? '')),
        'accounts' => $number(3, 'Reseller accounts'),
        'disk' => $number(4, 'Reseller disk space'),
        'traffic' => $number(5, 'Reseller traffic'),
        'oversell' => panelkeel_on($params, 6) ? 1 : 0,
    ];
    if ($settings['list'] === '') {
        throw new Problem('Choose a list of reseller privileges in the module settings of the product.');
    }
    if (($settings['disk'] === '') !== ($settings['traffic'] === '')) {
        throw new Problem('In the module settings of the product, fill in both the disk space and the traffic of resellers, or neither.');
    }
    return $settings;
}

/** Before anything is changed. */
function panelkeel_check_list(callable $call, $list)
{
    if (!in_array($list, array_column($call('listacls')['acl'] ?? [], 'name'), true)) {
        throw new Problem("The server has no list of privileges named “{$list}”.");
    }
}

/** Limits first, so that a reseller never has the privileges without them. */
function panelkeel_apply(callable $call, $user, array $settings)
{
    // This call sets all limits, so those that only the server knows have to come with it.
    $now = $call('panelkeel_reseller', ['user' => $user])['reseller'];
    $limits = [
        'user' => $user,
        'enable_package_limits' => (int) $now['package_limits'],
        'enable_package_limit_numbers' => (int) $now['package_limit_numbers'],
    ];
    if ($settings['accounts'] !== '') {
        $limits += ['enable_account_limit' => 1, 'account_limit' => $settings['accounts']];
    }
    if ($settings['disk'] !== '') {
        $limits += [
            'enable_resource_limits' => 1,
            'diskspace_limit' => $settings['disk'],
            'bandwidth_limit' => $settings['traffic'],
            'enable_overselling' => $settings['oversell'],
            'enable_overselling_diskspace' => $settings['oversell'],
            'enable_overselling_bandwidth' => $settings['oversell'],
        ];
    }
    $call('setresellerlimits', $limits);
    $call('setacls', ['reseller' => $user, 'acllist' => $settings['list']]);
}

// ---- helpers ----

function panelkeel_package(array $params)
{
    if (trim($params['configoption1'] ?? '') === '') {
        throw new Problem('Choose a package in the module settings of the product.');
    }
    return $params['configoption1'];
}

/** Whether a checkbox of the product is on. */
function panelkeel_on(array $params, $option)
{
    return in_array($params["configoption{$option}"] ?? '', ['on', '1', 1, true], true);
}

/** @return string[] What the token may do */
function panelkeel_privileges(Client $client)
{
    return array_keys(array_filter($client->call('myprivs', [], 20)['privileges'][0] ?? []));
}

function panelkeel_may(Client $client, $privilege)
{
    return in_array($privilege, panelkeel_privileges($client), true);
}

function panelkeel_account(callable $call, $user)
{
    $found = $call('listaccts', ['searchtype' => 'user', 'searchmethod' => 'exact', 'search' => $user])['acct'] ?? [];
    if (count($found) !== 1 || $found[0]['user'] !== $user) {
        throw new Problem("The server has no account named “{$user}”.");
    }
    return $found[0];
}

/**
 * Changes an account. $work gets a function that calls the server and notes
 * each call in the module log.
 *
 * @return string “success”, or what to tell the person
 */
function panelkeel_run($action, array $params, callable $work)
{
    try {
        // An empty name must not reach a function that removes or changes something.
        if (trim($params['username'] ?? '') === '') {
            throw new Problem('The service has no user name.');
        }
        $client = new Client($params);
        $secrets = array_filter([$params['password'] ?? '', $params['serverpassword'] ?? '', $params['serveraccesshash'] ?? '']);
        $secrets = array_merge($secrets, $client->secrets());
        $work(function ($function, array $values = [], $seconds = 60) use ($action, $client, $secrets) {
            try {
                $data = $client->call($function, $values, $seconds);
            } catch (\Exception $e) {
                logModuleCall('panelkeel', $action, [$function => $values], $e->getMessage(), '', $secrets);
                throw $e;
            }
            // Questions only fill the log, so it has what was changed and what failed.
            if (!in_array($function, ['listaccts', 'listacls', 'listresellers', 'myprivs', 'panelkeel_reseller'], true)) {
                logModuleCall('panelkeel', $action, [$function => $values], $data, '', $secrets);
            }
            return $data;
        });
        return 'success';
    } catch (\Exception $e) {
        return $e->getMessage();
    }
}

/** An address that opens the panel once, without a password. It is never logged. */
function panelkeel_session(array $params, $user, $service)
{
    try {
        if (trim($user) === '') {
            throw new Problem('The service has no user name.');
        }
        $client = new Client($params);
        $data = $client->call('create_user_session', [
            'user' => $user,
            'service' => $service,
            'preferred_domain' => $client->host(),
        ]);
        return ['success' => true, 'redirectTo' => $data['url']];
    } catch (\Exception $e) {
        logModuleCall('panelkeel', 'SingleSignOn', ['user' => $user, 'service' => $service], $e->getMessage(), '', []);
        return ['success' => false, 'errorMsg' => $e->getMessage()];
    }
}
