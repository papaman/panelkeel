<?php
/**
 * What the panel does inside a customer's WordPress. Runs as the customer.
 *
 * The question comes as JSON on standard input. The answer follows a mark that
 * the question names, because the site's own code prints what it wants.
 */

error_reporting(E_ERROR | E_PARSE);
$question = json_decode(stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
$mark = $question['mark'];
$values = $question['values'];
$path = rtrim($question['path'], '/') . '/';
$answered = false;

function answer(array $answer): never
{
    global $mark, $answered;
    $answered = true;
    while (ob_get_level() > 0) {
        ob_end_clean();
    }
    echo "\n", $mark, json_encode($answer, JSON_INVALID_UTF8_SUBSTITUTE), "\n";
    exit(0);
}

function refuse(string $why): never
{
    answer(['error' => $why]);
}

register_shutdown_function(function () {
    global $answered, $path;
    if (!$answered) {
        $e = error_get_last();
        // Only the place: a message can hold a password.
        $where = $e ? ' in ' . str_replace($path, '', $e['file']) . ', line ' . $e['line'] : '';
        refuse("The site stopped with an error$where.");
    }
});

/** Makes the site believe that it is being visited. */
function visit(string $address): void
{
    $parts = parse_url($address) ?: [];
    $_SERVER['HTTP_HOST'] = ($parts['host'] ?? 'localhost') . (isset($parts['port']) ? ':' . $parts['port'] : '');
    $_SERVER['SERVER_NAME'] = $parts['host'] ?? 'localhost';
    $_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['REQUEST_URI'] = ($parts['path'] ?? '') . '/';
    $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
    if (($parts['scheme'] ?? '') === 'https') {
        $_SERVER['HTTPS'] = 'on';
    }
}

function check(mixed $result): mixed
{
    if (is_wp_error($result)) {
        // For a failed download, the cause.
        $more = $result->get_error_data();
        refuse('WordPress says: ' . wp_strip_all_tags($result->get_error_message() . (is_string($more) ? " $more" : '')));
    }
    return $result;
}

/**
 * Asks wordpress.org now for new versions of 'core', 'plugins' or 'themes'. WordPress says nothing when that fails,
 * and then everything looks up to date.
 */
function ask_for_updates(string $what): bool
{
    $answered = false;
    $listen = function ($response) use (&$answered): void {
        $answered = $answered || wp_remote_retrieve_response_code($response) === 200;
    };
    add_action('http_api_debug', $listen);
    if ($what === 'core') {
        wp_version_check([], true);
    } else {
        // Otherwise it asks only twice a day.
        $before = get_site_transient("update_$what");
        delete_site_transient("update_$what");
        $what === 'plugins' ? wp_update_plugins() : wp_update_themes();
        if (!$answered && $before) {
            set_site_transient("update_$what", $before);
        }
    }
    remove_action('http_api_debug', $listen);
    return $answered;
}

/** WordPress' rules for addresses without index.php, as it writes them itself. */
function write_rules(string $path): void
{
    require_once ABSPATH . 'wp-admin/includes/misc.php';
    global $wp_rewrite;
    insert_with_markers($path . '.htaccess', 'WordPress', explode("\n", $wp_rewrite->mod_rewrite_rules()));
}

function salts(): array
{
    $names = ['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'];
    return array_combine($names, array_map(fn() => bin2hex(random_bytes(32)), $names));
}

function access(array $database): array
{
    return [
        'DB_NAME' => $database['name'],
        'DB_USER' => $database['user'],
        'DB_PASSWORD' => $database['password'],
        'DB_HOST' => $database['host'],
    ];
}

function defines(array $values): string
{
    $lines = '';
    foreach ($values as $name => $value) {
        $lines .= 'define(' . var_export($name, true) . ', ' . var_export($value, true) . ");\n";
    }
    return $lines;
}

function save(string $file, string $text): void
{
    // Written beside it first, so the site never reads half a file.
    $new = $file . '.' . bin2hex(random_bytes(8));
    $old = umask(0077);
    $good = file_put_contents($new, $text) === strlen($text) && rename($new, $file);
    umask($old);
    if (!$good) {
        @unlink($new);
        refuse('The file ' . basename($file) . ' could not be written.');
    }
}

function load(string $path): void
{
    if (!is_file($path . 'wp-load.php')) {
        refuse('The folder has no WordPress any more.');
    }
    define('WP_USE_THEMES', false);
    // Starting tasks is not our job. A site that has the setting itself would warn.
    if (!str_contains((string) @file_get_contents($path . 'wp-config.php'), 'DISABLE_WP_CRON')) {
        define('DISABLE_WP_CRON', true);
    }
    ob_start();
    require $path . 'wp-load.php';
}

function connect(array $database): mysqli
{
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    // `localhost`, `host:port` or `localhost:/path/of/a/socket`.
    [$host, $rest] = array_pad(explode(':', $database['host'], 2), 2, '');
    $socket = str_starts_with($rest, '/') ? $rest : null;
    $db = mysqli_init();
    $db->real_connect($host, $database['user'], $database['password'], $database['name'], $socket ? 0 : (int) $rest, $socket);
    $db->set_charset('utf8mb4');
    $db->query("SET SESSION sql_mode = 'NO_AUTO_VALUE_ON_ZERO', foreign_key_checks = 0, unique_checks = 0");
    return $db;
}

/** Replaces the address and the folder of a site, also inside PHP's serialized values. */
final class Replacer
{
    private array $patterns = [];
    private string $newPath;

    public function __construct(string $oldAddress, private string $newAddress, string $oldPath, string $newPath)
    {
        $this->newPath = rtrim($newPath, '/');
        // Slashes can be escaped, as in JSON.
        $loose = fn(string $t) => implode('\\\\*/', array_map(fn($p) => preg_quote($p, '~'), explode('/', $t)));
        // The next letter must not continue the name: example.com is not in example.com.au.
        $end = '(?![A-Za-z0-9_-]|\.[A-Za-z0-9])';
        $old = preg_replace('~^https?://~i', '', rtrim($oldAddress, '/'));
        $this->patterns = [
            '~(?:https?:)?(\\\\*/)\\\\*/' . $loose($old) . $end . '~i' => 'address',
            '~(?:https?%3A)?%2F%2F' . preg_quote(rawurlencode($old), '~') . '(?![A-Za-z0-9_-]|\.[A-Za-z0-9])~i' => 'encoded',
            '~' . $loose(rtrim($oldPath, '/')) . $end . '~' => 'path',
        ];
    }

    public function text(string $text): string
    {
        return $this->serialized($text) ?? $this->plain($text);
    }

    private function plain(string $text): string
    {
        foreach ($this->patterns as $pattern => $kind) {
            $text = preg_replace_callback($pattern, function ($m) use ($kind) {
                if ($kind === 'encoded') {
                    return rawurlencode($this->newAddress);
                }
                $new = $kind === 'address' ? $this->newAddress : $this->newPath;
                $escape = $kind === 'address' ? substr($m[1], 0, -1) : (preg_match('~(\\\\+)/~', $m[0], $e) ? $e[1] : '');
                return str_replace('/', $escape . '/', $new);
            }, $text) ?? $text;
        }
        return $text;
    }

    /** Serialized values hold the length of each text. Without a full understanding, the value stays. */
    private function serialized(string $text): ?string
    {
        if (!preg_match('/^(?:a:\d+:\{|O:\d+:"|C:\d+:"|s:\d+:")/', $text)) {
            return null;
        }
        $new = '';
        $at = 0;
        $size = strlen($text);
        while ($at < $size) {
            if (preg_match('/\Gs:(\d+):"/', $text, $m, 0, $at)) {
                $start = $at + strlen($m[0]);
                $length = (int) $m[1];
                if (substr($text, $start + $length, 2) !== '";') {
                    return $at === 0 ? null : $text;
                }
                $value = $this->text(substr($text, $start, $length));
                $new .= 's:' . strlen($value) . ':"' . $value . '";';
                $at = $start + $length + 2;
            } elseif (preg_match('/\G(?:a:\d+:\{|O:\d+:"[^"]*":\d+:\{|E:\d+:"[^"]*";|[ibdrR]:[^;]*;|N;|\})/', $text, $m, 0, $at)) {
                $new .= $m[0];
                $at += strlen($m[0]);
            } else {
                return $text;
            }
        }
        return $new;
    }
}

function copy_tables(mysqli $from, mysqli $to, string $prefix, Replacer $replacer): void
{
    $tables = $from->query("SHOW FULL TABLES LIKE '" . addcslashes($from->real_escape_string($prefix), '_%') . "%'")->fetch_all();
    foreach ($tables as [$table, $kind]) {
        if ($kind !== 'BASE TABLE') {
            continue;
        }
        $name = '`' . str_replace('`', '``', $table) . '`';
        $to->query("DROP TABLE IF EXISTS $name");
        $to->query($from->query("SHOW CREATE TABLE $name")->fetch_row()[1]);
        $rows = $from->query("SELECT * FROM $name", MYSQLI_USE_RESULT);
        // Bytes that are not text: BLOB and BINARY columns. 63 is the mark for "no character set".
        $binary = array_map(
            fn($f) => $f->charsetnr === 63 && in_array($f->type, [249, 250, 251, 252, 253, 254], true),
            $rows->fetch_fields()
        );
        $batch = '';
        while ($row = $rows->fetch_row()) {
            $values = [];
            foreach ($row as $i => $value) {
                if ($value === null) {
                    $values[] = 'NULL';
                } elseif ($binary[$i]) {
                    $values[] = $value === '' ? "''" : '0x' . bin2hex($value);
                } else {
                    $values[] = "'" . $to->real_escape_string($replacer->text($value)) . "'";
                }
            }
            $line = '(' . implode(',', $values) . ')';
            if ($batch !== '' && strlen($batch) + strlen($line) > 500000) {
                $to->query("INSERT INTO $name VALUES $batch");
                $batch = '';
            }
            $batch .= ($batch === '' ? '' : ',') . $line;
        }
        if ($batch !== '') {
            $to->query("INSERT INTO $name VALUES $batch");
        }
        $rows->free();
    }
}

/** The configuration without the settings that the copy gets from us. */
function without_defines(string $code, array $names): string
{
    $tokens = PhpToken::tokenize($code);
    $new = '';
    for ($i = 0; $i < count($tokens); $i++) {
        if ($tokens[$i]->is(T_STRING) && strtolower($tokens[$i]->text) === 'define') {
            $j = $i + 1;
            $words = [];
            while ($j < count($tokens) && $tokens[$j]->text !== ';') {
                if (!$tokens[$j]->isIgnorable()) {
                    $words[] = $tokens[$j]->text;
                }
                $j++;
            }
            if (in_array(trim($words[1] ?? '', '\'"'), $names, true)) {
                // An empty statement, because it can stand behind an `if`.
                $new .= ';';
                $i = $j;
                continue;
            }
        }
        $new .= $tokens[$i]->text;
    }
    // Most of the empty statements are not needed.
    return preg_replace('/(?<=;\n)(?:;\n)+/', '', $new);
}

switch ($question['action']) {
    case 'install':
        $config = "<?php\n" . defines(access($values['database'])) . defines(['DB_CHARSET' => 'utf8mb4', 'DB_COLLATE' => ''])
            . defines(salts())
            // PHP runs as the owner of the files, so WordPress can write them itself.
            . defines(['FS_METHOD' => 'direct', 'WP_DEBUG' => false])
            . "\n\$table_prefix = 'wp_';\n\nif (!defined('ABSPATH')) {\n    define('ABSPATH', __DIR__ . '/');\n}\n\nrequire_once ABSPATH . 'wp-settings.php';\n";
        save($path . 'wp-config.php', $config);
        visit($values['address']);
        define('WP_INSTALLING', true);
        define('WP_SITEURL', $values['address']);
        // WordPress would send a mail with the address of the site. The screen shows it already.
        function wp_new_blog_notification(): void
        {
        }
        load($path);
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        require_once ABSPATH . 'wp-admin/includes/translation-install.php';
        if (is_blog_installed()) {
            refuse('The database has a WordPress already.');
        }
        $language = $values['language'];
        if ($language !== '' && $language !== 'en_US') {
            if (wp_download_language_pack($language) === false) {
                refuse('WordPress could not download this language.');
            }
            load_default_textdomain($language);
        }
        check(wp_install($values['title'], $values['user'], $values['email'], true, '', wp_slash($values['password']), $language));
        global $wp_rewrite, $wp_version;
        $wp_rewrite->init();
        $wp_rewrite->set_permalink_structure('/%postname%/');
        $wp_rewrite->flush_rules(false);
        write_rules($path);
        answer(['version' => $wp_version]);

    case 'inspect':
        load($path);
        require_once ABSPATH . 'wp-admin/includes/admin.php';
        $checked = array_map('ask_for_updates', ['core', 'plugins', 'themes']);
        global $wp_version;
        $core = array_values(array_filter(get_core_updates() ?: [], fn($u) => $u->response === 'upgrade'));
        $new = get_site_transient('update_plugins')->response ?? [];
        $plugins = [];
        foreach (get_plugins() as $file => $p) {
            $plugins[] = [
                'name' => $p['Name'] ?: $file,
                'version' => $p['Version'],
                'active' => is_plugin_active($file),
                'update' => isset($new[$file]) ? (string) $new[$file]->new_version : null,
            ];
        }
        $new = get_site_transient('update_themes')->response ?? [];
        $themes = [];
        foreach (wp_get_themes() as $name => $t) {
            $themes[] = [
                'name' => (string) $t->get('Name'),
                'version' => (string) $t->get('Version'),
                'active' => $name === get_stylesheet(),
                'update' => isset($new[$name]) ? (string) $new[$name]['new_version'] : null,
            ];
        }
        answer([
            'title' => wp_specialchars_decode(get_option('blogname'), ENT_QUOTES),
            'address' => home_url(),
            'version' => $wp_version,
            'update' => $core ? (string) $core[0]->version : null,
            'checked' => !in_array(false, $checked, true),
            'plugins' => $plugins,
            'themes' => $themes,
            'administrators' => array_values(get_users(['role' => 'administrator', 'fields' => 'user_login', 'orderby' => 'ID'])),
            'hidden' => !get_option('blog_public'),
        ]);

    case 'update-core':
    case 'update-plugins':
    case 'update-themes':
        load($path);
        // The site may define FS_METHOD itself.
        add_filter('filesystem_method', fn() => 'direct');
        require_once ABSPATH . 'wp-admin/includes/admin.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        $skin = new Automatic_Upgrader_Skin();
        if (!ask_for_updates(substr($question['action'], strlen('update-')))) {
            refuse('wordpress.org did not answer the question for new versions.');
        }
        if ($question['action'] === 'update-core') {
            $offers = array_values(array_filter(get_core_updates() ?: [], fn($u) => $u->response === 'upgrade'));
            if ($offers) {
                check((new Core_Upgrader($skin))->upgrade($offers[0]));
            }
            answer([]);
        }
        $plugins = $question['action'] === 'update-plugins';
        $new = array_keys(get_site_transient($plugins ? 'update_plugins' : 'update_themes')->response ?? []);
        if ($new) {
            $upgrader = $plugins ? new Plugin_Upgrader($skin) : new Theme_Upgrader($skin);
            $results = $upgrader->bulk_upgrade($new);
            $failed = array_filter($new, fn($n) => !is_array($results) || empty($results[$n]) || is_wp_error($results[$n]));
            if ($failed) {
                fwrite(STDERR, wp_strip_all_tags(implode("\n", $skin->get_upgrade_messages())) . "\n");
                refuse('These could not be updated: ' . implode(', ', array_map(fn($n) => explode('/', $n)[0], $failed)) . '.');
            }
        }
        answer([]);

    case 'update-tables':
        load($path);
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        wp_upgrade();
        answer([]);

    case 'sign-in':
        load($path);
        $user = $values['user'] !== null
            ? get_user_by('login', $values['user'])
            : (get_users(['role' => 'administrator', 'orderby' => 'ID', 'number' => 1])[0] ?? false);
        if (!$user) {
            refuse($values['user'] !== null ? 'The site has no user with this name.' : 'The site has no administrator.');
        }
        // Deleting it comes first, and only one visitor can succeed with that.
        $code = '<?php' . "\n" . 'if (!@unlink(__FILE__) || time() > ' . (time() + 60) . ") {\n"
            . "    http_response_code(410);\n    exit('This address has been used or is too old. Ask the panel for a new one.');\n}\n"
            . "require __DIR__ . '/wp-load.php';\n"
            . '$user = get_user_by(\'id\', ' . (int) $user->ID . ");\n"
            . "if (!\$user) {\n    exit('This user is gone.');\n}\n"
            . "nocache_headers();\nheader('Referrer-Policy: no-referrer');\n"
            . "wp_set_current_user(\$user->ID);\nwp_set_auth_cookie(\$user->ID, false, is_ssl());\n"
            . "do_action('wp_login', \$user->user_login, \$user);\nwp_safe_redirect(admin_url());\n";
        save($path . basename($values['file']), $code);
        answer(['address' => site_url()]);

    case 'copy':
        // Stops WordPress after the database, before any plugin.
        define('SHORTINIT', true);
        load($path);
        global $wpdb, $table_prefix;
        if (is_multisite()) {
            refuse('This WordPress is a network of sites. The panel cannot copy those.');
        }
        $to = rtrim($values['to'], '/') . '/';
        $source = connect(['name' => DB_NAME, 'user' => DB_USER, 'password' => DB_PASSWORD, 'host' => DB_HOST]);
        $target = connect($values['database']);
        $prefix = $target->real_escape_string($table_prefix);
        $option = fn($n) => $source->query("SELECT option_value FROM `{$table_prefix}options` WHERE option_name = '$n'")->fetch_row()[0] ?? '';
        $home = defined('WP_HOME') ? WP_HOME : $option('home');
        if ($home === '') {
            refuse('The site has no address in its database.');
        }
        if (rtrim($home, '/') !== rtrim(defined('WP_SITEURL') ? WP_SITEURL : $option('siteurl'), '/')) {
            refuse('The files of this WordPress are in another folder than its pages. The panel cannot copy that.');
        }
        $replacer = new Replacer($home, $values['address'], $path, $to);

        $ours = access($values['database']) + salts() + [
            'WP_ENVIRONMENT_TYPE' => 'staging',
            // Its planned tasks could write to real customers.
            'DISABLE_WP_CRON' => true,
            'WP_CACHE' => false,
        ];
        $code = without_defines(file_get_contents($path . 'wp-config.php'), [...array_keys($ours), 'WP_HOME', 'WP_SITEURL', 'DOMAIN_CURRENT_SITE', 'COOKIE_DOMAIN']);
        $count = 0;
        $code = preg_replace_callback('/^\s*<\?php\s/', fn() => "<?php\n" . defines($ours), $code, 1, $count);
        if ($count !== 1) {
            refuse('The wp-config.php of the site does not begin with PHP, so it cannot be copied.');
        }
        save($to . 'wp-config.php', $replacer->text($code));

        copy_tables($source, $target, $table_prefix, $replacer);
        $set = $target->prepare("UPDATE `{$table_prefix}options` SET option_value = ? WHERE option_name = ?");
        foreach (['home' => $values['address'], 'siteurl' => $values['address'], 'blog_public' => '0'] as $name => $value) {
            $set->bind_param('ss', $value, $name);
            $set->execute();
        }
        answer([]);

    case 'database':
        define('SHORTINIT', true);
        load($path);
        answer(['name' => DB_NAME]);

    case 'finish-copy':
        // Leaves the plugins out.
        define('WP_INSTALLING', true);
        load($path);
        global $wp_rewrite;
        $wp_rewrite->init();
        if ($wp_rewrite->using_mod_rewrite_permalinks()) {
            write_rules($path);
        }
        answer([]);
}
refuse('This action is not known.');
