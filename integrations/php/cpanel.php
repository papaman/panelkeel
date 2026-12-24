<?php
// The class that plugins for customers use to call the account's functions.
// SPDX-License-Identifier: MIT
//
// Written for PanelKeel from the public description of its methods. It asks the
// panel through the commands uapi and cpapi2, as the user that this page runs as.

class CPANEL
{
    private $debug = 0;
    private $log = null;
    private $result = null;
    private $user = null;

    public function __construct()
    {
    }

    public function uapi($module, $function, $args = array())
    {
        return array('cpanelresult' => $this->call('uapi', $module, $function, $args));
    }

    public function api2($module, $function, $args = array())
    {
        $answer = $this->call('cpapi2', $module, $function, $args);
        $answer = isset($answer['cpanelresult']) ? $answer : array('cpanelresult' => $answer);
        $this->result = isset($answer['cpanelresult']['data']) ? $answer['cpanelresult']['data'] : null;
        return $answer;
    }

    public function api($type, $version, $module, $function, $args = array())
    {
        if ($type === 'exec' && (string) $version === '2') {
            return $this->api2($module, $function, $args);
        }
        return $this->unsupported("api('$type', '$version', …)");
    }

    /** The data of the last API 2 function. */
    public function get_result()
    {
        return $this->result;
    }

    /** Only the tag “feature” works. Undocumented what its answer looks like. */
    public function exec($tag, $skip_return = 0)
    {
        if (preg_match('/^\W*(?:cpanel\s*)?feature\W+(\w+)/', (string) $tag, $found)) {
            $answer = array('cpanelresult' => array('data' => array('result' => $this->cpanelfeature($found[1]))));
        } else {
            $answer = $this->unsupported("the tag “{$tag}”");
        }
        return $skip_return ? null : $answer;
    }

    public function cpanelfeature($feature)
    {
        $answer = $this->uapi('Features', 'has_feature', array('name' => $feature));
        return empty($answer['cpanelresult']['result']['status']) ? 0 : 1;
    }

    /** The value of a variable of the account or the server, as text. */
    public function cpanelprint($variable)
    {
        $name = trim((string) $variable, " \"'");
        if (preg_match('/^\$(\w+)\{\s*[\'"]?([^\'"}]*)[\'"]?\s*\}$/', $name, $found)) {
            return $this->entry($found[1], $found[2]);
        }
        switch ($name) {
            case '$user':
                return $this->about('user');
            case '$homedir':
            case '$abshomedir':
                return $this->about('home');
            case '$ip':
                return $this->about('ip');
            case '$hostname':
                return php_uname('n');
            case '$httphost':
                return isset($_SERVER['HTTP_HOST']) ? preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST']) : '';
            case '$basefile':
                return isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
            case '$basedir':
                return isset($_SERVER['SCRIPT_FILENAME']) ? dirname($_SERVER['SCRIPT_FILENAME']) : '';
            case '$lang':
                return 'en';
            case '$random':
                return (string) random_int(0, PHP_INT_MAX);
        }
        $this->unsupported("the variable {$name}");
        return '';
    }

    public function fetch($variable)
    {
        return array('cpanelresult' => array('data' => array('result' => $this->cpanelprint($variable))));
    }

    /** One value, or two with an operator between them. */
    public function cpanelif($condition)
    {
        $condition = trim((string) $condition);
        if (strncmp($condition, '!', 1) === 0) {
            return $this->cpanelif(substr($condition, 1)) ? 0 : 1;
        }
        $value = function ($text) {
            $text = trim($text);
            return strncmp($text, '$', 1) === 0 ? $this->cpanelprint($text) : trim($text, "\"'");
        };
        if (!preg_match('/^(.*?)(==|=et=|=gt=|=gtet=|=lt=|=ltet=)(.*)$/s', $condition, $found)) {
            return $value($condition) ? 1 : 0;
        }
        $left = $value($found[1]);
        $right = $value($found[3]);
        switch ($found[2]) {
            case '=gt=':
                return $left > $right ? 1 : 0;
            case '=gtet=':
                return $left >= $right ? 1 : 0;
            case '=lt=':
                return $left < $right ? 1 : 0;
            case '=ltet=':
                return $left <= $right ? 1 : 0;
        }
        return $left == $right ? 1 : 0;
    }

    /** The panel's frame before the content, with its menu. */
    public function header($title = '', $app_key = '')
    {
        return self::frame((string) $title);
    }

    /** What closes that frame. */
    public function footer($title = '')
    {
        $footer = getenv('PANELKEEL_FOOTER');
        return $footer ? $footer : "</main></body></html>\n";
    }

    private static function frame($title)
    {
        $title = htmlspecialchars($title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $header = getenv('PANELKEEL_HEADER');
        if (!$header) {
            return "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>$title</title></head><body><main>";
        }
        return str_replace('%PANELKEEL-TITLE%', $title, $header);
    }

    public function end()
    {
        return 1;
    }

    public function set_debug($level)
    {
        $this->debug = (int) $level;
        return 1;
    }

    public function get_debug_level()
    {
        return $this->debug;
    }

    /** Where the messages go, once there is one. */
    public function get_debug_log()
    {
        if ($this->log === null) {
            $about = function_exists('posix_getpwuid') ? posix_getpwuid(posix_geteuid()) : null;
            $home = $about ? $about['dir'] : getenv('HOME');
            $this->log = $home . '/.cpanel/LiveAPI.log.' . bin2hex(random_bytes(8));
        }
        return $this->log;
    }

    /** Undocumented in part: the description and the example disagree about the levels. This follows set_debug(). */
    public function debug_log($level, $message, $stderr = false)
    {
        $both = $stderr === true || $stderr === 1 || $stderr === '1' || $stderr === 'true';
        if ($both) {
            error_log((string) $message);
        }
        if ((int) $level === 0 || $this->debug === 0 || (int) $level < $this->debug) {
            return $both ? 1 : 0;
        }
        $file = $this->get_debug_log();
        if (!is_dir(dirname($file)) && !@mkdir(dirname($file), 0700, true)) {
            return 0;
        }
        $line = gmdate('Y-m-d\TH:i:s\Z') . " $level $message\n";
        $new = !file_exists($file);
        $done = @file_put_contents($file, $line, FILE_APPEND | LOCK_EX) !== false;
        if ($new && $done) {
            chmod($file, 0600);
        }
        return $done ? 1 : 0;
    }

    public function debug_log_json($message)
    {
        return $this->debug_log(max(1, $this->debug), $message);
    }

    private function entry($hash, $key)
    {
        switch ($hash) {
            case 'FORM':
                $value = isset($_POST[$key]) ? $_POST[$key] : (isset($_GET[$key]) ? $_GET[$key] : '');
                return is_array($value) ? '' : (string) $value;
            case 'CPDATA':
                $names = array('DNS' => 'domain', 'DOMAIN' => 'domain', 'USER' => 'user', 'PLAN' => 'plan',
                    'CONTACTEMAIL' => 'contact_email', 'OWNER' => 'owner', 'RS' => 'theme', 'IP' => 'ip');
                if (isset($names[$key])) {
                    return $this->about($names[$key]);
                }
        }
        $this->unsupported("the variable \${$hash}{'$key'}");
        return '';
    }

    /** What the panel says about this account. */
    private function about($name)
    {
        if ($this->user === null) {
            $answer = $this->uapi('Variables', 'get_user_information');
            $data = isset($answer['cpanelresult']['result']['data']) ? $answer['cpanelresult']['result']['data'] : null;
            $this->user = is_array($data) ? $data : array();
        }
        return isset($this->user[$name]) && is_scalar($this->user[$name]) ? (string) $this->user[$name] : '';
    }

    private function unsupported($what)
    {
        error_log("PanelKeel: $what is not supported");
        return array('cpanelresult' => array('error' => "PanelKeel does not support $what.", 'data' => null));
    }

    /** Values go in on standard input: other users can see the arguments of a program. */
    private function call($command, $module, $function, $args)
    {
        $failed = function ($why) use ($module, $function) {
            return array('module' => $module, 'func' => $function, 'error' => $why, 'data' => null, 'result' =>
                array('status' => 0, 'errors' => array($why), 'data' => null, 'messages' => null));
        };
        if (!preg_match('/^\w+$/', (string) $module) || !preg_match('/^\w+$/', (string) $function)) {
            return $failed('The name of the function is not valid.');
        }
        $run = array("/usr/bin/$command", '--output=json', '--input=json', $module, $function);
        $input = json_encode((object) (array) $args);
        if ($input === false) {
            return $failed('The parameters are not valid text.');
        }
        // A file, because a pipe could fill up while the program writes to another.
        $errors = tmpfile();
        $process = proc_open($run, array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => $errors), $pipes, '/');
        if (!is_resource($process)) {
            return $failed('The panel could not be asked.');
        }
        fwrite($pipes[0], $input);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        proc_close($process);
        $answer = json_decode($output, true);
        if (is_array($answer)) {
            return $answer;
        }
        rewind($errors);
        $why = trim(stream_get_contents($errors));
        error_log("PanelKeel: $module::$function: $why");
        return $failed($why === '' ? 'The panel gave no answer.' : $why);
    }
}
