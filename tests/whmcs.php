<?php
// Stands in for the billing system: calls one function of the module as its
// public documentation describes, and prints the result, the log and the
// changed rows. php whmcs.php MODULE FUNCTION, with the parameters as JSON on stdin.
namespace WHMCS\Service {
    class Status
    {
        const ACTIVE = 'Active';
        const SUSPENDED = 'Suspended';
    }
}

namespace WHMCS\Module\Server {
    /** Keeps what the module offers on the customer's home page. */
    class CustomAction
    {
        public static function factory($module, $label, $call, array $with, array $permissions, $last)
        {
            return ['label' => $label, 'answer' => $call(...$with), 'permissions' => $permissions];
        }
    }

    class CustomActionCollection extends \ArrayObject implements \JsonSerializable
    {
        public function add($action)
        {
            $this->append($action);
            return $this;
        }

        public function jsonSerialize(): array
        {
            return $this->getArrayCopy();
        }
    }
}

namespace WHMCS\Database {
    /** Notes what would be written to the billing system's own tables. */
    class Capsule
    {
        public static $rows = [];
        private $where = [];

        public static function table($name)
        {
            $query = new self();
            $query->where['table'] = $name;
            return $query;
        }

        public static function raw($text)
        {
            return $text;
        }

        public function where($name, $value)
        {
            $this->where[$name] = $value;
            return $this;
        }

        public function update(array $values)
        {
            self::$rows[] = $this->where + $values;
        }
    }
}

namespace {
    error_reporting(E_ALL);
    set_error_handler(function ($level, $text, $file, $line) {
        throw new ErrorException($text, 0, $level, $file, $line);
    });
    define('WHMCS', true);
    $log = [];
    function logModuleCall($module, $action, $request, $response, $processed, $secrets)
    {
        global $log;
        $hide = function ($what) use ($secrets) {
            return str_replace(array_filter($secrets), '*', json_encode($what, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        };
        $log[] = "$module $action {$hide($request)} {$hide($response)}";
    }
    require $argv[1];
    $params = json_decode(stream_get_contents(STDIN), true);
    $result = ("panelkeel_" . $argv[2])($params);
    echo json_encode(['result' => $result, 'log' => $log, 'rows' => \WHMCS\Database\Capsule::$rows], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
}
