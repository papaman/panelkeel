<?php

namespace WHMCS\Module\Server\Panelkeel;

/** The server refused, or did not answer in a way that can be used. */
class Problem extends \Exception
{
}

/**
 * Calls server functions of PanelKeel with an API token.
 *
 * Runs on PHP 7.2 and later.
 */
class Client
{
    const PORT = 2087;

    /** @var string */
    private $host;
    /** @var int */
    private $port;
    /** @var string */
    private $user;
    /** @var string */
    private $token;
    /** @var string Public key of the server's certificate, as curl writes it. */
    private $pin = '';

    /** @param array $params What the billing system gives to each function of a module. */
    public function __construct(array $params)
    {
        $value = function ($name) use ($params) {
            return trim((string) ($params[$name] ?? ''));
        };
        $this->host = $value('serverhostname') ?: $value('serverip');
        $this->port = (int) $value('serverport') ?: self::PORT;
        $this->user = $value('serverusername') ?: 'root';
        // The token, and optionally the public key of the server on its own line.
        $lines = preg_split('/\s+/', html_entity_decode($value('serveraccesshash'), ENT_QUOTES), -1, PREG_SPLIT_NO_EMPTY);
        foreach ($lines as $line) {
            if (strpos($line, 'sha256//') === 0) {
                $this->pin = $line;
            } else {
                $this->token = $line;
            }
        }
        if ($this->host === '') {
            throw new Problem('The server has no host name.');
        }
        if (!$this->token) {
            throw new Problem('The server has no API token. Enter it in the field for the token or access hash.');
        }
        // The token gives control over all accounts, so it never travels unencrypted.
        if (array_key_exists('serversecure', $params) && !in_array($params['serversecure'], [true, 1, '1', 'on'], true)) {
            throw new Problem('Turn on the secure connection (SSL) of this server.');
        }
    }

    /** @return string */
    public function host()
    {
        return $this->host;
    }

    /** @return string */
    public function user()
    {
        return $this->user;
    }

    /** @return string[] What must not appear in a log. */
    public function secrets()
    {
        return [$this->token];
    }

    /**
     * @param string $function
     * @param array $values
     * @param int $seconds
     * @return array The function's `data`
     */
    public function call($function, array $values = [], $seconds = 60)
    {
        $host = strpos($this->host, ':') !== false ? "[{$this->host}]" : $this->host;
        $request = curl_init("https://{$host}:{$this->port}/json-api/{$function}");
        $options = [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query(['api.version' => 1] + $values, '', '&'),
            CURLOPT_HTTPHEADER => ["Authorization: whm {$this->user}:{$this->token}"],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => $seconds,
            CURLOPT_SSL_VERIFYPEER => $this->pin === '',
            CURLOPT_SSL_VERIFYHOST => $this->pin === '' ? 2 : 0,
        ];
        if ($this->pin !== '') {
            // Only the server that holds this key, whoever signed its certificate.
            $options[CURLOPT_PINNEDPUBLICKEY] = $this->pin;
        }
        // False when this PHP cannot do one of them, such as checking the key.
        if (!curl_setopt_array($request, $options)) {
            throw new Problem('PHP on this machine cannot make a safe connection to the server.');
        }
        $body = curl_exec($request);
        $error = curl_error($request);
        $status = (int) curl_getinfo($request, CURLINFO_RESPONSE_CODE);
        curl_close($request);

        if ($body === false) {
            throw new Problem("No connection to {$this->host}: {$error}");
        }
        $answer = json_decode($body, true);
        if ($status === 403) {
            throw new Problem("{$this->host} does not accept the API token of “{$this->user}”.");
        }
        if (!is_array($answer) || !isset($answer['metadata']['result'])) {
            throw new Problem("{$this->host} gave an answer that is not from the panel (HTTP status {$status}).");
        }
        if ((int) $answer['metadata']['result'] !== 1) {
            throw new Problem((string) ($answer['metadata']['reason'] ?? 'The server gave no reason.'));
        }
        return $answer['data'] ?? [];
    }
}
