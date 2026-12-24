<?php

/**
 * Opens the mailbox of the panel's session. The panel checks who is there
 * before a request comes here, and says so in PANELKEEL_ values that no
 * browser can set. So there is no sign-in form.
 */
class panelkeel extends rcube_plugin
{
    public function init()
    {
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [$this, 'authenticate']);
        $this->add_hook('user_create', [$this, 'first_time']);
        $this->add_hook('unauthenticated', [$this, 'refused']);
        $this->add_hook('logout_after', [$this, 'sign_out']);
        $this->register_action('plugin.panelkeel_zone', [$this, 'zone']);
    }

    /** The browser's time zone, once in a session. */
    public function zone()
    {
        $zone = rcube_utils::get_input_string('_zone', rcube_utils::INPUT_POST);
        $_SESSION['timezone'] = in_array($zone, timezone_identifiers_list(DateTimeZone::ALL_WITH_BC), true) ? $zone : 'UTC';
        rcmail::get_instance()->output->command('plugin.panelkeel_zone');
    }

    public function startup($args)
    {
        $rcmail = rcmail::get_instance();
        $secret = $_SERVER['PANELKEEL_SECRET'];

        if (!empty($_SESSION['user_id']) && $_SESSION['username'] === $_SERVER['PANELKEEL_LOGIN'] && $rcmail->session->check_auth()) {
            // The panel changes it from time to time.
            if ($rcmail->decrypt($_SESSION['password']) !== $secret) {
                $_SESSION['password'] = $rcmail->encrypt($secret);
            }
            if (empty($_SESSION['timezone']) && $rcmail->output->type === 'html') {
                $this->include_script('panelkeel.js');
            }

            // The panel's pages for this mailbox: password, filters, forwarding and more.
            if ($rcmail->output->type === 'html' && empty($rcmail->output->env['framed'])) {
                $this->add_button([
                    'type' => 'link',
                    'href' => $_SERVER['PANELKEEL_PATH'] . 'home',
                    'class' => 'button-settings panelkeel',
                    'innerclass' => 'button-inner inner',
                    'content' => 'Panel',
                    'title' => 'Password, filters, forwarding and more',
                ], 'taskbar');
            }

            return $args;
        }

        // Back to the page that was asked for, such as a new message to somebody.
        if ($_SERVER['REQUEST_METHOD'] === 'GET') {
            $_POST['_url'] = $_SERVER['QUERY_STRING'];
        }

        return ['task' => 'login', 'action' => 'login'] + $args;
    }

    public function authenticate($args)
    {
        return [
            'user' => $_SERVER['PANELKEEL_LOGIN'],
            'pass' => $_SERVER['PANELKEEL_SECRET'],
            'valid' => true,
            'cookiecheck' => false,
        ] + $args;
    }

    /** The account's own mailbox has a name without a domain, which nobody could answer. */
    public function first_time($args)
    {
        return ['user_email' => $_SERVER['PANELKEEL_ADDRESS']] + $args;
    }

    /** The mail server does not answer, or does not know the mailbox. */
    public function refused($args)
    {
        http_response_code(503);
        header('Content-Type: text/html; charset=utf-8');
        echo '<!DOCTYPE html><html lang="en"><meta charset="utf-8"><title>Webmail</title>'
            . '<p>The mail server does not open this mailbox at the moment. Try again in a minute.</p>'
            . '<p><a href="./">Try again</a> or <a href="./logout/">sign out</a></p>';
        exit;
    }

    public function sign_out($args)
    {
        header('Location: ' . $_SERVER['PANELKEEL_PATH'] . 'logout/');
        exit;
    }
}
