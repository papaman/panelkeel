<?php
// The panel's frame for pages of plugins for administrators.
// SPDX-License-Identifier: MIT
//
// Written for PanelKeel from the public description of its methods. A page must
// check itself what $_ENV['REMOTE_USER'] may do: it can run as root.

class WHM
{
    private static $bare = false;

    /** There is no support tab, so $skipsupport changes nothing. */
    public static function header($title = '', $skipsupport = 0, $skipheader = 0)
    {
        echo self::getHeaderString($title, $skipsupport, $skipheader);
    }

    public static function footer()
    {
        echo self::getFooterString();
    }

    public static function getHeaderString($title = '', $skipsupport = 0, $skipheader = 0)
    {
        $title = htmlspecialchars((string) $title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $header = getenv('PANELKEEL_HEADER');
        self::$bare = $skipheader || !$header;
        if (self::$bare) {
            return "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>$title</title></head><body><main>";
        }
        return str_replace('%PANELKEEL-TITLE%', $title, $header);
    }

    public static function getFooterString()
    {
        return self::$bare ? "</main></body></html>\n" : (string) getenv('PANELKEEL_FOOTER');
    }
}
