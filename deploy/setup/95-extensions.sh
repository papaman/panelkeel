# Places and programs that hooks and plugins expect, as their public documentation names them.
# Packages: perl libjson-perl libjson-xs-perl libyaml-syck-perl php-cli php-cgi unzip bzip2
# Packages(redhat): perl perl-JSON perl-JSON-XS perl-YAML-Syck php-cli unzip bzip2
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
# Modules that the documented examples of hooks use.
needs
root=/usr/local/cpanel
umask 022
install -d -m 0755 /var/cpanel /var/cpanel/apps /var/cpanel/perl5 /var/cpanel/perl5/lib
install -d -m 0755 $root $root/bin $root/scripts $root/php $root/3rdparty $root/3rdparty/bin
install -d -m 0755 $root/base $root/base/3rdparty $root/base/frontend $root/base/frontend/jupiter
install -d -m 0755 $root/whostmgr $root/whostmgr/docroot $root/whostmgr/docroot/cgi $root/whostmgr/docroot/addon_plugins
# The first lines of scripts name these.
[ -e $root/3rdparty/bin/perl ] || ln -s /usr/bin/perl $root/3rdparty/bin/perl
[ -e $root/3rdparty/bin/php ] || ln -s /usr/bin/php $root/3rdparty/bin/php
for name in bin/manage_hooks bin/register_appconfig bin/unregister_appconfig bin/is_registered_with_appconfig \
    bin/show_appconfig scripts/hook scripts/install_plugin scripts/uninstall_plugin; do
    ln -sfn /usr/libexec/panelkeel/panelkeel-extensions $root/$name
done
install -m 0644 integrations/php/cpanel.php integrations/php/WHM.php $root/php/
[ -e /scripts ] || ln -s $root/scripts /scripts
