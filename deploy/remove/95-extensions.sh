# The places for hooks and plugins. What plugins left there stays.
root=/usr/local/cpanel
rm -f $root/3rdparty/bin/perl $root/3rdparty/bin/php $root/php/cpanel.php $root/php/WHM.php
# The list of resellers, empty by now.
rm -f /var/cpanel/resellers
[ ! -d /var/cpanel ] || find /var/cpanel -depth -type d -empty -delete
