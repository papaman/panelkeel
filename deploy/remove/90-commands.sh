# The links to the commands and scripts. A file of somebody else stays, with its folder.
root=/usr/local/cpanel
for folder in $root/bin $root/scripts; do
    [ ! -d $folder ] || find $folder -maxdepth 1 -type l \( -lname '/usr/libexec/panelkeel/*' -o -lname '/usr/bin/*' \) -delete
done
if [ -L /scripts ] && [ "$(readlink /scripts)" = $root/scripts ]; then rm -f /scripts; fi
[ ! -d $root ] || find $root -depth -type d -empty -delete
