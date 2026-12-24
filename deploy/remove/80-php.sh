# Added versions of PHP stay, with the source of their updates. 10-web.sh sets back what belongs to them.
. "$(dirname "$0")/../system.sh"
[ "$FAMILY" != debian ] || a2dismod -q include
