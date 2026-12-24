# The user of the program that lets mail from unknown servers wait. The administrator turns it on in the panel.
id panelkeel-greylist >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-greylist
