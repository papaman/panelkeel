"""Serves a customer's WSGI app on the socket that the web server knows.

Arguments: the file with `application`, and the address below the domain.
"""

import glob
import importlib.util
import os
import socket
import sys

# The places of the distribution's own packages, on Debian and on AlmaLinux.
SERVERS = ["/usr/lib/python3/dist-packages/waitress", *sorted(glob.glob("/usr/lib/python3.*/site-packages/waitress"))]


def load(name, path, **more):
    spec = importlib.util.spec_from_file_location(name, path, **more)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main():
    file, base = sys.argv[1:3]
    # By its path, because the app's own packages do not include it.
    folder = next((s for s in SERVERS if os.path.isdir(s)), None)
    if folder is None:
        sys.exit("[PanelKeel] The server for Python apps is not installed.")
    server = load("waitress", folder + "/__init__.py", submodule_search_locations=[folder])
    # As if the app itself had been started.
    sys.path[0] = os.path.dirname(file)
    sys.argv = [file]
    application = getattr(load("passenger_wsgi", file), "application", None)
    if application is None:
        sys.exit("[PanelKeel] passenger_wsgi.py has no `application`.")
    server.serve(
        application,
        sockets=[socket.socket(fileno=os.dup(0))],
        threads=8,
        url_prefix=base.rstrip("/"),
        ident=None,
        # Only the web server can connect, and it sets these headers itself.
        trusted_proxy="localhost",
        trusted_proxy_headers={"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"},
        clear_untrusted_proxy_headers=True,
    )


main()
