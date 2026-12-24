// Loaded before a customer's app. The app asks for a port as it would anywhere,
// and gets the socket that the web server knows, which is standard input.
'use strict';
const net = require('node:net');
const listen = net.Server.prototype.listen;

const late = setTimeout(() => {
    console.error('[PanelKeel] The app has not started a server after 60 seconds. Does it call listen()?');
    process.exit(1);
}, 60000);
late.unref();

net.Server.prototype.listen = function (...args) {
    // Only the first server of the app is the website.
    net.Server.prototype.listen = listen;
    clearTimeout(late);
    const ready = args.find((a) => typeof a === 'function');
    if (ready) {
        this.once('listening', ready);
    }
    // Many apps print the port when they are ready.
    const wanted = typeof args[0] === 'object' && args[0] !== null ? args[0].port : args[0];
    const port = Number(wanted) || 3000;
    this.address = () => (this.listening ? { address: '127.0.0.1', family: 'IPv4', port } : null);
    return listen.call(this, { fd: 0 });
};
