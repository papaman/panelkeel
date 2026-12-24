// Loaded into every Node.js program of a web application. Whatever port it asks
// for, it gets the socket that the panel passes visitors on to. So applications
// of different accounts cannot take each other's ports.
'use strict';
const net = require('node:net');
const fs = require('node:fs');
const cluster = require('node:cluster');
const listen = net.Server.prototype.listen;
const socket = process.env.PANELKEEL_SOCKET;
const port = Number(process.env.PORT);
let mine = null;
let others = 0;

net.Server.prototype.listen = function (...args) {
    const first = args[0];
    const options = typeof first === 'object' && first !== null ? first : { port: first };
    const wanted = Number(options.port);
    const isPort = options.path === undefined && options.fd === undefined && wanted > 0 && wanted < 65536;
    // Another port than the given one is the website's only if nothing else is.
    if (!socket || !isPort || (wanted !== port && (mine || fs.existsSync(socket)))) {
        return listen.apply(this, args);
    }
    let path = socket;
    if (cluster.isWorker) {
        // The first process opens it for all of them.
    } else {
        // Some frameworks open the same port again for a second address of the computer.
        if (mine && mine.listening) {
            path = `${socket}.${++others}`;
        } else {
            mine = this;
        }
        fs.rmSync(path, { force: true });
    }
    const ready = args.find((a) => typeof a === 'function');
    if (ready) {
        this.once('listening', ready);
    }
    // Many programs print the port when they are ready.
    this.address = () => (this.listening ? { address: '127.0.0.1', family: 'IPv4', port: wanted } : null);
    return listen.call(this, { path, exclusive: options.exclusive, signal: options.signal });
};
