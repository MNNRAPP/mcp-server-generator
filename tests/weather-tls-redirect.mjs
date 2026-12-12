/**
 * Test-only network redirect. The weather server hardcodes
 * https://api.openweathermap.org, so this hook points that TCP connection at
 * a local TLS peer. It does not change servername, rejectUnauthorized, or any
 * other TLS option the product set.
 */
import net from 'node:net';

const redirectPort = Number(process.env.WEATHER_TLS_REDIRECT_PORT);
const targetHost = 'api.openweathermap.org';

const originalConnect = net.Socket.prototype.connect;

net.Socket.prototype.connect = function connect(options, ...rest) {
  if (
    Number.isInteger(redirectPort) &&
    options &&
    typeof options === 'object' &&
    !Array.isArray(options)
  ) {
    const host = options.hostname || options.host;
    const requestedPort = options.port == null ? 443 : Number(options.port);
    if (host === targetHost && requestedPort === 443) {
      return originalConnect.call(
        this,
        {
          ...options,
          host: '127.0.0.1',
          hostname: '127.0.0.1',
          port: redirectPort
        },
        ...rest
      );
    }
  }
  return originalConnect.call(this, options, ...rest);
};
