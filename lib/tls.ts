import tls from "node:tls";
import type { TlsInfo } from "./types";

/**
 * Performs a single TLS handshake to inspect the certificate and negotiated
 * protocol. This is a passive read of what the server presents — no probing,
 * no cipher enumeration beyond the negotiated suite.
 *
 * `rejectUnauthorized` is false on purpose: we want to *report* invalid or
 * expired certificates rather than throw on them. `authorized` /
 * `authorizationError` capture the validation result for grading.
 */
export function inspectTls(
  host: string,
  port = 443,
  timeoutMs = 8000,
): Promise<TlsInfo | null> {
  const asStr = (value: string | string[] | undefined): string | null =>
    Array.isArray(value) ? value.join(", ") : value ?? null;

  return new Promise((resolve) => {
    let settled = false;
    const done = (value: TlsInfo | null) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol();
          const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
          const validFrom = cert?.valid_from ? new Date(cert.valid_from) : null;
          const daysToExpiry =
            validTo && !Number.isNaN(validTo.getTime())
              ? Math.round((validTo.getTime() - Date.now()) / 86_400_000)
              : null;

          done({
            ok: true,
            protocol,
            issuer: asStr(cert?.issuer?.O ?? cert?.issuer?.CN),
            subject: asStr(cert?.subject?.CN),
            validFrom: validFrom && !Number.isNaN(validFrom.getTime()) ? validFrom.toISOString() : null,
            validTo: validTo && !Number.isNaN(validTo.getTime()) ? validTo.toISOString() : null,
            daysToExpiry,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError
              ? String(socket.authorizationError)
              : null,
          });
        } catch {
          done(null);
        } finally {
          socket.end();
        }
      },
    );

    socket.on("error", () => done(null));
    socket.on("timeout", () => {
      socket.destroy();
      done(null);
    });
  });
}
