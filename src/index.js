// better-auth-geofence: block sign-up / sign-in from OFAC comprehensively sanctioned jurisdictions.
// Free: Iran, North Korea, Cuba (bundled RIR data via ofac-geofence).
// With a region-feed key: also Crimea/Sevastopol and the so-called DNR/LNR, which country-level GeoIP misses.
import { getIP } from "@better-auth/core/utils/ip";
import { createGeofence, UPGRADE_URL } from "ofac-geofence";

export const DEFAULT_ENDPOINTS = [
  "/sign-up/email",
  "/sign-in/email",
  "/sign-in/social",
  "/sign-in/magic-link",
  "/sign-in/anonymous",
  "/email-otp/send-verification-otp",
  "/phone-number/send-otp",
  "/request-password-reset",
];
const DAY = 24 * 60 * 60 * 1000;

function normalizePath(pathname, basePath) {
  let p = pathname.startsWith(basePath) ? pathname.slice(basePath.length) : pathname;
  p = p.replace(/\/{2,}/g, "/");
  if (!p.startsWith("/")) p = "/" + p;
  if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  return p;
}

/**
 * @param {object} [options]
 * @param {string} [options.key] Region-feed key (default env TENSORUST_GEOFENCE_KEY).
 * @param {string[]} [options.endpoints] Auth paths to guard (default DEFAULT_ENDPOINTS).
 * @param {number} [options.status] HTTP status for blocked requests (default 451).
 * @param {boolean} [options.includeAmbiguous] Also block the "Donetsk, RU-ROS" tier (default false).
 * @param {"allow"|"block"} [options.onMissingIp] When the client IP cannot be resolved (default "allow").
 * @param {"allow"|"block"} [options.onFeedError] When the region feed cannot be loaded (default "allow" = fall back to country level).
 * @param {number} [options.refreshMs] Region feed refresh interval (default 24h).
 * @param {(result: object, request: Request) => void} [options.onCheck] Audit hook, called for every guarded request.
 * @param {Record<string,string[]>} [options.regions] Static region lists (tests / self-hosted feed).
 * @param {Function} [options.fetch] fetch override. @param {string} [options.feedBase] feed URL override.
 */
export const geofence = (options = {}) => {
  const endpoints = options.endpoints?.length ? options.endpoints : DEFAULT_ENDPOINTS;
  const status = options.status ?? 451;
  const key = options.key ?? (typeof process !== "undefined" ? process.env.TENSORUST_GEOFENCE_KEY : undefined);
  let current = null; // { gf, at }
  let loading = null;
  let noticed = false;

  async function load(logger) {
    const common = { includeAmbiguous: options.includeAmbiguous, fetch: options.fetch, feedBase: options.feedBase };
    try {
      return await createGeofence({ ...common, key, regions: options.regions });
    } catch (err) {
      logger?.error?.(`better-auth-geofence: region feed unavailable (${err?.message ?? err})`);
      if (options.onFeedError === "block") throw err;
      return await createGeofence({ key: null });
    }
  }
  async function geofenceFor(ctx) {
    const stale = current && key && !options.regions && Date.now() - current.at > (options.refreshMs ?? DAY);
    if (!current || stale) {
      loading ??= load(ctx.logger).then((gf) => {
        current = { gf, at: Date.now() };
        if (gf.feed.tier === "country" && !noticed) {
          noticed = true;
          ctx.logger?.warn?.(`better-auth-geofence: country level only (Iran, North Korea, Cuba). ` +
            `Crimea and the so-called DNR/LNR need the region feed: ${UPGRADE_URL}`);
        }
        return gf;
      }).finally(() => { loading = null; });
      if (!current) await loading;
    }
    return current.gf;
  }
  const deny = (message, code, extra = {}) => ({
    response: new Response(JSON.stringify({ message, code, ...extra }), {
      status, headers: { "Content-Type": "application/json" },
    }),
  });

  return {
    id: "geofence",
    $ERROR_CODES: {
      GEOFENCE_BLOCKED: { code: "GEOFENCE_BLOCKED", message: "Service not available in your region" },
    },
    onRequest: async (request, ctx) => {
      const pathname = normalizePath(new URL(request.url).pathname, ctx.options.basePath ?? "/api/auth");
      if (!endpoints.includes(pathname)) return;
      const ip = getIP(request, ctx.options);
      if (!ip) {
        if (options.onMissingIp === "block") return deny("Client IP required", "GEOFENCE_NO_IP");
        return;
      }
      let gf;
      try {
        gf = await geofenceFor(ctx);
      } catch {
        return deny("Geofence unavailable", "GEOFENCE_UNAVAILABLE");
      }
      const result = gf.check(ip);
      options.onCheck?.(result, request);
      if (result.blocked) return deny("Service not available in your region", "GEOFENCE_BLOCKED", { region: result.region });
    },
  };
};

export default geofence;
