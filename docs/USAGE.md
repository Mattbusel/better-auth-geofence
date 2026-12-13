# better-auth-geofence

Better Auth plugin that answers sign-up, sign-in, magic-link, OTP and password-reset requests from OFAC
comprehensively sanctioned jurisdictions with HTTP 451.

```ts
import { betterAuth } from "better-auth";
import { geofence } from "better-auth-geofence";

export const auth = betterAuth({
  // ...
  plugins: [
    geofence({
      key: process.env.TENSORUST_GEOFENCE_KEY, // optional: adds Crimea, so-called DNR/LNR
      onCheck: (r, req) => r.blocked && console.info("geofence", r.region, r.ip), // audit trail
    }),
  ],
});
```

- Free: Iran, North Korea, Cuba (bundled RIR data, no network calls).
- With a key: the daily signed region feed (Crimea/Sevastopol, so-called DNR and LNR), refreshed every 24 h.
  If the feed is unreachable it falls back to the country tier (`onFeedError: "block"` fails closed instead).
- Client IP comes from Better Auth's own resolver (`advanced.ipAddress.ipAddressHeaders`, `trustedProxies`).
- Options: `endpoints`, `status` (default 451), `includeAmbiguous`, `onMissingIp`, `onFeedError`, `refreshMs`, `onCheck`.

Region feed and keys: https://tensorust.com/geofence. This plugin is a technical control, not legal advice.
