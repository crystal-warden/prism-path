// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//
// Transport. The console refuses any /api/v1 request that does not carry a session token in
// SESSION_HEADER. The token comes from openSession: the launch URL holds a one time code in its fragment,
// which is removed from the address bar and traded once at EXCHANGE_PATH for this tab's token, kept in
// sessionStorage (scoped to scheme, host and port, so a second console does not disturb this one). Every
// call answers with the parsed body, and a body that is not JSON comes back in the console's own
// error envelope, so a screen has one shape to check.
import { API_PREFIX } from "./paths.mjs";

export const SESSION_HEADER = "X-PrismPath-Session";

const settings = { token: "", fetch: (...args) => globalThis.fetch(...args) };

export function configureTransport({ token, fetch } = {}) {
  if (token !== undefined) {
    settings.token = token || "";
  }
  if (fetch) {
    settings.fetch = fetch;
  }
}

export const EXCHANGE_PATH = "/session/exchange";
export const SESSION_STORAGE_KEY = "prismpath.session";

function stored(storage, key, value) {
  try {
    if (value === undefined) {
      return storage.getItem(key) || "";
    }
    storage.setItem(key, value);
  } catch {
    // storage unavailable: the session lasts as long as this page does
  }
  return value || "";
}

// This tab's session token, or "" when the page was not opened from a launch URL. Takes the one time
// code from the fragment when there is one, otherwise the token kept for this tab.
export async function openSession({ location, history, storage, fetch = settings.fetch } = {}) {
  const match = /^#code=([^&]+)/.exec(location.hash || "");
  if (match) {
    history.replaceState(null, "", location.pathname + location.search);
    try {
      const reply = await fetch(EXCHANGE_PATH, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: decodeURIComponent(match[1]) }),
        cache: "no-store",
      });
      const body = reply.ok ? await reply.json() : {};
      if (body.token) {
        stored(storage, SESSION_STORAGE_KEY, body.token);
        configureTransport({ token: body.token });
        return body.token;
      }
    } catch {
      // fall through to a token kept from before
    }
  }
  const kept = stored(storage, SESSION_STORAGE_KEY);
  configureTransport({ token: kept });
  return kept;
}

export function requestHeaders(extra = {}) {
  return settings.token ? { ...extra, [SESSION_HEADER]: settings.token } : { ...extra };
}

export function apiUrl(path, query) {
  const search = query ? new URLSearchParams(query).toString() : "";
  return API_PREFIX + path + (search ? "?" + search : "");
}

async function parsed(response) {
  try {
    return await response.json();
  } catch {
    return { error: { code: response.status, message: "the console answered " + response.status + " with no JSON body" } };
  }
}

export async function getJson(path, query) {
  return parsed(await settings.fetch(apiUrl(path, query), { headers: requestHeaders() }));
}

export async function postJson(path, body) {
  return parsed(await settings.fetch(apiUrl(path), {
    method: "POST",
    headers: requestHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body || {}),
  }));
}

export async function openStream(path) {
  return settings.fetch(apiUrl(path), { headers: requestHeaders(), cache: "no-store" });
}
