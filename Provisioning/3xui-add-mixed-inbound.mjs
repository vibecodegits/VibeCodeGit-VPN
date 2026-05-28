#!/usr/bin/env node

const required = ["XUI_BASE_URL", "XUI_USERNAME", "XUI_PASSWORD", "XUI_PUBLIC_HOST"];
for (const name of required) {
  if (!process.env[name]) {
    console.error(`Missing ${name}`);
    process.exit(1);
  }
}

const baseURL = trimSlash(process.env.XUI_BASE_URL);
const parsedBaseURL = new URL(baseURL);
if (parsedBaseURL.protocol !== "https:" && process.env.DANGER_ALLOW_INSECURE !== "1") {
  console.error("XUI_BASE_URL must use https://. Set DANGER_ALLOW_INSECURE=1 only for a trusted local test.");
  process.exit(1);
}

const username = process.env.XUI_USERNAME;
const password = process.env.XUI_PASSWORD;
const twoFactorCode = process.env.XUI_2FA_CODE || "";
const publicHost = process.env.XUI_PUBLIC_HOST;
const port = Number(process.env.XUI_INBOUND_PORT || randomPort());
const socksUser = process.env.XUI_SOCKS_USER || `vcg-${randomToken(6)}`;
const socksPass = process.env.XUI_SOCKS_PASS || randomToken(24);
const listen = process.env.XUI_LISTEN || "";
const udp = (process.env.XUI_UDP || "true") !== "false";
const remark = process.env.XUI_REMARK || "vibecodegits-socks";
const restart = (process.env.XUI_RESTART || "true") !== "false";

let cookie = "";

const loginBody = new URLSearchParams({
  username,
  password,
  twoFactorCode,
});

await request("/login", {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: loginBody,
});

const inbound = {
  up: 0,
  down: 0,
  total: 0,
  allTime: 0,
  remark,
  enable: true,
  expiryTime: 0,
  listen,
  port,
  protocol: "mixed",
  settings: JSON.stringify({
    auth: "password",
    accounts: [{ user: socksUser, pass: socksPass }],
    udp,
    ip: process.env.XUI_SOCKS_IP || "127.0.0.1",
  }),
  streamSettings: "{}",
  sniffing: JSON.stringify({
    enabled: true,
    destOverride: ["http", "tls", "quic", "fakedns"],
    metadataOnly: false,
    routeOnly: false,
  }),
};

const created = await request("/panel/api/inbounds/add", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(inbound),
});

if (restart) {
  await request("/panel/api/server/restartXrayService", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
}

const xrayConfig = {
  log: { loglevel: "warning" },
  outbounds: [
    {
      tag: "proxy",
      protocol: "socks",
      settings: {
        servers: [
          {
            address: publicHost,
            port,
            users: [{ user: socksUser, pass: socksPass }],
          },
        ],
      },
    },
    { tag: "direct", protocol: "freedom" },
    { tag: "block", protocol: "blackhole" },
  ],
  routing: {
    domainStrategy: "AsIs",
    rules: [],
  },
};

const result = {
  inbound: created.obj || created,
  client: {
    host: publicHost,
    port,
    username: socksUser,
    password: socksPass,
  },
  xrayConfig,
};

console.log(JSON.stringify(result, null, 2));

async function request(path, init) {
  const response = await fetch(`${baseURL}${path}`, {
    ...init,
    headers: {
      ...(init.headers || {}),
      ...(cookie ? { cookie } : {}),
    },
  });

  captureCookie(response);

  const text = await response.text();
  let json = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`${path} returned non-JSON: ${text.slice(0, 200)}`);
  }

  if (!response.ok || json.success === false) {
    throw new Error(`${path} failed: ${json.msg || response.status}`);
  }

  return json;
}

function captureCookie(response) {
  const cookies = typeof response.headers.getSetCookie === "function"
    ? response.headers.getSetCookie()
    : [response.headers.get("set-cookie")].filter(Boolean);

  if (!cookies.length) return;
  cookie = cookies.map((value) => value.split(";")[0]).join("; ");
}

function trimSlash(value) {
  return value.replace(/\/+$/, "");
}

function randomPort() {
  return 20000 + Math.floor(Math.random() * 30000);
}

function randomToken(length) {
  const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let value = "";
  for (let index = 0; index < length; index += 1) {
    value += alphabet[Math.floor(Math.random() * alphabet.length)];
  }
  return value;
}
