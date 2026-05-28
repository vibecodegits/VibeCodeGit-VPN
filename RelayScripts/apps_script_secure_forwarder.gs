// VibeCodeGit / Goose-style Google Apps Script forwarder.
//
// Wire format:
//   client -> Apps Script: raw text base64(encrypted Goose batch)
//   Apps Script -> VPS Worker: same text body, unchanged
//
// Apps Script is only a forwarder. It does not hold the AES tunnel key and
// never sees target hosts, DNS, or plaintext TCP bytes.

const VPS_WORKER_URL = "https://your-vps.example.com/tunnel";
const VPS_WORKER_HEALTH_URL = "https://your-vps.example.com/healthz";
const VPS_WORKER_AUTH = "CHANGE_ME_WORKER_AUTH";

function doPost(e) {
  try {
    assertConfigured();
    const payload = (e && e.postData && e.postData.contents) || "";
    if (!payload) return text("missing payload", 400);

    const resp = UrlFetchApp.fetch(VPS_WORKER_URL, {
      method: "post",
      contentType: "text/plain",
      headers: {
        "x-relay-auth": VPS_WORKER_AUTH,
      },
      payload: payload,
      muteHttpExceptions: true,
      followRedirects: false,
      deadline: 30,
    });

    return ContentService
      .createTextOutput(resp.getContentText())
      .setMimeType(ContentService.MimeType.TEXT);
  } catch (err) {
    return text(String(err), 500);
  }
}

function doGet(e) {
  try {
    assertConfigured();
    const mode = String((e && e.parameter && e.parameter.mode) || "").toLowerCase();
    if (mode === "health") {
      const resp = UrlFetchApp.fetch(VPS_WORKER_HEALTH_URL, {
        method: "get",
        muteHttpExceptions: true,
        followRedirects: true,
        deadline: 20,
      });
      return text(JSON.stringify({
        ok: resp.getResponseCode() >= 200 && resp.getResponseCode() < 400,
        stage: "apps_script_to_vps_worker",
        status: resp.getResponseCode(),
        bodyPreview: resp.getContentText().substring(0, 256),
      }));
    }
  } catch (err) {
    return text(String(err));
  }

  return ContentService
    .createTextOutput("VibeCodeGit Apps Script forwarder OK")
    .setMimeType(ContentService.MimeType.TEXT);
}

function assertConfigured() {
  if (!VPS_WORKER_AUTH || VPS_WORKER_AUTH.indexOf("CHANGE_ME") === 0) {
    throw new Error("VPS_WORKER_AUTH is not configured");
  }
  if (!VPS_WORKER_URL || VPS_WORKER_URL.indexOf("https://") !== 0) {
    throw new Error("VPS_WORKER_URL must be an https URL");
  }
}

function text(value) {
  return ContentService
    .createTextOutput(String(value))
    .setMimeType(ContentService.MimeType.TEXT);
}
