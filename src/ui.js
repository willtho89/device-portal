import { eligible } from "./apple-complete.js";
import { deletionBlocker } from "./deletion.js";
import { versionLabel } from "./version.js";
import { tunnelName } from "./wireguard.js";
import { randomUUID } from "node:crypto";
import { kinds } from "./services.js";
export const escape = (x) =>
  String(x)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
const paths = {
  brand: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M8 12l3 3 5-6",
  iPhone: "M7 2h10q2 0 2 2v16q0 2-2 2H7q-2 0-2-2V4q0-2 2-2Z M10 19h4",
  iPad: "M5 3h14q2 0 2 2v14q0 2-2 2H5q-2 0-2-2V5q0-2 2-2Z M11 18h2",
  wg: "M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3v-3Z M16 8h.1",
  dns: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20",
  tls: "M5 10h14v11H5Z M8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  ha: "M2 11 12 2l10 9M5 9v12h5v-7h4v7h5V9",
  plus: "M12 5v14M5 12h14",
};
const icon = (key) =>
  `<svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[key]}"/></svg>`;
const wrap = (body, actions = "") =>
  `<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Geräteportal</title><link rel="stylesheet" href="/style.css"><main><header><b>${icon("brand")}Geräteportal</b>${actions}</header>${body}</main><footer aria-label="Portalversion">${versionLabel()}</footer></html>`;
export const page = () =>
  wrap(
    '<section><small>MEIN NETZWERK</small><h1>Deine Geräte einrichten</h1><p>VPN, verschlüsseltes DNS und Zertifikate für dein iPhone oder iPad.</p><a href="/login">Mit Authentik anmelden →</a></section>',
  );
export const notice = (title, value, back = "/") =>
  wrap(
    `<section><h2>${escape(title)}</h2><code>${escape(value)}</code><p><a href="${back === "/admin" ? "/admin" : "/"}">Zum Portal</a></p></section>`,
  );
const labels = { wg: "WireGuard", dns: "AdGuard DNS", tls: "mTLS" };
const status = {
  ready: "Download bereit",
  removed: "Zertifikat widerrufen und entfernt",
  missing: "Dienstzugang fehlt",
  oauth: "OAuth-only · kein Dienstzugang",
  access: "Zugriff abgelehnt",
  paused: "Dienst pausiert",
  error: "Prüfung fehlgeschlagen",
  uncertain: "Erstellung unklar · Bestand prüfen",
  revoked: "Widerrufen",
};
export function home(
  user,
  devices,
  admin,
  nonce,
  integrity,
  ha,
  settings = {},
) {
  function service(key, title, label, body, tone = "pending") {
    const line =
      `${icon(key)}<strong>${title}</strong>` +
      (label ? `<span class="state ${tone}">${label}</span>` : "");
    return body.trim()
      ? `<details class="service"><summary>${line}</summary><div class="content">${body}</div></details>`
      : `<div class="service static">${line}</div>`;
  }
  const tone = (state) =>
    state === "ready"
      ? "ready"
      : ["access", "error", "missing", "uncertain", "oauth", "failed"].includes(
            state,
          )
        ? "failed"
        : state === "revoked"
          ? "off"
          : "pending";
  function passwordControls(url, label = "mTLS-Passwort") {
    return `<div class="password" data-password-url="${url}password" data-csrf="${escape(user.csrf)}">
      <strong>${label}</strong>
      <div class="password-actions">
        <button type="button" data-copy>Kopieren</button>
        <button type="button" class="link" data-toggle aria-expanded="false">Anzeigen</button>
      </div>
      <code hidden dir="ltr"></code>
      <span role="status"></span>
      <noscript>Zum Kopieren oder Anzeigen benötigst du JavaScript.</noscript>
    </div>`;
  }
  const form = (url, label, fields = "", cls = "") =>
    `<form method="post" action="${url}"><input type="hidden" name="csrf" value="${escape(user.csrf)}">${fields}<button class="${cls}">${label}</button></form>`;
  function haCard(d, own) {
    if (!ha) return "";
    const h = d.ha ?? { state: "off" };
    const ready = h.state === "ready" && !d.revoking && h.expires > Date.now();
    const label = ready
      ? ha.sync === "applied"
        ? "Aktiv · von HA bestätigt"
        : "Freigegeben · HA-Abgleich ausstehend"
      : h.state === "retiring"
        ? "Gesperrt im Portal · Widerruf in VaulTLS offen"
        : h.state === "failed"
          ? "Prüfung fehlgeschlagen"
          : h.state === "issuing"
            ? "Ausstellung offen"
            : h.state === "ready"
              ? "Zertifikat abgelaufen"
              : "Aus";
    const control = (action, title, cls = "link") =>
      form(
        "/admin/ha/" + d.id + "/" + action,
        title,
        '<input type="hidden" name="revision" value="' +
          (h.revision ?? "new") +
          '">',
        cls,
      );
    const url = "/ha/" + d.id + "/";
    return service(
      "ha",
      "Home Assistant",
      label,
      `
    ${d.ha && ha.sync !== "applied" ? "<p>Der aktuelle Stand ist noch nicht bestätigt. Ein früherer Zugang kann weiterhin funktionieren.</p>" : ""}
    ${ready && own && ha.enabled ? "<p>Die passwortgeschützte .p12 in Home Assistant Companion importieren. Fragt Safari nach einer Profilinstallation, brich ab.</p>" + form(url + "p12", "HA-Zertifikat laden (.p12)") + form(url + "zip", "Alternativ als ZIP laden", "", "link") + "<p>ZIP in „Dateien“ entpacken und die .p12 in Companion importieren. Das Passwort erhältst du separat.</p>" + passwordControls(url, "HA-Passwort") : ""}
    ${admin && ha.enabled && !d.revoking && h.state === "off" ? control("grant", "Für HA freigeben") : ""}
    ${admin && ha.enabled && !d.revoking && ["issuing", "failed"].includes(h.state) ? control("retry", "Ausstellung prüfen") : ""}
    ${admin && ha.enabled && !d.revoking && h.state === "ready" ? "<details><summary>HA-Zertifikat ersetzen</summary><p>Die bisherige HA-Freigabe wird entzogen. Importiere anschließend die neue Datei.</p>" + control("replace", "Ersatz ausstellen") + "</details>" : ""}
    ${admin && h.state !== "off" ? control("block", h.state === "retiring" ? "Sperre erneut prüfen" : "HA sperren", "danger") : ""}
    `,
      ready && ha.sync === "applied"
        ? "ready"
        : h.state === "off"
          ? "off"
          : h.state === "failed"
            ? "failed"
            : "pending",
    );
  }
  function completeCard(d, own, url) {
    if (!own || d.revoking || !settings.appleEnabled) return "";
    const ready = eligible(d, user.owner, (k) => settings.paused?.includes(k));
    return service(
      "brand",
      "Apple-Komplettprofil",
      null,
      ready
        ? `<p>Optional · AdGuard DNS ohne Fallback, mTLS und WireGuard in einem Profil.</p>
    <p>Installiere zuerst die WireGuard-App. „local“ verbindet automatisch außer im WLAN „${escape(settings.ssid ?? "HomeWiFi")}“. Für „full“ zuerst die Automatik ausschalten und „local“ trennen.</p>
    <p class="warning">Schon Einzelprofile eingerichtet? Teste zuerst einen unabhängigen Zugang zum Portal. Ohne Ersatzweg bleib bei den Einzelprofilen.</p>
    <details><summary>Sicher wechseln</summary><p>Halte das mTLS-Passwort bereit. Lade das Komplettprofil in Safari. Schalte die VPN-Automatik aus und trenne das VPN. Entferne vor der Installation nur die bisherigen DNS-, mTLS- und WireGuard-Profile dieses Portals sowie zugehörige Tunnel. Der Zugang kann kurz ausfallen. Bei einem Update das bisherige Komplettprofil behalten.</p></details>
    ${passwordControls(url)}
    ${form(url + "complete", "Komplettprofil laden")}
    <p>Für Updates lade das Profil erneut. Bestätige die Installation jedes Mal manuell in den Einstellungen.</p>
    <p>Halte die Datei geheim. Für Home Assistant die separate .p12 in Companion importieren.</p>`
        : "<p>Erst verfügbar, wenn AdGuard DNS, mTLS und WireGuard freigegeben und bereit sind.</p>",
    );
  }
  function wireGuardCard(d, own) {
    const w = d.wg;
    const url = "/admin/devices/" + d.id + "/wg/";
    const manual =
      w.manual && admin
        ? `<p>wg-easy · <code>${escape(w.name)}</code></p>
    ${
      w.status === "manual-import"
        ? `<p>Prüfe Besitzer und Geräte-ID. Suche zuerst nach diesem Namen in wg-easy. Nur wenn er fehlt, lege genau einen neuen Peer mit diesem Namen an. Vergleiche den öffentlichen Clientschlüssel und beide IPs direkt mit dem Eintrag. Lade die unveränderte Exportdatei hoch.</p>
    <form method="post" action="${url}import" enctype="multipart/form-data" autocomplete="off">
    <input type="hidden" name="csrf" value="${escape(user.csrf)}">
    <label>Peer-Name<input name="confirm" required></label>
    <label>Öffentlicher Clientschlüssel<input name="publicKey" required></label>
    <label>IPv4 ohne Präfix<input name="ipv4Address" required></label>
    <label>IPv6 ohne Präfix<input name="ipv6Address" required></label>
    <label>Export (.conf)<input name="file" type="file" accept=".conf" required></label>
    <label><input type="checkbox" name="checked" value="yes" required> Neuer Peer nur für dieses Gerät, Zuordnung geprüft</label>
    <button>Verschlüsselt zuordnen</button></form>`
        : ""
    }
    ${w.status === "manual-revoke" ? form(url + "confirm", "Manuelle Prüfung dokumentieren", '<label>Peer-Name<input name="confirm" required></label><label><input type="checkbox" name="disabled" value="yes" required> In wg-easy geprüft, Peer deaktiviert oder nachweislich nicht vorhanden</label>') : ""}`
        : "";
    const paused = settings.paused?.includes("wg");
    const label = w.attested
      ? "Sperre manuell bestätigt"
      : w.status === "manual-revoke"
        ? "Downloads gesperrt · manueller Widerruf in wg-easy ausstehend"
        : w.status === "manual-import"
          ? "Freigegeben · manueller Import ausstehend"
          : w.blocked && w.status !== "revoked"
            ? "Downloads gesperrt · Sperre auf dem Server offen"
            : !w.approved && !d.revoking && !w.blocked
              ? "Adminfreigabe erforderlich"
              : paused
                ? status.paused
                : d.revoking
                  ? "Gesperrt"
                  : status[w.status] || "In Arbeit";
    const appleButton = (variant) =>
      form(
        "/devices/" + d.id + "/wg",
        (variant === "combined" ? "local + full" : variant) +
          " · Apple-Profil laden",
        '<input type="hidden" name="mode" value="' +
          variant +
          '"><input type="hidden" name="format" value="mobileconfig">',
      );
    const output = (mode, title) => {
      const name = tunnelName(d.id, mode);
      const button = (format, text) =>
        form(
          "/devices/" + d.id + "/wg",
          text,
          `<input type="hidden" name="mode" value="${mode}"><input type="hidden" name="format" value="${format}">`,
          format === "qr" ? "link" : "",
        );
      return `<p><strong>${title}</strong> · ${name}</p>${button("file", name + ".conf laden")}${button("qr", "QR-Code anzeigen")}`;
    };
    return service(
      "wg",
      "WireGuard",
      label,
      `${manual}
    ${admin && !d.revoking && !w.blocked && w.status !== "revoked" ? (!w.approved ? form(url + "grant", "WireGuard freigeben") : "") + (w.approved || w.remote || w.pending ? form(url + "block", w.manual ? "Downloads sperren · Peer separat in wg-easy deaktivieren" : "Beide VPN-Profile sperren", "", "danger") : "") : ""}
    ${
      !paused &&
      own &&
      w.approved &&
      !w.blocked &&
      !d.revoking &&
      w.status === "ready"
        ? `
    <p class="warning">Nur für dieses Gerät. Beide Tunnel teilen einen Schlüssel. Nutze nur einen gleichzeitig. Profile, Dateien und QR-Codes geheim halten.</p>
    ${
      settings.appleEnabled
        ? `<p>Installiere zuerst WireGuard. local verbindet bei Bedarf über Mobilfunk und WLAN außer „${escape(settings.ssid ?? "HomeWiFi")}“. full startet nur manuell.</p>
    <p>Beim Wechsel zwischen Kombi- und Einzelprofilen die alten WireGuard-Profile entfernen. Dabei ist das VPN kurzzeitig aus.</p>
    ${appleButton("combined")}
    <details><summary>Einzelprofile als Alternative</summary>${appleButton("local")}${appleButton("full")}</details>
    <details><summary>Installation und Tunnelwechsel</summary><p>Lade in Safari jeweils nur ein Profil und installiere es in den Einstellungen. Öffne danach WireGuard. Schalte vor dem Wechsel zu full die Automatik von local aus und trenne local.</p></details>
    <details><summary>Alternativ per Konfigurationsdatei oder QR-Code</summary>`
        : ""
    }
    ${output("home", "Heimnetz · lokale Netze und DNS")}
    ${output("all", "Alles · gesamter IPv4- und IPv6-Verkehr")}
    <p>Ohne IPv6-Anbindung des VPN-Servers sind reine IPv6-Ziele bei „Alles“ nicht erreichbar.</p>
    <ol><li>Importiere beide Dateien in WireGuard über „+“. Alternativ scanne die QR-Codes von einem vertrauenswürdigen zweiten Bildschirm und vergib die oben gezeigten Namen. Schließe jeden Code danach.</li>
    <li>Die Automatik wird nicht importiert. Öffne Heim → Bearbeiten → Aktivierung auf Wunsch. Aktiviere Mobil und WLAN. Wähle unter SSIDs „Ausgenommen dieser SSIDs“, füge genau „${escape(settings.ssid ?? "HomeWiFi")}“ hinzu und speichere. Prüfe, dass On-Demand eingeschaltet ist.</li>
    <li>Bei Alles bleiben Mobil und WLAN unter „Aktivierung auf Wunsch“ aus. Zum Wechsel zuerst On-Demand bei Heim ausschalten und Heim trennen. Dann Alles manuell einschalten.</li>
    <li>Für den Rückwechsel Alles trennen und On-Demand bei Heim wieder einschalten. Prüfe die Ausnahme „${escape(settings.ssid ?? "HomeWiFi")}“. Während des Wechsels kann Verkehr ohne VPN laufen.</li></ol>${settings.appleEnabled ? "</details>" : ""}`
        : ""
    }`,
      w.blocked || d.revoking
        ? "off"
        : paused || !w.approved
          ? "pending"
          : tone(w.status),
    );
  }
  function device(d) {
    const url = "/devices/" + d.id + "/";
    const own = user.owner === d.owner;
    const retry =
      kinds.some(
        (k) => d[k].status !== "revoked" && d[k].status !== "manual-revoke",
      ) ||
      (d.revoking &&
        d.wg.provider === "wgportal" &&
        d.wg.publicKey &&
        !d.wg.remote &&
        !d.wg.retirementVerified) ||
      d.ha?.state === "retiring" ||
      (d.revoking && d.ha && ha?.sync === "failed");
    const blocker =
      settings.deletion?.blockers.get(d.id) ?? deletionBlocker(d, ha?.sync);
    const done = !blocker;
    const removal = `<details class="revoke delete"><summary>Gerät endgültig löschen</summary>
      <p>„${escape(d.name)}“ wird dauerhaft aus dem Portal entfernt. Installierte Profile bleiben auf dem Gerät. Entferne sie dort separat.</p>
      ${
        blocker
          ? "<p>" + escape(blocker) + "</p>"
          : form(
              (admin ? "/admin" : "") + url + "delete",
              "Gerät endgültig löschen",
              '<label>Gerätename zur Bestätigung<input name="confirm" autocomplete="off" autocapitalize="off" spellcheck="false" required></label><label class="confirm"><input type="checkbox" name="permanent" value="yes" required> Ich kann das Löschen nicht rückgängig machen.</label>',
              "danger",
            )
      }
    </details>`;
    const attention =
      d.revoking || kinds.some((k) => tone(d[k].status) === "failed");
    const check = retry
      ? form(
          url + "retry",
          "Status prüfen und erneut versuchen",
          admin ? '<input type="hidden" name="view" value="admin">' : "",
          "link",
        )
      : "";
    return `<article><div class="device"><i>${icon(d.type)}</i><div><h2>${escape(d.name)}</h2><small>${escape(d.type)}${admin ? (own ? " · Eigenes Gerät" : " · Fremdes Gerät") : ""}</small></div></div>
 ${admin ? '<details class="ids"><summary>Gerätekennung und Besitzer</summary><code>' + escape(d.owner) + "</code><code>" + escape(d.id) + " · " + escape(d.tag) + "</code></details>" : ""}
 ${d.revoking ? "<p>" + (done ? "Portalzugang gesperrt" : "Zugang gesperrt · Widerruf noch offen") + " · Einzel- oder Komplettprofil am Gerät entfernen.</p>" + (blocker ? '<p class="warning">' + escape(blocker) + "</p>" : "") : ""}
 ${completeCard(d, own, url)}
 ${kinds
   .map((k) => {
     if (k === "wg") return wireGuardCard(d, own);
     const state =
       settings.paused?.includes(k) && d[k].status === "ready"
         ? "paused"
         : d[k].status;
     const ready = state === "ready" && !d.revoking;
     if (k === "dns" && ready && own) {
       return service(
         k,
         labels[k],
         status.ready,
         `
       <p class="warning">Ab iOS und iPadOS 26 kann dein Gerät bei einem Ausfall auf das System-DNS ausweichen. Anfragen laufen dann möglicherweise ohne Verschlüsselung und ohne AdGuard-Filter.</p>
       <p>Schon installiert? Lade eine Variante neu und installiere sie als Ersatz für das bisherige DNS-Profil.</p>
       ${form(url + k, "Mit Fallback laden", '<input type="hidden" name="mode" value="failover">')}
       ${form(url + k, "Strikt ohne Fallback laden", '<input type="hidden" name="mode" value="strict">', "link")}
       `,
         "ready",
       );
     }
     if (k === "tls" && ready && own) {
       return service(
         k,
         labels[k],
         status.ready,
         `
         <p>${escape(settings.brand ?? "example.org")} – ${escape(d.name)} (mTLS)</p>
         <p class="warning">Bereits als .p12 installiert? Das neue Profil ersetzt den alten Import nicht automatisch. Prüfe vor dem Wechsel, ob du das Portal auch ohne das alte Zertifikat erreichst. Widerrufe dafür nicht den Gerätezugang.</p>
         ${form(url + "tls-profile", "Apple-Profil laden")}${passwordControls(url)}<details><summary>Alternativ als Datei</summary>${form(url + "tls", "Alternativ .p12 laden", "", "link")}</details>`,
         "ready",
       );
     }
     return service(
       k,
       labels[k],
       d.revoking && state === "ready"
         ? "Gesperrt"
         : k === "dns" && state === "revoked"
           ? "Download gesperrt"
           : status[state] || "In Arbeit",
       "",
       d.revoking ? "off" : tone(state),
     );
   })
   .join("")}
 ${haCard(d, own)}
 ${admin && !d.revoking && (d.tls.replacing || d.tls.remote) ? "<details><summary>mTLS-Zertifikat ersetzen</summary><p>Nur nach bestätigtem Widerruf in VaulTLS. VPN und DNS bleiben unverändert.</p><code>Zertifikat " + (d.tls.replacing ?? d.tls.remote) + " · " + escape(d.tls.cn ?? d.tag) + "</code>" + form("/admin/devices/" + d.id + "/reissue-tls", d.tls.replacing ? "Ersatz prüfen" : "Neu ausstellen", '<input type="hidden" name="previous" value="' + (d.tls.replacing ?? d.tls.remote) + '">') + "</details>" : ""}
 ${attention ? check : ""}
 <details class="maintenance"><summary>Geräteoptionen</summary>${!attention ? check : ""}
 ${!d.revoking ? '<details class="revoke"><summary>Zugang widerrufen</summary><p>Downloads und API-Schlüssel werden gesperrt. Prüfe danach den Zertifikatswiderruf und entferne das DNS- oder Komplettprofil am Gerät.</p>' + (d.wg.manual && !d.wg.attested ? "<p>Ein Administrator muss den Peer zusätzlich in wg-easy deaktivieren. Bis dahin funktionieren bereits installierte VPN-Profile weiter.</p>" : "") + "<p>Prüfe alle offenen Sperren.</p>" + form(url + "revoke", "Endgültig widerrufen", (admin ? '<input type="hidden" name="view" value="admin">' : "") + '<label class="confirm"><input type="checkbox" required> Zugang für „' + escape(d.name) + "“ wirklich sperren</label>", "danger") + "</details>" : ""}
 ${removal}</details></article>`;
  }
  const targets = settings.deletion?.eligible ?? [];
  const batch = targets.length
    ? `<details class="batch revoke"><summary>Alle widerrufenen Geräte löschen (${targets.length})</summary>
  <p>Nur diese vollständig widerrufenen Geräte werden endgültig entfernt. Installierte Profile bleiben auf dem Gerät.</p>
  <ol>${targets.map((d) => "<li><strong>" + escape(d.name) + "</strong> · " + escape(d.type) + (admin ? " · " + escape(d.owner) + " · " + escape(d.id) : "") + "</li>").join("")}</ol>
  ${form((admin ? "/admin" : "") + "/devices/delete-retired", "Alle widerrufenen Geräte löschen", '<input type="hidden" name="selection" value="' + settings.deletion.selection + '"><label class="confirm"><input type="checkbox" name="permanent" value="yes" required> Ich bestätige die endgültige Löschung der aufgeführten Geräte (' + targets.length + ").</label>", "danger")}</details>`
    : "";
  const nav = user.admin
    ? `<nav aria-label="Bereiche"><a href="/" ${!admin ? 'aria-current="page"' : ""}>Meine Geräte</a><a href="/admin" ${admin ? 'aria-current="page"' : ""}>Verwaltung</a></nav>`
    : "";
  return wrap(
    `<script nonce="${nonce}" integrity="${integrity}" defer src="/password.js"></script>${nav}
  <div class="headline"><h1>${admin ? "Alle Geräte" : "Meine Geräte"} <span>${devices.length}</span></h1></div>
  ${admin ? "" : `<details class="add" ${devices.length ? "" : "open"}><summary>${icon("plus")}Gerät hinzufügen</summary>${devices.length ? "" : "<p>Füge dein erstes iPhone oder iPad hinzu.</p>"}${form("/devices", "Einrichten", `<input type="hidden" name="request" value="${randomUUID()}"><label>Gerätename<input name="name" placeholder="Mein iPhone" maxlength="60" required></label><label>Gerätetyp<select name="type"><option>iPhone</option><option>iPad</option></select></label>`)}</details>`}
  <div class="grid">${devices.map(device).join("") || (admin ? "<p>Noch keine Geräte eingerichtet.</p>" : "")}</div>
  ${batch}
  ${
    admin
      ? ""
      : `<div class="help"><details><summary>So installierst du deine Profile</summary><ol><li>Öffne diese Seite in Safari auf dem betreffenden Gerät. Lade nur deine eigenen Dateien.</li><li>Folge für WireGuard der Anleitung auf der Gerätekarte.</li><li>Lade das DNS-Profil. Öffne Einstellungen → Allgemein → VPN und Geräteverwaltung. Prüfe den DNS-Server und installiere das Profil.</li><li>Kopiere das mTLS-Passwort direkt in der Gerätekarte. Lade das mTLS-Apple-Profil und installiere es in den Einstellungen mit diesem Passwort. Der technische Zertifikatsname kann in den Details weiterhin sichtbar sein.</li><li>Lösche heruntergeladene Kopien und entferne sie auch aus „Zuletzt gelöscht“. Bei aktivem VPN kann dessen DNS Vorrang haben.</li></ol></details>
 </div>`
  }
  ${
    admin
      ? `<section>${ha ? "<h2>Home Assistant</h2><p>" + { failed: "CA-Export fehlgeschlagen. Frühere Freigaben können noch gelten.", pending: "CA-Export bereit. Bestätigung von HA ausstehend.", applied: "Aktueller CA-Export von HA bestätigt." }[ha.sync] + "</p>" + form("/admin/ha/export", "Export prüfen und erneut bereitstellen", "", "link") : ""}<details><summary>Dienstzugänge</summary><p>Zugangsdaten werden geschützt am Host ersetzt. Pausieren blockiert auch den nächsten Widerrufsversuch für diesen Dienst.</p>
 ${["wg", "tls"].map((k) => form("/admin/services/" + k, labels[k] + (admin.paused(k) ? " fortsetzen" : " pausieren"), '<input type="hidden" name="mode" value="' + (admin.paused(k) ? "resume" : "pause") + '">', "link")).join("")}
 </details><details><summary>API-Schlüssel</summary>
 ${
   devices.some((d) => !d.revoking)
     ? form(
         "/admin/keys",
         "Schlüssel erstellen",
         `<label>Gerät<select name="device">${devices
           .filter((d) => !d.revoking)
           .map(
             (d) =>
               '<option value="' +
               d.id +
               '">' +
               escape(d.name) +
               " · " +
               d.id.slice(0, 8) +
               "</option>",
           )
           .join(
             "",
           )}</select></label><label>Berechtigung<select name="scope"><option value="read">Nur Status lesen</option><option value="revoke">Nur widerrufen</option></select></label><label>Laufzeit<select name="days"><option value="1">1 Tag</option><option value="7">7 Tage</option><option value="30">30 Tage</option></select></label>`,
       )
     : ""
 }
 ${admin.keys.map((k) => `<div class="row"><code>${k.id.slice(0, 8)} · ${k.device.slice(0, 8)} · ${k.scope} · ${new Date(k.expires).toISOString()}</code>${k.revoked ? "Gesperrt" : k.expires <= Date.now() ? "Abgelaufen" : form("/admin/keys/" + k.id + "/revoke", "Sperren", "", "danger")}</div>`).join("")}
 </details><details><summary>Aktivitäten · UTC</summary>${admin.events.map((e) => "<p>" + escape([e.at, e.actor, e.event, e.target].join(" · ")) + "</p>").join("")}</details></section>`
      : ""
  }`,
    form("/logout", "Abmelden", "", "link"),
  );
}
