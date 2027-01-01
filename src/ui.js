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
const wrap = (body) =>
  `<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Geräteportal</title><link rel="stylesheet" href="/style.css"><main><header><b><i>⌁</i> Geräteportal</b></header>${body}</main></html>`;
export const page = () =>
  wrap(
    '<section><small>MEIN NETZWERK</small><h1>Deine Geräte einrichten</h1><p>VPN, verschlüsseltes DNS und Zertifikate für dein iPhone oder iPad.</p><a href="/login">Mit Authentik anmelden →</a></section>',
  );
export const notice = (title, value) =>
  wrap(
    `<section><h2>${escape(title)}</h2><code>${escape(value)}</code><p><a href="/">Zum Portal</a></p></section>`,
  );
const labels = { wg: "WireGuard", dns: "AdGuard DNS", tls: "mTLS" };
const status = {
  ready: "Bereit",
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
    return `<div class="dns-choice"><strong>Home Assistant · Nabu Casa</strong>
    <span>${label}</span>
    ${d.ha && ha.sync !== "applied" ? "<p>Der aktuelle Stand ist noch nicht bestätigt. Ein früherer Zugang kann weiterhin funktionieren.</p>" : ""}
    ${ready && own && ha.enabled ? "<p>Nur für die Companion-App. Importiere die HA-Datei mit dem zugehörigen Passwort.</p>" + form(url + "p12", "HA-Datei laden") + passwordControls(url, "HA-Passwort") : ""}
    ${admin && ha.enabled && !d.revoking && h.state === "off" ? control("grant", "Für HA freigeben") : ""}
    ${admin && ha.enabled && !d.revoking && ["issuing", "failed"].includes(h.state) ? control("retry", "Ausstellung prüfen") : ""}
    ${admin && ha.enabled && !d.revoking && h.state === "ready" ? "<details><summary>HA-Zertifikat ersetzen</summary><p>Die bisherige HA-Freigabe wird entzogen. Importiere anschließend die neue Datei.</p>" + control("replace", "Ersatz ausstellen") + "</details>" : ""}
    ${admin && h.state !== "off" ? control("block", h.state === "retiring" ? "Sperre erneut prüfen" : "HA sperren", "danger") : ""}
    </div>`;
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
              : status[w.status] || "In Arbeit";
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
    return `<div class="dns-choice"><strong>WireGuard</strong><span>${label}</span>${manual}
    ${admin && !d.revoking && !w.blocked && w.status !== "revoked" ? (!w.approved ? form(url + "grant", "WireGuard freigeben") : "") + (w.approved || w.remote || w.pending ? form(url + "block", w.manual ? "Downloads sperren · Peer separat in wg-easy deaktivieren" : "Beide VPN-Profile sperren", "", "danger") : "") : ""}
    ${
      own && w.approved && !w.blocked && !d.revoking && w.status === "ready"
        ? `
    <p>Nur für dieses Gerät. Beide Tunnel teilen einen Schlüssel. Nutze immer nur einen. Dateien und QR-Codes geheim halten.</p>
    ${output("home", "Heimnetz · lokale Netze und DNS")}
    ${output("all", "Alles · gesamter IPv4- und IPv6-Verkehr")}
    <p>Ohne IPv6-Anbindung des VPN-Servers sind reine IPv6-Ziele bei „Alles“ nicht erreichbar.</p>
    <ol><li>Importiere beide Dateien in WireGuard über „+“. Alternativ scanne die QR-Codes von einem vertrauenswürdigen zweiten Bildschirm und vergib die oben gezeigten Namen. Schließe jeden Code danach.</li>
    <li>Die Automatik wird nicht importiert. Öffne Heim → Bearbeiten → Aktivierung auf Wunsch. Aktiviere Mobil und WLAN. Wähle unter SSIDs „Ausgenommen dieser SSIDs“, füge genau „${escape(settings.ssid ?? "HomeWiFi")}“ hinzu und speichere. Prüfe, dass On-Demand eingeschaltet ist.</li>
    <li>Bei Alles bleiben Mobil und WLAN unter „Aktivierung auf Wunsch“ aus. Zum Wechsel zuerst On-Demand bei Heim ausschalten und Heim trennen. Dann Alles manuell einschalten.</li>
    <li>Für den Rückwechsel Alles trennen und On-Demand bei Heim wieder einschalten. Prüfe die Ausnahme „${escape(settings.ssid ?? "HomeWiFi")}“. Während des Wechsels kann Verkehr ohne VPN laufen.</li></ol>`
        : ""
    }</div>`;
  }
  function device(d) {
    const url = "/devices/" + d.id + "/";
    const own = user.owner === d.owner;
    const retry =
      kinds.some(
        (k) => d[k].status !== "revoked" && d[k].status !== "manual-revoke",
      ) ||
      d.ha?.state === "retiring" ||
      (d.revoking && d.ha && ha?.sync === "failed");
    const done =
      !retry &&
      d.wg.status !== "manual-revoke" &&
      (!d.ha || ha?.sync === "applied");
    return `<article><small>${d.type} · ${d.id.slice(0, 8)}</small><h2>${escape(d.name)}</h2>
 ${admin ? "<code>" + escape(d.owner) + " · " + d.id + " · " + d.tag + "</code>" : ""}
 ${d.revoking ? "<p>" + (done ? "Portalzugang gesperrt" : "Zugang gesperrt · Widerruf noch offen") + " · DNS-Profil am Gerät entfernen.</p>" : ""}
 ${kinds
   .map((k) => {
     if (k === "wg") return wireGuardCard(d, own);
     const state = d[k].status;
     const ready = state === "ready" && !d.revoking;
     if (k === "dns" && ready && own) {
       return `<div class="dns-choice"><strong>AdGuard DNS</strong>
       <p>Ab iOS und iPadOS 26 kann dein Gerät bei einem Ausfall auf das System-DNS ausweichen. Anfragen laufen dann möglicherweise ohne Verschlüsselung und ohne AdGuard-Filter.</p>
       <p>Schon installiert? Lade eine Variante neu und installiere sie als Ersatz für das bisherige DNS-Profil.</p>
       ${form(url + k, "Mit Fallback laden", '<input type="hidden" name="mode" value="failover">')}
       ${form(url + k, "Strikt ohne Fallback laden", '<input type="hidden" name="mode" value="strict">', "link")}
       </div>`;
     }
     if (k === "tls" && ready && own) {
       return `<div class="dns-choice"><strong>mTLS-Zertifikat</strong>
         <p>${escape(settings.brand ?? "example.org")} – ${escape(d.name)} (mTLS)</p>
         ${form(url + "tls-profile", "Apple-Profil laden")}
         ${form(url + "tls", "Alternativ .p12 laden", "", "link")}
         <p>Bereits als .p12 installiert? Das neue Profil ersetzt den alten Import nicht automatisch. Prüfe vor dem Wechsel, ob du das Portal auch ohne das alte Zertifikat erreichst. Widerrufe dafür nicht den Gerätezugang.</p>
         ${passwordControls(url)}
       </div>`;
     }
     return `<div class="row"><div><strong>${labels[k]}</strong><span class="${ready ? "ok" : ""}">${k === "dns" && state === "revoked" ? "Download gesperrt" : status[state] || "In Arbeit"}</span></div></div>`;
   })
   .join("")}
 ${haCard(d, own)}
 ${admin && !d.revoking && (d.tls.replacing || d.tls.remote) ? "<details><summary>mTLS-Zertifikat ersetzen</summary><p>Nur nach bestätigtem Widerruf in VaulTLS. VPN und DNS bleiben unverändert.</p><code>Zertifikat " + (d.tls.replacing ?? d.tls.remote) + " · " + escape(d.tls.cn ?? d.tag) + "</code>" + form("/admin/devices/" + d.id + "/reissue-tls", d.tls.replacing ? "Ersatz prüfen" : "Neu ausstellen", '<input type="hidden" name="previous" value="' + (d.tls.replacing ?? d.tls.remote) + '">') + "</details>" : ""}
 ${retry ? form(url + "retry", "Status prüfen und erneut versuchen", "", "link") : ""}
 ${!d.revoking ? "<details><summary>Zugang widerrufen</summary><p>Downloads und API-Schlüssel werden gesperrt. Prüfe danach den Zertifikatswiderruf und entferne das DNS-Profil am Gerät.</p>" + (d.wg.manual && !d.wg.attested ? "<p>Ein Administrator muss den Peer zusätzlich in wg-easy deaktivieren. Bis dahin funktionieren bereits installierte VPN-Profile weiter.</p>" : "") + "<p>Prüfe alle offenen Sperren.</p>" + form(url + "revoke", "Endgültig widerrufen", "", "danger") + "</details>" : ""}
 </article>`;
  }
  return wrap(`<script nonce="${nonce}" integrity="${integrity}" defer src="/password.js"></script><div class="row"><h1>${admin ? "Alle Geräte" : "Meine Geräte"}</h1>${form("/logout", "Abmelden", "", "link")}</div>
 <section><h2>Gerät hinzufügen</h2>${form("/devices", "Einrichten", `<input type="hidden" name="request" value="${randomUUID()}"><label>Gerätename<input name="name" placeholder="Mein iPhone" maxlength="60" required></label><label>Gerätetyp<select name="type"><option>iPhone</option><option>iPad</option></select></label>`)}</section>
 <details><summary>So installierst du deine Profile</summary><ol><li>Öffne diese Seite in Safari auf dem betreffenden Gerät. Lade nur deine eigenen Dateien.</li><li>Folge für WireGuard der Anleitung auf der Gerätekarte.</li><li>Lade das DNS-Profil. Öffne Einstellungen → Allgemein → VPN und Geräteverwaltung. Prüfe den DNS-Server und installiere das Profil.</li><li>Kopiere das mTLS-Passwort direkt in der Gerätekarte. Lade das mTLS-Apple-Profil und installiere es in den Einstellungen mit diesem Passwort. Der technische Zertifikatsname kann in den Details weiterhin sichtbar sein.</li><li>Lösche heruntergeladene Kopien und entferne sie auch aus „Zuletzt gelöscht“. Bei aktivem VPN kann dessen DNS Vorrang haben.</li></ol></details>
 <div class="grid">${devices.map(device).join("") || "<p>Noch keine Geräte eingerichtet.</p>"}</div>
 ${
   admin
     ? `<section>${ha ? "<h2>Home Assistant</h2><p>" + { failed: "CA-Export fehlgeschlagen. Frühere Freigaben können noch gelten.", pending: "CA-Export bereit. Bestätigung von HA ausstehend.", applied: "Aktueller CA-Export von HA bestätigt." }[ha.sync] + "</p>" + form("/admin/ha/export", "Export prüfen und erneut bereitstellen", "", "link") : ""}<h2>Dienstzugänge</h2><p>Zugangsdaten werden geschützt am Host ersetzt. Pausieren blockiert auch den nächsten Widerrufsversuch für diesen Dienst.</p>
 ${["wg", "tls"].map((k) => form("/admin/services/" + k, labels[k] + (admin.paused(k) ? " fortsetzen" : " pausieren"), '<input type="hidden" name="mode" value="' + (admin.paused(k) ? "resume" : "pause") + '">', "link")).join("")}
 <h2>API-Schlüssel</h2>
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
 <details><summary>Aktivitäten · UTC</summary>${admin.events.map((e) => "<p>" + escape([e.at, e.actor, e.event, e.target].join(" · ")) + "</p>").join("")}</details></section>`
     : ""
 }`);
}
