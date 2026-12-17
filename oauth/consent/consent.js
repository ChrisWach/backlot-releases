// Backlot's consent page for AI apps (Supabase Auth's OAuth 2.1 server).
//
// Supabase sends the browser here as /oauth/consent/?authorization_id=…
// The person signs in (email code), sees which app is asking, picks Read only
// or Read and edit, picks which pages (shown up front, nothing chosen; an app on the web
// must get one page and what's inside it), and Allow or Deny. The choice is stored first
// (mcp_grant_record, then mcp_grant_set_scope, as the user), then Supabase is
// told, and the browser goes back to the app's own redirect.
//
// Only the project URL and its publishable key are used (config.js, written
// by build_consent_page.py). The person's sign-in token lives in the page's
// memory only: never in storage, the URL, or a log.
(function () {
  "use strict";

  var config = window.BACKLOT_CONSENT || {};
  var base = String(config.supabaseURL || "").replace(/\/+$/, "");
  var key = String(config.publishableKey || "");
  var token = null;
  var email = "";
  var request = null; // { clientID, clientName, remote }
  var searchTimer = null;
  var searchSerial = 0;

  var $ = function (id) { return document.getElementById(id); };

  function say(text, isError) {
    var status = $("status");
    status.textContent = text;
    status.classList.toggle("error", Boolean(isError));
    // Errors are announced at once; progress politely.
    status.setAttribute("role", isError ? "alert" : "status");
  }

  function show(section, focusID) {
    // Hidden and inert: a section that isn't showing is out of the
    // accessibility tree and can't take focus (QA: VoiceOver).
    ["signin", "consent"].forEach(function (id) {
      var off = id !== section;
      $(id).hidden = off;
      $(id).inert = off;
    });
    var target = $(focusID || "title");
    if (target) { target.focus(); }
  }

  function busy(on, ids) {
    ids.forEach(function (id) { var el = $(id); if (el) { el.disabled = on; } });
  }

  function api(path, options) {
    var headers = { "apikey": key, "Content-Type": "application/json" };
    if (options && options.token) { headers.Authorization = "Bearer " + options.token; }
    return fetch(base + path, {
      method: (options && options.method) || "GET",
      headers: headers,
      body: options && options.body !== undefined ? JSON.stringify(options.body) : undefined,
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer"
    }).then(function (response) {
      return response.text().then(function (text) {
        var json = null;
        try { json = text ? JSON.parse(text) : null; } catch (e) { json = null; }
        return { ok: response.ok, status: response.status, json: json };
      });
    });
  }

  // Only the app's own address: a loopback http callback (RFC 8252) or https.
  function safeRedirect(raw) {
    var url;
    try { url = new URL(String(raw)); } catch (e) { return null; }
    if (url.protocol === "https:") { return url.href; }
    if (url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "[::1]" || url.hostname === "localhost")) {
      return url.href;
    }
    return null;
  }

  function isLoopback(raw) {
    var url;
    try { url = new URL(String(raw)); } catch (e) { return false; }
    return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "[::1]" || url.hostname === "localhost");
  }

  function leave(raw) {
    var target = safeRedirect(raw);
    token = null;
    if (!target) {
      say("Backlot couldn't send you back to the app. Start again from your AI app.", true);
      return;
    }
    say("Going back to the app…");
    window.location.replace(target);
  }

  var authorizationID = new URLSearchParams(window.location.search).get("authorization_id") || "";

  function start() {
    if (!base || !key) {
      say("This page isn't set up yet.", true);
      return;
    }
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(authorizationID)) {
      say("This sign-in link is missing its request or has expired. Start again from your AI app.", true);
      return;
    }
    say("");
    if (config.localTest) { $("password-form").hidden = false; }
    $("consent").inert = true;
    show("signin", "email");
  }

  // ---- Sign in: email code ----
  function sendCode() {
    email = $("email").value.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      say("Enter your email address.", true);
      $("email").focus();
      return;
    }
    busy(true, ["send-code", "resend-code"]);
    say("Sending a code…");
    api("/auth/v1/otp", { method: "POST", body: { email: email, create_user: false } }).then(function (result) {
      busy(false, ["send-code", "resend-code"]);
      if (!result.ok) {
        say(result.status === 429 ? "Too many codes just now. Wait a minute, then try again."
                                  : "Backlot couldn't send a code to that address. Check it and try again.", true);
        return;
      }
      $("code-step").hidden = false;
      $("send-code").hidden = true;
      say("We emailed a code to " + email + ". Enter it below.");
      $("code").focus();
    }, function () {
      busy(false, ["send-code", "resend-code"]);
      say("Backlot couldn't be reached. Check the connection and try again.", true);
    });
  }

  function verifyCode() {
    var code = $("code").value.trim();
    if (!/^[0-9]{6,10}$/.test(code)) {
      say("Enter the code from the email.", true);
      $("code").focus();
      return;
    }
    busy(true, ["verify-code", "resend-code"]);
    say("Signing in…");
    api("/auth/v1/verify", { method: "POST", body: { type: "email", email: email, token: code } }).then(function (result) {
      busy(false, ["verify-code", "resend-code"]);
      if (!result.ok || !result.json || !result.json.access_token) {
        say("That code didn't work. Check it, or send a new one.", true);
        $("code").focus();
        return;
      }
      signedIn(result.json);
    }, function () {
      busy(false, ["verify-code", "resend-code"]);
      say("Backlot couldn't be reached. Check the connection and try again.", true);
    });
  }

  // ---- Sign in: password (local test builds only) ----
  function passwordSignIn() {
    if (!config.localTest) { return; }
    email = $("pw-email").value.trim().toLowerCase();
    say("Signing in…");
    api("/auth/v1/token?grant_type=password", { method: "POST", body: { email: email, password: $("password").value } })
      .then(function (result) {
        $("password").value = "";
        if (!result.ok || !result.json || !result.json.access_token) {
          say("That email and password didn't work.", true);
          return;
        }
        signedIn(result.json);
      }, function () { say("Backlot couldn't be reached.", true); });
  }

  function signedIn(session) {
    token = session.access_token;
    if (session.user && session.user.email) { email = session.user.email; }
    $("code").value = "";
    loadRequest();
  }

  // ---- Consent ----
  function loadRequest() {
    say("Checking the request…");
    api("/auth/v1/oauth/authorizations/" + encodeURIComponent(authorizationID), { token: token }).then(function (result) {
      var details = result.json || {};
      if (!result.ok) {
        say("This request has expired or was already used. Start again from your AI app.", true);
        token = null;
        return;
      }
      // Already allowed before: Supabase answers with where to go.
      if (details.redirect_url && !details.client) { leave(details.redirect_url); return; }
      var client = details.client || {};
      var clientID = client.id || client.client_id || "";
      var clientName = client.name || client.client_name || "An AI app";
      if (!clientID) {
        say("This request is incomplete. Start again from your AI app.", true);
        return;
      }
      // Only a return address the page can send the browser back to (https, or a
      // loopback http callback) is accepted, before anything is saved (QA e4e7c9f9 #1).
      if (!safeRedirect(details.redirect_uri)) {
        say("This app's return address isn't supported. Nothing was saved. Start again from your AI app.", true);
        token = null;
        return;
      }
      // Every app, the Backlot Connector on this Mac included (PM 2026-12-11, decision
      // (a)), gets a scoped grant: "All my pages" (the default) or one page, so all of
      // its calls go through the one entry point, mcp_scoped_call. Nothing is unscoped.
      var remote = !isLoopback(details.redirect_uri);
      request = { clientID: String(clientID), clientName: String(clientName).slice(0, 200), remote: remote };
      setUpScope();
      $("client-name").textContent = request.clientName;
      $("who").textContent = email || "you";
      $("redirect").textContent = String(details.redirect_uri || "");
      say("");
      show("consent", "title");
      document.title = "Allow " + request.clientName + " to use Backlot?";
      $("title").textContent = "Allow access to Backlot?";
    }, function () { say("Backlot couldn't be reached. Check the connection and try again.", true); });
  }

  // ---- Which pages: All my pages, picked by default for every app (Chris
  // 2026-12-11: an AI app can do what its user can); one page tree is the
  // narrower choice ----
  function setUpScope() {
    var allPages = document.querySelector("input[name=page][value=all_pages]");
    allPages.checked = true;
    allPages.disabled = false;
    $("all-pages-warning").textContent = request.clientName +
      " can see every page you can see. You can disconnect it any time in Backlot's Settings.";
    searchPages();
  }

  function chosenScope() {
    var picked = document.querySelector("input[name=page]:checked");
    if (!picked) { return { none: true, all: false, allPages: false, page: null }; }
    if (picked.value === "all_pages") { return { none: false, all: false, allPages: true, page: null }; }
    return { none: false, all: false, allPages: false, page: picked.value };
  }

  // "Untitled" pages are told apart by where they sit: "in Parent", or
  // "in Grandparent ▸ Parent". Titles only, of pages the user can already see.
  function titleOf(page) { return String((page && page.title) || "").trim() || "Untitled"; }

  function parentsOf(ids) {
    var wanted = ids.filter(function (id, i) { return id && ids.indexOf(id) === i; });
    if (!wanted.length) { return Promise.resolve({}); }
    return api("/rest/v1/pages?select=id,title,parent_page_id&deleted_at=is.null&id=in.(" +
               wanted.map(encodeURIComponent).join(",") + ")", { token: token })
      .then(function (result) {
        var byID = {};
        if (result.ok && Array.isArray(result.json)) {
          result.json.forEach(function (page) { byID[String(page.id)] = page; });
        }
        return byID;
      }, function () { return {}; });
  }

  function placeOf(page, parents, grandparents) {
    var parent = page.parent_page_id ? parents[String(page.parent_page_id)] : null;
    if (!parent) { return ""; }
    var grand = parent.parent_page_id ? grandparents[String(parent.parent_page_id)] : null;
    return "in " + (grand ? titleOf(grand) + " \u25B8 " : "") + titleOf(parent);
  }

  function searchPages() {
    if (!token) { return; }
    var q = $("page-search").value.trim().replace(/[*%\\]/g, "").slice(0, 100);
    var serial = ++searchSerial;
    var path = "/rest/v1/pages?select=id,title,parent_page_id&deleted_at=is.null&order=updated_at.desc&limit=25";
    if (q) { path += "&title=ilike." + encodeURIComponent("*" + q + "*"); }
    $("page-pick-status").textContent = "Looking…";
    api(path, { token: token }).then(function (result) {
      if (!result.ok || !Array.isArray(result.json)) { return { result: result, parents: {}, grandparents: {} }; }
      return parentsOf(result.json.map(function (page) { return page.parent_page_id; })).then(function (parents) {
        var up = Object.keys(parents).map(function (id) { return parents[id].parent_page_id; });
        return parentsOf(up).then(function (grandparents) {
          return { result: result, parents: parents, grandparents: grandparents };
        });
      });
    }).then(function (found) {
      if (serial !== searchSerial) { return; }
      var result = found.result;
      var box = $("page-results");
      var keep = chosenScope().page;
      if (!result.ok || !Array.isArray(result.json)) {
        $("page-pick-status").textContent = "Backlot couldn't list your pages just now. Try again.";
        return;
      }
      while (box.firstChild) { box.removeChild(box.firstChild); }
      result.json.forEach(function (page) {
        var label = document.createElement("label");
        label.className = "choice";
        var input = document.createElement("input");
        input.type = "radio";
        input.name = "page";
        input.value = String(page.id);
        input.checked = input.value === keep;
        var span = document.createElement("span");
        span.textContent = titleOf(page);
        var place = placeOf(page, found.parents, found.grandparents);
        if (place) {
          var note = document.createElement("span");
          note.className = "choice-note";
          note.textContent = place;
          span.appendChild(note);
        }
        label.appendChild(input);
        label.appendChild(span);
        box.appendChild(label);
      });
      $("page-pick-status").textContent = result.json.length
        ? (q ? "Pages matching \u201c" + q + "\u201d. Pick one." : "Your recent pages. Pick one, or search.")
        : (q ? "No page matches \u201c" + q + "\u201d." : "No pages yet.");
    }, function () {
      if (serial === searchSerial) { $("page-pick-status").textContent = "Backlot couldn't be reached."; }
    });
  }

  function decide(action) {
    if (!request || !token) { return; }
    var checked = document.querySelector("input[name=access]:checked");
    var access = checked && (checked.value === "full" || checked.value === "read_edit") ? checked.value : "read";
    var scope = chosenScope();
    // All my pages or one page; never unscoped.
    var allowed = scope.page || scope.allPages;
    if (action === "approve" && !allowed) {
      // Next to Allow, where the eye is (QA e4e7c9f9 #2), and announced.
      $("pick-status").textContent = "Pick which pages it may use first.";
      $("page-search").focus();
      return;
    }
    busy(true, ["allow", "deny"]);
    // Store the choice (access, then which pages) before approving, so an app is
    // never allowed on a choice that wasn't saved.
    var stored = action === "approve"
      ? api("/rest/v1/rpc/mcp_grant_record", { method: "POST", token: token,
          body: { p_client_id: request.clientID, p_access: access, p_client_name: request.clientName } })
        .then(function (saved) {
          if (!saved.ok) { return saved; }
          var setScope = scope.allPages
            ? api("/rest/v1/rpc/mcp_grant_set_all_pages", { method: "POST", token: token,
                body: { p_client_id: request.clientID } })
            : api("/rest/v1/rpc/mcp_grant_set_scope", { method: "POST", token: token,
                body: { p_client_id: request.clientID, p_scope_page_id: scope.page } });
          return setScope.then(function (set) { return { ok: set.ok && set.json === true }; });
        })
      : Promise.resolve({ ok: true });
    say(action === "approve" ? "Saving your choice…" : "Telling the app…");
    stored.then(function (saved) {
      if (!saved.ok) {
        busy(false, ["allow", "deny"]);
        say("Backlot couldn't save your choice just now. Press Allow again.", true);
        return null;
      }
      return api("/auth/v1/oauth/authorizations/" + encodeURIComponent(authorizationID) + "/consent",
                 { method: "POST", token: token, body: { action: action } });
    }).then(function (result) {
      if (!result) { return; }
      if (!result.ok || !result.json || !result.json.redirect_url) {
        busy(false, ["allow", "deny"]);
        say("This request has expired or was already used. Start again from your AI app.", true);
        return;
      }
      leave(result.json.redirect_url);
    }, function () {
      busy(false, ["allow", "deny"]);
      say("Backlot couldn't be reached. Check the connection and try again.", true);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("code-form").addEventListener("submit", function (event) { event.preventDefault(); if ($("code-step").hidden) { sendCode(); } else { verifyCode(); } });
    $("verify-code").addEventListener("click", verifyCode);
    $("resend-code").addEventListener("click", sendCode);
    $("password-form").addEventListener("submit", function (event) { event.preventDefault(); passwordSignIn(); });
    $("allow").addEventListener("click", function () { decide("approve"); });
    $("deny").addEventListener("click", function () { decide("deny"); });
    // Picking clears a "pick first" message.
    $("scope-set").addEventListener("change", function () {
      $("pick-status").textContent = "";
    });
    $("page-search").addEventListener("input", function () {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(searchPages, 250);
    });
    start();
  });
})();
