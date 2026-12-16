export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    
const allowedOrigins = [
  env.PPHUB_ALLOWED_ORIGIN,
  env.PPHUB_PREVIEW_ORIGIN
].filter(Boolean);

const isAllowedOrigin = (origin) =>
  Boolean(origin && allowedOrigins.includes(origin));

const corsHeaders = () => {
  const headers = {};
  const origin = request.headers.get("Origin");

  if (isAllowedOrigin(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }

  return headers;
};


const respond = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...corsHeaders()
    }
  });

if (request.method === "OPTIONS") {
  const headers = corsHeaders();

  if (
  request.headers.get("Origin") &&
  !isAllowedOrigin(request.headers.get("Origin"))
) {
  return new Response(null, { status: 403 });
}

  return new Response(null, {
    status: 204,
    headers: {
      ...headers,
      "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-CSRF-Token",
      "Access-Control-Max-Age": "86400"
    }
  });
}

// ========================================
// PP HUB OWNER AUTHENTICATION HELPERS
// ========================================

const SESSION_COOKIE = "__Host-pphub_session";
const CSRF_COOKIE = "pphub_csrf";
const SESSION_SECONDS = 12 * 60 * 60;
const LOGIN_WINDOW_SECONDS = 15 * 60;
const LOGIN_MAX_FAILURES = 5;

function base64ToBytes(value) {
  return Uint8Array.from(
    atob(value),
    c => c.charCodeAt(0)
  );
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function sha256Hex(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}


function readCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const item of cookieHeader.split(";")) {
    const index = item.indexOf("=");

    if (index < 0) continue;

    const key = item.slice(0, index).trim();

    if (key === name) {
      return item.slice(index + 1).trim();
    }
  }

  return null;
}

function makeSessionCookie(token) {
  return `${SESSION_COOKIE}=${token}; Path=/; Max-Age=${SESSION_SECONDS}; Secure; HttpOnly; SameSite=Strict`;
}

function makeCsrfCookie(token) {
  return `${CSRF_COOKIE}=${token}; Path=/; Max-Age=${SESSION_SECONDS}; Secure; SameSite=Strict`;
}

function clearSessionCookies() {
  return [
    `${SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict`,
    `${CSRF_COOKIE}=; Path=/; Max-Age=0; Secure; SameSite=Strict`
  ];
}

function csrfIsValid(request) {
  const cookieToken = readCookie(request, CSRF_COOKIE);
  const headerToken = request.headers.get("X-CSRF-Token");

  return Boolean(
    cookieToken &&
    headerToken &&
    cookieToken === headerToken
  );
}

async function getOwnerSession(request, env) {
  const token = readCookie(request, SESSION_COOKIE);

  if (!token || !env.DB) return null;

  const tokenHash = await sha256Hex(token);

  const session = await env.DB.prepare(`
    SELECT
      s.id AS session_id,
      s.user_id,
      s.expires_at,
      u.email,
      u.role,
      u.active
    FROM pph_sessions s
    JOIN pph_users u ON u.id = s.user_id
    WHERE s.token_hash = ?
      AND s.revoked_at IS NULL
      AND julianday(s.expires_at) > julianday('now')
      AND u.active = 1
    LIMIT 1
  `).bind(tokenHash).first();

  return session || null;
}

function ownerOriginIsValid(request, env) {
  const origin = request.headers.get("Origin");

  return isAllowedOrigin(origin);
}

    const requireAdmin = () =>
      Boolean(
        env.PPHUB_API_KEY &&
        request.headers.get("Authorization") ===
          `Bearer ${env.PPHUB_API_KEY}`
      );

    async function getEncryptionKey() {
      if (!env.PPHUB_TOKEN_ENCRYPTION_KEY) {
        throw new Error("Encryption secret is missing");
      }

      const binary = atob(env.PPHUB_TOKEN_ENCRYPTION_KEY);
      const raw = Uint8Array.from(
        binary,
        c => c.charCodeAt(0)
      );

      if (raw.length !== 32) {
        throw new Error("Encryption key must be 32 bytes");
      }

      return crypto.subtle.importKey(
        "raw",
        raw,
        { name: "AES-GCM" },
        false,
        ["encrypt", "decrypt"]
      );
    }

    async function encryptText(value) {
      const key = await getEncryptionKey();
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encoded = new TextEncoder().encode(value);

      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        encoded
      );

      const toBase64 = bytes =>
        btoa(
          String.fromCharCode(
            ...new Uint8Array(bytes)
          )
        );

      return {
        encrypted_token: toBase64(ciphertext),
        iv: toBase64(iv)
      };
    }

    async function decryptText(encrypted, ivText) {
      const key = await getEncryptionKey();

      const fromBase64 = value =>
        Uint8Array.from(
          atob(value),
          c => c.charCodeAt(0)
        );

      const plaintext = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: fromBase64(ivText)
        },
        key,
        fromBase64(encrypted)
      );

      return new TextDecoder().decode(plaintext);
    }
    // PP HUB PASSWORD VERIFICATION
// Existing account format:
// pbkdf2-sha256$100000$BASE64_SALT$BASE64_DERIVED_KEY

const PASSWORD_HASH_ITERATIONS = 100000;
const PASSWORD_HASH_BITS = 256;

function decodeBase64Strict(value) {
  if (
    typeof value !== "string" ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw new Error("Invalid Base64");
  }

  const binary = atob(value);

  const bytes = Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );

  const canonical = btoa(
    String.fromCharCode(...bytes)
  );

  if (canonical !== value) {
    throw new Error("Non-canonical Base64");
  }

  return bytes;
}

async function verifyOwnerPassword(password, storedHash) {
  try {
    if (
      typeof password !== "string" ||
      typeof storedHash !== "string" ||
      password.length === 0 ||
      password.length > 1024
    ) {
      return false;
    }

    const parts = storedHash.split("$");

    if (parts.length !== 4) {
      return false;
    }

    const [
      algorithm,
      iterationsText,
      saltText,
      derivedKeyText
    ] = parts;

    if (
      algorithm !== "pbkdf2-sha256" ||
      iterationsText !== String(PASSWORD_HASH_ITERATIONS)
    ) {
      return false;
    }

    const salt = decodeBase64Strict(saltText);
    const expectedKey = decodeBase64Strict(derivedKeyText);

    if (
      salt.length !== 16 ||
      expectedKey.length !== 32
    ) {
      return false;
    }

    const passwordBytes = new TextEncoder().encode(password);

    const importedKey = await crypto.subtle.importKey(
      "raw",
      passwordBytes,
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations: PASSWORD_HASH_ITERATIONS,
        hash: "SHA-256"
      },
      importedKey,
      PASSWORD_HASH_BITS
    );

    const actualKey = new Uint8Array(derivedBits);

    // Compare every byte without stopping at the first mismatch.
    let difference = 0;

    for (let i = 0; i < expectedKey.length; i++) {
      difference |= actualKey[i] ^ expectedKey[i];
    }

    return difference === 0;

  } catch {
    return false;
  }
}

    // 1. Public health check
    if (
      request.method === "GET" &&
      url.pathname === "/health"
    ) {
      return respond({
        service: "PP Hub API",
        status: "online"
      });
    }
    
    // ========================================
    // PP HUB OWNER AUTHENTICATION ROUTES
    // ========================================

    // 1. OWNER LOGIN
    if (
      request.method === "POST" &&
      url.pathname === "/auth/login"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Authentication service unavailable"
        }, 503);
      }

      if (!ownerOriginIsValid(request, env)) {
        return respond({
          success: false,
          error: "Forbidden"
        }, 403);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return respond({
          success: false,
          error: "Invalid login request"
        }, 400);
      }

      const email =
        typeof body?.email === "string"
          ? body.email.trim().toLowerCase()
          : "";

      const password =
        typeof body?.password === "string"
          ? body.password
          : "";

      if (
        !email ||
        email.length > 254 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        !password ||
        password.length > 1024
      ) {
        return respond({
          success: false,
          error: "Invalid email or password"
        }, 401);
      }

      try {
        const now = Math.floor(Date.now() / 1000);
        const keyHash = await sha256Hex(email);

        const attempt = await env.DB.prepare(`
          SELECT failure_count, window_started_at, locked_until
          FROM pph_login_attempts
          WHERE scope = ?
            AND key_hash = ?
          LIMIT 1
        `).bind("owner-login", keyHash).first();

        if (
          attempt?.locked_until &&
          attempt.locked_until > now
        ) {
          return respond({
            success: false,
            error: "Login temporarily unavailable. Try again later."
          }, 429);
        }

        const user = await env.DB.prepare(`
          SELECT id, email, password_hash, role, active
          FROM pph_users
          WHERE email = ?
          LIMIT 1
        `).bind(email).first();

        const ownerFound = Boolean(user);
        const ownerActive = user?.active === 1;
        const ownerRoleValid = user?.role === "owner";

        let passwordHashValid = false;

        if (
          ownerFound &&
          ownerActive &&
          ownerRoleValid
        ) {
          passwordHashValid = await verifyOwnerPassword(
            password,
            user.password_hash
          );
        }

        const passwordDiagnostics = {
          characterCount: password.length,
          utf8ByteCount: new TextEncoder().encode(password).length,
          hasLeadingWhitespace: password !== password.trimStart(),
          hasTrailingWhitespace: password !== password.trimEnd()
        };

        console.log("[PPHUB DEV AUTH DIAGNOSTICS]", {
          ownerFound,
          ownerActive,
          ownerRoleValid,
          passwordHashValid,
          passwordDiagnostics
        });
        const passwordValid =
          ownerFound &&
          ownerActive &&
          ownerRoleValid &&
          passwordHashValid;
        if (!passwordValid) {
          await env.DB.prepare(`
            INSERT INTO pph_login_attempts (
              scope,
              key_hash,
              failure_count,
              window_started_at,
              locked_until,
              updated_at
            )
            VALUES (?, ?, 1, ?, NULL, ?)
            ON CONFLICT(scope, key_hash) DO UPDATE SET
              failure_count = CASE
                WHEN window_started_at <= ? THEN 1
                ELSE failure_count + 1
              END,
              window_started_at = CASE
                WHEN window_started_at <= ? THEN ?
                ELSE window_started_at
              END,
              locked_until = CASE
                WHEN (
                  CASE
                    WHEN window_started_at <= ? THEN 1
                    ELSE failure_count + 1
                  END
                ) >= ? THEN ?
                ELSE locked_until
              END,
              updated_at = ?
          `).bind(
            "owner-login",
            keyHash,
            now,
            now,
            now - LOGIN_WINDOW_SECONDS,
            now - LOGIN_WINDOW_SECONDS,
            now,
            now - LOGIN_WINDOW_SECONDS,
            LOGIN_MAX_FAILURES,
            now + LOGIN_WINDOW_SECONDS,
            now
          ).run();

          return respond({
            success: false,
            error: "Invalid email or password"
          }, 401);
        }

        // Clear failed attempts after successful authentication.
        await env.DB.prepare(`
          DELETE FROM pph_login_attempts
          WHERE scope = ?
            AND key_hash = ?
        `).bind("owner-login", keyHash).run();

        // Generate a new unpredictable session token.
        const tokenBytes = crypto.getRandomValues(
          new Uint8Array(32)
        );

        const sessionToken = bytesToBase64Url(tokenBytes);
        const tokenHash = await sha256Hex(sessionToken);

        const csrfBytes = crypto.getRandomValues(
          new Uint8Array(32)
        );

        const csrfToken = bytesToBase64Url(csrfBytes);

        const expiresAt = new Date(
          Date.now() + SESSION_SECONDS * 1000
        ).toISOString();

        await env.DB.prepare(`
          INSERT INTO pph_sessions (
            user_id,
            token_hash,
            expires_at,
            created_at,
            revoked_at
          )
          VALUES (?, ?, ?, ?, NULL)
        `).bind(
          user.id,
          tokenHash,
          expiresAt,
          new Date().toISOString()
        ).run();

        const response = respond({
          success: true,
          authenticated: true,
          user: {
            id: user.id,
            email: user.email,
            role: user.role
          },
          csrfToken,
          expiresAt
        });

        response.headers.append(
          "Set-Cookie",
          makeSessionCookie(sessionToken)
        );

        response.headers.append(
          "Set-Cookie",
          makeCsrfCookie(csrfToken)
        );

        return response;

      } catch {
        return respond({
          success: false,
          error: "Login service temporarily unavailable"
        }, 500);
      }
    }

    // 2. CHECK CURRENT OWNER SESSION
    if (
      request.method === "GET" &&
      url.pathname === "/auth/me"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          authenticated: false
        }, 503);
      }

      try {
        const session = await getOwnerSession(request, env);

        if (!session || session.role !== "owner") {
          return respond({
            success: false,
            authenticated: false
          }, 401);
        }

        return respond({
          success: true,
          authenticated: true,
          user: {
            id: session.user_id,
            email: session.email,
            role: session.role
          },
          csrfToken: readCookie(request, CSRF_COOKIE),
          expiresAt: session.expires_at
        });

      } catch {
        return respond({
          success: false,
          authenticated: false,
          error: "Session verification failed"
        }, 500);
      }
    }

    // 3. OWNER LOGOUT
    if (
      request.method === "POST" &&
      url.pathname === "/auth/logout"
    ) {
      if (!ownerOriginIsValid(request, env)) {
        return respond({
          success: false,
          error: "Forbidden"
        }, 403);
      }

      if (!csrfIsValid(request)) {
        return respond({
          success: false,
          error: "CSRF verification failed"
        }, 403);
      }

      try {
        const token = readCookie(request, SESSION_COOKIE);

        if (token && env.DB) {
          const tokenHash = await sha256Hex(token);

          await env.DB.prepare(`
            UPDATE pph_sessions
            SET revoked_at = ?
            WHERE token_hash = ?
              AND revoked_at IS NULL
          `).bind(
            new Date().toISOString(),
            tokenHash
          ).run();
        }

        const response = respond({
          success: true,
          authenticated: false,
          message: "Logged out"
        });

        for (const cookie of clearSessionCookies()) {
          response.headers.append("Set-Cookie", cookie);
        }

        return response;

      } catch {
        return respond({
          success: false,
          error: "Logout failed"
        }, 500);
      }
    }

    // All remaining admin routes require authentication.
    if (
      url.pathname.startsWith("/admin/") &&
      !requireAdmin()
    ) {
      return respond({
        error: "Unauthorized"
      }, 401);
    }
    
// ========================================
// PP HUB OWNER DIVISION REGISTRY
// ========================================

// ========================================
// PP HUB OWNER REGISTRY: CREATE DIVISION
// ========================================

if (
  request.method === "POST" &&
  url.pathname === "/owner/divisions"
) {
  if (!env.DB) {
    return respond({
      success: false,
      error: "Database binding missing"
    }, 503);
  }

  const session = await getOwnerSession(request, env);

  if (!session || session.role !== "owner") {
    return respond({
      success: false,
      error: "Owner authentication required"
    }, 401);
  }

  if (!ownerOriginIsValid(request, env)) {
    return respond({
      success: false,
      error: "Forbidden origin"
    }, 403);
  }

  if (!csrfIsValid(request)) {
    return respond({
      success: false,
      error: "CSRF verification failed"
    }, 403);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return respond({
      success: false,
      error: "Valid JSON body required"
    }, 400);
  }

  const divisionKey =
    typeof body?.division_key === "string"
      ? body.division_key.trim()
      : "";

  const name =
    typeof body?.name === "string"
      ? body.name.trim()
      : "";

  const description =
    typeof body?.description === "string"
      ? body.description.trim()
      : null;

  if (
    !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(divisionKey) ||
    !name ||
    name.length > 120 ||
    (description && description.length > 2000)
  ) {
    return respond({
      success: false,
      error: "Invalid division details"
    }, 400);
  }

  const developmentStatus = body.development_status ?? "planned";
  const publicationStatus = body.publication_status ?? "private";
  const visitorAccess = body.visitor_access ?? "restricted";

  if (
    !["planned", "building", "testing", "ready"]
      .includes(developmentStatus) ||
    !["private", "public", "suspended"]
      .includes(publicationStatus) ||
    !["open", "restricted", "maintenance"]
      .includes(visitorAccess)
  ) {
    return respond({
      success: false,
      error: "Invalid division status"
    }, 400);
  }

  try {
    const existing = await env.DB.prepare(`
      SELECT id
      FROM pph_divisions
      WHERE division_key = ?
      LIMIT 1
    `).bind(divisionKey).first();

    if (existing) {
      return respond({
        success: false,
        error: "Division key already exists"
      }, 409);
    }

    const now = new Date().toISOString();

    const results = await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO pph_divisions (
          division_key,
          name,
          description,
          development_status,
          publication_status,
          visitor_access,
          sort_order,
          created_at,
          updated_at
        )
        SELECT ?, ?, ?, ?, ?, ?,
          COALESCE(MAX(sort_order), 0) + 1,
          ?, ?
        FROM pph_divisions
      `).bind(
        divisionKey,
        name,
        description,
        developmentStatus,
        publicationStatus,
        visitorAccess,
        now,
        now
      ),

      env.DB.prepare(`
        INSERT INTO pph_registry_audit (
          actor_user_id,
          action,
          entity_type,
          entity_id,
          before_json,
          after_json
        )
        SELECT ?, ?, ?, id, NULL, ?
        FROM pph_divisions
        WHERE division_key = ?
      `).bind(
        session.user_id,
        "division.created",
        "division",
        JSON.stringify({
          division_key: divisionKey,
          name,
          description,
          development_status: developmentStatus,
          publication_status: publicationStatus,
          visitor_access: visitorAccess
        }),
        divisionKey
      )
    ]);

    if (
      results[0].meta.changes !== 1 ||
      results[1].meta.changes !== 1
    ) {
      throw new Error("Division registration or audit failed");
    }

    const division = await env.DB.prepare(`
      SELECT *
      FROM pph_divisions
      WHERE division_key = ?
      LIMIT 1
    `).bind(divisionKey).first();

    return respond({
      success: true,
      message: "Division registered",
      division
    }, 201);

  } catch {
    return respond({
      success: false,
      error: "Division registration failed"
    }, 500);
  }
}


// ========================================
// PP HUB OWNER REGISTRY: CREATE APPLICATION
// ========================================

if (
  request.method === "POST" &&
  url.pathname === "/owner/applications"
) {
  if (!env.DB) {
    return respond({
      success: false,
      error: "Database binding missing"
    }, 503);
  }

  const session = await getOwnerSession(request, env);

  if (!session || session.role !== "owner") {
    return respond({
      success: false,
      error: "Owner authentication required"
    }, 401);
  }

  if (!ownerOriginIsValid(request, env)) {
    return respond({
      success: false,
      error: "Forbidden origin"
    }, 403);
  }

  if (!csrfIsValid(request)) {
    return respond({
      success: false,
      error: "CSRF verification failed"
    }, 403);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return respond({
      success: false,
      error: "Valid JSON body required"
    }, 400);
  }

  const divisionKey =
    typeof body?.division_key === "string"
      ? body.division_key.trim()
      : "";

  const applicationKey =
    typeof body?.application_key === "string"
      ? body.application_key.trim()
      : "";

  const name =
    typeof body?.name === "string"
      ? body.name.trim()
      : "";

  const route =
    typeof body?.route === "string"
      ? body.route.trim()
      : "";

  const description =
    typeof body?.description === "string"
      ? body.description.trim()
      : null;

  if (
    !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(divisionKey) ||
    !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(applicationKey) ||
    !name ||
    name.length > 120 ||
    !/^\/[a-z0-9/_-]*$/.test(route) ||
    (description && description.length > 2000)
  ) {
    return respond({
      success: false,
      error: "Invalid application details"
    }, 400);
  }

  const developmentStatus = body.development_status ?? "planned";
  const publicationStatus = body.publication_status ?? "private";
  const visitorAccess = body.visitor_access ?? "restricted";

  if (
    !["planned", "building", "testing", "ready"]
      .includes(developmentStatus) ||
    !["private", "public", "suspended"]
      .includes(publicationStatus) ||
    !["open", "restricted", "maintenance"]
      .includes(visitorAccess)
  ) {
    return respond({
      success: false,
      error: "Invalid application status"
    }, 400);
  }

  try {
    const division = await env.DB.prepare(`
      SELECT id
      FROM pph_divisions
      WHERE division_key = ?
      LIMIT 1
    `).bind(divisionKey).first();

    if (!division) {
      return respond({
        success: false,
        error: "Parent division not found"
      }, 404);
    }

    const existing = await env.DB.prepare(`
      SELECT id
      FROM pph_applications
      WHERE application_key = ?
         OR route = ?
      LIMIT 1
    `).bind(applicationKey, route).first();

    if (existing) {
      return respond({
        success: false,
        error: "Application key or route already exists"
      }, 409);
    }

    const now = new Date().toISOString();

    const results = await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO pph_applications (
          division_id,
          application_key,
          name,
          description,
          route,
          development_status,
          publication_status,
          visitor_access,
          created_at,
          updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        division.id,
        applicationKey,
        name,
        description,
        route,
        developmentStatus,
        publicationStatus,
        visitorAccess,
        now,
        now
      ),

      env.DB.prepare(`
        INSERT INTO pph_registry_audit (
          actor_user_id,
          action,
          entity_type,
          entity_id,
          before_json,
          after_json
        )
        SELECT ?, ?, ?, id, NULL, ?
        FROM pph_applications
        WHERE application_key = ?
      `).bind(
        session.user_id,
        "application.created",
        "application",
        JSON.stringify({
          division_id: division.id,
          application_key: applicationKey,
          name,
          description,
          route,
          development_status: developmentStatus,
          publication_status: publicationStatus,
          visitor_access: visitorAccess
        }),
        applicationKey
      )
    ]);

    if (
      results[0].meta.changes !== 1 ||
      results[1].meta.changes !== 1
    ) {
      throw new Error("Application registration or audit failed");
    }

    const application = await env.DB.prepare(`
      SELECT *
      FROM pph_applications
      WHERE application_key = ?
      LIMIT 1
    `).bind(applicationKey).first();

    return respond({
      success: true,
      message: "Application registered",
      application
    }, 201);

  } catch {
    return respond({
      success: false,
      error: "Application registration failed"
    }, 500);
  }
}

if (
  url.pathname === "/owner/divisions" &&
  ["GET", "PATCH"].includes(request.method)
) {
  if (!env.DB) {
    return respond({
      success: false,
      error: "Database binding missing"
    }, 503);
  }

  const session = await getOwnerSession(request, env);

  if (!session || session.role !== "owner") {
    return respond({
      success: false,
      error: "Owner authentication required"
    }, 401);
  }

  // Read the current division registry.
  if (request.method === "GET") {
    try {
      const result = await env.DB.prepare(`
        SELECT
          id,
          division_key,
          name,
          description,
          development_status,
          publication_status,
          visitor_access,
          sort_order,
          updated_at
        FROM pph_divisions
        ORDER BY sort_order ASC
      `).all();

      return respond({
        success: true,
        divisions: result.results || []
      });
    } catch {
      return respond({
        success: false,
        error: "Division registry retrieval failed"
      }, 500);
    }
  }

  // Changes require same-origin validation and CSRF protection.
  if (!ownerOriginIsValid(request, env)) {
    return respond({
      success: false,
      error: "Forbidden origin"
    }, 403);
  }

  if (!csrfIsValid(request)) {
    return respond({
      success: false,
      error: "CSRF verification failed"
    }, 403);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return respond({
      success: false,
      error: "Valid JSON body required"
    }, 400);
  }

  const divisionKey =
    typeof body?.division_key === "string"
      ? body.division_key.trim()
      : "";

  const developmentStatus = body?.development_status;
  const publicationStatus = body?.publication_status;
  const visitorAccess = body?.visitor_access;

  const allowedDevelopment = [
    "planned",
    "building",
    "testing",
    "ready"
  ];

  const allowedPublication = [
    "private",
    "public",
    "suspended"
  ];

  const allowedVisitorAccess = [
    "open",
    "restricted",
    "maintenance"
  ];

  if (
    !divisionKey ||
    !allowedDevelopment.includes(developmentStatus) ||
    !allowedPublication.includes(publicationStatus) ||
    !allowedVisitorAccess.includes(visitorAccess)
  ) {
    return respond({
      success: false,
      error: "Invalid division settings"
    }, 400);
  }

  try {
    const before = await env.DB.prepare(`
      SELECT
        id,
        division_key,
        name,
        development_status,
        publication_status,
        visitor_access,
        updated_at
      FROM pph_divisions
      WHERE division_key = ?
      LIMIT 1
    `).bind(divisionKey).first();

    if (!before) {
      return respond({
        success: false,
        error: "Division not found"
      }, 404);
    }

    const now = new Date().toISOString();

    const after = {
      ...before,
      development_status: developmentStatus,
      publication_status: publicationStatus,
      visitor_access: visitorAccess,
      updated_at: now
    };

    const results = await env.DB.batch([
      env.DB.prepare(`
        UPDATE pph_divisions
        SET
          development_status = ?,
          publication_status = ?,
          visitor_access = ?,
          updated_at = ?
        WHERE id = ?
          AND updated_at = ?
      `).bind(
        developmentStatus,
        publicationStatus,
        visitorAccess,
        now,
        before.id,
        before.updated_at
      ),

      env.DB.prepare(`
        INSERT INTO pph_registry_audit (
          actor_user_id,
          action,
          entity_type,
          entity_id,
          before_json,
          after_json
        )
        SELECT ?, ?, ?, ?, ?, ?
        WHERE EXISTS (
          SELECT 1
          FROM pph_divisions
          WHERE id = ?
            AND updated_at = ?
        )
      `).bind(
        session.user_id,
        "division.updated",
        "division",
        before.id,
        JSON.stringify(before),
        JSON.stringify(after),
        before.id,
        now
      )
    ]);

    if (results[0].meta.changes !== 1) {
      return respond({
        success: false,
        error: "Division changed during this request. Reload and try again."
      }, 409);
    }

    return respond({
      success: true,
      message: "Division settings updated",
      division: after,
      auditRecorded: results[1].meta.changes === 1
    });

  } catch {
    return respond({
      success: false,
      error: "Division update failed"
    }, 500);
  }
}

// PUBLIC PRODUCT API
// Only active products are visible to customers.

if (
  request.method === "GET" &&
  url.pathname === "/products"
) {
  if (!env.ECOMMERCE_DB) {
    return respond({
      success: false,
      error: "Database binding missing"
    }, 500);
  }

  try {
    const limitValue = Number(url.searchParams.get("limit") || 30);
    const offsetValue = Number(url.searchParams.get("offset") || 0);

    if (
      !Number.isInteger(limitValue) ||
      limitValue < 1 ||
      limitValue > 100 ||
      !Number.isInteger(offsetValue) ||
      offsetValue < 0
    ) {
      return respond({
        success: false,
        error: "Invalid pagination parameters"
      }, 400);
    }

    const search = (url.searchParams.get("q") || "").trim();
    const category = (url.searchParams.get("category") || "").trim();

    let sql = `
      SELECT
        sku,
        name,
        category,
        description,
        selling_price_pesewas,
        created_at,
        updated_at
      FROM pph_products
      WHERE active = 1
    `;

    const values = [];

    if (search) {
      sql += `
        AND (
          name LIKE ?
          OR sku LIKE ?
          OR description LIKE ?
        )
      `;

      const term = `%${search}%`;
      values.push(term, term, term);
    }

    if (category) {
      sql += ` AND category = ?`;
      values.push(category);
    }

    sql += `
      ORDER BY name ASC
      LIMIT ? OFFSET ?
    `;

    values.push(limitValue, offsetValue);

    const result = await env.ECOMMERCE_DB.prepare(sql)
      .bind(...values)
      .all();

    let countSql = `
  SELECT COUNT(*) AS total
  FROM pph_products
  WHERE active = 1
`;

const countValues = [];

if (search) {
  countSql += `
    AND (
      name LIKE ?
      OR sku LIKE ?
      OR description LIKE ?
    )
  `;

  const term = `%${search}%`;
  countValues.push(term, term, term);
}

if (category) {
  countSql += ` AND category = ?`;
  countValues.push(category);
}

const countResult = await env.ECOMMERCE_DB.prepare(countSql)
  .bind(...countValues)
  .first();
    return respond({
      success: true,
      products: result.results || [],
      pagination: {
        limit: limitValue,
        offset: offsetValue,
        total: countResult?.total || 0
      }
    });

  } catch {
    return respond({
      success: false,
      error: "Product retrieval failed"
    }, 500);
  }
}
    // 2. Initialize original token storage
    if (
      request.method === "POST" &&
      url.pathname === "/admin/init-db"
    ) {
      if (!env.DB) {
        return respond({
          error: "Database binding missing"
        }, 500);
      }

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS token_store (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            encrypted_token TEXT NOT NULL,
            iv TEXT NOT NULL,
            salt TEXT NOT NULL,
            updated_at TEXT NOT NULL
          )
        `).run();

        return respond({
          success: true,
          message: "Token storage table is ready."
        });
      } catch {
        return respond({
          error: "Database initialization failed"
        }, 500);
      }
    }

    // 3. Test AES-256-GCM encryption
    if (
      request.method === "POST" &&
      url.pathname === "/admin/test-encryption"
    ) {
      try {
        const testValue = crypto.randomUUID();
        const encrypted = await encryptText(testValue);

        const decrypted = await decryptText(
          encrypted.encrypted_token,
          encrypted.iv
        );

        if (decrypted !== testValue) {
          throw new Error("Encryption verification failed");
        }

        return respond({
          success: true,
          encryption: "AES-256-GCM",
          keyLength: 256,
          roundTripVerified: true
        });
      } catch {
        return respond({
          success: false,
          error: "Encryption test failed"
        }, 500);
      }
    }

    // 4. Test encrypted storage in D1
    if (
      request.method === "POST" &&
      url.pathname === "/admin/test-token-storage"
    ) {
      if (!env.DB) {
        return respond({
          error: "Database binding missing"
        }, 500);
      }

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS encryption_test (
            id INTEGER PRIMARY KEY,
            encrypted_token TEXT NOT NULL,
            iv TEXT NOT NULL,
            updated_at TEXT NOT NULL
          )
        `).run();

        const testValue = crypto.randomUUID();
        const encrypted = await encryptText(testValue);

        await env.DB.prepare(`
          INSERT INTO encryption_test (
            id,
            encrypted_token,
            iv,
            updated_at
          )
          VALUES (1, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            encrypted_token = excluded.encrypted_token,
            iv = excluded.iv,
            updated_at = excluded.updated_at
        `).bind(
          encrypted.encrypted_token,
          encrypted.iv,
          new Date().toISOString()
        ).run();

        const saved = await env.DB.prepare(`
          SELECT encrypted_token, iv
          FROM encryption_test
          WHERE id = 1
        `).first();

        if (!saved) {
          throw new Error("Saved record not found");
        }

        const decrypted = await decryptText(
          saved.encrypted_token,
          saved.iv
        );

        if (decrypted !== testValue) {
          throw new Error("Database verification failed");
        }

        await env.DB.prepare(`
          DELETE FROM encryption_test
          WHERE id = 1
        `).run();

        return respond({
          success: true,
          database: "D1",
          encryption: "AES-256-GCM",
          recordSaved: true,
          recordRetrieved: true,
          roundTripVerified: true,
          testRecordDeleted: true
        });
      } catch {
        return respond({
          success: false,
          error: "Token storage test failed"
        }, 500);
      }
    }

    // 5. Prepare encrypted production token storage
    if (
      request.method === "POST" &&
      url.pathname === "/admin/prepare-token-storage"
    ) {
      if (!env.DB || !env.JUMIA_REFRESH_TOKEN) {
                return respond({
          error: "Production configuration incomplete",
          databaseBindingPresent: Boolean(env.DB),
          refreshTokenSecretPresent: Boolean(
            env.JUMIA_REFRESH_TOKEN
          )
        }, 500);
      }

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS jumia_tokens (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            encrypted_refresh_token TEXT NOT NULL,
            refresh_iv TEXT NOT NULL,
            encrypted_access_token TEXT,
            access_iv TEXT,
            access_expires_at TEXT,
            refresh_expires_at TEXT,
            updated_at TEXT NOT NULL
          )
        `).run();

        const existing = await env.DB.prepare(`
          SELECT id
          FROM jumia_tokens
          WHERE id = 1
        `).first();

        let initialized = false;

        if (!existing) {
          const encrypted = await encryptText(
            env.JUMIA_REFRESH_TOKEN
          );

          await env.DB.prepare(`
            INSERT INTO jumia_tokens (
              id,
              encrypted_refresh_token,
              refresh_iv,
              updated_at
            )
            VALUES (1, ?, ?, ?)
          `).bind(
            encrypted.encrypted_token,
            encrypted.iv,
            new Date().toISOString()
          ).run();

          initialized = true;
        }

        return respond({
          success: true,
          database: "D1",
          encryptedStorageReady: true,
          initialTokenStored: initialized,
          existingTokenPreserved: !initialized,
          jumiaContacted: false
        });
      } catch {
        return respond({
          success: false,
          error: "Production token storage preparation failed"
        }, 500);
      }
    }

    // 6. Verify encrypted Jumia token recovery
    if (
      request.method === "POST" &&
      url.pathname === "/admin/verify-token-storage"
    ) {
      if (!env.DB || !env.JUMIA_REFRESH_TOKEN) {
        return respond({
          error: "Required configuration missing"
        }, 500);
      }

      try {
        const saved = await env.DB.prepare(`
          SELECT encrypted_refresh_token, refresh_iv
          FROM jumia_tokens
          WHERE id = 1
        `).first();

        if (!saved) {
          return respond({
            success: false,
            error: "Stored token record not found"
          }, 404);
        }

        const recovered = await decryptText(
          saved.encrypted_refresh_token,
          saved.refresh_iv
        );

        const matchesOriginal =
          recovered === env.JUMIA_REFRESH_TOKEN;

        return respond({
          success: matchesOriginal,
          databaseRecordFound: true,
          decryptionSuccessful: true,
          matchesOriginalSecret: matchesOriginal,
          tokenValueExposed: false,
          jumiaContacted: false
        }, matchesOriginal ? 200 : 409);
      } catch {
        return respond({
          success: false,
          error: "Token recovery verification failed"
        }, 500);
      }
    }

    // 7. Test refresh-lock protection
    if (
      request.method === "POST" &&
      url.pathname === "/admin/test-refresh-lock"
    ) {
      if (!env.DB) {
        return respond({
          error: "Database binding missing"
        }, 500);
      }

      let lockOwner = null;
      let lockAcquired = false;

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS refresh_lock (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            owner TEXT NOT NULL,
            expires_at INTEGER NOT NULL
          )
        `).run();

        const now = Math.floor(Date.now() / 1000);
        lockOwner = crypto.randomUUID();

        const first = await env.DB.prepare(`
          INSERT INTO refresh_lock (
            id,
            owner,
            expires_at
          )
          VALUES (1, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            owner = excluded.owner,
            expires_at = excluded.expires_at
          WHERE refresh_lock.expires_at <= ?
        `).bind(
          lockOwner,
          now + 90,
          now
        ).run();

        if (first.meta.changes !== 1) {
          throw new Error("First lock acquisition failed");
        }

        lockAcquired = true;

        const second = await env.DB.prepare(`
          INSERT INTO refresh_lock (
            id,
            owner,
            expires_at
          )
          VALUES (1, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            owner = excluded.owner,
            expires_at = excluded.expires_at
          WHERE refresh_lock.expires_at <= ?
        `).bind(
          crypto.randomUUID(),
          now + 90,
          now
        ).run();

        if (second.meta.changes !== 0) {
          throw new Error("Second lock was not blocked");
        }

        return respond({
          success: true,
          database: "D1",
          firstLockAcquired: true,
          secondLockBlocked: true,
          ownershipVerified: true,
          jumiaContacted: false
        });
      } catch {
        return respond({
          success: false,
          error: "Refresh-lock test failed"
        }, 500);
      } finally {
        if (lockAcquired && lockOwner) {
          try {
            await env.DB.prepare(`
              DELETE FROM refresh_lock
              WHERE id = 1
                AND owner = ?
            `).bind(lockOwner).run();
          } catch {
            // Preserve the original test result.
          }
        }
      }
    }

    // 8. Jumia Self Authorization preflight
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/refresh-preflight"
    ) {
      if (!env.DB || !env.JUMIA_CLIENT_ID) {
        return respond({
          success: false,
          databaseBindingPresent: Boolean(env.DB),
          clientIdPresent: Boolean(env.JUMIA_CLIENT_ID),
          jumiaContacted: false
        }, 500);
      }

      try {
        const saved = await env.DB.prepare(`
          SELECT encrypted_refresh_token, refresh_iv
          FROM jumia_tokens
          WHERE id = 1
        `).first();

        if (!saved) {
          return respond({
            success: false,
            error: "Encrypted refresh token not found",
            jumiaContacted: false
          }, 404);
        }

        const refreshToken = await decryptText(
          saved.encrypted_refresh_token,
          saved.refresh_iv
        );

        if (!refreshToken) {
          throw new Error("Refresh token is empty");
        }

        const form = new URLSearchParams();
        form.set("grant_type", "refresh_token");
        form.set("client_id", env.JUMIA_CLIENT_ID);
        form.set("refresh_token", refreshToken);

        const fieldsValid =
          form.has("grant_type") &&
          form.has("client_id") &&
          form.has("refresh_token");

        return respond({
          success: fieldsValid,
          authentication: "Jumia Self Authorization",
          endpoint: "https://vendor-api.jumia.com/token",
          method: "POST",
          contentType: "application/x-www-form-urlencoded",
          clientIdPresent: true,
          encryptedRefreshTokenFound: true,
          refreshTokenDecrypted: true,
          requestFieldsValid: fieldsValid,
          clientSecretRequired: false,
          liveRequestSent: false,
          jumiaContacted: false
        });
      } catch {
        return respond({
          success: false,
          error: "Jumia preflight failed",
          jumiaContacted: false
        }, 500);
      }
    }

    // 9. Prepare fail-safe Jumia refresh control
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/prepare-refresh-control"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS jumia_refresh_control (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            state TEXT NOT NULL CHECK (
              state IN ('ready', 'in_progress', 'uncertain')
            ),
            operation_id TEXT,
            started_at TEXT,
            updated_at TEXT NOT NULL
          )
        `).run();

        await env.DB.prepare(`
          INSERT INTO jumia_refresh_control (
            id,
            state,
            updated_at
          )
          VALUES (1, 'ready', ?)
          ON CONFLICT(id) DO NOTHING
        `).bind(new Date().toISOString()).run();

        const control = await env.DB.prepare(`
          SELECT state, operation_id, started_at, updated_at
          FROM jumia_refresh_control
          WHERE id = 1
        `).first();

        if (!control) {
          throw new Error("Refresh control record missing");
        }

        return respond({
          success: true,
          database: "D1",
          refreshControlTableReady: true,
          state: control.state,
          operationInProgress:
            control.state === "in_progress",
          manualRecoveryRequired:
            control.state === "uncertain",
          jumiaContacted: false
        });
      } catch {
        return respond({
          success: false,
          error: "Refresh control preparation failed",
          jumiaContacted: false
        }, 500);
      }
    }
        // 10. Protected Jumia live token refresh
    // Keep JUMIA_LIVE_REFRESH_ENABLED unset until fully tested.
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/refresh"
    ) {
      if (env.JUMIA_LIVE_REFRESH_ENABLED !== "true") {
        return respond({
          success: false,
          error: "Live Jumia refresh is disabled",
          liveRequestSent: false,
          jumiaContacted: false
        }, 423);
      }

      if (!env.DB || !env.JUMIA_CLIENT_ID) {
        return respond({
          success: false,
          error: "Required configuration missing",
          liveRequestSent: false,
          jumiaContacted: false
        }, 500);
      }

      const operationId = crypto.randomUUID();
      const startedAt = new Date().toISOString();
      let requestSent = false;

      try {
        const acquired = await env.DB.prepare(`
          UPDATE jumia_refresh_control
          SET
            state = 'in_progress',
            operation_id = ?,
            started_at = ?,
            updated_at = ?
          WHERE id = 1
            AND state = 'ready'
            AND EXISTS (
              SELECT 1
              FROM jumia_tokens
              WHERE id = 1
            )
        `).bind(
          operationId,
          startedAt,
          startedAt
        ).run();

        if (acquired.meta.changes !== 1) {
          const current = await env.DB.prepare(`
            SELECT state
            FROM jumia_refresh_control
            WHERE id = 1
          `).first();

          return respond({
            success: false,
            error: "Refresh control is not ready",
            currentState: current?.state || "missing",
            liveRequestSent: false,
            jumiaContacted: false
          }, 409);
        }

        const saved = await env.DB.prepare(`
          SELECT encrypted_refresh_token, refresh_iv
          FROM jumia_tokens
          WHERE id = 1
        `).first();

        if (!saved) {
          throw new Error("Stored refresh token not found");
        }

        const refreshToken = await decryptText(
          saved.encrypted_refresh_token,
          saved.refresh_iv
        );

        if (!refreshToken) {
          throw new Error("Stored refresh token is empty");
        }

        const form = new URLSearchParams();
        form.set("grant_type", "refresh_token");
        form.set("client_id", env.JUMIA_CLIENT_ID);
        form.set("refresh_token", refreshToken);

        requestSent = true;

        const jumiaResponse = await fetch(
          "https://vendor-api.jumia.com/token",
          {
            method: "POST",
            headers: {
              "Content-Type":
                "application/x-www-form-urlencoded",
              "Accept": "application/json"
            },
            body: form.toString()
          }
        );

        if (!jumiaResponse.ok) {
          throw new Error(
            `Jumia returned HTTP ${jumiaResponse.status}`
          );
        }

        const tokenData = await jumiaResponse.json();

        const expiresIn = Number(tokenData.expires_in);
        const refreshExpiresIn = Number(
          tokenData.refresh_expires_in
        );

        if (
          typeof tokenData.access_token !== "string" ||
          !tokenData.access_token ||
          typeof tokenData.refresh_token !== "string" ||
          !tokenData.refresh_token ||
          !Number.isFinite(expiresIn) ||
          expiresIn <= 0 ||
          !Number.isFinite(refreshExpiresIn) ||
          refreshExpiresIn <= 0
        ) {
          throw new Error(
            "Jumia token response validation failed"
          );
        }

        const encryptedAccess = await encryptText(
          tokenData.access_token
        );

        const encryptedRefresh = await encryptText(
          tokenData.refresh_token
        );

        const completedAt = new Date();
        const completedAtText = completedAt.toISOString();

        const accessExpiresAt = new Date(
          completedAt.getTime() + expiresIn * 1000
        ).toISOString();

        const refreshExpiresAt = new Date(
          completedAt.getTime() +
            refreshExpiresIn * 1000
        ).toISOString();

        // Persist the replacement tokens and release the lock
        // only when this operation still owns the refresh control.
        const results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE jumia_tokens
            SET
              encrypted_refresh_token = ?,
              refresh_iv = ?,
              encrypted_access_token = ?,
              access_iv = ?,
              access_expires_at = ?,
              refresh_expires_at = ?,
              updated_at = ?
            WHERE id = 1
              AND EXISTS (
                SELECT 1
                FROM jumia_refresh_control
                WHERE id = 1
                  AND state = 'in_progress'
                  AND operation_id = ?
              )
          `).bind(
            encryptedRefresh.encrypted_token,
            encryptedRefresh.iv,
            encryptedAccess.encrypted_token,
            encryptedAccess.iv,
            accessExpiresAt,
            refreshExpiresAt,
            completedAtText,
            operationId
          ),

          env.DB.prepare(`
            UPDATE jumia_refresh_control
            SET
              state = 'ready',
              operation_id = NULL,
              started_at = NULL,
              updated_at = ?
            WHERE id = 1
              AND state = 'in_progress'
              AND operation_id = ?
          `).bind(
            completedAtText,
            operationId
          )
        ]);

        if (
          results[0].meta.changes !== 1 ||
          results[1].meta.changes !== 1
        ) {
          throw new Error(
            "Token persistence was not confirmed"
          );
        }

        return respond({
          success: true,
          accessTokenStored: true,
          refreshTokenRotatedAndStored: true,
          accessTokenExpiresAt: accessExpiresAt,
          refreshTokenExpiresAt: refreshExpiresAt,
          refreshControlState: "ready",
          tokenValuesExposed: false,
          liveRequestSent: true,
          jumiaContacted: true
        });

      } catch {
        try {
          if (requestSent) {
            await env.DB.prepare(`
              UPDATE jumia_refresh_control
              SET
                state = 'uncertain',
                updated_at = ?
              WHERE id = 1
                AND state = 'in_progress'
                AND operation_id = ?
            `).bind(
              new Date().toISOString(),
              operationId
            ).run();
          } else {
            await env.DB.prepare(`
              UPDATE jumia_refresh_control
              SET
                state = 'ready',
                operation_id = NULL,
                started_at = NULL,
                updated_at = ?
              WHERE id = 1
                AND state = 'in_progress'
                AND operation_id = ?
            `).bind(
              new Date().toISOString(),
              operationId
            ).run();
          }
        } catch {
          // Preserve the existing state if recovery fails.
        }

        return respond({
          success: false,
          error: requestSent
            ? "Jumia refresh outcome is uncertain; manual recovery is required"
            : "Jumia refresh failed before the external request was sent",
          refreshControlState: requestSent
            ? "uncertain_or_in_progress"
            : "ready_or_in_progress",
          liveRequestSent: requestSent,
          jumiaContacted: requestSent,
          manualRecoveryRequired: requestSent
        }, 502);
      }
    }

    // 11. Test concurrency and dummy-token persistence
      // 11. Test concurrency and dummy-token persistence
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/test-refresh-safety"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      const ownerA = crypto.randomUUID();
      const ownerB = crypto.randomUUID();
      const testId = crypto.randomUUID();

      let acquiredOwner = null;
      let testRecordCreated = false;

      try {
        const current = await env.DB.prepare(`
          SELECT state
          FROM jumia_refresh_control
          WHERE id = 1
        `).first();

        if (!current || current.state !== "ready") {
          return respond({
            success: false,
            error: "Refresh control must be ready before testing",
            currentState: current?.state || "missing",
            jumiaContacted: false
          }, 409);
        }

        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS
          jumia_token_persistence_test (
            id TEXT PRIMARY KEY,
            encrypted_access_token TEXT NOT NULL,
            access_iv TEXT NOT NULL,
            encrypted_refresh_token TEXT NOT NULL,
            refresh_iv TEXT NOT NULL,
            created_at TEXT NOT NULL
          )
        `).run();

        const acquire = owner =>
          env.DB.prepare(`
            UPDATE jumia_refresh_control
            SET
              state = 'in_progress',
              operation_id = ?,
              started_at = ?,
              updated_at = ?
            WHERE id = 1
              AND state = 'ready'
          `).bind(
            owner,
            new Date().toISOString(),
            new Date().toISOString()
          ).run();

        const attempts = await Promise.all([
          acquire(ownerA),
          acquire(ownerB)
        ]);

        const changesA = attempts[0].meta.changes;
        const changesB = attempts[1].meta.changes;

        if (
          changesA + changesB !== 1 ||
          ![0, 1].includes(changesA) ||
          ![0, 1].includes(changesB)
        ) {
          throw new Error("Concurrent control test failed");
        }

        acquiredOwner =
          changesA === 1 ? ownerA : ownerB;

        const dummyAccess =
          `TEST_ACCESS_${crypto.randomUUID()}`;

        const dummyRefresh =
          `TEST_REFRESH_${crypto.randomUUID()}`;

        const encryptedAccess =
          await encryptText(dummyAccess);

        const encryptedRefresh =
          await encryptText(dummyRefresh);

        await env.DB.prepare(`
          INSERT INTO jumia_token_persistence_test (
            id,
            encrypted_access_token,
            access_iv,
            encrypted_refresh_token,
            refresh_iv,
            created_at
          )
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(
          testId,
          encryptedAccess.encrypted_token,
          encryptedAccess.iv,
          encryptedRefresh.encrypted_token,
          encryptedRefresh.iv,
          new Date().toISOString()
        ).run();

        testRecordCreated = true;

        const saved = await env.DB.prepare(`
          SELECT
            encrypted_access_token,
            access_iv,
            encrypted_refresh_token,
            refresh_iv
          FROM jumia_token_persistence_test
          WHERE id = ?
        `).bind(testId).first();

        if (!saved) {
          throw new Error("Dummy token record not found");
        }

        const recoveredAccess = await decryptText(
          saved.encrypted_access_token,
          saved.access_iv
        );

        const recoveredRefresh = await decryptText(
          saved.encrypted_refresh_token,
          saved.refresh_iv
        );

        if (
          recoveredAccess !== dummyAccess ||
          recoveredRefresh !== dummyRefresh
        ) {
          throw new Error("Dummy token recovery failed");
        }

        return respond({
          success: true,
          concurrencyTest: {
            firstRequestAcquired: true,
            secondRequestBlocked: true,
            onlyOneOwnerAcquired: true
          },
          persistenceTest: {
            dummyAccessTokenStored: true,
            dummyRefreshTokenStored: true,
            accessTokenDecrypted: true,
            refreshTokenDecrypted: true,
            valuesMatched: true
          },
          realTokensChanged: false,
          jumiaContacted: false
        });

      } catch {
        return respond({
          success: false,
          error: "Refresh safety test failed",
          jumiaContacted: false
        }, 500);

      } finally {
        if (testRecordCreated) {
          try {
            await env.DB.prepare(`
              DELETE FROM jumia_token_persistence_test
              WHERE id = ?
            `).bind(testId).run();
          } catch {
            // Test record cleanup can be retried separately.
          }
        }

        if (acquiredOwner) {
          try {
            await env.DB.prepare(`
              UPDATE jumia_refresh_control
              SET
                state = 'ready',
                operation_id = NULL,
                started_at = NULL,
                updated_at = ?
              WHERE id = 1
                AND state = 'in_progress'
                AND operation_id = ?
            `).bind(
              new Date().toISOString(),
              acquiredOwner
            ).run();
          } catch {
            // Do not overwrite another operation's state.
          }
        }
      }
    }

    // 12. Test isolated encrypted recovery storage
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/test-recovery-storage"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing",
          jumiaContacted: false
        }, 500);
      }

      const testId = crypto.randomUUID();
      const dummyToken =
        `PPHUB_DUMMY_RECOVERY_${testId}`;

      let testRecordStored = false;
      let cleanupVerified = false;

      try {
        const table = await env.DB.prepare(`
          SELECT name
          FROM sqlite_master
          WHERE type = 'table'
            AND name = 'jumia_pending_recovery'
        `).first();

        if (!table) {
          return respond({
            success: false,
            error: "Recovery table does not exist",
            jumiaContacted: false
          }, 404);
        }

        const existing = await env.DB.prepare(`
          SELECT id
          FROM jumia_pending_recovery
          WHERE id = 1
        `).first();

        if (existing) {
          return respond({
            success: false,
            error: "A real pending recovery record already exists",
            testStarted: false,
            existingRecordPreserved: true,
            jumiaContacted: false
          }, 409);
        }

        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS
          jumia_recovery_test (
            id TEXT PRIMARY KEY,
            encrypted_refresh_token TEXT NOT NULL,
            refresh_iv TEXT NOT NULL,
            created_at TEXT NOT NULL
          )
        `).run();

        const encrypted = await encryptText(dummyToken);

        await env.DB.prepare(`
          INSERT INTO jumia_recovery_test (
            id,
            encrypted_refresh_token,
            refresh_iv,
            created_at
          )
          VALUES (?, ?, ?, ?)
        `).bind(
          testId,
          encrypted.encrypted_token,
          encrypted.iv,
          new Date().toISOString()
        ).run();

        testRecordStored = true;

        const saved = await env.DB.prepare(`
          SELECT
            encrypted_refresh_token,
            refresh_iv
          FROM jumia_recovery_test
          WHERE id = ?
        `).bind(testId).first();

        if (!saved) {
          throw new Error("Recovery test record not found");
        }

        const recovered = await decryptText(
          saved.encrypted_refresh_token,
          saved.refresh_iv
        );

        if (recovered !== dummyToken) {
          throw new Error("Recovery verification failed");
        }

        await env.DB.prepare(`
          DELETE FROM jumia_recovery_test
          WHERE id = ?
        `).bind(testId).run();

        testRecordStored = false;

        const remaining = await env.DB.prepare(`
          SELECT id
          FROM jumia_recovery_test
          WHERE id = ?
        `).bind(testId).first();

        cleanupVerified = !remaining;

        if (!cleanupVerified) {
          throw new Error("Test cleanup could not be verified");
        }

        return respond({
          success: true,
          recoveryStorageTest: {
            dummyTokenGenerated: true,
            encryptionSuccessful: true,
            databaseStorageSuccessful: true,
            databaseRetrievalSuccessful: true,
            decryptionSuccessful: true,
            recoveredValueMatched: true,
            testRecordDeleted: true,
            cleanupVerified: true
          },
          activeTokenChanged: false,
          realPendingRecoveryRecordChanged: false,
          refreshControlChanged: false,
          jumiaContacted: false,
          tokenValueExposed: false
        });

      } catch {
        return respond({
          success: false,
          error: "Recovery storage test failed",
          testRecordMayRemain: testRecordStored,
          cleanupVerified,
          jumiaContacted: false,
          tokenValueExposed: false
        }, 500);
      }
    }

    // 13. Safely stage a replacement Jumia refresh token
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/stage-recovery-token"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return respond({
          success: false,
          error: "A valid JSON body is required",
          tokenStored: false
        }, 400);
      }

      if (
        !body ||
        body.confirm !== "STAGE_REPLACEMENT_TOKEN" ||
        typeof body.refresh_token !== "string" ||
        !body.refresh_token.trim()
      ) {
        return respond({
          success: false,
          error: "Replacement token and confirmation required",
          tokenStored: false
        }, 400);
      }

      try {
        const control = await env.DB.prepare(`
          SELECT state
          FROM jumia_refresh_control
          WHERE id = 1
        `).first();

        if (!control || control.state !== "uncertain") {
          return respond({
            success: false,
            error: "Refresh control must be uncertain",
            currentState: control?.state || "missing",
            tokenStored: false
          }, 409);
        }

        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS
          jumia_pending_recovery (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            encrypted_refresh_token TEXT NOT NULL,
            refresh_iv TEXT NOT NULL,
            created_at TEXT NOT NULL
          )
        `).run();

        const existing = await env.DB.prepare(`
          SELECT id
          FROM jumia_pending_recovery
          WHERE id = 1
        `).first();

        if (existing) {
          return respond({
            success: false,
            error: "A pending recovery token already exists",
            tokenStored: false,
            manualReviewRequired: true,
            jumiaContacted: false
          }, 409);
        }

        const encrypted = await encryptText(
          body.refresh_token.trim()
        );

        await env.DB.prepare(`
          INSERT INTO jumia_pending_recovery (
            id,
            encrypted_refresh_token,
            refresh_iv,
            created_at
          )
          VALUES (1, ?, ?, ?)
        `).bind(
          encrypted.encrypted_token,
          encrypted.iv,
          new Date().toISOString()
        ).run();

        return respond({
          success: true,
          pendingRecoveryTokenStored: true,
          encrypted: true,
          activeTokenChanged: false,
          refreshControlState: "uncertain",
          tokenValueExposed: false,
          tokenVerifiedWithJumia: false,
          jumiaContacted: false
        });

      } catch {
        return respond({
          success: false,
          error: "Recovery token staging failed",
          tokenValueExposed: false,
          jumiaContacted: false
        }, 500);
      }
    }

    // 14. Start a Jumia refresh operation journal record
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/operation/start"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS jumia_refresh_operations (
            operation_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (
              status IN (
                'prepared',
                'request_sent',
                'response_received',
                'persisted',
                'uncertain',
                'failed'
              )
            ),
            started_at TEXT NOT NULL,
            request_sent_at TEXT,
            response_received_at TEXT,
            persistence_confirmed_at TEXT,
            completed_at TEXT,
            http_status INTEGER,
            error_code TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
          )
        `).run();

        const operationId = crypto.randomUUID();
        const now = new Date().toISOString();

        await env.DB.prepare(`
          INSERT INTO jumia_refresh_operations (
            operation_id,
            status,
            started_at,
            created_at,
            updated_at
          )
          VALUES (?, 'prepared', ?, ?, ?)
        `).bind(
          operationId,
          now,
          now,
          now
        ).run();

        return respond({
          success: true,
          operationId,
          status: "prepared",
          created: true,
          jumiaContacted: false
        }, 201);

      } catch {
        return respond({
          success: false,
          error: "Operation journal creation failed",
          jumiaContacted: false
        }, 500);
      }
    }

        // 15. Read operation status
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/operation/status"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return respond({
          success: false,
          error: "Valid JSON body required"
        }, 400);
      }

      if (
        !body ||
        typeof body.operation_id !== "string" ||
        !body.operation_id.trim()
      ) {
        return respond({
          success: false,
          error: "operation_id is required"
        }, 400);
      }

      try {
        const operation = await env.DB.prepare(`
          SELECT
            operation_id,
            status,
            started_at,
            request_sent_at,
            response_received_at,
            persistence_confirmed_at,
            completed_at,
            http_status,
            error_code,
            created_at,
            updated_at
          FROM jumia_refresh_operations
          WHERE operation_id = ?
        `).bind(body.operation_id.trim()).first();

        if (!operation) {
          return respond({
            success: false,
            error: "Operation not found"
          }, 404);
        }

        return respond({
          success: true,
          operation,
          jumiaContacted: false
        });

      } catch {
        return respond({
          success: false,
          error: "Operation status lookup failed"
        }, 500);
      }
    }

    // 16. Mark an operation as uncertain
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/operation/mark-uncertain"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return respond({
          success: false,
          error: "Valid JSON body required"
        }, 400);
      }

      if (
        !body ||
        typeof body.operation_id !== "string" ||
        !body.operation_id.trim()
      ) {
        return respond({
          success: false,
          error: "operation_id is required"
        }, 400);
      }

      try {
        const now = new Date().toISOString();

        const result = await env.DB.prepare(`
          UPDATE jumia_refresh_operations
          SET
            status = 'uncertain',
            error_code = 'MANUAL_UNCERTAIN',
            updated_at = ?
          WHERE operation_id = ?
            AND status IN (
              'prepared',
              'request_sent',
              'response_received'
            )
        `).bind(
          now,
          body.operation_id.trim()
        ).run();

        if (result.meta.changes !== 1) {
          const current = await env.DB.prepare(`
            SELECT status
            FROM jumia_refresh_operations
            WHERE operation_id = ?
          `).bind(body.operation_id.trim()).first();

          if (!current) {
            return respond({
              success: false,
              error: "Operation not found"
            }, 404);
          }

          return respond({
            success: false,
            error: "Operation cannot be marked uncertain from its current status",
            currentStatus: current.status
          }, 409);
        }

        return respond({
          success: true,
          operationId: body.operation_id.trim(),
          status: "uncertain",
          journalUpdated: true,
          activeTokenChanged: false,
          refreshControlChanged: false,
          jumiaContacted: false
        });

      } catch {
        return respond({
          success: false,
          error: "Could not update operation journal"
        }, 500);
      }
    }

    // 17. Controlled operation lifecycle transition
    // This updates the journal only; it never contacts Jumia.
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/operation/transition"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing"
        }, 500);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return respond({
          success: false,
          error: "Valid JSON body required"
        }, 400);
      }

      const operationId =
        typeof body?.operation_id === "string"
          ? body.operation_id.trim()
          : "";

      const nextStatus = body?.next_status;

      const allowedTransitions = {
        prepared: ["request_sent", "uncertain", "failed"],
        request_sent: ["response_received", "uncertain", "failed"],
        response_received: ["persisted", "uncertain", "failed"]
      };

      if (
        !operationId ||
        ![
          "request_sent",
          "response_received",
          "persisted",
          "uncertain",
          "failed"
        ].includes(nextStatus)
      ) {
        return respond({
          success: false,
          error: "Valid operation_id and next_status are required"
        }, 400);
      }

      if (
        body.http_status !== undefined &&
        (
          !Number.isInteger(body.http_status) ||
          body.http_status < 100 ||
          body.http_status > 599
        )
      ) {
        return respond({
          success: false,
          error: "http_status must be a valid HTTP status code"
        }, 400);
      }

      if (
        body.error_code !== undefined &&
        (
          typeof body.error_code !== "string" ||
          body.error_code.length > 100
        )
      ) {
        return respond({
          success: false,
          error: "Invalid error_code"
        }, 400);
      }

      try {
        const current = await env.DB.prepare(`
          SELECT status
          FROM jumia_refresh_operations
          WHERE operation_id = ?
        `).bind(operationId).first();

        if (!current) {
          return respond({
            success: false,
            error: "Operation not found"
          }, 404);
        }

        const permitted =
          allowedTransitions[current.status] || [];

        if (!permitted.includes(nextStatus)) {
          return respond({
            success: false,
            error: "Invalid operation status transition",
            currentStatus: current.status,
            requestedStatus: nextStatus,
            permittedNextStatuses: permitted
          }, 409);
        }

        const now = new Date().toISOString();

        const completed = [
          "persisted",
          "uncertain",
          "failed"
        ].includes(nextStatus);

        const update = await env.DB.prepare(`
          UPDATE jumia_refresh_operations
          SET
            status = ?,
            request_sent_at = CASE
              WHEN ? = 'request_sent' THEN ?
              ELSE request_sent_at
            END,
            response_received_at = CASE
              WHEN ? = 'response_received' THEN ?
              ELSE response_received_at
            END,
            persistence_confirmed_at = CASE
              WHEN ? = 'persisted' THEN ?
              ELSE persistence_confirmed_at
            END,
            completed_at = CASE
              WHEN ? = 1 THEN ?
              ELSE completed_at
            END,
            http_status = COALESCE(?, http_status),
            error_code = COALESCE(?, error_code),
            updated_at = ?
          WHERE operation_id = ?
            AND status = ?
        `).bind(
          nextStatus,
          nextStatus, now,
          nextStatus, now,
          nextStatus, now,
          completed ? 1 : 0, now,
          body.http_status ?? null,
          body.error_code ?? null,
          now,
          operationId,
          current.status
        ).run();

        if (update.meta.changes !== 1) {
          return respond({
            success: false,
            error: "Operation changed before update; retrieve its latest status"
          }, 409);
        }

        return respond({
          success: true,
          operationId,
          previousStatus: current.status,
          status: nextStatus,
          journalUpdated: true,
          jumiaContacted: false
        });

      } catch {
        return respond({
          success: false,
          error: "Operation transition failed",
          jumiaContacted: false
        }, 500);
      }
    }

    // 18. Promote staged recovery token
    // This performs local integrity checks only.
    // It does not contact Jumia or release refresh control.
    if (
      request.method === "POST" &&
      url.pathname === "/admin/jumia/recovery/promote"
    ) {
      if (!env.DB) {
        return respond({
          success: false,
          error: "Database binding missing",
          jumiaContacted: false
        }, 500);
      }

      try {
        const control = await env.DB.prepare(`
          SELECT state
          FROM jumia_refresh_control
          WHERE id = 1
        `).first();

        if (!control || control.state !== "uncertain") {
          return respond({
            success: false,
            error: "Refresh control must be uncertain",
            currentState: control?.state || "missing",
            promoted: false,
            jumiaContacted: false
          }, 409);
        }

        const pending = await env.DB.prepare(`
          SELECT
            encrypted_refresh_token,
            refresh_iv
          FROM jumia_pending_recovery
          WHERE id = 1
        `).first();

        if (!pending) {
          return respond({
            success: false,
            error: "Pending recovery token not found",
            promoted: false,
            jumiaContacted: false
          }, 404);
        }

        const recoveredToken = await decryptText(
          pending.encrypted_refresh_token,
          pending.refresh_iv
        );

        if (
          typeof recoveredToken !== "string" ||
          !recoveredToken.trim()
        ) {
          throw new Error("Recovery token integrity check failed");
        }

        const active = await env.DB.prepare(`
          SELECT id
          FROM jumia_tokens
          WHERE id = 1
        `).first();

        if (!active) {
          return respond({
            success: false,
            error: "Active token storage record not found",
            promoted: false,
            jumiaContacted: false
          }, 409);
        }

        const now = new Date().toISOString();

        const result = await env.DB.prepare(`
          UPDATE jumia_tokens
          SET
            encrypted_refresh_token = ?,
            refresh_iv = ?,
            encrypted_access_token = NULL,
            access_iv = NULL,
            access_expires_at = NULL,
            refresh_expires_at = NULL,
            updated_at = ?
          WHERE id = 1
            AND EXISTS (
              SELECT 1
              FROM jumia_refresh_control
              WHERE id = 1
                AND state = 'uncertain'
            )
            AND EXISTS (
              SELECT 1
              FROM jumia_pending_recovery
              WHERE id = 1
                AND encrypted_refresh_token = ?
                AND refresh_iv = ?
            )
        `).bind(
          pending.encrypted_refresh_token,
          pending.refresh_iv,
          now,
          pending.encrypted_refresh_token,
          pending.refresh_iv
        ).run();

        if (result.meta.changes !== 1) {
          return respond({
            success: false,
            error: "Promotion was not confirmed",
            promoted: false,
            refreshControlState: "uncertain",
            jumiaContacted: false
          }, 409);
        }

        return respond({
          success: true,
          promoted: true,
          localIntegrityVerified: true,
          pendingRecoveryPreserved: true,
          activeTokenChanged: true,
          refreshControlState: "uncertain",
          tokenValueExposed: false,
          tokenVerifiedWithJumia: false,
          jumiaContacted: false
        });

      } catch {
        return respond({
          success: false,
          error: "Recovery token promotion failed",
          refreshControlState: "uncertain",
          jumiaContacted: false,
          tokenValueExposed: false
        }, 500);
      }
    }

    // 19. Unknown routes
    return respond({
      error: "Route not found"
    }, 404);
  }
};
