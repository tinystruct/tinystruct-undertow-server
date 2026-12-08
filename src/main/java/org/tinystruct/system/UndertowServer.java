/*******************************************************************************
 * Copyright  (c) 2013, 2025 James M. ZHOU
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *******************************************************************************/
package org.tinystruct.system;

import io.undertow.Undertow;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.util.Headers;
import io.undertow.util.HttpString;
import org.tinystruct.AbstractApplication;
import org.tinystruct.ApplicationContext;
import org.tinystruct.ApplicationException;
import org.tinystruct.application.Container;
import org.tinystruct.application.Context;
import org.tinystruct.application.Variables;
import org.tinystruct.http.*;

import org.tinystruct.system.annotation.Action;
import org.tinystruct.system.annotation.Argument;
import org.tinystruct.system.util.ServerExecutorFactory;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.MalformedJwtException;
import org.tinystruct.http.security.JWTManager;
import org.tinystruct.http.security.TokenGuard;

import java.io.IOException;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.Date;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.logging.Level;
import java.util.logging.Logger;

import static org.tinystruct.http.Constants.*;

public class UndertowServer extends AbstractApplication implements Bootstrap {
    private final Logger logger = Logger.getLogger(UndertowServer.class.getName());
    private Undertow server;
    private volatile boolean started = false;
    private SessionListener sessionListener;
    private Settings settings;
    private ExecutorService virtualThreadExecutor;
    public static final String HTTP_DATE_FORMAT = "EEE, dd MMM yyyy HH:mm:ss zzz";
    public static final String HTTP_DATE_GMT_TIMEZONE = "GMT";
    public static final int HTTP_CACHE_SECONDS = 60;

    public UndertowServer() {
    }

    @Override
    public void init() {
        this.setTemplateRequired(false);
    }

    @Action(value = "start", description = "Start an Undertow HTTP server.", options = {
            @Argument(key = "server-port", description = "Server port"),
            @Argument(key = "server-host", description = "Server host (default: localhost)"),
            @Argument(key = "http.proxyHost", description = "Proxy host for http"),
            @Argument(key = "http.proxyPort", description = "Proxy port for http"),
            @Argument(key = "https.proxyHost", description = "Proxy host for https"),
            @Argument(key = "https.proxyPort", description = "Proxy port for https"),
            @Argument(key = "server-threads", description = "Number of IO threads (default: auto)"),
            @Argument(key = "server-virtual-threads", description = "Enable virtual threads (Java 21+, default: false)")
    }, example = "bin/dispatcher start --import org.tinystruct.system.UndertowServer --server-port 8080", mode = Action.Mode.CLI)
    @Override
    public void start() throws ApplicationException {
        if (started) return;

        String charsetName = null;
        this.settings = new Settings();
        if (this.settings.get("default.file.encoding") != null)
            charsetName = this.settings.get("default.file.encoding");

        if (charsetName != null && !charsetName.trim().isEmpty())
            System.setProperty("file.encoding", charsetName);

        this.settings.set("language", "zh_CN");
        if (this.settings.get("system.directory") == null)
            this.settings.set("system.directory", System.getProperty("user.dir"));

        try {
            // Initialize the application manager with the configuration.
            ApplicationManager.init(this.settings);
        } catch (ApplicationException e) {
            logger.log(Level.SEVERE, e.getMessage(), e);
        }

        // The port that we should run on can be set into an environment variable
        // Look for that variable and default to 8080 if it isn't there.
        int webPort = 8080;
        if (this.settings.get("server.port") != null && !this.settings.get("server.port").trim().isEmpty()) {
            webPort = Integer.parseInt(this.settings.get("server.port"));
        }
        
        String webHost = "localhost";
        int serverThreads = 0; // 0 means auto

        if (getContext() != null) {
            if (getContext().getAttribute("--http.proxyHost") != null && getContext().getAttribute("--http.proxyPort") != null) {
                System.setProperty("http.proxyHost", getContext().getAttribute("--http.proxyHost").toString());
                System.setProperty("http.proxyPort", getContext().getAttribute("--http.proxyPort").toString());
            }

            if (getContext().getAttribute("--https.proxyHost") != null && getContext().getAttribute("--https.proxyPort") != null) {
                System.setProperty("https.proxyHost", getContext().getAttribute("--https.proxyHost").toString());
                System.setProperty("https.proxyPort", getContext().getAttribute("--https.proxyPort").toString());
            }

            if (getContext().getAttribute("--server-port") != null && !getContext().getAttribute("--server-port").toString().trim().isEmpty()) {
                webPort = Integer.parseInt(getContext().getAttribute("--server-port").toString());
            }

            if (getContext().getAttribute("--server-host") != null) {
                webHost = getContext().getAttribute("--server-host").toString();
            }

            if (getContext().getAttribute("--server-threads") != null && !getContext().getAttribute("--server-threads").toString().trim().isEmpty()) {
                serverThreads = Integer.parseInt(getContext().getAttribute("--server-threads").toString());
            }

            if (getContext().getAttribute("--server-virtual-threads") != null) {
                this.settings.set(ServerExecutorFactory.VIRTUAL_THREADS_KEY,
                        getContext().getAttribute("--server-virtual-threads").toString());
            }
        }

        if (getConfiguration() != null) {
            String vt = getConfiguration().get(ServerExecutorFactory.VIRTUAL_THREADS_KEY);
            if (vt != null && !vt.trim().isEmpty()) {
                this.settings.set(ServerExecutorFactory.VIRTUAL_THREADS_KEY, vt);
            }
        }

        System.out.println(ApplicationManager.call("--logo", null, Action.Mode.CLI));

        final long start = System.currentTimeMillis();

        try {
            // Create Undertow server builder
            Undertow.Builder builder = Undertow.builder()
                    .addHttpListener(webPort, webHost);

            // Set thread pool if specified
            if (serverThreads > 0) {
                builder.setIoThreads(serverThreads);
            }

            if (ServerExecutorFactory.isVirtualThreadsEnabled(this.settings)) {
                this.virtualThreadExecutor = ServerExecutorFactory.newVirtualThreadPerTaskExecutor();
                if (this.virtualThreadExecutor != null) {
                    logger.info("Virtual threads enabled for Undertow handler dispatch (server.virtual_threads=true)");
                }
            }

            // Set up the HTTP handler
            builder.setHandler(new DefaultUndertowHandler(this.settings, this.virtualThreadExecutor));

            // Build and start the server
            server = builder.build();
            server.start();
            this.started = true;

            logger.info("Undertow server (" + webHost + ":" + webPort + ") startup in " + (System.currentTimeMillis() - start) + " ms");

            // Open the default browser
            getContext().setAttribute("--url", "http://" + webHost + ":" + webPort);
            ApplicationManager.call("open", getContext(), Action.Mode.CLI);

            // Keep the server running
            logger.info("Server is running. Press Ctrl+C to stop.");

            // Add shutdown hook
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                logger.info("Shutting down Undertow server...");
                stop();
                SSEPushManager.shutdownIfInitialized();
            }));

            // Drop the per-session application clones when a session ends.
            this.sessionListener = event -> {
                if (event.getType() == SessionEvent.Type.DESTROYED && event.getSession() != null) {
                    Container.getInstance().removeContext(event.getSession().getId());
                }
            };
            SessionManager.getInstance().addListener(this.sessionListener);

            // Keep the main thread alive
            while (started) {
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }

        } catch (Exception e) {
            throw new ApplicationException("Failed to start Undertow server: " + e.getMessage(), e);
        }
    }

    @Override
    public void stop() {
        if (server != null && started) {
            logger.info("Stopping Undertow server...");
            try {
                server.stop();
            } catch (Exception e) {
                logger.log(Level.SEVERE, "Error stopping server", e);
            }
            started = false;

            // Long-lived SSE streams hold their own threads; close them with the server.
            SSEPushManager.closeAllIfInitialized();

            if (sessionListener != null) {
                SessionManager.getInstance().removeListener(sessionListener);
                sessionListener = null;
            }
            ServerExecutorFactory.shutdownQuietly(this.virtualThreadExecutor, 5);
            this.virtualThreadExecutor = null;
            logger.info("Undertow server stopped");
        }
    }

    @Action(value = "error", description = "Error page")
    public Object exceptionCaught(Request request, Response response) throws ApplicationException {
        Reforward reforward = new Reforward(request, response);
        this.setVariable("from", reforward.getFromURL());

        Session session = request.getSession();
        if (session.getAttribute("error") != null) {
            ApplicationException exception = (ApplicationException) session.getAttribute("error");

            String message = exception.getRootCause().getMessage();
            this.setVariable("exception.message", Objects.requireNonNullElse(message, "Unknown error"));

            StackTraceElement[] stackTrace = exception.getStackTrace();
            StringBuilder builder = new StringBuilder();
            builder.append(exception).append("\n");
            for (StackTraceElement stackTraceElement : stackTrace) {
                builder.append(stackTraceElement.toString()).append("\n");
            }
            logger.severe(builder.toString());

            return this.getVariable("exception.message").getValue().toString();
        } else {
            reforward.forward();
        }

        return "This request is forbidden!";
    }

    @Override
    public String version() {
        return "1.0.1";
    }

    /**
     * Undertow HTTP handler that integrates with TinyStruct framework
     */
    private class DefaultUndertowHandler implements HttpHandler {

        private final Settings settings;
        private final ExecutorService virtualThreadExecutor;
        private volatile boolean staticDirWarned = false;

        private DefaultUndertowHandler(Settings settings, ExecutorService virtualThreadExecutor) {
            this.settings = settings;
            this.virtualThreadExecutor = virtualThreadExecutor;
        }

        private String getAllowOrigin(String origin) {
            // Get the configured allowed origins.
            String allowedOrigins = settings.get("cors.allowed.origins");

            if (allowedOrigins == null || allowedOrigins.trim().isEmpty()) {
                return origin != null ? origin : "*";
            }

            if ("*".equals(allowedOrigins)) {
                // If credentials are allowed, we MUST echo the origin instead of returning "*"
                if ("true".equalsIgnoreCase(settings.get("cors.allow.credentials"))) {
                    return origin != null ? origin : "*";
                }
                return "*";
            }

            if (origin != null) {
                String[] origins = allowedOrigins.split(",");
                for (String allowed : origins) {
                    if (origin.equalsIgnoreCase(allowed.trim())) {
                        return origin;
                    }
                }
            }

            return null;
        }

        private ResponseStatus authenticateRequest(Request<?, ?> request, Context context) {
            Object authorization;
            if ((authorization = request.headers().get(Header.AUTHORIZATION)) != null) {
                String authHeader = authorization.toString();
                if (authHeader != null && authHeader.startsWith("Bearer ")) {
                    String token = authHeader.substring(7);

                    JWTManager jwtManager = new JWTManager();
                    jwtManager.withTokenGuard(new TokenGuard(this.settings));
                    String publicKey = settings.get("jwt.key.public");
                    String secret = settings.get("jwt.secret");

                    if (publicKey != null && !publicKey.trim().isEmpty()) {
                        jwtManager.withPublicKey(publicKey);
                    } else if (secret != null && !secret.trim().isEmpty()) {
                        String secretFormat = settings.get("jwt.secret.format");
                        if (secretFormat != null && secretFormat.equalsIgnoreCase("plain")) {
                            jwtManager.withSecret(secret);
                        } else {
                            jwtManager.withBase64Secret(secret);
                        }
                    } else {
                        // Log a warning and reject the request to avoid using a weak/empty key.
                        logger.warning("Neither jwt.key.public nor jwt.secret is configured. " +
                                "Bearer token authentication is disabled. " +
                                "Please set jwt.secret (>= 256-bit) or jwt.key.public in application.properties.");
                        return ResponseStatus.UNAUTHORIZED;
                    }

                    String timezone = settings.get("jwt.timezone");
                    if (timezone != null && !timezone.trim().isEmpty()) {
                        try {
                            jwtManager.withTimezone(timezone);
                        } catch (NumberFormatException e) {
                            logger.warning("Invalid jwt.timezone value: " + timezone);
                        }
                    }

                    try {
                        Jws<Claims> claims = jwtManager.parseToken(token);
                        context.setAttribute("CLAIMS", claims);
                        return ResponseStatus.OK;
                    } catch (JWTManager.BlockedTokenException e) {
                        logger.warning("Token blocked: " + e.getMessage());
                        return ResponseStatus.FORBIDDEN;
                    } catch (MalformedJwtException | IllegalArgumentException e) {
                        logger.warning("JWT validation failed: " + e.getMessage());
                        return ResponseStatus.BAD_REQUEST;
                    } catch (JwtException e) {
                        // Log authentication failure
                        logger.warning("JWT validation failed: " + e.getMessage());
                        return ResponseStatus.UNAUTHORIZED;
                    }
                }
            }
            return ResponseStatus.OK; // Allow requests without a token
        }

        @Override
        public void handleRequest(HttpServerExchange exchange) {
            // Move off the IO thread before doing any blocking work (static file I/O, application calls).
            if (exchange.isInIoThread()) {
                if (this.virtualThreadExecutor != null) {
                    exchange.dispatch(this.virtualThreadExecutor, this);
                } else {
                    exchange.dispatch(this);
                }
                return;
            }
            // Worker threads are reused across users, so request-scoped template variables must
            // never survive a request (or be inherited from a previous one).
            Variables.clear();
            try {
                doHandle(exchange);
            } finally {
                Variables.clear();
            }
        }

        private void doHandle(HttpServerExchange exchange) {
            try {
                String origin = exchange.getRequestHeaders().getFirst("Origin");
                String allowOrigin = getAllowOrigin(origin);
                if (allowOrigin != null && !allowOrigin.isEmpty()) {
                    exchange.getResponseHeaders().put(new HttpString("Access-Control-Allow-Origin"), allowOrigin);
                }

                // Make responses vary by Origin when echoing it
                if (origin != null) {
                    exchange.getResponseHeaders().put(new HttpString("Vary"), "Origin");
                }

                // Allow credentials if explicitly enabled in settings
                if ("true".equalsIgnoreCase(settings.get("cors.allow.credentials"))) {
                    exchange.getResponseHeaders().put(new HttpString("Access-Control-Allow-Credentials"), "true");
                }

                // Expose specific response headers for clients to read (configure via cors.exposed.headers)
                String exposeHeaders = settings.getOrDefault("cors.exposed.headers", "");
                exchange.getResponseHeaders().put(new HttpString("Access-Control-Expose-Headers"), exposeHeaders);

                // Handle CORS preflight (OPTIONS) requests up-front: these have no body.
                if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod().toString())) {
                    // CORS preflight handling with configurability
                    String acrMethod = exchange.getRequestHeaders().getFirst("Access-Control-Request-Method");
                    String acrHeaders = exchange.getRequestHeaders().getFirst("Access-Control-Request-Headers");

                    // Allow methods: prefer configured list, otherwise echo requested or use sensible defaults
                    String allowMethods = settings.getOrDefault("cors.allowed.methods", acrMethod != null ? acrMethod : "GET,POST,PUT,DELETE,OPTIONS,PATCH");
                    exchange.getResponseHeaders().put(new HttpString("Access-Control-Allow-Methods"), allowMethods);

                    // Allow headers: prefer configured list, otherwise echo requested or common headers
                    String allowHeaders = settings.getOrDefault("cors.allowed.headers", acrHeaders != null ? acrHeaders : "Content-Type,Authorization");
                    exchange.getResponseHeaders().put(new HttpString("Access-Control-Allow-Headers"), allowHeaders);

                    // Cache the preflight response for a configurable duration (seconds)
                    String maxAge = settings.getOrDefault("cors.preflight.maxage", "3600");
                    exchange.getResponseHeaders().put(new HttpString("Access-Control-Max-Age"), maxAge);

                    exchange.setStatusCode(204);
                    exchange.getResponseSender().send("");
                    return;
                }

                // Enforce server name restriction if configured
                String configuredServerName = settings.get("server.name");
                if (configuredServerName != null && !configuredServerName.trim().isEmpty()) {
                    String hostHeader = exchange.getRequestHeaders().getFirst("Host");
                    boolean hostAllowed = false;
                    if (hostHeader != null) {
                        for (String allowed : configuredServerName.split(",")) {
                            if (hostHeader.equalsIgnoreCase(allowed.trim())) {
                                hostAllowed = true;
                                break;
                            }
                        }
                    }
                    if (!hostAllowed) {
                        logger.warning("Rejected request: Host header '" + hostHeader + "' does not match any configured server.name '" + configuredServerName.trim() + "'");
                        sendErrorResponse(exchange, 400, "Bad Request: Invalid server name.");
                        return;
                    }
                }

                // Serve static files first
                if ("GET".equalsIgnoreCase(exchange.getRequestMethod().toString())) {
                    if (tryServeStatic(exchange)) {
                        return;
                    }
                }

                // Create TinyStruct Request and Response wrappers
                UndertowRequest request = new UndertowRequest(exchange);
                UndertowResponse response = new UndertowResponse(exchange);

                // Set up context
                ApplicationContext context = new ApplicationContext();

                // Authenticate request
                ResponseStatus authStatus = authenticateRequest(request, context);
                if (authStatus != ResponseStatus.OK) {
                    sendErrorResponse(exchange, authStatus.code(), authStatus == ResponseStatus.UNAUTHORIZED ? "Invalid or expired token." : authStatus.toString());
                    return;
                }

                context.setId(request.getSession().getId());
                context.setAttribute(HTTP_REQUEST, request);
                context.setAttribute(HTTP_RESPONSE, response);

                // Process SSE first to ensure correct headers and long-lived connection
                if (isSSE(exchange)) {
                    handleSSE(request, response, context);
                    return;
                }

                // Process the request using TinyStruct's logic
                processRequest(request, response, context);
            } catch (Exception e) {
                logger.log(Level.SEVERE, "Error processing request", e);
                try {
                    // Do not leak internal error details to clients outside development.
                    String environment = settings.getOrDefault("system.environment", "production");
                    String errorMessage = "development".equalsIgnoreCase(environment) && e.getMessage() != null
                            ? "Internal Server Error: " + e.getMessage()
                            : "Internal Server Error";
                    sendErrorResponse(exchange, 500, errorMessage);
                } catch (Exception ignored) {
                    // If we can't send an error, just log
                }
            }
        }

        private boolean isSSE(HttpServerExchange exchange) {
            String accept = exchange.getRequestHeaders().getFirst("Accept");
            return accept != null && accept.contains("text/event-stream");
        }

        private void handleSSE(UndertowRequest request, UndertowResponse response, Context context) throws IOException, ApplicationException {
            // Set SSE headers
            response.addHeader(Header.CONTENT_TYPE.name(), "text/event-stream; charset=utf-8");
            response.addHeader(Header.CACHE_CONTROL.name(), "no-cache");
            response.addHeader(Header.CONNECTION.name(), "keep-alive");
            response.addHeader("X-Accel-Buffering", "no");

            String query = request.getParameter("q");
            if (query != null) {
                Method method = request.method();
                Action.Mode mode = Action.Mode.fromName(method.name());
                Object call = ApplicationManager.call(query, context, mode);
                String sessionId = context.getId();
                Object pmAttr = context.getAttribute("sse.push.manager");
                SSEPushManager pushManager = (pmAttr instanceof SSEPushManager)
                        ? (SSEPushManager) pmAttr
                        : SSEPushManager.getInstance();
                response.setStatus(ResponseStatus.OK);
                response.sendHeaders(-1);
                pushManager.register(sessionId, response);

                if (call instanceof org.tinystruct.data.component.Builder) {
                    pushManager.push(sessionId, (org.tinystruct.data.component.Builder) call);
                } else if (call instanceof String) {
                    org.tinystruct.data.component.Builder builder = new org.tinystruct.data.component.Builder();
                    builder.parse((String) call);
                    pushManager.push(sessionId, builder);
                }
            }
        }

        private boolean tryServeStatic(HttpServerExchange exchange) {
            try {
                // getRequestPath() is already decoded and excludes the query string.
                String uri = exchange.getRequestPath();
                if (uri == null || uri.isEmpty() || uri.equals("/")) {
                    return false;
                }

                if ("/favicon.ico".equals(uri)) {
                    Path resolvedFavicon = sanitizeUri(uri);
                    if (resolvedFavicon != null && java.nio.file.Files.isRegularFile(resolvedFavicon)) {
                        return sendStaticFile(exchange, resolvedFavicon);
                    }
                    try (InputStream stream = getClass().getResourceAsStream("/favicon.ico")) {
                        if (stream != null) {
                            byte[] bytes = stream.readAllBytes();
                            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "image/x-icon");
                            exchange.setStatusCode(200);
                            exchange.getResponseSender().send(ByteBuffer.wrap(bytes));
                            return true;
                        }
                    } catch (Exception ignore) {
                    }
                    return false;
                }

                // Reject path traversal, illegal characters, and hidden files with 403 Forbidden
                if (isForbiddenPath(uri)) {
                    logger.warning("Rejected forbidden file access attempt: " + uri);
                    sendErrorResponse(exchange, 403, "This request is forbidden!");
                    return true;
                }

                // Attempt to serve regular file from the configured static directory
                Path resolved = sanitizeUri(uri);
                if (resolved != null && java.nio.file.Files.isRegularFile(resolved)) {
                    return sendStaticFile(exchange, resolved);
                }

                // Forbid any direct download of files that exist in the project root directory
                if (isProjectRootFile(uri)) {
                    logger.warning("Rejected attempt to download project root file: " + uri);
                    sendErrorResponse(exchange, 403, "This request is forbidden!");
                    return true;
                }

                return false;
            } catch (Exception e) {
                logger.log(Level.FINE, "Static serve miss: " + e.getMessage(), e);
                return false;
            }
        }

        private boolean sendStaticFile(HttpServerExchange exchange, Path resolved) throws IOException {
            java.io.File file = resolved.toFile();

                // If-Modified-Since support
                String ifModifiedSince = exchange.getRequestHeaders().getFirst("If-Modified-Since");
                if (ifModifiedSince != null && !ifModifiedSince.isEmpty()) {
                    try {
                        java.text.SimpleDateFormat df = new java.text.SimpleDateFormat(HTTP_DATE_FORMAT, java.util.Locale.US);
                        df.setTimeZone(java.util.TimeZone.getTimeZone(HTTP_DATE_GMT_TIMEZONE));
                        java.util.Date ims = df.parse(ifModifiedSince);
                        long imsSeconds = ims.getTime() / 1000;
                        long fileSeconds = file.lastModified() / 1000;
                        if (imsSeconds == fileSeconds) {
                            setDateHeader(exchange);
                            exchange.setStatusCode(304);
                            return true;
                        }
                    } catch (Exception ignored) {
                    }
                }

                // Content-Type
                String contentType = null;
                try {
                    jakarta.activation.MimetypesFileTypeMap mimeTypesMap = new jakarta.activation.MimetypesFileTypeMap(UndertowServer.class.getResourceAsStream("/META-INF/mime.types"));
                    contentType = mimeTypesMap.getContentType(file);
                } catch (Exception ignore) {
                }
                if (contentType == null || contentType.equalsIgnoreCase("application/octet-stream")) {
                    try {
                        contentType = java.nio.file.Files.probeContentType(Path.of(file.getName()));
                    } catch (IOException ignore) {
                    }
                }
                if (contentType == null) contentType = "application/octet-stream";

                // Cache headers
                setDateAndCacheHeaders(exchange, file);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, contentType);
                exchange.getResponseHeaders().put(Headers.CONTENT_LENGTH, file.length());

                exchange.setStatusCode(200);
                // Stream with blocking I/O (we are on a worker thread). Calling getResponseSender().send()
                // repeatedly does not work: the first send ends the exchange.
                exchange.startBlocking();
                try (java.io.OutputStream out = exchange.getOutputStream()) {
                    java.nio.file.Files.copy(resolved, out);
                }
                return true;
        }

        private boolean isForbiddenPath(String decoded) {
            if (decoded == null || decoded.isEmpty() || decoded.length() > 2048) {
                return true;
            }
            if (decoded.indexOf('\0') >= 0) {
                return true;
            }
            String relative = decoded.startsWith("/") ? decoded.substring(1) : decoded;
            relative = relative.replace('\\', '/');
            for (String segment : relative.split("/")) {
                if (segment.equals("..") || segment.equals(".")) {
                    return true;
                }
            }
            return false;
        }

        private boolean isProjectRootFile(String decoded) {
            if (decoded == null || decoded.isEmpty()) return false;
            String relative = decoded.startsWith("/") ? decoded.substring(1) : decoded;
            relative = relative.replace('\\', '/');
            if (relative.isEmpty() || relative.indexOf(':') >= 0 || relative.indexOf('\0') >= 0) return false;
            Path workDir = java.nio.file.Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize();
            try {
                Path candidate = workDir.resolve(relative).normalize();
                if (candidate.startsWith(workDir) && !candidate.equals(workDir)) {
                    return java.nio.file.Files.isRegularFile(candidate);
                }
            } catch (java.nio.file.InvalidPathException ignored) {
            }
            return false;
        }

        /**
         * Resolves a decoded request path to a regular file inside the configured static directory
         * ({@code server.static.dir}, default {@code static}), or returns {@code null}. The working
         * directory itself is never exposed, so project sources and configuration cannot be downloaded.
         */
        private Path sanitizeUri(String decoded) {
            if (decoded == null || decoded.isEmpty() || decoded.charAt(0) != '/' || decoded.length() > 2048) {
                return null;
            }
            String relative = decoded.substring(1).replace('\\', '/');
            // ':' covers drive letters and NTFS alternate data streams (file::$DATA)
            if (relative.isEmpty() || relative.indexOf('\0') >= 0 || relative.indexOf(':') >= 0) {
                return null;
            }
            Path workDir = java.nio.file.Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize();
            String staticDirConfig = settings.get("server.static.dirs");
            if (staticDirConfig == null || staticDirConfig.trim().isEmpty()) {
                staticDirConfig = settings.getOrDefault("server.static.dir", "static");
            }
            String[] dirs = staticDirConfig.split("[,;]");
            for (String dir : dirs) {
                dir = dir.trim();
                if (dir.isEmpty()) continue;
                Path baseDir = workDir.resolve(dir).toAbsolutePath().normalize();
                if (workDir.startsWith(baseDir)) {
                    if (!staticDirWarned) {
                        staticDirWarned = true;
                        logger.warning("server.static.dir must be a sub-directory of the working directory; static file serving is disabled for: " + dir);
                    }
                    continue;
                }
                for (Path root : new Path[]{baseDir, java.nio.file.Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize()}) {
                    Path requested;
                    try {
                        requested = root.resolve(relative).normalize();
                    } catch (java.nio.file.InvalidPathException e) {
                        continue;
                    }
                    if (!requested.startsWith(baseDir) || requested.equals(baseDir)) {
                        continue;
                    }
                    boolean invalid = false;
                    for (Path part : baseDir.relativize(requested)) {
                        String name = part.toString();
                        // Never serve hidden files or folders (.git, .env, ...), and reject Windows
                        // trailing dot/space aliases ("secret.txt." resolves to "secret.txt").
                        if (name.startsWith(".") || name.endsWith(".") || name.endsWith(" ")) {
                            invalid = true;
                            break;
                        }
                    }
                    if (invalid) {
                        continue;
                    }
                    // Resolve symlinks so a link inside the directory cannot point outside of it
                    try {
                        if (java.nio.file.Files.isRegularFile(requested) && requested.toRealPath().startsWith(baseDir.toRealPath())) {
                            return requested;
                        }
                    } catch (IOException ignored) {
                    }
                }
            }
            return null;
        }

        private void setDateHeader(HttpServerExchange exchange) {
            java.text.SimpleDateFormat df = new java.text.SimpleDateFormat(HTTP_DATE_FORMAT, java.util.Locale.US);
            df.setTimeZone(java.util.TimeZone.getTimeZone(HTTP_DATE_GMT_TIMEZONE));
            java.util.Calendar time = new java.util.GregorianCalendar();
            exchange.getResponseHeaders().put(Headers.DATE, df.format(time.getTime()));
        }

        private void setDateAndCacheHeaders(HttpServerExchange exchange, java.io.File file) {
            java.text.SimpleDateFormat df = new java.text.SimpleDateFormat(HTTP_DATE_FORMAT, java.util.Locale.US);
            df.setTimeZone(java.util.TimeZone.getTimeZone(HTTP_DATE_GMT_TIMEZONE));
            java.util.Calendar time = new java.util.GregorianCalendar();
            exchange.getResponseHeaders().put(Headers.DATE, df.format(time.getTime()));
            time.add(java.util.Calendar.SECOND, HTTP_CACHE_SECONDS);
            exchange.getResponseHeaders().put(Headers.EXPIRES, df.format(time.getTime()));
            exchange.getResponseHeaders().put(Headers.CACHE_CONTROL, "private, max-age=" + HTTP_CACHE_SECONDS);
            exchange.getResponseHeaders().put(Headers.LAST_MODIFIED, df.format(new Date(file.lastModified())));
        }

        private void processRequest(UndertowRequest request, UndertowResponse response, Context context) throws IOException, ApplicationException {
            try {
                // Handle command line parameters first
                String[] parameterNames = request.parameterNames();
                for (String parameter : parameterNames) {
                    if (parameter.startsWith("--")) {
                        context.setAttribute(parameter, request.getParameter(parameter));
                    }
                }

                // Handle language parameter
                String lang = request.getParameter("lang");
                if (lang != null && !lang.trim().isEmpty()) {
                    String name = lang.replace('-', '_');
                    if (Language.support(name) && !lang.equalsIgnoreCase(this.settings.get("language"))) {
                        context.setAttribute(LANGUAGE, name);
                    }
                }

                // Set up URL prefix logic
                String url_prefix = "/";
                if (this.settings.get("default.url_rewrite") != null && !"enabled".equalsIgnoreCase(this.settings.get("default.url_rewrite"))) {
                    url_prefix = "/?q=";
                }

                // Handle hostname configuration
                String host = String.valueOf(request.headers().get(Header.HOST));
                // The Host header is client-controlled and ends up in generated links, so accept
                // only a plain host[:port] value; anything else falls back to localhost.
                if (!host.matches("[A-Za-z0-9.\\-]+(:\\d{1,5})?|\\[[0-9A-Fa-f:.]+](:\\d{1,5})?")) {
                    host = "localhost";
                }
                String hostName;
                if ((hostName = this.settings.get("default.hostname")) != null) {
                    if (hostName.length() <= 3) {
                        hostName = host;
                    }
                } else {
                    hostName = host;
                }

                // Set up protocol
                String http_protocol = "http://";
                if (request.isSecure()) {
                    http_protocol = "https://";
                }

                // Set up context attributes
                context.setAttribute(HTTP_HOST, http_protocol + hostName + url_prefix);
                context.setAttribute(HTTP_REQUEST, request);
                context.setAttribute(HTTP_RESPONSE, response);

                // Ensure session cookie (JSESSIONID) is set. The cookie counts only if it carries
                // the id the server is actually using; a client-supplied id that was rejected
                // (malformed or unknown) is replaced.
                String sessionId = context.getId();
                boolean sessionCookieExists = false;
                for (Cookie cookie : request.cookies()) {
                    if (cookie.name().equalsIgnoreCase(Constants.JSESSIONID) && sessionId != null && sessionId.equals(cookie.value())) {
                        sessionCookieExists = true;
                        break;
                    }
                }
                if (!sessionCookieExists) {
                    Cookie cookie = new CookieImpl(Constants.JSESSIONID);
                    if (host.contains(":") && !host.startsWith("["))
                        cookie.setDomain(host.substring(0, host.indexOf(":")));
                    cookie.setValue(sessionId);
                    cookie.setHttpOnly(true);
                    cookie.setPath("/");
                    cookie.setMaxAge(-1);
                    response.addHeader(Header.SET_COOKIE.name(), cookie);
                }

                // Handle query
                String query = request.getParameter("q");
                // With clean URLs enabled, /user/42 routes like /?q=user/42 when no q is given.
                if ((query == null || query.isEmpty())
                        && "enabled".equalsIgnoreCase(this.settings.get("default.url_rewrite"))) {
                    String path = request.getPath();
                    if (path != null && path.length() > 1) {
                        query = path.substring(1);
                    }
                }
                if (query != null && query.length() > 1) {
                    Method method = request.method();
                    Action.Mode mode = Action.Mode.fromName(method.name());
                    handleRequest(query, context, response, mode);
                } else {
                    handleDefaultPage(context, response);
                }
            } catch (ApplicationException e) {
                ResponseStatus status = ResponseStatus.valueOf(e.getStatus());
                if (status == null) {
                    status = ResponseStatus.INTERNAL_SERVER_ERROR;
                }
                if (status.code() >= 500) {
                    logger.log(Level.SEVERE, "Error in request processing", e);
                }
                response.setContentType("text/plain; charset=UTF-8");
                response.setStatus(status);
                response.writeAndFlush(clientMessage(e, status.code()).getBytes("UTF-8"));
                response.close();
            }
        }

        /**
         * Text sent to the client for an error. 4xx messages describe the client's mistake and are
         * kept. 5xx messages can carry internal details (SQL, class names), so outside
         * {@code system.environment=development} they are replaced with a generic text; the full
         * error is still logged.
         */
        private String clientMessage(ApplicationException e, int status) {
            String environment = settings.getOrDefault("system.environment", "production");
            if (status >= 500 && !"development".equalsIgnoreCase(environment)) {
                return "Internal Server Error";
            }
            return e.getMessage() != null ? e.getMessage() : "Error in request processing";
        }

        private void handleRequest(String query, Context context, UndertowResponse response, Action.Mode mode) throws IOException, ApplicationException {
            Object message = ApplicationManager.call(query, context, mode);
            // Keep a Content-Type the action set; otherwise default to HTML.
            boolean typeSet = response.get().getResponseHeaders().contains(Headers.CONTENT_TYPE);
            byte[] bytes;
            if (message != null) {
                if (message instanceof byte[]) {
                    bytes = (byte[]) message;
                } else {
                    if (!typeSet) response.setContentType("text/html; charset=UTF-8");
                    bytes = String.valueOf(message).getBytes("UTF-8");
                }
            } else {
                if (!typeSet) response.setContentType("text/html; charset=UTF-8");
                bytes = "No response retrieved!".getBytes("UTF-8");
            }

            response.setStatus(ResponseStatus.OK);
            response.writeAndFlush(bytes);
            response.close();
        }

        private void handleDefaultPage(Context context, UndertowResponse response) throws ApplicationException {
            Object result = ApplicationManager.call(settings.getOrDefault("default.home.page", "say/Praise the Lord."), context, Action.Mode.HTTP_GET);
            if (!response.isClosed()) {
                if (!response.get().getResponseHeaders().contains(Headers.CONTENT_TYPE)) {
                    response.setContentType("text/html; charset=UTF-8");
                }
                try {
                    byte[] bytes = String.valueOf(result).getBytes("UTF-8");
                    response.setStatus(ResponseStatus.OK);
                    response.writeAndFlush(bytes);
                } catch (UnsupportedEncodingException e) {
                    throw new ApplicationException(e);
                } finally {
                    response.close();
                }
            }
        }

        private void sendErrorResponse(HttpServerExchange exchange, int statusCode, String message) {
            try {
                String origin = exchange.getRequestHeaders().getFirst("Origin");
                String allowOrigin = getAllowOrigin(origin);
                if (allowOrigin != null) {
                    exchange.getResponseHeaders().put(new HttpString("Access-Control-Allow-Origin"), allowOrigin);
                }

                if (origin != null) {
                    exchange.getResponseHeaders().put(new HttpString("Vary"), "Origin");
                }

                byte[] responseBytes = message.getBytes("UTF-8");
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain; charset=UTF-8");
                exchange.setStatusCode(statusCode);
                exchange.getResponseSender().send(ByteBuffer.wrap(responseBytes));
            } catch (Exception e) {
                logger.log(Level.WARNING, "Error sending error response", e);
            }
        }
    }
}

