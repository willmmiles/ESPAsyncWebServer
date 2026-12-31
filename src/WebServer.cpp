// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#include "ESPAsyncWebServer.h"
#include "AsyncWebServerLogging.h"
#include "WebAuthentication.h"
#include "WebHandlerImpl.h"

#include <algorithm>
#include <memory>
#include <string>
#include <utility>

#include "./literals.h"

#if defined(ESP32) || defined(TARGET_RP2040) || defined(TARGET_RP2350) || defined(PICO_RP2040) || defined(PICO_RP2350) || defined(LIBRETINY) || defined(HOST)
#include <WiFi.h>
#elif defined(ESP8266)
#include <ESP8266WiFi.h>
#else
#error Platform not supported
#endif

#ifdef ESP32
#include <esp_heap_caps.h>
#endif

// Smallest free block to accept or handle a request with, when the matching heap limit is set
#ifndef ASYNCWEBSERVER_MINIMUM_ALLOC
#ifdef ESP8266
// LwIP allocates a whole frame for any segment: the MSS, and up to 126 bytes of headers and pbuf
#define ASYNCWEBSERVER_MINIMUM_ALLOC std::max(1024, TCP_MSS + 128)
#else
#define ASYNCWEBSERVER_MINIMUM_ALLOC 2048
#endif
#endif

using namespace asyncsrv;

#if defined(ESP32)
// ESP.getFreeHeap() can count internal memory that malloc() does not use
static size_t freeHeap() {
  return heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_DEFAULT);
}
static bool hasFreeBlock() {
  return heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_DEFAULT) >= ASYNCWEBSERVER_MINIMUM_ALLOC;
}
#elif defined(ESP8266)
static size_t freeHeap() {
  return ESP.getFreeHeap();
}
// ESP.getMaxFreeBlockSize() walks the whole heap, and links 1.7 KB of diagnostics
static bool hasFreeBlock() {
  void *volatile p = malloc(ASYNCWEBSERVER_MINIMUM_ALLOC);  // volatile, or the compiler may assume it succeeds
  free(p);
  return p;
}
#elif defined(LIBRETINY)
static size_t freeHeap() {
  return LT.getFreeHeap();
}
static bool hasFreeBlock() {
  return LT.getMaxAllocHeap() >= ASYNCWEBSERVER_MINIMUM_ALLOC;
}
#elif defined(TARGET_RP2040) || defined(TARGET_RP2350) || defined(PICO_RP2040) || defined(PICO_RP2350)
static size_t freeHeap() {
  return rp2040.getFreeHeap();
}
static bool hasFreeBlock() {
  return true;  // not available
}
#else
static size_t freeHeap() {
  return SIZE_MAX;
}
static bool hasFreeBlock() {
  return true;
}
#endif

static bool isHeapShort(size_t required) {
  return required && (freeHeap() < required || !hasFreeBlock());
}

bool ON_STA_FILTER(AsyncWebServerRequest *request) {
#if ASYNCWEBSERVER_WIFI_SUPPORTED
  return WiFi.localIP() == request->client()->localIP();
#else
  return false;
#endif
}

bool ON_AP_FILTER(AsyncWebServerRequest *request) {
#if ASYNCWEBSERVER_WIFI_SUPPORTED
  return WiFi.localIP() != request->client()->localIP();
#else
  return false;
#endif
}

#ifndef HAVE_FS_FILE_OPEN_MODE
const char *fs::FileOpenMode::read = "r";
const char *fs::FileOpenMode::write = "w";
const char *fs::FileOpenMode::append = "a";
#endif

// Answers 503 without creating a request.  Waits for the client to send: closing a connection
// that has data unread resets it, and the client may lose the answer.
void AsyncWebServer::_rejectClient(AsyncClient *c) {
  c->onDisconnect(
    [](void *, AsyncClient *c) {
      delete c;
    },
    nullptr
  );
  c->onData(
    [](void *, AsyncClient *c, void *, size_t) {
      c->onData({}, nullptr);  // ignore the rest of the request
      char head[96];
      AsyncWebServerRequest::_emptyResponseHead(head, 503);
      size_t const len = strlen(head);
      // As for a request, leave the close to the client if the rx timeout guards against a silent one
      if (c->write(head, len, ASYNC_WRITE_FLAG_COPY) < len || !c->getRxTimeout()) {
        c->close();
      }
    },
    nullptr
  );
}

void AsyncWebServer::_onClientConnect(void *s, AsyncClient *c) {
  AsyncWebServer *server = static_cast<AsyncWebServer *>(s);
  if (c == NULL) {
    return;
  }
  c->setRxTimeout(server->_httpRxTimeout);
  AsyncWebServerQueueLimits const limits = server->getQueueLimits();
  if (limits.nMax && server->numClients() >= limits.nMax) {
    async_ws_log_w("Too many requests");
    _rejectClient(c);
    return;
  }
  std::shared_ptr<AsyncWebServerRequest> r = AsyncWebServerRequest::create(server, c);
  if (!r) {
    c->abort();
    delete c;
    return;
  }
  // Checked now, to count what the request itself takes
  if (isHeapShort(limits.queueHeapRequired)) {
    async_ws_log_w("Too little heap");
    r->clientRelease();
    r.reset();
    _rejectClient(c);
    return;
  }
  server->_addRequest(r.get());
}

void AsyncWebServer::_addRequest(AsyncWebServerRequest *request) {
  lock_guard_type lock(_queueLock);
  AsyncWebServerRequest **link = &_requests;
  while (*link) {
    link = &(*link)->_next;
  }
  *link = request;
}

// Must precede the request giving up its own reference: those listed can be shared.
void AsyncWebServer::_removeRequest(AsyncWebServerRequest *request) {
  lock_guard_type lock(_queueLock);
  for (AsyncWebServerRequest **link = &_requests; *link; link = &(*link)->_next) {
    if (*link == request) {
      *link = request->_next;
      return;
    }
  }
}

// The request to handle next, or null if none waits or the limits allow no more.
std::shared_ptr<AsyncWebServerRequest> AsyncWebServer::_nextRequest() {
  lock_guard_type lock(_queueLock);
  size_t active = 0;
  AsyncWebServerRequest *next = nullptr;
  for (AsyncWebServerRequest *r = _requests; r; r = r->_next) {
    if (r->_isActive()) {
      ++active;
    } else if (!next && r->_isReady()) {
      next = r;
    }
  }
  if (!next || (_limits.nParallel && active >= _limits.nParallel)) {
    return {};
  }
  // Always allow one, or requests could wait for heap that none of them holds
  if (active && isHeapShort(_limits.requestHeapRequired)) {
    return {};
  }
  return next->shared_from_this();
}

void AsyncWebServer::processQueue() {
  _runQueue(true);
}

// `again`: if a pass is under way, have another follow it.  Polls do not ask for that: they come
// often enough that a slow pass might never end.
void AsyncWebServer::_runQueue(bool again) {
  {
    lock_guard_type lock(_queueLock);
    if (_pass != PASS_IDLE) {
      if (again) {
        _pass = PASS_AGAIN;
      }
      return;
    }
    // Without a pass, a request that becomes ready meanwhile is handled by its own task
    AsyncWebServerRequest *r = _requests;
    while (r && !r->_isWaiting()) {
      r = r->_next;
    }
    if (!r) {
      return;
    }
    _pass = PASS_RUNNING;
  }
  for (;;) {
    // Each request is let go before the next is considered, so that one that has ended is freed
    while (std::shared_ptr<AsyncWebServerRequest> request = _nextRequest()) {
      const auto before = _pass;
      request->_handle();
      if (request->_isWaiting()) {
        // It deferred.  If it also ran the queue, as by releasing something, another pass for that
        // would only have it do so again.
        lock_guard_type lock(_queueLock);
        _pass = before;
      }
    }
    lock_guard_type lock(_queueLock);
    for (AsyncWebServerRequest *r = _requests; r; r = r->_next) {
      r->_undefer();
    }
    if (_pass == PASS_RUNNING) {
      _pass = PASS_IDLE;
      return;
    }
    _pass = PASS_RUNNING;
  }
}

// Leaves requests for `handler`, or for any if null, to the catch-all handler.
void AsyncWebServer::_replaceHandler(AsyncWebHandler *handler) {
  lock_guard_type lock(_queueLock);
  for (AsyncWebServerRequest *r = _requests; r; r = r->_next) {
    if (r->_handler && (!handler || r->_handler == handler)) {
      r->_handler = _catchAllHandler.get();
    }
  }
}

// The application, or a connection not closed yet, may hold a request for longer than the server lives.
void AsyncWebServer::_closeRequests() {
  for (;;) {
    std::shared_ptr<AsyncWebServerRequest> request;
    {
      lock_guard_type lock(_queueLock);
      _pass = PASS_RUNNING;  // for good: those waiting are not to be handled
      if (!_requests) {
        return;
      }
      request = _requests->shared_from_this();
      _requests = request->_next;
      request->_server = nullptr;
    }
    request->abort();           // so that it neither waits nor can be answered
    request->_client->abort();  // abort() leaves alone one whose response is under way
  }
}

AsyncWebServerQueueLimits AsyncWebServer::getQueueLimits() const {
  lock_guard_type lock(_queueLock);
  return _limits;
}

void AsyncWebServer::setQueueLimits(const AsyncWebServerQueueLimits &limits) {
  lock_guard_type lock(_queueLock);
  _limits = limits;
}

size_t AsyncWebServer::numClients() const {
  lock_guard_type lock(_queueLock);
  size_t n = 0;
  for (AsyncWebServerRequest *r = _requests; r; r = r->_next) {
    ++n;
  }
  return n;
}

void AsyncWebServer::printStatus(Print &out) const {
  out.printf("Web server: %u requests, %u waiting\n", (unsigned)numClients(), (unsigned)queueLength());
  for (size_t i = 0;; ++i) {
    AsyncWebServerRequest *request;
    uint8_t state;
    {
      // Not held while printing, which may be slow
      lock_guard_type lock(_queueLock);
      AsyncWebServerRequest *r = _requests;
      for (size_t n = i; r && n; --n) {
        r = r->_next;
      }
      if (!r) {
        return;
      }
      request = r;
      state = r->_parseState;
    }
    out.printf("- %p: state %u\n", static_cast<void *>(request), state);
  }
}

size_t AsyncWebServer::queueLength() const {
  lock_guard_type lock(_queueLock);
  size_t n = 0;
  for (AsyncWebServerRequest *r = _requests; r; r = r->_next) {
    n += r->_isWaiting();
  }
  return n;
}

AsyncWebServer::AsyncWebServer(uint16_t port) : AsyncWebServer(port, new AsyncCallbackWebHandler()) {}

AsyncWebServer::AsyncWebServer(uint16_t port, AsyncCallbackWebHandler *catchAllHandler) : _server(port) {
  assert(catchAllHandler != nullptr);
  _catchAllHandler = MaybeOwned<AsyncCallbackWebHandler>::adopt(catchAllHandler);
  _server.onClient(_onClientConnect, this);
}

AsyncWebServer::AsyncWebServer(uint16_t port, AsyncCallbackWebHandler &catchAllHandler) : _server(port) {
  _catchAllHandler = MaybeOwned<AsyncCallbackWebHandler>::borrow(catchAllHandler);
  _server.onClient(_onClientConnect, this);
}

AsyncWebServer::AsyncWebServer(uint16_t port, const AsyncWebServerQueueLimits &limits) : AsyncWebServer(port) {
  _limits = limits;
}

AsyncWebServer::~AsyncWebServer() {
  end();
  _closeRequests();
  reset();
  _catchAllHandler = nullptr;
  delete _digest;
}

AsyncWebServer::DigestAuthContext *AsyncWebServer::_digestAuthContext() {
  if (_digest == nullptr) {
    DigestAuthContext *state = new (std::nothrow) DigestAuthContext();
    if (state) {
      generateSecret(state->secret);
      state->opaque = generateDigestOpaque(state->secret);
      if (state->opaque.length()) {
        _digest = state;  // first use
      } else {
        // Opaque derivation failed (out of memory): retry on next use.
        // The random secret is discarded safely — no challenge was ever
        // issued with it (issuing requires the opaque).
        delete state;
      }
    } else {
      async_ws_log_e("Failed to allocate");
    }
  }
  return _digest;
}

void AsyncWebServer::setDigestNonceTimeout(uint32_t seconds) {
  if (DigestAuthContext *digest = _digestAuthContext()) {
    digest->nonceTtl = seconds * 1000;
  }
}

void AsyncWebServer::setDigestSecret(const uint8_t secret[16]) {
  if (!secret) {
    return;
  }
  // Derive before applying: on allocation failure the previous
  // secret/opaque pair stays intact instead of being half-updated.
  String opaque = generateDigestOpaque(secret);
  if (!opaque.length()) {
    return;
  }
  DigestAuthContext *digest = _digest;
  if (!digest) {
    // First use: allocate directly. _digestAuthContext() would initialize a
    // random secret and derive its opaque, both overwritten right below.
    digest = new (std::nothrow) DigestAuthContext();
    if (!digest) {
      async_ws_log_e("Failed to allocate");
      return;
    }
    _digest = digest;
  }
  memcpy(digest->secret, secret, sizeof(digest->secret));
  digest->opaque = std::move(opaque);
}

AsyncWebRewrite &AsyncWebServer::addRewrite(std::shared_ptr<AsyncWebRewrite> rewrite) {
  _rewrites.emplace_back(rewrite);
  return *_rewrites.back().get();
}

AsyncWebRewrite &AsyncWebServer::addRewrite(AsyncWebRewrite *rewrite) {
  _rewrites.emplace_back(rewrite);
  return *_rewrites.back().get();
}

bool AsyncWebServer::removeRewrite(AsyncWebRewrite *rewrite) {
  return removeRewrite(rewrite->from().c_str(), rewrite->toUrl().c_str());
}

bool AsyncWebServer::removeRewrite(const char *from, const char *to) {
  for (auto r = _rewrites.begin(); r != _rewrites.end(); ++r) {
    if (r->get()->from() == from && r->get()->toUrl() == to) {
      _rewrites.erase(r);
      return true;
    }
  }
  return false;
}

AsyncWebRewrite &AsyncWebServer::rewrite(const char *from, const char *to) {
  _rewrites.emplace_back(std::make_shared<AsyncWebRewrite>(from, to));
  return *_rewrites.back().get();
}

AsyncWebHandler &AsyncWebServer::addHandler(AsyncWebHandler *handler) {
  _handlers.push_back(MaybeOwned<AsyncWebHandler>::adopt(handler));
  return *handler;
}

AsyncWebHandler &AsyncWebServer::addHandler(AsyncWebHandler &handler) {
  _handlers.push_back(MaybeOwned<AsyncWebHandler>::borrow(handler));
  return handler;
}

bool AsyncWebServer::removeHandler(AsyncWebHandler *handler) {
  for (auto i = _handlers.begin(); i != _handlers.end(); ++i) {
    if (i->get() == handler) {
      _replaceHandler(handler);
      // MaybeOwned destructor will delete if owned; non-owned entries are just removed
      _handlers.erase(i);
      return true;
    }
  }
  return false;
}

void AsyncWebServer::begin() {
  _server.setNoDelay(true);
  _server.begin();
}

void AsyncWebServer::end() {
  _server.end();
}

#if ASYNC_TCP_SSL_ENABLED
void AsyncWebServer::onSslFileRequest(AcSSlFileHandler cb, void *arg) {
  _server.onSslFileRequest(cb, arg);
}

void AsyncWebServer::beginSecure(const char *cert, const char *key, const char *password) {
  _server.beginSecure(cert, key, password);
}
#endif

void AsyncWebServer::_rewriteRequest(AsyncWebServerRequest *request) {
  // the last rewrite that matches the request will be used
  // we do not break the loop to allow for multiple rewrites to be applied and only the last one to be used (allows overriding)
  for (const auto &r : _rewrites) {
    if (r->match(request)) {
      request->_url = r->toUrl();
      request->_addGetParams(r->params());
    }
  }
}

bool AsyncWebServer::_attachHandler(AsyncWebServerRequest *request) {
  for (auto &entry : _handlers) {
    if (entry->filter(request) && entry->canHandle(request)) {
      request->setHandler(entry.get());
      return true;
    }
    if (request->_sent) {
      // the handler ended the request
      return false;
    }
  }
  // A catch-all handler is always installed — fallback to it.
  request->setHandler(_catchAllHandler.get());
  return true;
}

AsyncCallbackWebHandler &AsyncWebServer::on(
  AsyncURIMatcher uri, WebRequestMethodComposite method, ArRequestHandlerFunction onRequest, ArUploadHandlerFunction onUpload, ArBodyHandlerFunction onBody
) {
  AsyncCallbackWebHandler *handler = new AsyncCallbackWebHandler();
  handler->setUri(std::move(uri));
  handler->setMethod(std::move(method));
  handler->onRequest(onRequest);
  handler->onUpload(onUpload);
  handler->onBody(onBody);
  addHandler(handler);
  return *handler;
}

#if ASYNC_JSON_SUPPORT == 1
AsyncCallbackJsonWebHandler &AsyncWebServer::on(AsyncURIMatcher uri, WebRequestMethodComposite method, ArJsonRequestHandlerFunction onBody) {
  AsyncCallbackJsonWebHandler *handler = new AsyncCallbackJsonWebHandler(std::move(uri), onBody);
  handler->setMethod(std::move(method));
  addHandler(handler);
  return *handler;
}
#endif

AsyncStaticWebHandler &AsyncWebServer::serveStatic(const char *uri, fs::FS &fs, const char *path, const char *cache_control) {
  AsyncStaticWebHandler *handler = new AsyncStaticWebHandler(uri, fs, path, cache_control);
  addHandler(handler);
  return *handler;
}

void AsyncWebServer::onNotFound(ArRequestHandlerFunction fn) {
  _catchAllHandler->onRequest(fn);
}

void AsyncWebServer::onFileUpload(ArUploadHandlerFunction fn) {
  _catchAllHandler->onUpload(fn);
}

void AsyncWebServer::onRequestBody(ArBodyHandlerFunction fn) {
  _catchAllHandler->onBody(fn);
}

AsyncWebHandler &AsyncWebServer::catchAllHandler() const {
  return *_catchAllHandler;
}

void AsyncWebServer::setCatchAllHandler(AsyncCallbackWebHandler *handler) {
  assert(handler != nullptr);
  auto old = std::move(_catchAllHandler);
  _catchAllHandler = MaybeOwned<AsyncCallbackWebHandler>::adopt(handler);
  _replaceHandler(old.get());
}

void AsyncWebServer::setCatchAllHandler(AsyncCallbackWebHandler &handler) {
  auto old = std::move(_catchAllHandler);
  _catchAllHandler = MaybeOwned<AsyncCallbackWebHandler>::borrow(handler);
  _replaceHandler(old.get());
}

void AsyncWebServer::reset() {
  _rewrites.clear();
  _replaceHandler(nullptr);
  _handlers.clear();
  // Note: _catchAllHandler is intentionally NOT cleared here — it persists
  // across reset() calls (only its callbacks are cleared).

  _catchAllHandler->onRequest(NULL);
  _catchAllHandler->onUpload(NULL);
  _catchAllHandler->onBody(NULL);
}

AsyncURIMatcher::AsyncURIMatcher(String uri, uint16_t modifiers) : _value(std::move(uri)) {
#ifdef ASYNCWEBSERVER_REGEX
  if (_value.startsWith("^") && _value.endsWith("$")) {
    pattern = new std::regex(_value.c_str(), (modifiers & CaseInsensitive) ? (std::regex::icase | std::regex::optimize) : (std::regex::optimize));
    return;  // no additional processing - flags are overwritten by pattern pointer
  }
#endif
  if (modifiers & CaseInsensitive) {
    _value.toLowerCase();
  }
  // Inspect _value to set flags
  // empty URI matches everything
  if (!_value.length()) {
    _flags = _toFlags(Type::All, modifiers);
  } else if (_value.endsWith("*")) {
    // wildcard match with * at the end
    _flags = _toFlags(Type::Prefix, modifiers);
    _value = _value.substring(0, _value.length() - 1);
  } else if (_value.lastIndexOf("/*.") >= 0) {
    // prefix match with /*.ext
    // matches any path ending with .ext
    // e.g. /images/*.png will match /images/pic.png and /images/2023/pic.png but not /img/pic.png
    _flags = _toFlags(Type::Extension, modifiers);
  } else {
    // backward compatible use case: exact match or prefix with trailing /
    _flags = _toFlags(Type::BackwardCompatible, modifiers);
  }
}

AsyncURIMatcher::AsyncURIMatcher(String uri, Type type, uint16_t modifiers) : _value(std::move(uri)), _flags(_toFlags(type, modifiers)) {
#ifdef ASYNCWEBSERVER_REGEX
  if (type == Type::Regex) {
    pattern = new std::regex(_value.c_str(), (modifiers & CaseInsensitive) ? (std::regex::icase | std::regex::optimize) : (std::regex::optimize));
    return;  // no additional processing - flags are overwritten by pattern pointer
  }
#endif
  if (modifiers & CaseInsensitive) {
    _value.toLowerCase();
  }
}

#ifdef ASYNCWEBSERVER_REGEX

AsyncURIMatcher::AsyncURIMatcher(const AsyncURIMatcher &c) : _value(c._value), _flags(c._flags) {
  if (_isRegex()) {
    pattern = new std::regex(*pattern);
  }
}

AsyncURIMatcher::AsyncURIMatcher(AsyncURIMatcher &&c) : _value(std::move(c._value)), _flags(c._flags) {
  c._flags = _toFlags(Type::None, None);
}

AsyncURIMatcher::~AsyncURIMatcher() {
  if (_isRegex()) {
    delete pattern;
  }
}

AsyncURIMatcher &AsyncURIMatcher::operator=(const AsyncURIMatcher &r) {
  _value = r._value;
  if (r._isRegex()) {
    // Allocate first before we delete our current state
    auto p = new std::regex(*r.pattern);
    // Safely reassign our pattern
    if (_isRegex()) {
      delete pattern;
    }
    pattern = p;
  } else {
    if (_isRegex()) {
      delete pattern;
    }
    _flags = r._flags;
  }
  return *this;
}

AsyncURIMatcher &AsyncURIMatcher::operator=(AsyncURIMatcher &&r) {
  _value = std::move(r._value);
  if (_isRegex()) {
    delete pattern;
  }
  _flags = r._flags;
  if (r._isRegex()) {
    // We have adopted it
    r._flags = _toFlags(Type::None, None);
  }
  return *this;
}

#endif

bool AsyncURIMatcher::matches(AsyncWebServerRequest *request) const {
#ifdef ASYNCWEBSERVER_REGEX
  if (_isRegex()) {
    // when type == Type::Regex, or when _value was auto-detected as regex
    std::smatch matches;
    std::string s(request->url().c_str());
    if (std::regex_search(s, matches, *pattern)) {
      for (size_t i = 1; i < matches.size(); ++i) {
        request->_pathParams.emplace_back(matches[i].str().c_str());
      }
      return true;
    }
    return false;
  }
#endif

  // extract matcher type from _flags
  Type type;
  uint16_t modifiers;
  std::tie(type, modifiers) = _fromFlags(_flags);

  // apply modifiers
  String path = request->url();
  if (modifiers & CaseInsensitive) {
    path.toLowerCase();
  }

  switch (type) {
    case Type::All:    return true;
    case Type::None:   return false;
    case Type::Exact:  return (_value == path);
    case Type::Prefix: return path.startsWith(_value);
    case Type::Extension:
    {
      int split = _value.lastIndexOf("/*.");
      return (split >= 0 && path.startsWith(_value.substring(0, split)) && path.endsWith(_value.substring(split + 2)));
    }
    case Type::BackwardCompatible: return (_value == path) || path.startsWith(_value + "/");
    default:
      // Should never happen - programming error
      assert("Invalid type");
      return false;
  }
}
