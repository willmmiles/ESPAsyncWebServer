// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#include "WebAuthentication.h"
#include "AsyncWebServerLogging.h"
#include <ESPAsyncWebServer.h>

#include <list>

AsyncMiddlewareChain::~AsyncMiddlewareChain() {
  for (AsyncMiddleware *m : _middlewares) {
    if (m->_freeOnRemoval) {
      delete m;
    }
  }
}

void AsyncMiddlewareChain::addMiddleware(ArMiddlewareCallback fn) {
  AsyncMiddlewareFunction *m = new AsyncMiddlewareFunction(fn);
  m->_freeOnRemoval = true;
  _middlewares.emplace_back(m);
}

void AsyncMiddlewareChain::addMiddleware(AsyncMiddleware *middleware) {
  if (middleware) {
    _middlewares.emplace_back(middleware);
  }
}

void AsyncMiddlewareChain::addMiddlewares(std::vector<AsyncMiddleware *> middlewares) {
  for (AsyncMiddleware *m : middlewares) {
    addMiddleware(m);
  }
}

bool AsyncMiddlewareChain::removeMiddleware(AsyncMiddleware *middleware) {
  // remove all middlewares from _middlewares vector being equal to middleware, delete them having _freeOnRemoval flag to true and resize the vector.
  const size_t size = _middlewares.size();
  _middlewares.erase(
    std::remove_if(
      _middlewares.begin(), _middlewares.end(),
      [middleware](AsyncMiddleware *m) {
        if (m == middleware) {
          if (m->_freeOnRemoval) {
            delete m;
          }
          return true;
        }
        return false;
      }
    ),
    _middlewares.end()
  );
  return size != _middlewares.size();
}

void AsyncMiddlewareChain::_runChain(AsyncWebServerRequest *request, ArMiddlewareNext finalizer) {
  if (!_middlewares.size()) {
    return finalizer();
  }
  ArMiddlewareNext next;
  std::list<AsyncMiddleware *>::iterator it = _middlewares.begin();
  next = [this, &next, &it, request, finalizer]() {
    if (it == _middlewares.end()) {
      return finalizer();
    }
    AsyncMiddleware *m = *it;
    it++;
    return m->run(request, next);
  };
  return next();
}

void AsyncAuthenticationMiddleware::setUsername(const char *username) {
  _username = username;
  _hasCreds = _username.length() && _credentials.length();
}

void AsyncAuthenticationMiddleware::setPassword(const char *password) {
  _credentials = password;
  _hash = false;
  _hasCreds = _username.length() && _credentials.length();
}

void AsyncAuthenticationMiddleware::setPasswordHash(const char *hash) {
  _credentials = hash;
  _hash = _credentials.length();
  _hasCreds = _username.length() && _credentials.length();
}

void AsyncAuthenticationMiddleware::setToken(const char *token) {
  _credentials = token;
  _hash = _credentials.length();
  _hasCreds = _credentials.length();
}

bool AsyncAuthenticationMiddleware::generateHash() {
  // ensure we have all the necessary data
  if (!_hasCreds) {
    return false;
  }

  // if we already have a hash, do nothing
  if (_hash) {
    return false;
  }

  switch (_authMethod) {
    case AsyncAuthType::AUTH_DIGEST:
      _credentials = generateDigestHash(_username.c_str(), _credentials.c_str(), _realm.c_str());
      if (_credentials.length()) {
        _hash = true;
        return true;
      } else {
        return false;
      }

    case AsyncAuthType::AUTH_BASIC:
      _credentials = generateBasicHash(_username.c_str(), _credentials.c_str());
      if (_credentials.length()) {
        _hash = true;
        return true;
      } else {
        return false;
      }

    default: return false;
  }
}

bool AsyncAuthenticationMiddleware::allowed(AsyncWebServerRequest *request) const {
  switch (_authMethod) {
    case AsyncAuthType::AUTH_NONE:   return true;
    case AsyncAuthType::AUTH_DENIED: return false;
    case AsyncAuthType::AUTH_BEARER: return _authcFunc(request);
    case AsyncAuthType::AUTH_OTHER:  return _authcFunc(request);
    case AsyncAuthType::AUTH_BASIC:  return !_hasCreds || _authcFunc(request);
    case AsyncAuthType::AUTH_DIGEST: return !_hasCreds || _authcFunc(request);
    default:                         return false;
  }
}

void AsyncAuthenticationMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  return allowed(request) ? next() : request->requestAuthentication(_authMethod, _realm.c_str(), _authFailMsg.c_str());
}

void AsyncHeaderFreeMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  std::list<const char *> toRemove;
  for (auto &h : request->getHeaders()) {
    bool keep = false;
    for (const char *k : _toKeep) {
      if (strcasecmp(h.name().c_str(), k) == 0) {
        keep = true;
        break;
      }
    }
    if (!keep) {
      toRemove.push_back(h.name().c_str());
    }
  }
  for (const char *h : toRemove) {
    request->removeHeader(h);
  }
  next();
}

void AsyncHeaderFilterMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  for (auto it = _toRemove.begin(); it != _toRemove.end(); ++it) {
    request->removeHeader(*it);
  }
  next();
}

void AsyncLoggingMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  if (!isEnabled()) {
    next();
    return;
  }
  _out->print(F("* Connection from "));
#ifndef LIBRETINY
  _out->print(request->client()->remoteIP().toString());
#else
  _out->print(request->client()->remoteIP());
#endif
  _out->print(':');
  _out->println(request->client()->remotePort());
  _out->print('>');
  _out->print(' ');
  _out->print(request->methodToString());
  _out->print(' ');
  _out->print(request->url().c_str());
  _out->print(F(" HTTP/1."));
  _out->println(request->version());
  for (auto &h : request->getHeaders()) {
    if (h.value().length()) {
      _out->print('>');
      _out->print(' ');
      _out->print(h.name());
      _out->print(':');
      _out->print(' ');
      _out->println(h.value());
    }
  }
  _out->println(F(">"));
  uint32_t elapsed = millis();
  next();
  elapsed = millis() - elapsed;
  AsyncWebServerResponse *response = request->getResponse();
  if (response) {
    _out->print(F("* Processed in "));
    _out->print(elapsed);
    _out->println(F(" ms"));
    _out->print('<');
    _out->print(F(" HTTP/1."));
    _out->print(request->version());
    _out->print(' ');
    _out->print(response->code());
    _out->print(' ');
    _out->println(AsyncWebServerResponse::responseCodeToString(response->code()));
    for (auto &h : response->getHeaders()) {
      if (h.value().length()) {
        _out->print('<');
        _out->print(' ');
        _out->print(h.name());
        _out->print(':');
        _out->print(' ');
        _out->println(h.value());
      }
    }
    _out->println('<');
  } else {
    _out->println(F("* Connection closed!"));
  }
}

void AsyncCorsMiddleware::addCORSHeaders(AsyncWebServerRequest *request, AsyncWebServerResponse *response) {
  if (request != nullptr && _credentials && _origin == "*") {
    // cannot use wildcard when allowing credentials
    response->addHeader(asyncsrv::T_CORS_ACAO, request->header(asyncsrv::T_CORS_O).c_str());
  } else {
    response->addHeader(asyncsrv::T_CORS_ACAO, _origin.c_str());
  }
  response->addHeader(asyncsrv::T_CORS_ACAM, _methods.c_str());
  response->addHeader(asyncsrv::T_CORS_ACAH, _headers.c_str());
  response->addHeader(asyncsrv::T_CORS_ACAC, _credentials ? asyncsrv::T_TRUE : asyncsrv::T_FALSE);
  response->addHeader(asyncsrv::T_CORS_ACMA, String(_maxAge).c_str());
}

void AsyncCorsMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  // Origin header ? => CORS handling
  if (request->hasHeader(asyncsrv::T_CORS_O)) {
    // check if this is a preflight request => handle it and return
    if (request->method() == AsyncWebRequestMethod::HTTP_OPTIONS) {
      AsyncWebServerResponse *response = request->beginResponse(200);
      addCORSHeaders(request, response);
      request->send(response);
      return;
    }

    // CORS request, no options => let the request pass and add CORS headers after
    next();
    AsyncWebServerResponse *response = request->getResponse();
    if (response) {
      addCORSHeaders(request, response);
    }

  } else {
    // NO Origin header => no CORS handling
    next();
  }
}

bool AsyncRateLimitMiddleware::isRequestAllowed(uint32_t &retryAfterSeconds) {
  uint32_t now = millis();

  while (!_requestTimes.empty() && _requestTimes.front() <= now - _windowSizeMillis) {
    _requestTimes.pop_front();
  }

  _requestTimes.push_back(now);

  if (_requestTimes.size() > _maxRequests) {
    _requestTimes.pop_front();
    retryAfterSeconds = (_windowSizeMillis - (now - _requestTimes.front())) / 1000 + 1;
    return false;
  }

  retryAfterSeconds = 0;
  return true;
}

void AsyncRateLimitMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  uint32_t retryAfterSeconds;
  if (isRequestAllowed(retryAfterSeconds)) {
    next();
  } else {
    AsyncWebServerResponse *response = request->beginResponse(429);
    response->addHeader(asyncsrv::T_retry_after, retryAfterSeconds);
    request->send(response);
  }
}

class AsyncQueueMiddleware::Placeholder : public AsyncWebServerResponse {
public:
  explicit Placeholder(AsyncQueueMiddleware *queue) : _queue(queue) {}

  // The request's poll; acks are ignored.  May delete this, as resuming the request discards it:
  // touch no member after the tick.
  size_t _ack(AsyncWebServerRequest *request, size_t len, uint32_t time) override {
    (void)time;
    if (!len) {
      _queue->_tick(request);
    }
    return 0;
  }

private:
  AsyncQueueMiddleware *const _queue;
};

AsyncQueueMiddleware::AsyncQueueMiddleware(size_t capacity, Gate gate, void *arg)
  : _capacity(capacity), _gate(gate), _arg(arg), _waiting(new(std::nothrow) AsyncWebServerRequestPtr[capacity]) {}

size_t AsyncQueueMiddleware::active() const {
  asyncsrv::lock_guard_type lock(_lock);
  return _active;
}

size_t AsyncQueueMiddleware::waiting() const {
  asyncsrv::lock_guard_type lock(_lock);
  size_t n = 0;
  for (size_t i = 0; i < _count; ++i) {
    n += !_waiting[i].expired();
  }
  return n;
}

// Must hold the lock.
void AsyncQueueMiddleware::_prune() {
  size_t kept = 0;
  for (size_t i = 0; i < _count; ++i) {
    if (!_waiting[i].expired()) {
      if (kept != i) {
        _waiting[kept] = std::move(_waiting[i]);
      }
      ++kept;
    }
  }
  for (size_t i = kept; i < _count; ++i) {
    _waiting[i].reset();
  }
  _count = kept;
}

// Must hold the lock.
void AsyncQueueMiddleware::_remove(size_t i) {
  for (++i; i < _count; ++i) {
    _waiting[i - 1] = std::move(_waiting[i]);
  }
  _waiting[--_count].reset();
}

// Must hold the lock.  Returns false if the request could not be put in the queue.
bool AsyncQueueMiddleware::_wait(AsyncWebServerRequest *request) {
  // A paused request would send the placeholder.
  if (!_waiting || _count == _capacity || request->isPaused()) {
    return false;
  }
  Placeholder *placeholder = new (std::nothrow) Placeholder(this);
  if (!placeholder) {
    return false;
  }
  request->send(placeholder);
  _waiting[_count++] = request->shared_from_this();
  request->pause();
  return true;
}

// Offers the queue only for the first request still waiting: every waiting request ticks.
void AsyncQueueMiddleware::_tick(AsyncWebServerRequest *request) {
  {
    asyncsrv::lock_guard_type lock(_lock);
    size_t i = 0;
    while (i < _count && _waiting[i].expired()) {
      ++i;
    }
    if (i == _count || _waiting[i].lock().get() != request) {
      return;
    }
  }
  _offer();
}

// Counts the request as active until its connection lets go of the token.
void AsyncQueueMiddleware::_bind(AsyncWebServerRequest *request) {
  std::shared_ptr<AsyncQueueMiddleware> token(this, [](AsyncQueueMiddleware *queue) {
    queue->_release();
  });
  request->client()->onConnect(
    [token](void *, AsyncClient *) {
      // never called: the server accepted the connection
    },
    nullptr
  );
}

void AsyncQueueMiddleware::_release() {
  {
    asyncsrv::lock_guard_type lock(_lock);
    --_active;
  }
  _offer();
}

// Offers each of the first `limit` waiting requests its turn, in order; one the gate refuses
// gives way to the next.  A deferred request goes to the back, beyond the pass.
void AsyncQueueMiddleware::_pass(size_t limit) {
  size_t i = 0;
  {
    asyncsrv::lock_guard_type lock(_lock);
    _prune();
    limit = std::min(limit, _count);
  }
  for (; limit; --limit) {
    std::shared_ptr<AsyncWebServerRequest> request;
    {
      asyncsrv::lock_guard_type lock(_lock);
      if (i == _count) {
        return;  // the rest left meanwhile
      }
      request = _waiting[i].lock();
      if (request && !_gate(request.get(), _active, _arg)) {
        ++i;
        continue;
      }
      _remove(i);
      if (!request) {
        continue;
      }
      ++_active;
    }
    _bind(request.get());
    _resuming = request.get();
    request->resume();
    _resuming = nullptr;
  }
}

// Returns whether every waiting request had its turn: false if a pass was already under way, as
// it will offer again.
bool AsyncQueueMiddleware::_offer(size_t limit) {
  {
    asyncsrv::lock_guard_type lock(_lock);
    if (_offering != IDLE) {
      _offering = AGAIN;
      return false;
    }
    _offering = OFFERING;
  }
  for (;;) {
    _pass(limit);
    asyncsrv::lock_guard_type lock(_lock);
    if (_offering != AGAIN) {
      _offering = IDLE;
      return true;
    }
    _offering = OFFERING;
    limit = SIZE_MAX;
  }
}

void AsyncQueueMiddleware::defer(AsyncWebServerRequest *request) {
  bool waiting;
  size_t before;
  uint8_t offering;
  {
    asyncsrv::lock_guard_type lock(_lock);
    waiting = _wait(request);
    before = _count - waiting;
    // Releasing its token must not offer the request its turn again from within its handler.
    offering = _offering;
    _offering = OFFERING;
  }
  if (!waiting) {
    if (request->isPaused()) {
      async_ws_log_e("Cannot defer a paused request");
      asyncsrv::lock_guard_type lock(_lock);
      _offering = offering;
      return;
    }
    async_ws_log_e("Queue full");
    request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
  }
  request->client()->onConnect(nullptr, nullptr);
  {
    asyncsrv::lock_guard_type lock(_lock);
    _offering = offering;  // without the AGAIN its own release asked for
  }
  if (offering == IDLE) {
    // The place it left, for those waiting before it.  A pass under way goes on to them anyway.
    _offer(before);
  }
}

void AsyncQueueMiddleware::run(AsyncWebServerRequest *request, ArMiddlewareNext next) {
  if (request != _resuming) {
    const bool may_pass = _offer();
    bool admitted = false;
    bool full = false;
    {
      asyncsrv::lock_guard_type lock(_lock);
      if (_active + _count >= _capacity) {
        full = true;
      } else if (may_pass && _gate(request, _active, _arg)) {
        ++_active;
        admitted = true;
      } else {
        full = !_wait(request);
      }
    }
    if (full) {
      request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
      return;
    }
    if (!admitted) {
      return;
    }
    _bind(request);
  }
  next();
}
