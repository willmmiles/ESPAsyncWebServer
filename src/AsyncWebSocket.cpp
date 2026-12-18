// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#include "AsyncWebSocket.h"
#include "AsyncWebServerLogging.h"

#include <libb64/cencode.h>

#if defined(ESP32)
#if ESP_IDF_VERSION_MAJOR < 5
#include "BackPort_SHA1Builder.h"
#else
#include <SHA1Builder.h>
#endif
#include <rom/ets_sys.h>
#elif defined(TARGET_RP2040) || defined(TARGET_RP2350) || defined(PICO_RP2040) || defined(PICO_RP2350) || defined(ESP8266)
#include <Hash.h>
#elif defined(LIBRETINY)
#include <mbedtls/sha1.h>
#elif defined(HOST)
#include "BackPort_SHA1Builder.h"
#ifndef FPSTR
#define FPSTR (const char *)
#endif
#endif

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <utility>
#include <cstdarg>

using namespace asyncsrv;

enum class AwsParseState : uint8_t {
  Start = 0,
  Length,
  Length2_1,
  Length2_2,
  Length8_1,
  Length8_2,
  Length8_3,
  Length8_4,
  Length8_5,
  Length8_6,
  Length8_7,
  Length8_8,
  Mask_0,
  Mask_1,
  Mask_2,
  Mask_3,
  Payload,
  Error
};

static AsyncWebSocketSharedBuffer makeSharedBuffer(const uint8_t *message, size_t len) {
  if (message) {
    return std::make_shared<std::vector<uint8_t>>(message, message + len);
  } else {
    return std::make_shared<std::vector<uint8_t>>(len);
  }
}

// What format makes of arg, through vformat (vsnprintf, or vsnprintf_P): null if it is empty or
// cannot be allocated.  Its length goes in len.
static std::unique_ptr<char[]> formatMessage(int (*vformat)(char *, size_t, const char *, va_list), size_t &len, const char *format, va_list arg) {
  va_list measure;
  va_copy(measure, arg);
  const int measured = vformat(nullptr, 0, format, measure);  // negative on an encoding error
  va_end(measure);

  if (measured <= 0) {
    return nullptr;
  }

  const size_t capacity = size_t(measured) + 1;  // in size_t: measured may be INT_MAX
  std::unique_ptr<char[]> buffer(new (std::nothrow) char[capacity]);
  if (!buffer) {
    async_ws_log_e("Failed to allocate");
    return nullptr;
  }

  const int written = vformat(buffer.get(), capacity, format, arg);
  if (written < 0 || written > measured) {
    return nullptr;
  }
  len = written;
  return buffer;
}

// Whether a Close frame may carry this status code (RFC 6455 7.4)
static bool closeCodeValid(uint16_t code) {
  return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999);
}

static size_t webSocketSendFrameWindow(AsyncClient *client) {
  if (!client || !client->canSend()) {
    return 0;
  }
  size_t space = client->space();
  if (space < 9) {
    return 0;
  }
  // The longest frame header webSocketAddFrame() writes carries a 16-bit length
  return std::min(space - 8, size_t(0xFFFF));
}

// wire header length for a frame with this payload length/masking -- pure
// function of RFC 6455 framing rules, cheap enough to recompute on demand
// rather than cache
static uint8_t webSocketFrameHeaderLen(size_t payloadLen, bool mask) {
  return 2 + (mask ? 4 : 0) + ((payloadLen > 125) ? 2 : 0);
}

// Stack-allocated chunk size for masking payload data
static constexpr size_t WS_MASK_CHUNK_SIZE = 128;

// Commits any not-yet-committed bytes of one WS frame (header+payload) to
// the client, resuming from `frameSent` bytes already committed by a prior
// call for this exact frame. final/opcode/mask/maskKey/data/len must stay
// identical across calls for the same frame -- once any header byte is
// committed those values are fixed on the wire and can't change. Returns
// the number of *additional* bytes committed by this call (0 if none);
// never assumes an add() fully succeeds, since some AsyncClient backends
// (e.g. SSL) can commit a genuine partial amount.
static size_t
  webSocketAddFrame(AsyncClient *client, bool final, uint8_t opcode, bool mask, const uint8_t maskKey[4], const uint8_t *data, size_t len, size_t frameSent) {
  if (!client || !client->canSend()) {
    return 0;
  }

  size_t committed = 0;

  const uint8_t headLen = webSocketFrameHeaderLen(len, mask);
  if (frameSent < headLen) {
    uint8_t hdr[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    hdr[0] = (opcode & 0x0F) | (final ? 0x80 : 0);
    if (len < 126) {
      hdr[1] = len & 0x7F;
    } else {
      hdr[1] = 126;
      hdr[2] = (uint8_t)((len >> 8) & 0xFF);
      hdr[3] = (uint8_t)(len & 0xFF);
    }
    if (mask) {
      hdr[1] |= 0x80;
      memcpy(hdr + (headLen - 4), maskKey, 4);
    }

    size_t added = client->add((const char *)(hdr + frameSent), headLen - frameSent, ASYNC_WRITE_FLAG_COPY | ((len > 0) ? ASYNC_WRITE_FLAG_MORE : 0));
    committed += added;
    frameSent += added;
    if (frameSent < headLen) {
      return committed;
    }
  }

  size_t payloadSent = frameSent - headLen;
  if (payloadSent < len) {
    size_t remaining = len - payloadSent;
    if (mask) {
      // The data buffer is shared, but each client masks with its own random key.
      // Mask in to a scratch buffer one chunk at a time to avoid malloc overhead.
      uint8_t masked_data[WS_MASK_CHUNK_SIZE];
      while (remaining > 0) {
        const size_t chunk = std::min(remaining, sizeof(masked_data));
        for (size_t i = 0; i < chunk; i++) {
          masked_data[i] = data[payloadSent + i] ^ maskKey[(payloadSent + i) % 4];
        }
        const size_t added = client->add((const char *)masked_data, chunk, ASYNC_WRITE_FLAG_COPY | ((chunk == remaining) ? 0 : ASYNC_WRITE_FLAG_MORE));
        committed += added;
        if (added < chunk) {
          break;  // out of space (or partial commit) -- resume here next time
        }
        payloadSent += added;
        remaining -= added;
      }
    } else {
      committed += client->add((const char *)(data + payloadSent), remaining, ASYNC_WRITE_FLAG_COPY);
    }
  }

  return committed;
}

/*
 *    AsyncWebSocketMessageBuffer
 */

AsyncWebSocketMessageBuffer::AsyncWebSocketMessageBuffer(const uint8_t *data, size_t size) : _buffer(std::make_shared<std::vector<uint8_t>>(size)) {
  if (_buffer->capacity() < size) {
    _buffer->reserve(size);
  } else {
    std::memcpy(_buffer->data(), data, size);
  }
}

AsyncWebSocketMessageBuffer::AsyncWebSocketMessageBuffer(size_t size) : _buffer(std::make_shared<std::vector<uint8_t>>(size)) {
  if (_buffer->capacity() < size) {
    _buffer->reserve(size);
  }
}

bool AsyncWebSocketMessageBuffer::reserve(size_t size) {
  if (_buffer->capacity() >= size) {
    return true;
  }
  _buffer->reserve(size);
  return _buffer->capacity() >= size;
}

/*
 * Async WebSocket Client
 */

// What a client is: its connection, queues and parser.  The AsyncWebSocketClient copies of it
// share it, and the connection's callbacks point here.
class AsyncWebSocketClientState : public std::enable_shared_from_this<AsyncWebSocketClientState> {
private:
  friend class AsyncWebSocket;
  friend class AsyncWebSocketClient;
  AsyncClient *_client;  // owned: valid as long as this is
  // Null once the disconnect is delivered, and the callbacks then do nothing: some transports go
  // on calling a client that still exists.  Never rewriting the callbacks lets a disconnect be
  // delivered on any task while the connection's own task is calling one.
  std::atomic<AsyncWebSocket *> _server;
  AsyncWebSocketClient *_facade{nullptr};  // the listed client, while listed
  uint32_t _clientId;
  std::atomic<AwsClientStatus> _status;  // written under _queue_lock; read under it only to act on the queues
  void *_tempObject{nullptr};

  std::atomic<uint32_t> _lastMessageTime;  // last activity; once closing, when the client's time to answer began
  uint32_t _keepAlivePeriod;
  mutable asyncsrv::mutex_type _queue_lock;
  std::deque<AsyncWebSocketMessage> _controlQueue;
  std::deque<AsyncWebSocketMessage> _messageQueue;
  bool _closeWhenFull = false;

  // A message is dequeued as soon as it's fully add()'ed to the TCP output
  // buffer -- delivery is TCP's job from that point on, so there's no ack
  // bookkeeping here. Only one frame is ever being built/added at a time,
  // shared uniformly between control and data frames: deliberately one set
  // of fields, not one per queue. All are zero/false when idle.
  bool _sendingControl{false};  // while non-idle: is the in-flight frame from _controlQueue.front() (true) or _messageQueue.front() (false)?
  size_t _sent{0};              // data messages only: payload bytes of _messageQueue.front() committed across already-completed frames
  uint8_t _maskKey[4]{};        // meaningful only while non-idle and the target message is masked
  size_t _framePayloadLen{0};   // payload length committed to the header of the in-flight frame
  size_t _frameSent{0};         // bytes of (header+in-flight payload) committed so far for the in-flight frame; 0 when idle

  // The following fields are used to parse incoming frames. They are reset when a frame is fully received.
  AwsParseState _pstate;
  AwsFrameInfo _pinfo;
  std::unique_ptr<uint8_t[]> _pbuffer;  // Payload buffer for torn control frames

  bool _queueControl(uint8_t opcode, const uint8_t *data = nullptr, size_t len = 0, bool limited = false);
  // limited: the application's, refused once the control queue holds WS_MAX_QUEUED_MESSAGES, like
  // a message.  An unlimited Pong answers a Ping.
  bool _queueControl(AsyncWebSocketMessage &&message, bool limited = false);
  // Queues and runs; caller holds _queue_lock
  void _pushControl(AsyncWebSocketMessage &&message);
  bool _queueMessage(AsyncWebSocketSharedBuffer buffer, uint8_t opcode = WS_TEXT, bool mask = false);
  // caller holds _queue_lock
  void _runQueue();

  // this function is called when a text message is received, in order to copy the buffer and place a null terminator at the end of the buffer for easier handling of text messages.
  // Returns true on success, false on failure (e.g. memory allocation failure)
  bool _handleDataEvent(uint8_t *data, size_t len, bool endOfPaquet);

  // Internal function to handle a frame from the client.  Header information is stored in _pinfo.
  bool _handleClientFrame(uint8_t *data, size_t datalen, bool last);

  void _onAck(size_t len, uint32_t time);
  void _onError(int8_t);
  void _onPoll();
  void _onTimeout(uint32_t time);
  void _onDisconnect(AsyncWebSocket *server);
  void _onData(void *pbuf, size_t plen);
  // The server, or null once the disconnect is delivered
  AsyncWebSocket *_serverNow() const {
    return _server.load(std::memory_order_relaxed);
  }
  // For logs: the server's URL, or none once the disconnect is delivered
  const char *_url() const;

  // Closes the connection without reporting it, when the server is deleted first
  void _detach();
  // Drops all queued output, and the frame in flight.  Caller holds _queue_lock.
  void _dropOutput();
  // Closes the connection without waiting for the client's Close: at once if no Close of ours is
  // left to send, else at the next poll
  void _closeWithoutAnswer();
  // Fails the connection: sends our Close, and closes without waiting for an answer
  void _fail(uint16_t code);

  bool queueIsFull() const;
  size_t queueLen() const;
  bool canSend() const;
  void close(uint16_t code = 0, const char *message = nullptr);
  bool ping(const uint8_t *data = nullptr, size_t len = 0);
  IPAddress remoteIP() const;
  uint16_t remotePort() const;

public:
  AsyncWebSocketClientState(AsyncClient *client, AsyncWebSocket *server);
  ~AsyncWebSocketClientState();
};

const char *AWSC_PING_PAYLOAD = "ESPAsyncWebServer-PING";
const size_t AWSC_PING_PAYLOAD_LEN = 22;
constexpr uint32_t AWSC_CLOSE_TIMEOUT = 2000;  // ms a client has to answer our Close

AsyncWebSocketClientState::AsyncWebSocketClientState(AsyncClient *client, AsyncWebSocket *server)
  : _client(client), _server(server), _clientId(server->_getNextId()), _status(WS_CONNECTED), _lastMessageTime(millis()), _keepAlivePeriod(0),
    _pstate(AwsParseState::Start) {

  // Each callback does nothing once the disconnect is delivered, and otherwise pins this, so that
  // a disconnect delivered meanwhile, on any task, leaves it
  _client->setRxTimeout(0);
  _client->onError(
    [](void *r, AsyncClient *c, int8_t error) {
      (void)c;
      AsyncWebSocketClientState *client = static_cast<AsyncWebSocketClientState *>(r);
      if (client->_serverNow()) {
        client->shared_from_this()->_onError(error);
      }
    },
    this
  );
  _client->onAck(
    [](void *r, AsyncClient *c, size_t len, uint32_t time) {
      (void)c;
      AsyncWebSocketClientState *client = static_cast<AsyncWebSocketClientState *>(r);
      if (client->_serverNow()) {
        client->shared_from_this()->_onAck(len, time);
      }
    },
    this
  );
  _client->onDisconnect(
    [](void *r, AsyncClient *c) {
      (void)c;
      AsyncWebSocketClientState *client = static_cast<AsyncWebSocketClientState *>(r);
      if (AsyncWebSocket *server = client->_serverNow()) {
        client->shared_from_this()->_onDisconnect(server);
      }
    },
    this
  );
  _client->onTimeout(
    [](void *r, AsyncClient *c, uint32_t time) {
      (void)c;
      AsyncWebSocketClientState *client = static_cast<AsyncWebSocketClientState *>(r);
      if (client->_serverNow()) {
        client->shared_from_this()->_onTimeout(time);
      }
    },
    this
  );
  _client->onData(
    [](void *r, AsyncClient *c, void *buf, size_t len) {
      (void)c;
      AsyncWebSocketClientState *client = static_cast<AsyncWebSocketClientState *>(r);
      AsyncWebSocket *server = client->_serverNow();
      if (!server) {
        return;
      }
      const std::shared_ptr<AsyncWebSocketClientState> pin = client->shared_from_this();
      server->_enter(client);
      client->_onData(buf, len);
      server->_leave(client);
    },
    this
  );
  _client->onPoll(
    [](void *r, AsyncClient *c) {
      (void)c;
      AsyncWebSocketClientState *client = static_cast<AsyncWebSocketClientState *>(r);
      if (client->_serverNow()) {
        client->shared_from_this()->_onPoll();
      }
    },
    this
  );
  memset(&_pinfo, 0, sizeof(_pinfo));
}

AsyncWebSocketClientState::~AsyncWebSocketClientState() {
  {
    asyncsrv::lock_guard_type lock(_queue_lock);
    _dropOutput();
  }
  // Deleting an open connection reports it, and nothing is listening any more
  _client->onDisconnect(nullptr, nullptr);
  // This can run inside the connection's own callback, when that callback holds the last handle:
  // every transport lets a client be deleted there
  delete _client;
}

void AsyncWebSocketClientState::_dropOutput() {
  _messageQueue.clear();
  _controlQueue.clear();
  _sendingControl = false;
  _sent = 0;
  _framePayloadLen = 0;
  _frameSent = 0;
}

void AsyncWebSocketClientState::_detach() {
  {
    asyncsrv::lock_guard_type lock(_queue_lock);
    _status.store(WS_DISCONNECTED, std::memory_order_relaxed);
    _dropOutput();
  }
  // Its disconnect, if close() reports one, finds the client no longer listed
#if defined(ESP8266) || defined(TARGET_RP2040) || defined(TARGET_RP2350) || defined(PICO_RP2040) || defined(PICO_RP2350)
  _client->close(true);  // close() waits for a poll there
#else
  _client->close();
#endif
}

const char *AsyncWebSocketClientState::_url() const {
  const AsyncWebSocket *server = _serverNow();
  return server ? server->url() : "";
}

void AsyncWebSocketClientState::_onAck(size_t len, uint32_t time) {
  (void)time;
  if (_status.load(std::memory_order_relaxed) == WS_CONNECTED) {
    _lastMessageTime.store(millis(), std::memory_order_relaxed);
  }

  asyncsrv::lock_guard_type lock(_queue_lock);

  async_ws_log_v("[%s][%" PRIu32 "] ACK(%u)", _url(), _clientId, len);

  // Messages are dequeued as soon as they're fully add()'ed, not on ack --
  // an ack only ever matters here as a sign that space() may have grown.
  _runQueue();
}

void AsyncWebSocketClientState::_onPoll() {
  asyncsrv::unique_lock_type lock(_queue_lock);

  if (_client->canSend() && (!_controlQueue.empty() || !_messageQueue.empty())) {
    _runQueue();
  }
  const uint32_t idle = millis() - _lastMessageTime.load(std::memory_order_relaxed);
  if (_status.load(std::memory_order_relaxed) == WS_DISCONNECTING) {
    if (idle >= AWSC_CLOSE_TIMEOUT) {
      lock.unlock();
      _client->close();  // the client has not answered our Close in time, or need not
    }
  } else if (_keepAlivePeriod > 0 && idle >= _keepAlivePeriod && _controlQueue.empty() && _messageQueue.empty()) {
    lock.unlock();
    ping((uint8_t *)AWSC_PING_PAYLOAD, AWSC_PING_PAYLOAD_LEN);
  }
}

void AsyncWebSocketClientState::_runQueue() {
  bool needs_send = false;
  while (true) {
    if (_frameSent == 0) {
      // idle: pick the next target by priority (control first)
      if (!_controlQueue.empty()) {
        _sendingControl = true;
      } else if (!_messageQueue.empty()) {
        _sendingControl = false;
      } else {
        break;  // nothing queued
      }

      AsyncWebSocketMessage &target = _sendingControl ? _controlQueue.front() : _messageQueue.front();
      if (_sendingControl) {
        _framePayloadLen = target.size();
      } else {
        const size_t window = webSocketSendFrameWindow(_client);
        if (!window) {
          break;  // no space to send right now
        }
        const size_t remaining = target.size() - _sent;
        _framePayloadLen = std::min(remaining, window);
      }
      if (target.mask()) {
        _maskKey[0] = rand() % 0xFF;  // NOLINT(runtime/threadsafe_fn)
        _maskKey[1] = rand() % 0xFF;  // NOLINT(runtime/threadsafe_fn)
        _maskKey[2] = rand() % 0xFF;  // NOLINT(runtime/threadsafe_fn)
        _maskKey[3] = rand() % 0xFF;  // NOLINT(runtime/threadsafe_fn)
      }
    }

    AsyncWebSocketMessage &target = _sendingControl ? _controlQueue.front() : _messageQueue.front();
    const bool final = _sendingControl || (_sent + _framePayloadLen == target.size());
    const uint8_t frameOpcode = (_sendingControl || _sent == 0) ? target.opcode() : (uint8_t)WS_CONTINUATION;
    uint8_t *payload = target.data();

    // Avoid UB pointer arithmetic if payload is nullptr
    if (payload && !_sendingControl) {
      payload += _sent;
    }

    const size_t frameLen = webSocketFrameHeaderLen(_framePayloadLen, target.mask()) + _framePayloadLen;
    async_ws_log_v("[%s][%" PRIu32 "][%" PRIu8 "] SEND ctrl:%d %u/%u", _url(), _clientId, frameOpcode, _sendingControl, _frameSent, frameLen);

    // Nothing after this may touch target unless something was added: a transport
    // that closes on a failed add (ESPAsyncTCP with SSL) reports the disconnect inside it, which
    // drops the queues.
    const size_t added = webSocketAddFrame(_client, final, frameOpcode, target.mask(), _maskKey, payload, _framePayloadLen, _frameSent);
    _frameSent += added;
    needs_send |= (added > 0);

    if (_frameSent < frameLen) {
      break;  // stalled; resume on the next trigger
    }

    // frame fully committed to TCP -- done with it, regardless of ack
    _frameSent = 0;
    const size_t framePayloadLen = _framePayloadLen;
    _framePayloadLen = 0;

    if (_sendingControl) {
      const uint8_t opcode = target.opcode();
      _controlQueue.pop_front();
      if (opcode == WS_DISCONNECT) {
        async_ws_log_v("[%s][%" PRIu32 "] DISCONNECT SENT", _url(), _clientId);
        // No message may follow a Close frame; answers to Pings, queued after it, still go out
        _messageQueue.clear();
        _sent = 0;
        // The connection stays open for the client's Close: closed first, it would answer that
        // with a reset, which can cost the client what it has not yet read
      }
    } else {
      _sent += framePayloadLen;
      if (_sent >= target.size()) {
        _messageQueue.pop_front();
        _sent = 0;
      }
    }
  }

  if (needs_send) {
    _client->send();
  }
}

bool AsyncWebSocketClientState::queueIsFull() const {
  asyncsrv::lock_guard_type lock(_queue_lock);
  return (_messageQueue.size() >= WS_MAX_QUEUED_MESSAGES) || (_status.load(std::memory_order_relaxed) != WS_CONNECTED);
}

size_t AsyncWebSocketClientState::queueLen() const {
  asyncsrv::lock_guard_type lock(_queue_lock);
  return _messageQueue.size();
}

bool AsyncWebSocketClientState::canSend() const {
  asyncsrv::lock_guard_type lock(_queue_lock);
  return (_messageQueue.size() < WS_MAX_QUEUED_MESSAGES) && (_status.load(std::memory_order_relaxed) == WS_CONNECTED);
}

bool AsyncWebSocketClientState::_queueControl(uint8_t opcode, const uint8_t *data, size_t len, bool limited) {
  if (!data) {
    len = 0;
  } else if (len > 125) {
    return false;  // more than a control frame can carry
  }
  AsyncWebSocketSharedBuffer buffer = len ? makeSharedBuffer(data, len) : AsyncWebSocketSharedBuffer{};
  return _queueControl(AsyncWebSocketMessage(std::move(buffer), opcode), limited);
}

bool AsyncWebSocketClientState::_queueControl(AsyncWebSocketMessage &&message, bool limited) {
  asyncsrv::unique_lock_type lock(_queue_lock);

  // Once closing, only answers to Pings are queued: until the client's Close, which ends the
  // parsing, its Pings still need them (RFC 6455 5.5.2)
  const AwsClientStatus status = _status.load(std::memory_order_relaxed);
  const bool answer = !limited && message.opcode() == WS_PONG;
  if (status != WS_CONNECTED && !(answer && status == WS_DISCONNECTING)) {
    return false;
  }
  if (limited && _controlQueue.size() >= WS_MAX_QUEUED_MESSAGES) {
    return false;
  }
  // An answer to a Ping replaces one not yet started: only the latest Ping needs an answer
  // (RFC 6455 5.5.3), so a client cannot fill the queue with Pings
  if (answer && !_controlQueue.empty() && _controlQueue.back().opcode() == WS_PONG && !(_controlQueue.size() == 1 && _sendingControl && _frameSent)) {
    _controlQueue.back() = std::move(message);
    return true;
  }

  _pushControl(std::move(message));
  return true;
}

void AsyncWebSocketClientState::_pushControl(AsyncWebSocketMessage &&message) {
  _controlQueue.push_back(std::move(message));
  async_ws_log_v("[%s][%" PRIu32 "] QUEUE CTRL (%u) << %" PRIu8, _url(), _clientId, _controlQueue.size(), _controlQueue.back().opcode());

  if (_client->canSend()) {
    _runQueue();
  }
}

bool AsyncWebSocketClientState::_queueMessage(AsyncWebSocketSharedBuffer buffer, uint8_t opcode, bool mask) {
  asyncsrv::unique_lock_type lock(_queue_lock);

  if (!buffer || buffer->empty() || _status.load(std::memory_order_relaxed) != WS_CONNECTED) {
    return false;
  }

  if (_messageQueue.size() >= WS_MAX_QUEUED_MESSAGES) {
    if (_closeWhenFull) {
      _status.store(WS_DISCONNECTING, std::memory_order_relaxed);

      async_ws_log_w("[%s][%" PRIu32 "] Too many messages queued: closing connection", _url(), _clientId);

      // Unlock before closing: close() can report the disconnect at once, which takes
      // _ws_clients_lock before _queue_lock, and can free this state with its last handle
      lock.unlock();
      _client->close();

    } else {
      async_ws_log_w("[%s][%" PRIu32 "] Too many messages queued: discarding new message", _url(), _clientId);
    }

    return false;
  }

  _messageQueue.emplace_back(buffer, opcode, mask);
  async_ws_log_v("[%s][%" PRIu32 "] QUEUE MSG (%u/%u) << %" PRIu8, _url(), _clientId, _messageQueue.size(), WS_MAX_QUEUED_MESSAGES, opcode);

  if (_client->canSend()) {
    _runQueue();
  }

  return true;
}

void AsyncWebSocketClientState::close(uint16_t code, const char *message) {
  size_t len = 0;
  std::unique_ptr<uint8_t[]> body;
  if (code) {
    size_t mlen = message ? strlen(message) : 0;
    if (mlen > 123) {
      mlen = 123;
      while (mlen && (message[mlen] & 0xC0) == 0x80) {
        --mlen;  // not through a UTF-8 character
      }
    }
    len = 2 + mlen;
    body.reset(new (std::nothrow) uint8_t[len]);
    if (body) {
      body[0] = (uint8_t)(code >> 8);
      body[1] = (uint8_t)(code & 0xFF);
      if (mlen) {
        memcpy(body.get() + 2, message, mlen);
      }
    }
  }

  // The status changes and the Close is queued under one lock: the parser takes a closing client
  // with no Close queued to have sent it
  asyncsrv::unique_lock_type lock(_queue_lock);
  if (_status.load(std::memory_order_relaxed) != WS_CONNECTED) {
    return;
  }
  _status.store(WS_DISCONNECTING, std::memory_order_relaxed);
  _lastMessageTime.store(millis(), std::memory_order_relaxed);
  async_ws_log_w("[%s][%" PRIu32 "] CLOSE", _url(), _clientId);
  if (code && !body) {
    async_ws_log_e("Failed to allocate");
    lock.unlock();
    _client->abort();
    return;
  }
  _pushControl(AsyncWebSocketMessage(len ? makeSharedBuffer(body.get(), len) : AsyncWebSocketSharedBuffer{}, WS_DISCONNECT));
}

void AsyncWebSocketClientState::_closeWithoutAnswer() {
  {
    asyncsrv::lock_guard_type lock(_queue_lock);
    if (_status.load(std::memory_order_relaxed) != WS_DISCONNECTING) {
      return;
    }
    const bool disconnectQueued = std::any_of(_controlQueue.begin(), _controlQueue.end(), [](const AsyncWebSocketMessage &m) {
      return m.opcode() == WS_DISCONNECT;
    });
    if (disconnectQueued) {
      _lastMessageTime.store(millis() - AWSC_CLOSE_TIMEOUT, std::memory_order_relaxed);  // no time to answer
      return;
    }
  }
  // No Close of ours is left to send: it has gone out, or the connection was closed without one
  // (queue full, or no memory for it).  Close at once.
  _client->close();
}

void AsyncWebSocketClientState::_fail(uint16_t code) {
  close(code);
  _closeWithoutAnswer();
}

bool AsyncWebSocketClientState::ping(const uint8_t *data, size_t len) {
  return _queueControl(WS_PING, data, len, true);
}

void AsyncWebSocketClientState::_onError(int8_t err) {
  async_ws_log_v("[%s][%" PRIu32 "] ERROR %" PRIi8, _url(), _clientId, static_cast<int8_t>(err));
}

void AsyncWebSocketClientState::_onTimeout(uint32_t time) {
  async_ws_log_v("[%s][%" PRIu32 "] TIMEOUT %" PRIu32, _url(), _clientId, time);
  _client->close();
}

void AsyncWebSocketClientState::_onDisconnect(AsyncWebSocket *server) {
  async_ws_log_v("[%s][%" PRIu32 "] DISCONNECT", server->url(), _clientId);
  server->_handleDisconnect(this);
}

void AsyncWebSocketClientState::_onData(void *pbuf, size_t plen) {
  if (_status.load(std::memory_order_relaxed) == WS_CONNECTED) {
    _lastMessageTime.store(millis(), std::memory_order_relaxed);
  }
  uint8_t *data = (uint8_t *)pbuf;

  while (plen > 0) {
    async_ws_log_v(
      "[%s][%" PRIu32 "] DATA plen: %" PRIu32 ", _pstate: %" PRIu8 ", _status: %" PRIu8, _url(), _clientId, static_cast<uint32_t>(plen),
      static_cast<uint8_t>(_pstate), static_cast<uint8_t>(_status.load(std::memory_order_relaxed))
    );

    bool consume_byte = true;

    switch (_pstate) {
      case AwsParseState::Start:
        // First header byte
        _pinfo.index = 0;
        _pinfo.final = (data[0] & 0x80) != 0;
        _pinfo.opcode = data[0] & 0x0F;
        {
          const bool unfinished = _pinfo.message_opcode != WS_CONTINUATION;  // a message has more frames to come
          bool fits;
          if ((data[0] & 0x70) || (_pinfo.opcode > WS_BINARY && _pinfo.opcode < WS_DISCONNECT) || _pinfo.opcode > WS_PONG) {
            fits = false;  // reserved bits or opcode: no extension is negotiated
          } else if (_pinfo.opcode & 0x08) {
            fits = _pinfo.final;  // a control frame stands alone
          } else if (_pinfo.opcode == WS_CONTINUATION) {
            fits = unfinished;
          } else {
            fits = !unfinished;  // a new message
          }
          if (!fits) {
            async_ws_log_v("[%s][%" PRIu32 "] DATA frame header error: %02" PRIx8, _url(), _clientId, data[0]);
            _pstate = AwsParseState::Error;
            _fail(WS_CLOSE_PROTOCOL_ERROR);
            return;
          }
        }
        _pstate = AwsParseState::Length;
        break;
      case AwsParseState::Length:
        // Second header byte
        _pinfo.masked = ((data[0] & 0x80) != 0) ? 1 : 0;
        _pinfo.len = data[0] & 0x7F;
        // Validate length for control frames (must be <= 125)
        if ((_pinfo.opcode & 0x08) != 0 && _pinfo.len > 125) {
          async_ws_log_v(
            "[%s][%" PRIu32 "] DATA control frame length error: opcode: %" PRIu8 ", len: %" PRIu64 "\n", _url(), _clientId, _pinfo.opcode, _pinfo.len
          );
          _pstate = AwsParseState::Error;
          _fail(WS_CLOSE_PROTOCOL_ERROR);
          return;  // Abort processing this frame
        }
        // Select length type
        if (_pinfo.len == 126) {
          _pstate = AwsParseState::Length2_1;
        } else if (_pinfo.len == 127) {
          _pstate = AwsParseState::Length8_1;
        } else {
          _pstate = (_pinfo.masked) ? AwsParseState::Mask_0 : AwsParseState::Payload;
        }
        break;

      // 2-byte length form
      case AwsParseState::Length2_1:
        _pinfo.len = (data[0] << 8);
        _pstate = AwsParseState::Length2_2;
        break;
      case AwsParseState::Length2_2:
        _pinfo.len += data[0];
        _pstate = (_pinfo.masked) ? AwsParseState::Mask_0 : AwsParseState::Payload;
        break;

      // 8-byte length form, tediously unrolled
      case AwsParseState::Length8_1:
        _pinfo.len = (uint64_t)data[0] << 56;
        _pstate = AwsParseState::Length8_2;
        break;
      case AwsParseState::Length8_2:
        _pinfo.len += (uint64_t)data[0] << 48;
        _pstate = AwsParseState::Length8_3;
        break;
      case AwsParseState::Length8_3:
        _pinfo.len += (uint64_t)data[0] << 40;
        _pstate = AwsParseState::Length8_4;
        break;
      case AwsParseState::Length8_4:
        _pinfo.len += (uint64_t)data[0] << 32;
        _pstate = AwsParseState::Length8_5;
        break;
      case AwsParseState::Length8_5:
        _pinfo.len += (uint64_t)data[0] << 24;
        _pstate = AwsParseState::Length8_6;
        break;
      case AwsParseState::Length8_6:
        _pinfo.len += (uint64_t)data[0] << 16;
        _pstate = AwsParseState::Length8_7;
        break;
      case AwsParseState::Length8_7:
        _pinfo.len += (uint64_t)data[0] << 8;
        _pstate = AwsParseState::Length8_8;
        break;
      case AwsParseState::Length8_8:
        _pinfo.len += (uint64_t)data[0];
        _pstate = (_pinfo.masked) ? AwsParseState::Mask_0 : AwsParseState::Payload;
        break;

      // Mask bytes
      case AwsParseState::Mask_0:
        _pinfo.mask[0] = data[0];
        _pstate = AwsParseState::Mask_1;
        break;
      case AwsParseState::Mask_1:
        _pinfo.mask[1] = data[0];
        _pstate = AwsParseState::Mask_2;
        break;
      case AwsParseState::Mask_2:
        _pinfo.mask[2] = data[0];
        _pstate = AwsParseState::Mask_3;
        break;
      case AwsParseState::Mask_3:
        _pinfo.mask[3] = data[0];
        _pstate = AwsParseState::Payload;
        break;

      // And finally, payload processing
      case AwsParseState::Payload:
      {
        async_ws_log_v(
          "[%s][%" PRIu32 "] DATA _pinfo: index: %" PRIu64 ", final: %" PRIu8 ", opcode: %" PRIu8 ", masked: %" PRIu8 ", len: %" PRIu64, _url(), _clientId,
          _pinfo.index, _pinfo.final, _pinfo.opcode, _pinfo.masked, _pinfo.len
        );
        const size_t datalen = static_cast<size_t>(std::min<uint64_t>(_pinfo.len - _pinfo.index, plen));
        if (!_handleClientFrame(data, datalen, datalen == plen)) {  // datalen == plen means that we are processing the last part of the current TCP packet
          return;                                                   // closing: nothing further is processed
        }
        consume_byte = false;
        data += datalen;
        plen -= datalen;
        if (_pinfo.index >= _pinfo.len) {
          _pstate = AwsParseState::Start;
        }
        break;
      }

      case AwsParseState::Error:
        async_ws_log_v("[%s][%" PRIu32 "] DATA error state, ignoring data len: %" PRIu32, _url(), _clientId, static_cast<uint32_t>(plen));
        return;  // ignore any further data
    }  // end switch over _pstate

    if (consume_byte) {
      // Advance the buffer by one byte.  Centralized to save copy-and-paste in so many states.
      data += 1;
      plen -= 1;
    }
  }  // end while(plen > 0)

  // data completely consumed
  if ((_pinfo.opcode == WS_DISCONNECT) && (_pstate == AwsParseState::Mask_0) && (_pinfo.len == 0)) {
    // Safari close frame edge case: masked bit set but no mask data
    async_ws_log_v("[%s][%" PRIu32 "] DATA close frame with incomplete mask, treating as unmasked", _url(), _clientId);
    _pinfo.masked = 0;
    _pstate = AwsParseState::Payload;
  }

  // A zero-length frame could be at the end of the packet; dispatch it now.
  if ((_pstate == AwsParseState::Payload) && (_pinfo.len == 0)) {
    if (!_handleClientFrame(data, 0, true)) {
      return;
    }
    _pstate = AwsParseState::Start;
  }
}

bool AsyncWebSocketClientState::_handleClientFrame(uint8_t *data, size_t datalen, bool last) {
  // Process a frame from the client.  Header information is stored in _pinfo.
  // Returns true on successful handling, false on error.

  // Apply masking if necessary
  if (_pinfo.masked) {
    for (size_t i = 0; i < datalen; i++) {
      data[i] ^= _pinfo.mask[(_pinfo.index + i) % 4];
    }
  }

  if ((_pinfo.opcode == WS_TEXT || _pinfo.opcode == WS_BINARY) && (_pinfo.index == 0)) {
    // First fragment of the first frame in a new user data message
    // Init message_opcode and continuation frame counter for this message
    _pinfo.message_opcode = _pinfo.opcode;
    _pinfo.num = 0;
  }

  if ((datalen + _pinfo.index) < _pinfo.len) {  // more fragments to read for this frame
    if (datalen > 0) {
      if (_pinfo.opcode < WS_DISCONNECT) {  // continuation or text/binary frame
        async_ws_log_v(
          "[%s][%" PRIu32 "] DATA processing next fragment of %s frame %" PRIu32 ", index: %" PRIu64 ", len: %" PRIu32 "", _url(), _clientId,
          (_pinfo.message_opcode == WS_TEXT) ? "text" : "binary", _pinfo.num, _pinfo.index, (uint32_t)datalen
        );
        if (!_handleDataEvent(data, datalen, last)) {
          return false;  // stop processing on failure
        }
      } else {
        // Control frame fragmented across TCP packets.  We must buffer the data until we have the complete frame.
        if (!_pbuffer) {
          uint8_t *pbuf = new (std::nothrow) uint8_t[(size_t)_pinfo.len];  // cast is safe because _pinfo.len is guaranteed to be <= 125 for control frames
          if (!pbuf) {
            async_ws_log_e("[%s][%" PRIu32 "] DATA failed to allocate buffer for control frame", _url(), _clientId);
            _pstate = AwsParseState::Error;
            _fail(WS_CLOSE_INTERNAL_ERROR);
            return false;
          }
          _pbuffer.reset(pbuf);
        }
        // Save data in buffer
        memcpy(_pbuffer.get() + _pinfo.index, data, datalen);
      }
    }
  } else if ((datalen + _pinfo.index) == _pinfo.len) {  // this is the last fragment for this frame
    if (_pinfo.opcode < WS_DISCONNECT) {                // continuation or text/binary frame
      async_ws_log_v(
        "[%s][%" PRIu32 "] DATA processing final fragment of %s frame %" PRIu32 ", index: %" PRIu64 ", len: %" PRIu32 "", _url(), _clientId,
        (_pinfo.message_opcode == WS_TEXT) ? "text" : "binary", _pinfo.num, _pinfo.index, (uint32_t)datalen
      );

      if (!_handleDataEvent(data, datalen, last)) {
        return false;  // stop processing on failure
      }

      _pinfo.num += 1;
      if (_pinfo.final) {
        _pinfo.message_opcode = WS_CONTINUATION;  // no message unfinished
      }
    } else {  // control frame
      if (_pbuffer) {
        memcpy(_pbuffer.get() + _pinfo.index, data, datalen);
        data = _pbuffer.get();
        datalen = _pinfo.len;
      }

      if (_pinfo.opcode == WS_DISCONNECT) {
        async_ws_log_v("[%s][%" PRIu32 "] DATA WS_DISCONNECT", _url(), _clientId);

        _pstate = AwsParseState::Error;  // terminal state: ignore any further data before the disconnect completes
        // The answer carries the status code alone, or 1002 for a body too short for one or a code
        // that may not be sent
        uint8_t code[2] = {WS_CLOSE_PROTOCOL_ERROR >> 8, WS_CLOSE_PROTOCOL_ERROR & 0xFF};
        if (datalen >= 2 && closeCodeValid((uint16_t)(data[0] << 8) + data[1])) {
          code[0] = data[0];
          code[1] = data[1];
        }
        // Ours answers, unless we closed first: then this is the answer to ours
        bool answer;
        {
          asyncsrv::lock_guard_type lock(_queue_lock);
          answer = _status.load(std::memory_order_relaxed) == WS_CONNECTED;
          if (answer) {
            _status.store(WS_DISCONNECTING, std::memory_order_relaxed);
            _client->ackLater();
            _pushControl(AsyncWebSocketMessage(datalen ? makeSharedBuffer(code, 2) : AsyncWebSocketSharedBuffer{}, WS_DISCONNECT));
          }
        }
        // Pass up the close frame error information, after the answer so that a close() from the
        // handler cannot replace it
        if (answer && datalen >= 2) {
          uint16_t reasonCode = (uint16_t)(data[0] << 8) + data[1];
          char *reasonString = (char *)(data + 2);
          if (reasonCode > WS_CLOSE_GOING_AWAY) {
            _serverNow()->_handleEvent(_facade, WS_EVT_ERROR, (void *)&reasonCode, (uint8_t *)reasonString, strnlen(reasonString, datalen - 2));
          }
        }
        _closeWithoutAnswer();
        return false;  // closing: nothing further is processed
      } else if (_pinfo.opcode == WS_PING) {
        async_ws_log_v("[%s][%" PRIu32 "] DATA PING", _url(), _clientId);
        if (_status.load(std::memory_order_relaxed) == WS_CONNECTED) {
          _serverNow()->_handleEvent(_facade, WS_EVT_PING, NULL, NULL, 0);
        }
        _queueControl(WS_PONG, data, datalen);
      } else if (_pinfo.opcode == WS_PONG) {
        async_ws_log_v("[%s][%" PRIu32 "] DATA PONG", _url(), _clientId);
        if ((datalen != AWSC_PING_PAYLOAD_LEN || memcmp(AWSC_PING_PAYLOAD, data, AWSC_PING_PAYLOAD_LEN) != 0)
            && _status.load(std::memory_order_relaxed) == WS_CONNECTED) {
          _serverNow()->_handleEvent(_facade, WS_EVT_PONG, NULL, data, datalen);
        }
      }

      _pbuffer.reset();  // free any control frame buffer
    }
  } else {
    // unexpected frame protocol error - how is this possible?
    async_ws_log_v(
      "[%s][%" PRIu32 "] DATA frame error: len: %u, index: %" PRIu64 ", total: %" PRIu64 "\n", _url(), _clientId, datalen, _pinfo.index, _pinfo.len
    );

    _pstate = AwsParseState::Error;
    _fail(WS_CLOSE_PROTOCOL_ERROR);
    return false;
  }

  // track index for next fragment, or mark frame as complete
  _pinfo.index += datalen;
  return true;
}

bool AsyncWebSocketClientState::_handleDataEvent(uint8_t *data, size_t len, bool endOfPaquet) {
  // ------------------------------------------------------------
  // Issue 384: https://github.com/ESP32Async/ESPAsyncWebServer/issues/384
  // Discussion: https://github.com/ESP32Async/ESPAsyncWebServer/pull/383#discussion_r2760425739
  // The initial design of the library was doing a backup of the byte following the data buffer because the client code
  // was allowed and documented to do something like data[len] = 0; to facilitate null-terminated string handling.
  // This was a bit hacky but it was working and it was documented, although completely incorrect because it was modifying a byte outside of the data buffer.
  // So to fix this behavior and to avoid breaking existing client code that may be relying on this behavior, we now have to copy the data to a temporary buffer that has an extra byte for the null terminator.
  // ------------------------------------------------------------
  //
  // Optimization notes:
  //
  // 1) opcodes
  //
  // - info->opcode stores the current WS frame type (binary, text, continuation)
  // - info->message_opcode stores the WS frame type of the first frame of the message, which is used for fragmented messages to know the message type when processing subsequent frame with opcode 0 (continuation)
  // So we can use info->message_opcode to avoid copying the data for non-text frames, and only copy the data for text frames when we need to add a null terminator for client code convenience.
  //
  // 2) data copy vs data backup/restore
  // - endOfPaquet: is true when datalen == plen. plen is the remaining bytes in the current TCP packet, so if datalen == plen, it means that we are processing the last part of the current TCP packet.
  // In that case, we have to copy since we cannot backup/restore the byte after the data buffer.
  // Otherwise we can backup the byte and restore since we know that the byte after is owned by the current TCP packet (same pointer).
  if (_status.load(std::memory_order_relaxed) != WS_CONNECTED) {
    return true;  // after close(), the disconnect is the only event
  }
  if (_pinfo.message_opcode == WS_TEXT) {
    if (endOfPaquet) {
      std::unique_ptr<uint8_t[]> copy(new (std::nothrow) uint8_t[len + 1]());
      if (copy) {
        memcpy(copy.get(), data, len);
        copy[len] = 0;
        _serverNow()->_handleEvent(_facade, WS_EVT_DATA, (void *)&_pinfo, copy.get(), len);
      } else {
        async_ws_log_e("Failed to allocate");
        _client->abort();
        return false;  // failure!
      }
    } else {
      uint8_t backup = data[len];
      data[len] = 0;
      _serverNow()->_handleEvent(_facade, WS_EVT_DATA, (void *)&_pinfo, data, len);
      data[len] = backup;
    }
  } else {
    _serverNow()->_handleEvent(_facade, WS_EVT_DATA, (void *)&_pinfo, data, len);
  }
  return true;
}

/*
 * Async WebSocket Client, as the user sees it
 */

AsyncWebSocketClient::AsyncWebSocketClient(Key, std::shared_ptr<AsyncWebSocketClientState> state)
  : _state(std::move(state)), _tempObject(_state->_tempObject) {}

uint32_t AsyncWebSocketClient::id() const {
  return _state->_clientId;
}

AwsClientStatus AsyncWebSocketClient::status() const {
  return _state->_status.load(std::memory_order_relaxed);
}

AsyncClient *AsyncWebSocketClient::client() {
  return _state->_client;
}

const AsyncClient *AsyncWebSocketClient::client() const {
  return _state->_client;
}

AsyncWebSocket *AsyncWebSocketClient::server() {
  return _state->_serverNow();
}

const AsyncWebSocket *AsyncWebSocketClient::server() const {
  return _state->_serverNow();
}

AwsFrameInfo const &AsyncWebSocketClient::pinfo() const {
  return _state->_pinfo;
}

void AsyncWebSocketClient::setCloseClientOnQueueFull(bool close) {
  _state->_closeWhenFull = close;
}

bool AsyncWebSocketClient::willCloseClientOnQueueFull() const {
  return _state->_closeWhenFull;
}

IPAddress AsyncWebSocketClient::remoteIP() const {
  return _state->remoteIP();
}

uint16_t AsyncWebSocketClient::remotePort() const {
  return _state->remotePort();
}

bool AsyncWebSocketClient::shouldBeDeleted() const {
  return _state->_status.load(std::memory_order_relaxed) == WS_DISCONNECTED;
}

void AsyncWebSocketClient::close(uint16_t code, const char *message) {
  _state->close(code, message);
}

bool AsyncWebSocketClient::ping(const uint8_t *data, size_t len) {
  return _state->ping(data, len);
}

void AsyncWebSocketClient::keepAlivePeriod(uint16_t seconds) {
  _state->_keepAlivePeriod = seconds * 1000;
}

uint16_t AsyncWebSocketClient::keepAlivePeriod() {
  return (uint16_t)(_state->_keepAlivePeriod / 1000);
}

bool AsyncWebSocketClient::message(AsyncWebSocketSharedBuffer buffer, uint8_t opcode, bool mask) {
  if (!buffer || buffer->empty()) {
    return false;
  }
  // control frames may not be fragmented, so they must fit in one frame; close() sends Close
  if ((opcode & 0x08) != 0) {
    return (opcode & 0x0F) != WS_DISCONNECT && buffer->size() <= 125 && _state->_queueControl(AsyncWebSocketMessage(std::move(buffer), opcode, mask), true);
  }
  return _state->_queueMessage(std::move(buffer), opcode, mask);
}

bool AsyncWebSocketClient::queueIsFull() const {
  return _state->queueIsFull();
}

size_t AsyncWebSocketClient::queueLen() const {
  return _state->queueLen();
}

bool AsyncWebSocketClient::canSend() const {
  return _state->canSend();
}

size_t AsyncWebSocketClient::printf(const char *format, ...) {
  va_list arg;
  va_start(arg, format);
  size_t len;
  std::unique_ptr<char[]> buffer = formatMessage(vsnprintf, len, format, arg);
  va_end(arg);

  return buffer && text(buffer.get(), len) ? len : 0;
}

#ifdef ESP8266
size_t AsyncWebSocketClient::printf_P(PGM_P formatP, ...) {
  va_list arg;
  va_start(arg, formatP);
  size_t len;
  std::unique_ptr<char[]> buffer = formatMessage(vsnprintf_P, len, formatP, arg);
  va_end(arg);

  return buffer && text(buffer.get(), len) ? len : 0;
}
#endif

bool AsyncWebSocketClient::text(AsyncWebSocketMessageBuffer *buffer) {
  bool enqueued = false;
  if (buffer) {
    enqueued = text(std::move(buffer->_buffer));
    delete buffer;
  }
  return enqueued;
}

bool AsyncWebSocketClient::text(AsyncWebSocketSharedBuffer buffer) {
  return _state->_queueMessage(buffer);
}

bool AsyncWebSocketClient::text(const uint8_t *message, size_t len) {
  return text(makeSharedBuffer(message, len));
}

bool AsyncWebSocketClient::text(const char *message, size_t len) {
  return text((const uint8_t *)message, len);
}

bool AsyncWebSocketClient::text(const char *message) {
  return text(message, strlen(message));
}

bool AsyncWebSocketClient::text(const String &message) {
  return text(message.c_str(), message.length());
}

#ifdef ESP8266
bool AsyncWebSocketClient::text(const __FlashStringHelper *data) {
  PGM_P p = reinterpret_cast<PGM_P>(data);

  size_t n = 0;
  while (1) {
    if (pgm_read_byte(p + n) == 0) {
      break;
    }
    n += 1;
  }

  char *message = (char *)malloc(n + 1);
  bool enqueued = false;
  if (message) {
    memcpy_P(message, p, n);
    message[n] = 0;
    enqueued = text(message, n);
    free(message);
  }
  return enqueued;
}
#endif  // ESP8266

bool AsyncWebSocketClient::binary(AsyncWebSocketMessageBuffer *buffer) {
  bool enqueued = false;
  if (buffer) {
    enqueued = binary(std::move(buffer->_buffer));
    delete buffer;
  }
  return enqueued;
}

bool AsyncWebSocketClient::binary(AsyncWebSocketSharedBuffer buffer) {
  return _state->_queueMessage(buffer, WS_BINARY);
}

bool AsyncWebSocketClient::binary(const uint8_t *message, size_t len) {
  return binary(makeSharedBuffer(message, len));
}

bool AsyncWebSocketClient::binary(const char *message, size_t len) {
  return binary((const uint8_t *)message, len);
}

bool AsyncWebSocketClient::binary(const char *message) {
  return binary(message, strlen(message));
}

bool AsyncWebSocketClient::binary(const String &message) {
  return binary(message.c_str(), message.length());
}

#ifdef ESP8266
bool AsyncWebSocketClient::binary(const __FlashStringHelper *data, size_t len) {
  PGM_P p = reinterpret_cast<PGM_P>(data);
  char *message = (char *)malloc(len);
  bool enqueued = false;
  if (message) {
    memcpy_P(message, p, len);
    enqueued = binary(message, len);
    free(message);
  }
  return enqueued;
}
#endif

IPAddress AsyncWebSocketClientState::remoteIP() const {
  return _client->remoteIP();
}

uint16_t AsyncWebSocketClientState::remotePort() const {
  return _client->remotePort();
}

/*
 * Async Web Socket - Each separate socket location
 */

AsyncWebSocket::~AsyncWebSocket() {
  // While the event handler is still here to hear the disconnects
  closeAll(WS_CLOSE_GOING_AWAY);
  // Those whose disconnect is not yet reported
  while (true) {
    std::list<AsyncWebSocketClient> gone;
    {
      asyncsrv::lock_guard_type lock(_ws_clients_lock);
      if (_clients.empty()) {
        return;
      }
      gone.splice(gone.end(), _clients, _clients.begin());
    }
    AsyncWebSocketClientState *client = gone.front()._state.get();
    client->_detach();
    _report(client, gone);
  }
}

void AsyncWebSocket::_handleEvent(AsyncWebSocketClient *client, AwsEventType type, void *arg, uint8_t *data, size_t len) {
  if (_eventHandler != NULL) {
    _eventHandler(this, client, type, arg, data, len);
  }
}

AsyncWebSocketClient *AsyncWebSocket::_newClient(AsyncWebServerRequest *request) {
  // Hold the request in scope for the user callback to inspect
  std::shared_ptr<AsyncWebServerRequest> req_lock = request->shared_from_this();
  // Adopt the connection from the request.  Owned here until the state owns it, so that a throw
  // leaves nothing behind; the state then owns it, and is not listed until it can be.
  std::unique_ptr<AsyncClient> connection(request->clientRelease());
  std::shared_ptr<AsyncWebSocketClientState> state = std::make_shared<AsyncWebSocketClientState>(connection.get(), this);
  connection.release();
  AsyncWebSocketClient *facade;
  AsyncWebSocketClientState *client = state.get();
  {
    asyncsrv::lock_guard_type lock(_ws_clients_lock);
    _clients.emplace_back(AsyncWebSocketClient::Key(), std::move(state));
    facade = &_clients.back();
    client->_facade = facade;
    // In service before another task can see it listed, and close it
    _inService = client;
  }
  _handleEvent(facade, WS_EVT_CONNECT, request, NULL, 0);
  // req_lock releases the request object at the end of this function scope
  return _leave(client) ? nullptr : facade;
}

void AsyncWebSocket::_enter(AsyncWebSocketClientState *client) {
  asyncsrv::lock_guard_type lock(_ws_clients_lock);
  _inService = client;
}

bool AsyncWebSocket::_leave(AsyncWebSocketClientState *client) {
  std::list<AsyncWebSocketClient> gone;
  {
    asyncsrv::lock_guard_type lock(_ws_clients_lock);
    _inService = nullptr;
    // No need for _queue_lock: only _handleDisconnect() makes a listed client WS_DISCONNECTED,
    // under _ws_clients_lock, and the other writes leave this test's answer unchanged
    if (client->_status.load(std::memory_order_relaxed) != WS_DISCONNECTED) {
      return false;
    }
    _unlist(client, gone);
  }
  _report(client, gone);
  return true;
}

void AsyncWebSocket::_handleDisconnect(AsyncWebSocketClientState *client) {
  std::list<AsyncWebSocketClient> gone;
  {
    // Under _ws_clients_lock, so that exactly one of this and _leave() delivers the disconnect
    asyncsrv::lock_guard_type lock(_ws_clients_lock);
    {
      // The queue methods read _status under _queue_lock.  Nothing queued can go out now.
      asyncsrv::lock_guard_type queue_lock(client->_queue_lock);
      client->_status.store(WS_DISCONNECTED, std::memory_order_relaxed);
      client->_dropOutput();
    }
    if (client == _inService) {
      return;
    }
    _unlist(client, gone);
  }
  _report(client, gone);
}

template<typename F> void AsyncWebSocket::_forEachClient(F f) {
  // A close can erase any client, so no iterator is held across f: the clients are taken in
  // batches, each under one lock.  The list is in id order, so each batch starts at the first
  // client past the last one taken.
  constexpr size_t batchSize = 16;
  uint32_t next = 0;
  bool more = true;
  while (more) {
    std::shared_ptr<AsyncWebSocketClientState> batch[batchSize];  // keeps them while f runs
    size_t taken = 0;
    {
      asyncsrv::lock_guard_type lock(_ws_clients_lock);
      auto i = std::find_if(_clients.begin(), _clients.end(), [next](const AsyncWebSocketClient &c) {
        return c.id() >= next;
      });
      for (; i != _clients.end() && taken < batchSize; ++i) {
        batch[taken++] = i->_state;
      }
      more = i != _clients.end();
      if (taken) {
        next = batch[taken - 1]->_clientId + 1;
        more = more && next != 0;  // 0: took the last possible id
      }
    }
    for (size_t j = 0; j < taken; ++j) {
      AsyncWebSocketClient pinned(AsyncWebSocketClient::Key(), std::move(batch[j]));
      f(pinned);
    }
  }
}

void AsyncWebSocket::_unlist(AsyncWebSocketClientState *client, std::list<AsyncWebSocketClient> &gone) {
  const auto iter = std::find_if(_clients.begin(), _clients.end(), [client](const AsyncWebSocketClient &c) {
    return c._state.get() == client;
  });
  if (iter != _clients.end()) {
    gone.splice(gone.end(), _clients, iter);
  }
}

void AsyncWebSocket::_report(AsyncWebSocketClientState *client, std::list<AsyncWebSocketClient> &gone) {
  if (gone.empty()) {
    return;
  }
  _handleEvent(&gone.front(), WS_EVT_DISCONNECT, NULL, NULL, 0);
  client->_facade = nullptr;
  client->_server.store(nullptr, std::memory_order_relaxed);
}

std::list<AsyncWebSocketClient> AsyncWebSocket::getClients() const {
  asyncsrv::lock_guard_type lock(_ws_clients_lock);
  return _clients;
}

bool AsyncWebSocket::availableForWriteAll() {
  asyncsrv::lock_guard_type lock(_ws_clients_lock);
  return std::none_of(std::begin(_clients), std::end(_clients), [](const AsyncWebSocketClient &c) {
    return c.status() == WS_CONNECTED && c.queueIsFull();
  });
}

bool AsyncWebSocket::availableForWrite(uint32_t id) {
  asyncsrv::lock_guard_type lock(_ws_clients_lock);
  const auto iter = std::find_if(std::begin(_clients), std::end(_clients), [id](const AsyncWebSocketClient &c) {
    return c.id() == id && c.status() == WS_CONNECTED;
  });
  return iter == std::end(_clients) || !iter->queueIsFull();
}

size_t AsyncWebSocket::count() const {
  asyncsrv::lock_guard_type lock(_ws_clients_lock);
  return std::count_if(std::begin(_clients), std::end(_clients), [](const AsyncWebSocketClient &c) {
    return c.status() == WS_CONNECTED;
  });
}

AsyncWebSocketClientPtr AsyncWebSocket::client(uint32_t id) {
  asyncsrv::lock_guard_type lock(_ws_clients_lock);
  const auto iter = std::find_if(_clients.begin(), _clients.end(), [id](const AsyncWebSocketClient &c) {
    return c.id() == id && c.status() == WS_CONNECTED;
  });
  if (iter == std::end(_clients)) {
    return nullptr;
  }

  return AsyncWebSocketClientPtr(*iter);
}

void AsyncWebSocket::close(uint32_t id, uint16_t code, const char *message) {
  if (AsyncWebSocketClientPtr c = client(id)) {
    c->close(code, message);
  }
}

void AsyncWebSocket::closeAll(uint16_t code, const char *message) {
  _forEachClient([code, message](AsyncWebSocketClient &c) {
    if (c.status() == WS_CONNECTED) {
      c.close(code, message);
    }
  });
}

void AsyncWebSocket::cleanupClients(uint16_t maxClients) {
  std::shared_ptr<AsyncWebSocketClientState> oldest;
  {
    asyncsrv::lock_guard_type lock(_ws_clients_lock);
    const size_t c = count();
    if (c > maxClients) {
      // The oldest connected: an older one may be closing already
      const auto i = std::find_if(_clients.begin(), _clients.end(), [](const AsyncWebSocketClient &client) {
        return client.status() == WS_CONNECTED;
      });
      if (i != _clients.end()) {  // a disconnect on another task can change status() meanwhile
        async_ws_log_v("[%s] CLEANUP %" PRIu32 " (%u/%" PRIu16 ")", _url.c_str(), i->id(), c, maxClients);
        oldest = i->_state;
      }
    }
  }
  if (oldest) {
    AsyncWebSocketClient(AsyncWebSocketClient::Key(), std::move(oldest)).close();
  }
}

bool AsyncWebSocket::ping(uint32_t id, const uint8_t *data, size_t len) {
  AsyncWebSocketClientPtr c = client(id);
  return c && c->ping(data, len);
}

AsyncWebSocket::SendStatus AsyncWebSocket::pingAll(const uint8_t *data, size_t len) {
  size_t hit = 0;
  size_t miss = 0;
  _forEachClient([&hit, &miss, data, len](AsyncWebSocketClient &c) {
    if (c.status() != WS_CONNECTED) {
      return;
    }
    if (c.ping(data, len)) {
      hit++;
    } else {
      miss++;
    }
  });
  return hit == 0 ? DISCARDED : (miss == 0 ? ENQUEUED : PARTIALLY_ENQUEUED);
}

bool AsyncWebSocket::text(uint32_t id, const uint8_t *message, size_t len) {
  AsyncWebSocketClientPtr c = client(id);
  return c && c->text(makeSharedBuffer(message, len));
}
bool AsyncWebSocket::text(uint32_t id, const char *message, size_t len) {
  return text(id, (const uint8_t *)message, len);
}
bool AsyncWebSocket::text(uint32_t id, const char *message) {
  return text(id, message, strlen(message));
}
bool AsyncWebSocket::text(uint32_t id, const String &message) {
  return text(id, message.c_str(), message.length());
}

#ifdef ESP8266
bool AsyncWebSocket::text(uint32_t id, const __FlashStringHelper *data) {
  PGM_P p = reinterpret_cast<PGM_P>(data);

  size_t n = 0;
  while (true) {
    if (pgm_read_byte(p + n) == 0) {
      break;
    }
    n += 1;
  }

  char *message = (char *)malloc(n + 1);
  bool enqueued = false;
  if (message) {
    memcpy_P(message, p, n);
    message[n] = 0;
    enqueued = text(id, message, n);
    free(message);
  }
  return enqueued;
}
#endif  // ESP8266

bool AsyncWebSocket::text(uint32_t id, AsyncWebSocketMessageBuffer *buffer) {
  bool enqueued = false;
  if (buffer) {
    enqueued = text(id, std::move(buffer->_buffer));
    delete buffer;
  }
  return enqueued;
}
bool AsyncWebSocket::text(uint32_t id, AsyncWebSocketSharedBuffer buffer) {
  AsyncWebSocketClientPtr c = client(id);
  return c && c->text(buffer);
}

AsyncWebSocket::SendStatus AsyncWebSocket::textAll(const uint8_t *message, size_t len) {
  return textAll(makeSharedBuffer(message, len));
}
AsyncWebSocket::SendStatus AsyncWebSocket::textAll(const char *message, size_t len) {
  return textAll((const uint8_t *)message, len);
}
AsyncWebSocket::SendStatus AsyncWebSocket::textAll(const char *message) {
  return textAll(message, strlen(message));
}
AsyncWebSocket::SendStatus AsyncWebSocket::textAll(const String &message) {
  return textAll(message.c_str(), message.length());
}
#ifdef ESP8266
AsyncWebSocket::SendStatus AsyncWebSocket::textAll(const __FlashStringHelper *data) {
  PGM_P p = reinterpret_cast<PGM_P>(data);

  size_t n = 0;
  while (1) {
    if (pgm_read_byte(p + n) == 0) {
      break;
    }
    n += 1;
  }

  char *message = (char *)malloc(n + 1);
  AsyncWebSocket::SendStatus status = DISCARDED;
  if (message) {
    memcpy_P(message, p, n);
    message[n] = 0;
    status = textAll(message, n);
    free(message);
  }
  return status;
}
#endif  // ESP8266
AsyncWebSocket::SendStatus AsyncWebSocket::textAll(AsyncWebSocketMessageBuffer *buffer) {
  AsyncWebSocket::SendStatus status = DISCARDED;
  if (buffer) {
    status = textAll(std::move(buffer->_buffer));
    delete buffer;
  }
  return status;
}

AsyncWebSocket::SendStatus AsyncWebSocket::textAll(AsyncWebSocketSharedBuffer buffer) {
  size_t hit = 0;
  size_t miss = 0;
  _forEachClient([&hit, &miss, &buffer](AsyncWebSocketClient &c) {
    if (c.status() != WS_CONNECTED) {
      return;
    }
    if (c.text(buffer)) {
      hit++;
    } else {
      miss++;
    }
  });
  return hit == 0 ? DISCARDED : (miss == 0 ? ENQUEUED : PARTIALLY_ENQUEUED);
}

bool AsyncWebSocket::binary(uint32_t id, const uint8_t *message, size_t len) {
  AsyncWebSocketClientPtr c = client(id);
  return c && c->binary(makeSharedBuffer(message, len));
}
bool AsyncWebSocket::binary(uint32_t id, const char *message, size_t len) {
  return binary(id, (const uint8_t *)message, len);
}
bool AsyncWebSocket::binary(uint32_t id, const char *message) {
  return binary(id, message, strlen(message));
}
bool AsyncWebSocket::binary(uint32_t id, const String &message) {
  return binary(id, message.c_str(), message.length());
}

#ifdef ESP8266
bool AsyncWebSocket::binary(uint32_t id, const __FlashStringHelper *data, size_t len) {
  PGM_P p = reinterpret_cast<PGM_P>(data);
  char *message = (char *)malloc(len);
  bool enqueued = false;
  if (message) {
    memcpy_P(message, p, len);
    enqueued = binary(id, message, len);
    free(message);
  }
  return enqueued;
}
#endif  // ESP8266

bool AsyncWebSocket::binary(uint32_t id, AsyncWebSocketMessageBuffer *buffer) {
  bool enqueued = false;
  if (buffer) {
    enqueued = binary(id, std::move(buffer->_buffer));
    delete buffer;
  }
  return enqueued;
}
bool AsyncWebSocket::binary(uint32_t id, AsyncWebSocketSharedBuffer buffer) {
  AsyncWebSocketClientPtr c = client(id);
  return c && c->binary(buffer);
}

AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(const uint8_t *message, size_t len) {
  return binaryAll(makeSharedBuffer(message, len));
}
AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(const char *message, size_t len) {
  return binaryAll((const uint8_t *)message, len);
}
AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(const char *message) {
  return binaryAll(message, strlen(message));
}
AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(const String &message) {
  return binaryAll(message.c_str(), message.length());
}

#ifdef ESP8266
AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(const __FlashStringHelper *data, size_t len) {
  PGM_P p = reinterpret_cast<PGM_P>(data);
  char *message = (char *)malloc(len);
  AsyncWebSocket::SendStatus status = DISCARDED;
  if (message) {
    memcpy_P(message, p, len);
    status = binaryAll(message, len);
    free(message);
  }
  return status;
}
#endif  // ESP8266

AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(AsyncWebSocketMessageBuffer *buffer) {
  AsyncWebSocket::SendStatus status = DISCARDED;
  if (buffer) {
    status = binaryAll(std::move(buffer->_buffer));
    delete buffer;
  }
  return status;
}
AsyncWebSocket::SendStatus AsyncWebSocket::binaryAll(AsyncWebSocketSharedBuffer buffer) {
  size_t hit = 0;
  size_t miss = 0;
  _forEachClient([&hit, &miss, &buffer](AsyncWebSocketClient &c) {
    if (c.status() != WS_CONNECTED) {
      return;
    }
    if (c.binary(buffer)) {
      hit++;
    } else {
      miss++;
    }
  });
  return hit == 0 ? DISCARDED : (miss == 0 ? ENQUEUED : PARTIALLY_ENQUEUED);
}

size_t AsyncWebSocket::printf(uint32_t id, const char *format, ...) {
  AsyncWebSocketClientPtr c = client(id);
  if (!c) {
    return 0;
  }

  va_list arg;
  va_start(arg, format);
  size_t len;
  std::unique_ptr<char[]> buffer = formatMessage(vsnprintf, len, format, arg);
  va_end(arg);

  return buffer && c->text(buffer.get(), len) ? len : 0;
}

size_t AsyncWebSocket::printfAll(const char *format, ...) {
  va_list arg;
  va_start(arg, format);
  size_t len;
  std::unique_ptr<char[]> buffer = formatMessage(vsnprintf, len, format, arg);
  va_end(arg);

  return buffer && textAll(buffer.get(), len) != DISCARDED ? len : 0;
}

#ifdef ESP8266
size_t AsyncWebSocket::printf_P(uint32_t id, PGM_P formatP, ...) {
  AsyncWebSocketClientPtr c = client(id);
  if (!c) {
    return 0;
  }

  va_list arg;
  va_start(arg, formatP);
  size_t len;
  std::unique_ptr<char[]> buffer = formatMessage(vsnprintf_P, len, formatP, arg);
  va_end(arg);

  return buffer && c->text(buffer.get(), len) ? len : 0;
}

size_t AsyncWebSocket::printfAll_P(PGM_P formatP, ...) {
  va_list arg;
  va_start(arg, formatP);
  size_t len;
  std::unique_ptr<char[]> buffer = formatMessage(vsnprintf_P, len, formatP, arg);
  va_end(arg);

  return buffer && textAll(buffer.get(), len) != DISCARDED ? len : 0;
}
#endif

const char __WS_STR_CONNECTION[] PROGMEM = {"Connection"};
const char __WS_STR_UPGRADE[] PROGMEM = {"Upgrade"};
const char __WS_STR_ORIGIN[] PROGMEM = {"Origin"};
const char __WS_STR_COOKIE[] PROGMEM = {"Cookie"};
const char __WS_STR_VERSION[] PROGMEM = {"Sec-WebSocket-Version"};
const char __WS_STR_KEY[] PROGMEM = {"Sec-WebSocket-Key"};
const char __WS_STR_PROTOCOL[] PROGMEM = {"Sec-WebSocket-Protocol"};
const char __WS_STR_ACCEPT[] PROGMEM = {"Sec-WebSocket-Accept"};
const char __WS_STR_UUID[] PROGMEM = {"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"};

#define WS_STR_UUID_LEN 36

#define WS_STR_CONNECTION FPSTR(__WS_STR_CONNECTION)
#define WS_STR_UPGRADE    FPSTR(__WS_STR_UPGRADE)
#define WS_STR_ORIGIN     FPSTR(__WS_STR_ORIGIN)
#define WS_STR_COOKIE     FPSTR(__WS_STR_COOKIE)
#define WS_STR_VERSION    FPSTR(__WS_STR_VERSION)
#define WS_STR_KEY        FPSTR(__WS_STR_KEY)
#define WS_STR_PROTOCOL   FPSTR(__WS_STR_PROTOCOL)
#define WS_STR_ACCEPT     FPSTR(__WS_STR_ACCEPT)
#define WS_STR_UUID       FPSTR(__WS_STR_UUID)

bool AsyncWebSocket::canHandle(AsyncWebServerRequest *request) const {
  return _enabled && request->isWebSocketUpgrade() && request->url().equals(_url);
}

void AsyncWebSocket::handleRequest(AsyncWebServerRequest *request) {
  if (!request->hasHeader(WS_STR_VERSION) || !request->hasHeader(WS_STR_KEY)) {
    request->send(400);
    return;
  }
  if (_handshakeHandler != nullptr) {
    if (!_handshakeHandler(request)) {
      request->send(401);
      return;
    }
  }
  const AsyncWebHeader *version = request->getHeader(WS_STR_VERSION);
  if (version->value().toInt() != 13) {
    AsyncWebServerResponse *response = request->beginResponse(400);
    if (!response) {
      async_ws_log_e("Failed to allocate");
      request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
      return;
    }
    response->addHeader(WS_STR_VERSION, T_13);
    request->send(response);
    return;
  }
  const AsyncWebHeader *key = request->getHeader(WS_STR_KEY);
  AsyncWebServerResponse *response = new (std::nothrow) AsyncWebSocketResponse(key->value(), this);
  if (response == NULL) {
    async_ws_log_e("Failed to allocate");
    request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
    return;
  }
  if (!response->_sourceValid()) {
    // The response could not build the Sec-WebSocket-Accept header (out of
    // memory): fail the upgrade instead of sending an invalid handshake.
    async_ws_log_e("Failed to allocate");
    delete response;
    request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
    return;
  }
  if (request->hasHeader(WS_STR_PROTOCOL)) {
    const AsyncWebHeader *protocol = request->getHeader(WS_STR_PROTOCOL);
    // ToDo: check protocol
    response->addHeader(WS_STR_PROTOCOL, protocol->value());
  }
  request->send(response);
}

AsyncWebSocketMessageBuffer *AsyncWebSocket::makeBuffer(size_t size) {
  return new AsyncWebSocketMessageBuffer(size);
}

AsyncWebSocketMessageBuffer *AsyncWebSocket::makeBuffer(const uint8_t *data, size_t size) {
  return new AsyncWebSocketMessageBuffer(data, size);
}

/*
 * Response to Web Socket request - sends the authorization and detaches the TCP Client from the web server
 * Authentication code from https://github.com/Links2004/arduinoWebSockets/blob/master/src/WebSockets.cpp#L480
 */

AsyncWebSocketResponse::AsyncWebSocketResponse(const String &key, AsyncWebSocket *server) : _server(server) {
  _code = 101;
  _sendContentLength = false;

  uint8_t hash[20];
  char buffer[33];

#if defined(ESP8266) || defined(TARGET_RP2040) || defined(PICO_RP2040) || defined(PICO_RP2350) || defined(TARGET_RP2350)
  sha1(key + WS_STR_UUID, hash);
#else
  String k;
  if (!k.reserve(key.length() + WS_STR_UUID_LEN)) {
    async_ws_log_e("Failed to allocate");
    _state = RESPONSE_FAILED;
    return;
  }
  k.concat(key);
  k.concat(WS_STR_UUID);
#ifdef LIBRETINY
  mbedtls_sha1_context ctx;
  mbedtls_sha1_init(&ctx);
  mbedtls_sha1_starts(&ctx);
  mbedtls_sha1_update(&ctx, (const uint8_t *)k.c_str(), k.length());
  mbedtls_sha1_finish(&ctx, hash);
  mbedtls_sha1_free(&ctx);
#else
  SHA1Builder sha1;
  sha1.begin();
  sha1.add((const uint8_t *)k.c_str(), k.length());
  sha1.calculate();
  sha1.getBytes(hash);
#endif
#endif
  base64_encodestate b64state;
  base64_init_encodestate(&b64state);
  int len = base64_encode_block((const char *)hash, 20, buffer, &b64state);
  len = base64_encode_blockend((buffer + len), &b64state);
  addHeader(WS_STR_CONNECTION, WS_STR_UPGRADE);
  addHeader(WS_STR_UPGRADE, T_WS);
  addHeader(WS_STR_ACCEPT, buffer);
}

void AsyncWebSocketResponse::_respond(AsyncWebServerRequest *request) {
  if (_state == RESPONSE_FAILED) {
    // Sec-WebSocket-Accept could not be computed in the constructor: refuse
    // the upgrade instead of doing a bare close.
    request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
    return;
  }
  String out;
  if (!_assembleHead(out, request->version())) {
    // Head assembly ran out of memory: fail the upgrade instead of sending a
    // corrupted handshake.
    async_ws_log_e("Failed to allocate");
    _state = RESPONSE_FAILED;
    request->sendRawResponse(asyncsrv::T_HTTP_503_HEAD);
    return;
  }
  // unbind client's onAck callback from AsyncWebServerRequest's, we will destroy it on next callback and steal the client,
  // can't do it now 'cause now we are in AsyncWebServerRequest::_onAck 's stack actually
  // here we are loosing time on one RTT delay, but with current design we can't get rid of Req/Resp objects other way
  _request = request;
  request->client()->onAck(
    [](void *r, AsyncClient *c, size_t len, uint32_t time) {
      if (len) {
        static_cast<AsyncWebSocketResponse *>(r)->_switchClient();
      }
    },
    this
  );
  // All of the head or none: the first ack of a part would switch the connection over
  if (request->client()->add(out.c_str(), _headLength, ASYNC_WRITE_FLAG_COPY) < _headLength) {
    async_ws_log_e("Failed to queue the handshake");
    _state = RESPONSE_FAILED;
    request->abort();
    return;
  }
  request->client()->send();
  _state = RESPONSE_WAIT_ACK;
}

void AsyncWebSocketResponse::_switchClient() {
  // detach client from request
  _server->_newClient(_request);
  // _newClient() would also destruct _request and *this
}
