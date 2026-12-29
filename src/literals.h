// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Include WString.h for F() macro support on Arduino platforms
#ifdef ARDUINO
#include <WString.h>
#endif

// Inline variables share one copy across the whole program; before C++17, each
// source file that uses a string gets its own.
#if __cplusplus >= 201703L
#define ASYNCSRV_LITERAL inline constexpr
#else
#define ASYNCSRV_LITERAL static constexpr
#endif

// Platform-specific string storage and return type
#ifdef ARDUINO_ARCH_ESP8266
// On ESP8266, use PROGMEM storage and return __FlashStringHelper*
#include <pgmspace.h>
#define DECLARE_STR(name, value) ASYNCSRV_LITERAL const char name##_PROGMEM[] PROGMEM = value
#define STR(name)                (reinterpret_cast<const __FlashStringHelper *>(name##_PROGMEM))
#define STR_RETURN_TYPE          const __FlashStringHelper *
#else
// On other platforms, use regular constexpr for compile-time optimization
#define DECLARE_STR(name, value) static constexpr const char *name = value
#define STR(name)                name
#define STR_RETURN_TYPE          const char *
#endif

namespace asyncsrv {

#ifdef ARDUINO
using ::emptyString;
#else
inline const String emptyString{};
#endif

ASYNCSRV_LITERAL const char empty[] = "";

ASYNCSRV_LITERAL const char T__opaque[] = "\", opaque=\"";
ASYNCSRV_LITERAL const char T_100_CONTINUE[] = "100-continue";
ASYNCSRV_LITERAL const char T_13[] = "13";
ASYNCSRV_LITERAL const char T_ACCEPT[] = "Accept";
ASYNCSRV_LITERAL const char T_Accept_Query[] = "Accept-Query";
ASYNCSRV_LITERAL const char T_Accept_Ranges[] = "Accept-Ranges";
ASYNCSRV_LITERAL const char T_attachment[] = "attachment; filename=\"";
ASYNCSRV_LITERAL const char T_AUTH[] = "Authorization";
ASYNCSRV_LITERAL const char T_auth_nonce[] = "\", qop=\"auth\", nonce=\"";
ASYNCSRV_LITERAL const char T_BASIC[] = "Basic";
ASYNCSRV_LITERAL const char T_BASIC_REALM[] = "Basic realm=\"";
ASYNCSRV_LITERAL const char T_BEARER[] = "Bearer";
ASYNCSRV_LITERAL const char T_BODY[] = "body";
ASYNCSRV_LITERAL const char T_Cache_Control[] = "Cache-Control";
ASYNCSRV_LITERAL const char T_chunked[] = "chunked";
ASYNCSRV_LITERAL const char T_close[] = "close";
ASYNCSRV_LITERAL const char T_cnonce[] = "cnonce";
ASYNCSRV_LITERAL const char T_Connection[] = "Connection";
ASYNCSRV_LITERAL const char T_Content_Disposition[] = "Content-Disposition";
ASYNCSRV_LITERAL const char T_Content_Encoding[] = "Content-Encoding";
ASYNCSRV_LITERAL const char T_Content_Length[] = "Content-Length";
ASYNCSRV_LITERAL const char T_Content_Type[] = "Content-Type";
ASYNCSRV_LITERAL const char T_Content_Location[] = "Content-Location";
ASYNCSRV_LITERAL const char T_Cookie[] = "Cookie";
ASYNCSRV_LITERAL const char T_CORS_ACAC[] = "Access-Control-Allow-Credentials";
ASYNCSRV_LITERAL const char T_CORS_ACAH[] = "Access-Control-Allow-Headers";
ASYNCSRV_LITERAL const char T_CORS_ACAM[] = "Access-Control-Allow-Methods";
ASYNCSRV_LITERAL const char T_CORS_ACAO[] = "Access-Control-Allow-Origin";
ASYNCSRV_LITERAL const char T_CORS_ACMA[] = "Access-Control-Max-Age";
ASYNCSRV_LITERAL const char T_CORS_O[] = "Origin";
ASYNCSRV_LITERAL const char T_data_[] = "data: ";
ASYNCSRV_LITERAL const char T_Date[] = "Date";
ASYNCSRV_LITERAL const char T_DIGEST[] = "Digest";
ASYNCSRV_LITERAL const char T_DIGEST_[] = "Digest ";
ASYNCSRV_LITERAL const char T_ETag[] = "ETag";
ASYNCSRV_LITERAL const char T_event_[] = "event: ";
ASYNCSRV_LITERAL const char T_EXPECT[] = "Expect";
ASYNCSRV_LITERAL const char T_FALSE[] = "false";
ASYNCSRV_LITERAL const char T_filename[] = "filename";
ASYNCSRV_LITERAL const char T_gzip[] = "gzip";
ASYNCSRV_LITERAL const char T_Host[] = "host";
ASYNCSRV_LITERAL const char T_HTTP_1_0[] = "HTTP/1.0";
ASYNCSRV_LITERAL const char T_HTTP_100_CONT[] = "HTTP/1.1 100 Continue\r\n\r\n";
ASYNCSRV_LITERAL const char T_id__[] = "id: ";
ASYNCSRV_LITERAL const char T_IMS[] = "If-Modified-Since";
ASYNCSRV_LITERAL const char T_INM[] = "If-None-Match";
ASYNCSRV_LITERAL const char T_inline[] = "inline";
ASYNCSRV_LITERAL const char T_keep_alive[] = "keep-alive";
ASYNCSRV_LITERAL const char T_Last_Event_ID[] = "Last-Event-ID";
ASYNCSRV_LITERAL const char T_Last_Modified[] = "Last-Modified";
ASYNCSRV_LITERAL const char T_LOCATION[] = "Location";
ASYNCSRV_LITERAL const char T_LOGIN_REQ[] = "Login Required";
ASYNCSRV_LITERAL const char T_MULTIPART_[] = "multipart/";
ASYNCSRV_LITERAL const char T_name[] = "name";
ASYNCSRV_LITERAL const char T_nc[] = "nc";
ASYNCSRV_LITERAL const char T_no_cache[] = "no-cache";
ASYNCSRV_LITERAL const char T_nonce[] = "nonce";
ASYNCSRV_LITERAL const char T_none[] = "none";
ASYNCSRV_LITERAL const char T_opaque[] = "opaque";
ASYNCSRV_LITERAL const char T_qop[] = "qop";
ASYNCSRV_LITERAL const char T_realm[] = "realm";
ASYNCSRV_LITERAL const char T_realm__[] = "realm=\"";
ASYNCSRV_LITERAL const char T_response[] = "response";
ASYNCSRV_LITERAL const char T_retry_[] = "retry: ";
ASYNCSRV_LITERAL const char T_retry_after[] = "Retry-After";
ASYNCSRV_LITERAL const char T_nn[] = "\n\n";
ASYNCSRV_LITERAL const char T_rn[] = "\r\n";
ASYNCSRV_LITERAL const char T_rnrn[] = "\r\n\r\n";
ASYNCSRV_LITERAL const char T_Server[] = "Server";
ASYNCSRV_LITERAL const char T_stale_true[] = ", stale=true";
ASYNCSRV_LITERAL const char T_Transfer_Encoding[] = "Transfer-Encoding";
ASYNCSRV_LITERAL const char T_TRUE[] = "true";
ASYNCSRV_LITERAL const char T_UPGRADE[] = "Upgrade";
ASYNCSRV_LITERAL const char T_uri[] = "uri";
ASYNCSRV_LITERAL const char T_username[] = "username";
ASYNCSRV_LITERAL const char T_hex_chars[] = "0123456789abcdef";
ASYNCSRV_LITERAL const char T_WS[] = "websocket";
ASYNCSRV_LITERAL const char T_WWW_AUTH[] = "WWW-Authenticate";
ASYNCSRV_LITERAL const char T_X_Expected_Entity_Length[] = "X-Expected-Entity-Length";
ASYNCSRV_LITERAL const char T_BOUNDARY[] = "boundary=";
static constexpr size_t T_BOUNDARY_LEN = sizeof(T_BOUNDARY) - 1;

// HTTP Methods
ASYNCSRV_LITERAL const char T_GET[] = "GET";
ASYNCSRV_LITERAL const char T_POST[] = "POST";
ASYNCSRV_LITERAL const char T_PUT[] = "PUT";
ASYNCSRV_LITERAL const char T_DELETE[] = "DELETE";
ASYNCSRV_LITERAL const char T_PATCH[] = "PATCH";
ASYNCSRV_LITERAL const char T_HEAD[] = "HEAD";
ASYNCSRV_LITERAL const char T_OPTIONS[] = "OPTIONS";
ASYNCSRV_LITERAL const char T_PROPFIND[] = "PROPFIND";
ASYNCSRV_LITERAL const char T_LOCK[] = "LOCK";
ASYNCSRV_LITERAL const char T_UNLOCK[] = "UNLOCK";
ASYNCSRV_LITERAL const char T_PROPPATCH[] = "PROPPATCH";
ASYNCSRV_LITERAL const char T_MKCOL[] = "MKCOL";
ASYNCSRV_LITERAL const char T_MOVE[] = "MOVE";
ASYNCSRV_LITERAL const char T_COPY[] = "COPY";
ASYNCSRV_LITERAL const char T_UNKNOWN[] = "UNKNOWN";
ASYNCSRV_LITERAL const char T_CONNECT[] = "CONNECT";
ASYNCSRV_LITERAL const char T_TRACE[] = "TRACE";
ASYNCSRV_LITERAL const char T_SEARCH[] = "SEARCH";
ASYNCSRV_LITERAL const char T_BIND[] = "BIND";
ASYNCSRV_LITERAL const char T_REBIND[] = "REBIND";
ASYNCSRV_LITERAL const char T_UNBIND[] = "UNBIND";
ASYNCSRV_LITERAL const char T_ACL[] = "ACL";
ASYNCSRV_LITERAL const char T_PURGE[] = "PURGE";
ASYNCSRV_LITERAL const char T_LINK[] = "LINK";
ASYNCSRV_LITERAL const char T_UNLINK[] = "UNLINK";
ASYNCSRV_LITERAL const char T_QUERY[] = "QUERY";

// Req content types
ASYNCSRV_LITERAL const char T_RCT_HTTP[] = "RCT_HTTP";
ASYNCSRV_LITERAL const char T_RCT_WS[] = "RCT_WS";
ASYNCSRV_LITERAL const char T_RCT_EVENT[] = "RCT_EVENT";
ASYNCSRV_LITERAL const char T_ERROR[] = "ERROR";

// extensions & MIME-Types
ASYNCSRV_LITERAL const char T__avif[] = ".avif";    // AVIF: Highly compressed images. Compatible with all modern browsers.
ASYNCSRV_LITERAL const char T__csv[] = ".csv";      // CSV: Data logging and configuration
ASYNCSRV_LITERAL const char T__css[] = ".css";      // CSS: Styling for web interfaces
ASYNCSRV_LITERAL const char T__gif[] = ".gif";      // GIF: Simple animations. Legacy support
ASYNCSRV_LITERAL const char T__gz[] = ".gz";        // GZ: compressed files
ASYNCSRV_LITERAL const char T__htm[] = ".htm";      // HTM: Web interface files
ASYNCSRV_LITERAL const char T__html[] = ".html";    // HTML: Web interface files
ASYNCSRV_LITERAL const char T__ico[] = ".ico";      // ICO: Favicons, system icons. Legacy support
ASYNCSRV_LITERAL const char T__jpg[] = ".jpg";      // JPEG/JPG: Photos. Legacy support
ASYNCSRV_LITERAL const char T__js[] = ".js";        // JavaScript: Interactive functionality
ASYNCSRV_LITERAL const char T__json[] = ".json";    // JSON: Data exchange format
ASYNCSRV_LITERAL const char T__mp4[] = ".mp4";      // MP4: Proprietary format. Worse compression than WEBM.
ASYNCSRV_LITERAL const char T__mjs[] = ".mjs";      // MJS: JavaScript module format
ASYNCSRV_LITERAL const char T__opus[] = ".opus";    // OPUS: High compression audio format
ASYNCSRV_LITERAL const char T__pdf[] = ".pdf";      // PDF: Universal document format
ASYNCSRV_LITERAL const char T__png[] = ".png";      // PNG: Icons, logos, transparency. Legacy support
ASYNCSRV_LITERAL const char T__svg[] = ".svg";      // SVG: Vector graphics, icons (scalable, tiny file sizes)
ASYNCSRV_LITERAL const char T__ttf[] = ".ttf";      // TTF: Font file. Legacy support
ASYNCSRV_LITERAL const char T__txt[] = ".txt";      // TXT: Plain text files
ASYNCSRV_LITERAL const char T__webm[] = ".webm";    // WebM: Video. Open source, optimized for web. Compatible with all modern browsers.
ASYNCSRV_LITERAL const char T__webp[] = ".webp";    // WebP: Highly compressed images. Compatible with all modern browsers.
ASYNCSRV_LITERAL const char T__woff[] = ".woff";    // WOFF: Font file. Legacy support
ASYNCSRV_LITERAL const char T__woff2[] = ".woff2";  // WOFF2: Better compression. Compatible with all modern browsers.
ASYNCSRV_LITERAL const char T__xml[] = ".xml";      // XML: Configuration and data files
ASYNCSRV_LITERAL const char T_application_javascript[] = "application/javascript";  // Obsolete type for JavaScript
ASYNCSRV_LITERAL const char T_application_json[] = "application/json";
ASYNCSRV_LITERAL const char T_application_msgpack[] = "application/msgpack";
ASYNCSRV_LITERAL const char T_application_octet_stream[] = "application/octet-stream";
ASYNCSRV_LITERAL const char T_application_pdf[] = "application/pdf";
ASYNCSRV_LITERAL const char T_app_xform_urlencoded[] = "application/x-www-form-urlencoded";
ASYNCSRV_LITERAL const char T_audio_opus[] = "audio/opus";
ASYNCSRV_LITERAL const char T_font_ttf[] = "font/ttf";
ASYNCSRV_LITERAL const char T_font_woff[] = "font/woff";
ASYNCSRV_LITERAL const char T_font_woff2[] = "font/woff2";
ASYNCSRV_LITERAL const char T_image_avif[] = "image/avif";
ASYNCSRV_LITERAL const char T_image_gif[] = "image/gif";
ASYNCSRV_LITERAL const char T_image_jpeg[] = "image/jpeg";
ASYNCSRV_LITERAL const char T_image_png[] = "image/png";
ASYNCSRV_LITERAL const char T_image_svg_xml[] = "image/svg+xml";
ASYNCSRV_LITERAL const char T_image_webp[] = "image/webp";
ASYNCSRV_LITERAL const char T_image_x_icon[] = "image/x-icon";
ASYNCSRV_LITERAL const char T_text_css[] = "text/css";
ASYNCSRV_LITERAL const char T_text_csv[] = "text/csv";
ASYNCSRV_LITERAL const char T_text_event_stream[] = "text/event-stream";
ASYNCSRV_LITERAL const char T_text_html[] = "text/html";
ASYNCSRV_LITERAL const char T_text_javascript[] = "text/javascript";
ASYNCSRV_LITERAL const char T_text_plain[] = "text/plain";
ASYNCSRV_LITERAL const char T_text_xml[] = "text/xml";
ASYNCSRV_LITERAL const char T_video_mp4[] = "video/mp4";
ASYNCSRV_LITERAL const char T_video_webm[] = "video/webm";

// Response codes - using DECLARE_STR macro for platform-specific storage
DECLARE_STR(T_HTTP_CODE_100, "Continue");
DECLARE_STR(T_HTTP_CODE_101, "Switching Protocols");
DECLARE_STR(T_HTTP_CODE_200, "OK");
DECLARE_STR(T_HTTP_CODE_201, "Created");
DECLARE_STR(T_HTTP_CODE_202, "Accepted");
DECLARE_STR(T_HTTP_CODE_203, "Non-Authoritative Information");
DECLARE_STR(T_HTTP_CODE_204, "No Content");
DECLARE_STR(T_HTTP_CODE_205, "Reset Content");
DECLARE_STR(T_HTTP_CODE_206, "Partial Content");
DECLARE_STR(T_HTTP_CODE_207, "Multi Status");
DECLARE_STR(T_HTTP_CODE_300, "Multiple Choices");
DECLARE_STR(T_HTTP_CODE_301, "Moved Permanently");
DECLARE_STR(T_HTTP_CODE_302, "Found");
DECLARE_STR(T_HTTP_CODE_303, "See Other");
DECLARE_STR(T_HTTP_CODE_304, "Not Modified");
DECLARE_STR(T_HTTP_CODE_305, "Use Proxy");
DECLARE_STR(T_HTTP_CODE_307, "Temporary Redirect");
DECLARE_STR(T_HTTP_CODE_400, "Bad Request");
DECLARE_STR(T_HTTP_CODE_401, "Unauthorized");
DECLARE_STR(T_HTTP_CODE_402, "Payment Required");
DECLARE_STR(T_HTTP_CODE_403, "Forbidden");
DECLARE_STR(T_HTTP_CODE_404, "Not Found");
DECLARE_STR(T_HTTP_CODE_405, "Method Not Allowed");
DECLARE_STR(T_HTTP_CODE_406, "Not Acceptable");
DECLARE_STR(T_HTTP_CODE_407, "Proxy Authentication Required");
DECLARE_STR(T_HTTP_CODE_408, "Request Time-out");
DECLARE_STR(T_HTTP_CODE_409, "Conflict");
DECLARE_STR(T_HTTP_CODE_410, "Gone");
DECLARE_STR(T_HTTP_CODE_411, "Length Required");
DECLARE_STR(T_HTTP_CODE_412, "Precondition Failed");
DECLARE_STR(T_HTTP_CODE_413, "Request Entity Too Large");
DECLARE_STR(T_HTTP_CODE_414, "Request-URI Too Large");
DECLARE_STR(T_HTTP_CODE_415, "Unsupported Media Type");
DECLARE_STR(T_HTTP_CODE_416, "Requested Range Not Satisfiable");
DECLARE_STR(T_HTTP_CODE_417, "Expectation Failed");
DECLARE_STR(T_HTTP_CODE_429, "Too Many Requests");
DECLARE_STR(T_HTTP_CODE_500, "Internal Server Error");
DECLARE_STR(T_HTTP_CODE_501, "Not Implemented");
DECLARE_STR(T_HTTP_CODE_502, "Bad Gateway");
DECLARE_STR(T_HTTP_CODE_503, "Service Unavailable");
DECLARE_STR(T_HTTP_CODE_504, "Gateway Time-out");
DECLARE_STR(T_HTTP_CODE_505, "HTTP Version Not Supported");
DECLARE_STR(T_HTTP_CODE_507, "Insufficient Storage");
DECLARE_STR(T_HTTP_CODE_ANY, "Unknown code");

ASYNCSRV_LITERAL const char *T_only_once_headers[] = {
  T_Accept_Ranges,     T_Content_Length,   T_Content_Type, T_Connection, T_CORS_ACAC, T_CORS_ACAH,     T_CORS_ACAM, T_CORS_ACAO,
  T_CORS_ACMA,         T_CORS_O,           T_Date,         T_DIGEST,     T_ETag,      T_Last_Modified, T_LOCATION,  T_retry_after,
  T_Transfer_Encoding, T_Content_Location, T_Server,       T_WWW_AUTH
};
static constexpr size_t T_only_once_headers_len = sizeof(T_only_once_headers) / sizeof(T_only_once_headers[0]);
static constexpr size_t T__GZ_LEN = sizeof(T__gz) - 1;
}  // namespace asyncsrv
