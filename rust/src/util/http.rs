// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! One JSON request to an HTTPS service, with a reply of bounded size.

use core::ffi::{CStr, c_int, c_long};

use crate::errno::{EFBIG, EHOSTUNREACH, EINVAL, ENOMEM, EPROTONOSUPPORT, ETIMEDOUT};
use crate::sys::curl::{
    CURLE_OK, CURLE_OPERATION_TIMEDOUT, CURLE_OUT_OF_MEMORY, CURLE_UNSUPPORTED_PROTOCOL,
    CURLOPT_CONNECTTIMEOUT, CURLOPT_CUSTOMREQUEST, CURLOPT_FOLLOWLOCATION, CURLOPT_HTTPGET,
    CURLOPT_NOSIGNAL, CURLOPT_PROTOCOLS_STR, CURLOPT_TIMEOUT, CURLOPT_URL, CURLOPT_USERAGENT,
    CurlCode,
};
use crate::util::curl::{Easy, SinkBuffer, Slist, sink_buffer_write};
use crate::util::tls_openssl::{tls_curl_policy, tls_curl_policy_anchor};
use openssl::x509::X509;

const CONNECT_SECONDS: c_long = 10;
const TOTAL_SECONDS: c_long = 30;

/// What the service answered: its status and a body of bounded size.
#[derive(Debug, Default)]
pub(crate) struct HttpReply {
    pub(crate) status: c_int,
    pub(crate) body: Vec<u8>,
}

fn transfer_error(result: CurlCode, sink: &SinkBuffer) -> c_int {
    if sink.too_big {
        return -EFBIG;
    }
    match result {
        CURLE_OK => 0,
        CURLE_UNSUPPORTED_PROTOCOL => -EPROTONOSUPPORT,
        CURLE_OPERATION_TIMEDOUT => -ETIMEDOUT,
        CURLE_OUT_OF_MEMORY => -ENOMEM,
        _ => -EHOSTUNREACH,
    }
}

/// One request: `method` is GET, POST, PUT or DELETE; a `body` goes as
/// application/json and may be none; a `bearer`, when set, goes as the
/// Authorization header and is scrubbed from what libcurl holds of it.
/// `ca` is the extra trust anchor, or none.
pub(crate) struct HttpRequest<'a> {
    pub(crate) method: &'a CStr,
    pub(crate) url: &'a CStr,
    pub(crate) ca: Option<&'a X509>,
    pub(crate) bearer: Option<&'a [u8]>,
    pub(crate) body: Option<&'a [u8]>,
}

/// How libcurl sends the method, with the body where there is one.
fn request_method<'a>(easy: &mut Easy<'a>, request: &HttpRequest<'a>) -> Result<(), c_int> {
    let method = request.method.to_bytes();

    if !matches!(method, b"GET" | b"POST" | b"PUT" | b"DELETE") {
        return Err(-EINVAL);
    }
    let set = match request.body {
        None => easy.set_long(CURLOPT_HTTPGET, 1),
        Some(body) => easy.set_post_fields(body),
    };
    if set != CURLE_OK || easy.set_str(CURLOPT_CUSTOMREQUEST, request.method) != CURLE_OK {
        return Err(-EINVAL);
    }
    Ok(())
}

/// The headers of `request`: the bearer's line is scrubbed once libcurl
/// has copied it, and the copy libcurl keeps with the others.
fn request_headers(request: &HttpRequest<'_>) -> Result<Slist, c_int> {
    let mut headers = Slist::default();
    let ret = headers.append(b"Content-Type: application/json");
    if ret != 0 {
        return Err(ret);
    }
    if let Some(bearer) = request.bearer {
        let mut line = [b"Authorization: Bearer ", bearer].concat();
        let ret = headers.append(&line);
        line.fill(0);
        if ret != 0 {
            return Err(ret);
        }
    }
    Ok(headers)
}

/// Send `request` under tls_curl_policy(). Only an https URL is requested
/// and no redirect is followed. The service's status and a body of at
/// most `max` bytes, whatever the status; -EINVAL for a method it does
/// not take, -EPROTONOSUPPORT for a URL that is not https, -EFBIG for a
/// reply past `max`, -ETIMEDOUT, and -EHOSTUNREACH when the service did
/// not answer for another reason.
pub(crate) fn request(request: &HttpRequest<'_>, max: usize) -> Result<HttpReply, c_int> {
    if max == 0
        || request
            .body
            .is_some_and(|body| body.len() > i32::MAX as usize)
    {
        return Err(-EINVAL);
    }
    let headers = request_headers(request)?;
    let mut sink = SinkBuffer::new(max);
    let mut easy = Easy::new()?;
    match request.ca {
        Some(anchor) => tls_curl_policy_anchor(&mut easy, anchor)?,
        None => tls_curl_policy(&mut easy, None)?,
    }
    request_method(&mut easy, request)?;
    if easy.set_str(CURLOPT_URL, request.url) != CURLE_OK
        || easy.set_str(CURLOPT_PROTOCOLS_STR, c"https") != CURLE_OK
        || easy.set_long(CURLOPT_FOLLOWLOCATION, 0) != CURLE_OK
        || easy.set_headers(&headers) != CURLE_OK
        || easy.set_str(CURLOPT_USERAGENT, c"shirudo") != CURLE_OK
        || easy.set_long(CURLOPT_NOSIGNAL, 1) != CURLE_OK
        || easy.set_long(CURLOPT_CONNECTTIMEOUT, CONNECT_SECONDS) != CURLE_OK
        || easy.set_long(CURLOPT_TIMEOUT, TOTAL_SECONDS) != CURLE_OK
        // SAFETY: sink_buffer_write() takes its data for the sink, which
        // outlives the handle and which nothing else touches while the
        // transfer runs.
        || unsafe { easy.set_write(sink_buffer_write, &raw mut sink) } != CURLE_OK
    {
        return Err(-EINVAL);
    }
    let result = easy.perform();
    let ret = transfer_error(result, &sink);
    if ret != 0 {
        return Err(ret);
    }
    let status = easy.response_code().ok_or(-EHOSTUNREACH)?;
    drop(easy);
    Ok(HttpReply {
        status: c_int::try_from(status).map_err(|_| -EHOSTUNREACH)?,
        body: sink.body,
    })
}

/// [`request`] of a POST of `body`, without a bearer.
pub(crate) fn post_json(
    url: &CStr,
    ca: Option<&X509>,
    body: &[u8],
    max: usize,
) -> Result<HttpReply, c_int> {
    request(
        &HttpRequest {
            method: c"POST",
            url,
            ca,
            bearer: None,
            body: Some(body),
        },
        max,
    )
}

#[cfg(test)]
mod tests;
