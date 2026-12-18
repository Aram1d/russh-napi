//! Bridges russh's [`SecurityKeyDevice`] to a JavaScript sign callback.

use std::convert::TryFrom;
use std::time::Duration;

use napi::bindgen_prelude::{Promise, Uint8Array};
use napi::threadsafe_function::ThreadsafeFunction;
use napi::Status;
use napi_derive::napi;
use russh::keys::sk::{
    SecurityKeyDevice, SkAssertion as RusshSkAssertion, SkAuthError, SkError,
    SkSignRequest as RusshSkSignRequest,
};
use thiserror::Error;
use tokio::sync::watch;

/// What the authenticator is asked to sign for a `sk-*` key.
#[napi(object)]
pub struct SkSignRequest {
    /// `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`
    pub algorithm: String,
    /// FIDO relying party id, normally `ssh:`
    pub application: String,
    /// Key flags from the stub (0x04 = verify-required)
    pub flags: u32,
    /// Key handle / credential id
    pub key_handle: Uint8Array,
    /// The raw SSH userauth data
    pub data: Uint8Array,
    /// SHA-256(data), the FIDO clientDataHash
    pub client_data_hash: Uint8Array,
}

/// The authenticator's answer.
#[napi(object)]
pub struct SkAssertion {
    /// Ed25519: raw 64 bytes. ECDSA: ASN.1 DER ECDSA-Sig-Value.
    pub signature: Uint8Array,
    /// Flags byte of the authenticator data (UP 0x01, UV 0x04).
    /// Must be an integer from 0 to 255, anything else is refused.
    // `f64`, not an integer type: those are filled in with JavaScript's
    // `ToUint32`, which turns `NaN` into 0 and wraps what does not fit.
    pub auth_flags: f64,
    /// Signature counter of the authenticator data.
    /// Must be an integer from 0 to 4294967295, anything else is refused.
    pub counter: f64,
}

/// `value` as an integer, if it is one from 0 to `max`.
fn integer_up_to(value: f64, max: u32) -> Option<u32> {
    // `fract()` is NaN for NaN and the infinities
    if value.fract() == 0.0 && (0.0..=f64::from(max)).contains(&value) {
        Some(value as u32)
    } else {
        None
    }
}

impl TryFrom<SkAssertion> for RusshSkAssertion {
    type Error = JsSkDeviceError;

    fn try_from(assertion: SkAssertion) -> Result<Self, Self::Error> {
        let auth_flags = integer_up_to(assertion.auth_flags, u32::from(u8::MAX)).ok_or(
            JsSkDeviceError::InvalidAssertion("authFlags must be an integer from 0 to 255"),
        )?;
        let counter = integer_up_to(assertion.counter, u32::MAX).ok_or(
            JsSkDeviceError::InvalidAssertion("counter must be an integer from 0 to 4294967295"),
        )?;
        Ok(RusshSkAssertion {
            signature: assertion.signature.to_vec(),
            auth_flags: auth_flags as u8,
            counter,
        })
    }
}

/// How long the sign callback may take, from the milliseconds JavaScript gave.
pub fn sign_timeout(milliseconds: Option<f64>) -> napi::Result<Option<Duration>> {
    let Some(milliseconds) = milliseconds else {
        return Ok(None);
    };
    if milliseconds.is_nan() || milliseconds <= 0.0 {
        return Err(napi::Error::new(
            Status::InvalidArg,
            "signTimeoutMs must be a positive number of milliseconds",
        ));
    }
    // What does not fit in a `Duration` is no limit in practice
    Ok(Some(
        Duration::try_from_secs_f64(milliseconds / 1000.0).unwrap_or(Duration::MAX),
    ))
}

/// Why [`JsSkDevice`] could not sign.
#[derive(Debug, Error)]
pub enum JsSkDeviceError {
    /// The callback threw, or the promise it returned was rejected. This is
    /// the JavaScript error itself, to be handed back to JavaScript as it is:
    /// it holds a reference to the error object, which is only released there.
    #[error("the sign callback failed: {}", .0.reason)]
    Callback(napi::Error),
    /// The callback resolved to `null`, its way of reporting a failure whose
    /// error stays in JavaScript.
    #[error("the sign callback returned no assertion")]
    NoAssertion,
    #[error("the sign callback did not answer within {} ms", .0.as_millis())]
    Timeout(Duration),
    #[error("disconnected while waiting for the sign callback")]
    Cancelled,
    #[error("{0}")]
    InvalidAssertion(&'static str),
}

/// A [`SecurityKeyDevice`] that delegates signing to a JavaScript callback.
///
/// The callback usually waits for the user (touch, PIN), for as long as the
/// user takes, and the caller holds the client lock meanwhile. So the wait is
/// bounded: it ends when `closing` becomes true (`SshClient::disconnect`) and,
/// if there is one, after `timeout`.
pub struct JsSkDevice {
    pub callback: ThreadsafeFunction<SkSignRequest, Promise<Option<SkAssertion>>>,
    pub timeout: Option<Duration>,
    pub closing: watch::Receiver<bool>,
}

impl SecurityKeyDevice for JsSkDevice {
    type Error = JsSkDeviceError;

    async fn sign(&mut self, req: RusshSkSignRequest) -> Result<RusshSkAssertion, Self::Error> {
        let request = SkSignRequest {
            algorithm: req.algorithm.to_string(),
            application: req.application,
            flags: u32::from(req.flags),
            key_handle: req.key_handle.as_bytes().to_vec().into(),
            data: req.data.into(),
            client_data_hash: req.client_data_hash.to_vec().into(),
        };

        let callback = &self.callback;
        let timeout = self.timeout;
        let closing = &mut self.closing;

        let answer = async {
            // A callback that throws fails the call, one that rejects fails the promise
            let promise = callback
                .call_async(Ok(request))
                .await
                .map_err(callback_error)?;
            promise.await.map_err(callback_error)
        };
        let answer = async {
            match timeout {
                Some(limit) => tokio::time::timeout(limit, answer)
                    .await
                    .unwrap_or(Err(JsSkDeviceError::Timeout(limit))),
                None => answer.await,
            }
        };
        // Also over when the client itself is gone (the sender was dropped)
        let closed = async {
            let _ = closing.wait_for(|closing| *closing).await;
        };

        let assertion = tokio::select! {
            biased;
            _ = closed => return Err(JsSkDeviceError::Cancelled),
            answer = answer => answer?,
        };
        RusshSkAssertion::try_from(assertion.ok_or(JsSkDeviceError::NoAssertion)?)
    }
}

/// A callback that throws something that is not an `Error` leaves no message
/// behind: give it one, for when the thrown value cannot be handed back as it is.
fn callback_error(mut error: napi::Error) -> JsSkDeviceError {
    if error.reason.is_empty() {
        error.status = Status::GenericFailure;
        error.reason = "the sign callback threw".into();
    }
    JsSkDeviceError::Callback(error)
}

/// The error `authenticatePublickeyWithSigner` rejects with.
///
/// What the callback threw or rejected with is rethrown as the same object.
/// Everything else has a message of a stable shape, `SkAuth(<kind>): <details>`.
pub fn auth_error(error: SkAuthError<JsSkDeviceError>) -> napi::Error {
    let (kind, details) = match error {
        SkAuthError::Device(JsSkDeviceError::Callback(error)) => return error,
        SkAuthError::Device(error) => {
            let kind = match error {
                JsSkDeviceError::Callback(_) => "Callback",
                JsSkDeviceError::NoAssertion => "NoAssertion",
                JsSkDeviceError::Timeout(_) => "Timeout",
                JsSkDeviceError::Cancelled => "Cancelled",
                JsSkDeviceError::InvalidAssertion(_) => "InvalidAssertion",
            };
            (kind, error.to_string())
        }
        error => {
            let kind = match error {
                SkAuthError::Signature(SkError::AuthFlagsMissing { .. }) => "AuthFlagsMissing",
                SkAuthError::Signature(SkError::VerificationFailed) => "VerificationFailed",
                SkAuthError::Signature(_) => "InvalidSignature",
                SkAuthError::KeyMismatch => "KeyMismatch",
                SkAuthError::Send(_) => "Disconnected",
                SkAuthError::Encoding(_) => "Encoding",
                SkAuthError::Device(_) => "Device",
            };
            (kind, error.to_string())
        }
    };
    napi::Error::new(Status::GenericFailure, format!("SkAuth({kind}): {details}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_integers_in_range_are_accepted() {
        assert_eq!(integer_up_to(0.0, 255), Some(0));
        assert_eq!(integer_up_to(-0.0, 255), Some(0));
        assert_eq!(integer_up_to(5.0, 255), Some(5));
        assert_eq!(integer_up_to(255.0, 255), Some(255));
        assert_eq!(integer_up_to(4294967295.0, u32::MAX), Some(u32::MAX));

        // What `ToUint32` would have turned into 0, or wrapped
        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            0.5,
            255.5,
            256.0,
            4294967296.0,
        ] {
            assert_eq!(integer_up_to(value, 255), None, "{}", value);
        }
        assert_eq!(integer_up_to(4294967296.0, u32::MAX), None);
        assert_eq!(integer_up_to(-1.0, u32::MAX), None);
        assert_eq!(integer_up_to(f64::NAN, u32::MAX), None);
    }

    #[test]
    fn sign_timeout_is_validated() {
        assert_eq!(sign_timeout(None).unwrap(), None);
        assert_eq!(
            sign_timeout(Some(1500.0)).unwrap(),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            sign_timeout(Some(0.5)).unwrap(),
            Some(Duration::from_micros(500))
        );
        assert_eq!(
            sign_timeout(Some(f64::INFINITY)).unwrap(),
            Some(Duration::MAX)
        );
        assert_eq!(sign_timeout(Some(1e300)).unwrap(), Some(Duration::MAX));
        for value in [0.0, -1.0, f64::NAN, f64::NEG_INFINITY] {
            assert!(sign_timeout(Some(value)).is_err(), "{}", value);
        }
    }
}
