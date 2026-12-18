//! Loading keys, certificates and CRLs from a URI.
//!
//! A [`Store`] reads the objects a URI refers to, one at a time. Which URI schemes are understood
//! depends on the providers that are loaded: OpenSSL itself handles `file:` URIs and plain file
//! names, and a provider can add its own schemes, for example for keys held in an HSM.
//!
//! # Examples
//!
//! Load every certificate from a PEM file:
//!
//! ```no_run
//! use openssl::store::{Store, StoreInfoType};
//!
//! let mut store = Store::open("certs.pem").unwrap();
//! store.expect(StoreInfoType::CERTIFICATE).unwrap();
//!
//! let mut certs = vec![];
//! while let Some(info) = store.load().unwrap() {
//!     if let Some(cert) = info.certificate() {
//!         certs.push(cert);
//!     }
//! }
//! ```
use crate::error::ErrorStack;
use crate::lib_ctx::LibCtxRef;
use crate::pkey::{PKey, Params, Private, Public};
use crate::x509::{X509Crl, X509};
use crate::{cvt, cvt_p};
use foreign_types::{ForeignType, ForeignTypeRef};
use libc::c_int;
use openssl_macros::corresponds;
use std::ffi::{CStr, CString};
use std::ptr;

foreign_type_and_impl_send_sync! {
    type CType = ffi::OSSL_STORE_CTX;
    fn drop = ossl_store_close;

    /// An open store, from which objects are loaded one at a time.
    pub struct Store;
    /// A reference to a [`Store`].
    pub struct StoreRef;
}

#[inline]
unsafe fn ossl_store_close(ctx: *mut ffi::OSSL_STORE_CTX) {
    ffi::OSSL_STORE_close(ctx);
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::OSSL_STORE_INFO;
    fn drop = ffi::OSSL_STORE_INFO_free;

    /// An object loaded from a [`Store`].
    pub struct StoreInfo;
    /// A reference to a [`StoreInfo`].
    pub struct StoreInfoRef;
}

/// The type of an object loaded from a [`Store`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct StoreInfoType(c_int);

impl StoreInfoType {
    /// A name that can be used as a URI to load further objects, such as a directory entry.
    pub const NAME: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_NAME);
    /// Key parameters.
    pub const PARAMS: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_PARAMS);
    /// A public key.
    pub const PUBLIC_KEY: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_PUBKEY);
    /// A private key.
    pub const PRIVATE_KEY: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_PKEY);
    /// An X.509 certificate.
    pub const CERTIFICATE: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_CERT);
    /// An X.509 certificate revocation list.
    pub const CRL: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_CRL);

    /// Constructs a `StoreInfoType` from a raw OpenSSL value.
    pub const fn from_raw(raw: c_int) -> StoreInfoType {
        StoreInfoType(raw)
    }

    /// Returns the raw OpenSSL value represented by this type.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn as_raw(&self) -> c_int {
        self.0
    }
}

impl Store {
    /// Opens the store that `uri` refers to in the default library context.
    ///
    /// No passphrase callback is installed, so loading an encrypted object fails.
    #[corresponds(OSSL_STORE_open)]
    pub fn open(uri: &str) -> Result<Store, ErrorStack> {
        ffi::init();
        let uri = CString::new(uri).unwrap();
        unsafe {
            let ctx = cvt_p(ffi::OSSL_STORE_open(
                uri.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                None,
                ptr::null_mut(),
            ))?;

            Ok(Store::from_ptr(ctx))
        }
    }

    /// Opens the store that `uri` refers to, fetching the store loader and the algorithms needed
    /// to decode the objects with the given library context and property query.
    ///
    /// If `ctx` is `None`, the default library context is used.
    ///
    /// No passphrase callback is installed, so loading an encrypted object fails.
    #[corresponds(OSSL_STORE_open_ex)]
    pub fn open_ex(
        uri: &str,
        ctx: Option<&LibCtxRef>,
        propq: Option<&str>,
    ) -> Result<Store, ErrorStack> {
        ffi::init();
        let uri = CString::new(uri).unwrap();
        let propq = propq.map(|propq| CString::new(propq).unwrap());
        unsafe {
            let ctx = cvt_p(ffi::OSSL_STORE_open_ex(
                uri.as_ptr(),
                ctx.map_or(ptr::null_mut(), ForeignTypeRef::as_ptr),
                propq.as_ref().map_or(ptr::null(), |propq| propq.as_ptr()),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                None,
                ptr::null_mut(),
            ))?;

            Ok(Store::from_ptr(ctx))
        }
    }
}

impl StoreRef {
    /// Restricts the objects returned by [`load`] to the given type.
    ///
    /// This must be called before the first call to [`load`].
    ///
    /// [`load`]: StoreRef::load
    #[corresponds(OSSL_STORE_expect)]
    pub fn expect(&mut self, expected: StoreInfoType) -> Result<(), ErrorStack> {
        unsafe { cvt(ffi::OSSL_STORE_expect(self.as_ptr(), expected.0)).map(|_| ()) }
    }

    /// Loads the next object from the store.
    ///
    /// Returns `Ok(None)` once the end of the store has been reached. An error does not have to
    /// be final: when a single object could not be loaded, later calls may return the objects
    /// that follow it. [`eof`] tells whether there is anything left to try.
    ///
    /// [`eof`]: StoreRef::eof
    #[corresponds(OSSL_STORE_load)]
    pub fn load(&mut self) -> Result<Option<StoreInfo>, ErrorStack> {
        unsafe {
            let info = ffi::OSSL_STORE_load(self.as_ptr());
            if !info.is_null() {
                return Ok(Some(StoreInfo::from_ptr(info)));
            }

            // OSSL_STORE_error is no help in telling the end of the store from a failure: OpenSSL
            // also sets that flag when it runs out of objects. A failure leaves an error on the
            // stack, the end of the store does not.
            let errors = ErrorStack::get();
            if errors.errors().is_empty() && ffi::OSSL_STORE_eof(self.as_ptr()) == 1 {
                Ok(None)
            } else {
                Err(errors)
            }
        }
    }

    /// Returns `true` if the end of the store has been reached.
    #[corresponds(OSSL_STORE_eof)]
    pub fn eof(&mut self) -> bool {
        unsafe { ffi::OSSL_STORE_eof(self.as_ptr()) == 1 }
    }
}

impl StoreInfoRef {
    /// Returns the type of the object.
    #[corresponds(OSSL_STORE_INFO_get_type)]
    pub fn info_type(&self) -> StoreInfoType {
        unsafe { StoreInfoType(ffi::OSSL_STORE_INFO_get_type(self.as_ptr())) }
    }

    /// Returns the name, if the object is a [`StoreInfoType::NAME`] and the name is valid UTF-8.
    #[corresponds(OSSL_STORE_INFO_get0_NAME)]
    pub fn name(&self) -> Option<&str> {
        if self.info_type() != StoreInfoType::NAME {
            return None;
        }
        unsafe {
            let name = ffi::OSSL_STORE_INFO_get0_NAME(self.as_ptr());
            if name.is_null() {
                None
            } else {
                CStr::from_ptr(name).to_str().ok()
            }
        }
    }

    /// Returns the key parameters, if the object is a [`StoreInfoType::PARAMS`].
    #[corresponds(OSSL_STORE_INFO_get1_PARAMS)]
    pub fn params(&self) -> Option<PKey<Params>> {
        if self.info_type() != StoreInfoType::PARAMS {
            return None;
        }
        unsafe {
            cvt_p(ffi::OSSL_STORE_INFO_get1_PARAMS(self.as_ptr()))
                .ok()
                .map(|p| PKey::from_ptr(p))
        }
    }

    /// Returns the public key, if the object is a [`StoreInfoType::PUBLIC_KEY`].
    #[corresponds(OSSL_STORE_INFO_get1_PUBKEY)]
    pub fn public_key(&self) -> Option<PKey<Public>> {
        if self.info_type() != StoreInfoType::PUBLIC_KEY {
            return None;
        }
        unsafe {
            cvt_p(ffi::OSSL_STORE_INFO_get1_PUBKEY(self.as_ptr()))
                .ok()
                .map(|p| PKey::from_ptr(p))
        }
    }

    /// Returns the private key, if the object is a [`StoreInfoType::PRIVATE_KEY`].
    #[corresponds(OSSL_STORE_INFO_get1_PKEY)]
    pub fn private_key(&self) -> Option<PKey<Private>> {
        if self.info_type() != StoreInfoType::PRIVATE_KEY {
            return None;
        }
        unsafe {
            cvt_p(ffi::OSSL_STORE_INFO_get1_PKEY(self.as_ptr()))
                .ok()
                .map(|p| PKey::from_ptr(p))
        }
    }

    /// Returns the certificate, if the object is a [`StoreInfoType::CERTIFICATE`].
    #[corresponds(OSSL_STORE_INFO_get1_CERT)]
    pub fn certificate(&self) -> Option<X509> {
        if self.info_type() != StoreInfoType::CERTIFICATE {
            return None;
        }
        unsafe {
            cvt_p(ffi::OSSL_STORE_INFO_get1_CERT(self.as_ptr()))
                .ok()
                .map(|p| X509::from_ptr(p))
        }
    }

    /// Returns the certificate revocation list, if the object is a [`StoreInfoType::CRL`].
    #[corresponds(OSSL_STORE_INFO_get1_CRL)]
    pub fn crl(&self) -> Option<X509Crl> {
        if self.info_type() != StoreInfoType::CRL {
            return None;
        }
        unsafe {
            cvt_p(ffi::OSSL_STORE_INFO_get1_CRL(self.as_ptr()))
                .ok()
                .map(|p| X509Crl::from_ptr(p))
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    // OpenSSL can fail to decode a key when several threads use a store for the first time at
    // the same moment, so these tests do not run in parallel.
    static LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> MutexGuard<'static, ()> {
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn test_file(name: &str) -> String {
        format!("{}/test/{}", env!("CARGO_MANIFEST_DIR"), name)
    }

    fn load_all(store: &mut StoreRef) -> Vec<StoreInfo> {
        let mut infos = vec![];
        while let Some(info) = store.load().unwrap() {
            infos.push(info);
        }
        infos
    }

    #[test]
    fn load_certificate() {
        let _guard = lock();
        let mut store = Store::open(&test_file("cert.pem")).unwrap();
        let infos = load_all(&mut store);
        assert!(store.eof());

        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].info_type(), StoreInfoType::CERTIFICATE);
        let expected = X509::from_pem(include_bytes!("../test/cert.pem")).unwrap();
        let cert = infos[0].certificate().unwrap();
        assert_eq!(cert.to_der().unwrap(), expected.to_der().unwrap());
        assert!(infos[0].private_key().is_none());
        assert!(infos[0].public_key().is_none());
        assert!(infos[0].params().is_none());
        assert!(infos[0].crl().is_none());
        assert!(infos[0].name().is_none());
    }

    #[test]
    fn load_certificate_chain() {
        let _guard = lock();
        let mut store = Store::open(&test_file("certs.pem")).unwrap();
        let infos = load_all(&mut store);

        let expected = X509::stack_from_pem(include_bytes!("../test/certs.pem")).unwrap();
        assert_eq!(infos.len(), expected.len());
        for (info, expected) in infos.iter().zip(&expected) {
            let cert = info.certificate().unwrap();
            assert_eq!(cert.to_der().unwrap(), expected.to_der().unwrap());
        }
    }

    #[test]
    fn load_private_key() {
        let _guard = lock();
        let mut store = Store::open(&test_file("rsa.pem")).unwrap();
        let infos = load_all(&mut store);

        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].info_type(), StoreInfoType::PRIVATE_KEY);
        let expected = PKey::private_key_from_pem(include_bytes!("../test/rsa.pem")).unwrap();
        let key = infos[0].private_key().unwrap();
        assert!(key.public_eq(&expected));
        assert!(infos[0].certificate().is_none());
    }

    #[test]
    fn load_public_key() {
        let _guard = lock();
        let mut store = Store::open(&test_file("rsa.pem.pub")).unwrap();
        let infos = load_all(&mut store);

        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].info_type(), StoreInfoType::PUBLIC_KEY);
        let expected = PKey::public_key_from_pem(include_bytes!("../test/rsa.pem.pub")).unwrap();
        assert!(infos[0].public_key().unwrap().public_eq(&expected));
    }

    #[test]
    fn load_crl() {
        let _guard = lock();
        let mut store = Store::open(&test_file("test.crl")).unwrap();
        let infos = load_all(&mut store);

        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].info_type(), StoreInfoType::CRL);
        let expected = X509Crl::from_der(include_bytes!("../test/test.crl")).unwrap();
        let crl = infos[0].crl().unwrap();
        assert_eq!(crl.to_der().unwrap(), expected.to_der().unwrap());
    }

    #[test]
    fn expect_filters_by_type() {
        let _guard = lock();
        let mut store = Store::open(&test_file("cert.pem")).unwrap();
        store.expect(StoreInfoType::PRIVATE_KEY).unwrap();
        assert!(load_all(&mut store).is_empty());

        let mut store = Store::open(&test_file("cert.pem")).unwrap();
        store.expect(StoreInfoType::CERTIFICATE).unwrap();
        assert_eq!(load_all(&mut store).len(), 1);
    }

    #[test]
    fn open_ex_default_context() {
        let _guard = lock();
        let mut store = Store::open_ex(&test_file("cert.pem"), None, None).unwrap();
        assert_eq!(load_all(&mut store).len(), 1);
    }

    #[test]
    fn open_ex_library_context() {
        let _guard = lock();
        let ctx = crate::lib_ctx::LibCtx::new().unwrap();
        let mut store = Store::open_ex(
            &test_file("cert.pem"),
            Some(&ctx),
            Some("?provider=default"),
        )
        .unwrap();
        assert_eq!(load_all(&mut store).len(), 1);
    }

    #[test]
    fn open_missing_file() {
        let _guard = lock();
        assert!(Store::open(&test_file("does-not-exist.pem")).is_err());
    }

    #[test]
    fn open_unknown_scheme() {
        let _guard = lock();
        assert!(Store::open("no-such-scheme:object").is_err());
    }
}
