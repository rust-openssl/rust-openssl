//! SMIME implementation using CMS
//!
//! CMS (PKCS#7) is an encryption standard.  It allows signing and encrypting data using
//! X.509 certificates.  The OpenSSL implementation of CMS is used in email encryption
//! generated from a `Vec` of bytes.  This `Vec` follows the smime protocol standards.
//! Data accepted by this module will be smime type `enveloped-data`.

use bitflags::bitflags;
use foreign_types::{ForeignType, ForeignTypeRef, Opaque};
use libc::{c_int, c_uint};
use std::io;
use std::marker::PhantomData;
use std::mem;
use std::ptr;

use crate::asn1::Asn1ObjectRef;
use crate::bio::{MemBio, MemBioSlice};
use crate::error::ErrorStack;
use crate::hash::MessageDigest;
use crate::nid::Nid;
use crate::pkey::{HasPrivate, PKeyRef};
use crate::stack::{Stack, StackRef};
use crate::symm::Cipher;
use crate::util::ForeignTypeRefExt;
use crate::x509::{store::X509StoreRef, X509AlgorithmRef, X509Ref, X509};
use crate::{cvt, cvt_n, cvt_p};
use openssl_macros::corresponds;

bitflags! {
    #[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    #[repr(transparent)]
    pub struct CMSOptions : c_uint {
        const TEXT = ffi::CMS_TEXT;
        const CMS_NOCERTS = ffi::CMS_NOCERTS;
        const NO_CONTENT_VERIFY = ffi::CMS_NO_CONTENT_VERIFY;
        const NO_ATTR_VERIFY = ffi::CMS_NO_ATTR_VERIFY;
        const NOSIGS = ffi::CMS_NOSIGS;
        const NOINTERN = ffi::CMS_NOINTERN;
        const NO_SIGNER_CERT_VERIFY = ffi::CMS_NO_SIGNER_CERT_VERIFY;
        const NOVERIFY = ffi::CMS_NOVERIFY;
        const DETACHED = ffi::CMS_DETACHED;
        const BINARY = ffi::CMS_BINARY;
        const NOATTR = ffi::CMS_NOATTR;
        const NOSMIMECAP = ffi::CMS_NOSMIMECAP;
        const NOOLDMIMETYPE = ffi::CMS_NOOLDMIMETYPE;
        const CRLFEOL = ffi::CMS_CRLFEOL;
        const STREAM = ffi::CMS_STREAM;
        const NOCRL = ffi::CMS_NOCRL;
        const PARTIAL = ffi::CMS_PARTIAL;
        const REUSE_DIGEST = ffi::CMS_REUSE_DIGEST;
        const USE_KEYID = ffi::CMS_USE_KEYID;
        const DEBUG_DECRYPT = ffi::CMS_DEBUG_DECRYPT;
        const KEY_PARAM = ffi::CMS_KEY_PARAM;
        const ASCIICRLF = ffi::CMS_ASCIICRLF;
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::CMS_ContentInfo;
    fn drop = ffi::CMS_ContentInfo_free;

    /// High level CMS wrapper
    ///
    /// CMS supports nesting various types of data, including signatures, certificates,
    /// encrypted data, smime messages (encrypted email), and data digest.  The ContentInfo
    /// content type is the encapsulation of all those content types.  [`RFC 5652`] describes
    /// CMS and OpenSSL follows this RFC's implementation.
    ///
    /// [`RFC 5652`]: https://tools.ietf.org/html/rfc5652#page-6
    pub struct CmsContentInfo;
    /// Reference to [`CMSContentInfo`]
    ///
    /// [`CMSContentInfo`]:struct.CmsContentInfo.html
    pub struct CmsContentInfoRef;
}

/// Reference to a CMS `SignerInfo` structure.
///
/// A `CmsSignerInfoRef` is owned by its parent [`CmsContentInfo`].
pub struct CmsSignerInfoRef(Opaque);

impl ForeignTypeRef for CmsSignerInfoRef {
    type CType = ffi::CMS_SignerInfo;
}

unsafe impl Send for CmsSignerInfoRef {}
unsafe impl Sync for CmsSignerInfoRef {}

impl CmsSignerInfoRef {
    /// Returns `true` if the signer identifier of this `SignerInfo` matches `cert`
    /// (supporting both `IssuerAndSerialNumber` and `SubjectKeyIdentifier`).
    #[corresponds(CMS_SignerInfo_cert_cmp)]
    pub fn matches_cert(&self, cert: &X509Ref) -> bool {
        unsafe { ffi::CMS_SignerInfo_cert_cmp(self.as_ptr(), cert.as_ptr()) == 0 }
    }

    /// Returns the digest algorithm used by this signer.
    #[corresponds(CMS_SignerInfo_get0_algs)]
    pub fn digest_algorithm(&self) -> Option<&X509AlgorithmRef> {
        unsafe {
            let mut pdig = ptr::null_mut();
            ffi::CMS_SignerInfo_get0_algs(
                self.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut pdig,
                ptr::null_mut(),
            );
            X509AlgorithmRef::from_const_ptr_opt(pdig)
        }
    }

    /// Returns the signature algorithm used by this signer.
    #[corresponds(CMS_SignerInfo_get0_algs)]
    pub fn signature_algorithm(&self) -> Option<&X509AlgorithmRef> {
        unsafe {
            let mut psig = ptr::null_mut();
            ffi::CMS_SignerInfo_get0_algs(
                self.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut psig,
            );
            X509AlgorithmRef::from_const_ptr_opt(psig)
        }
    }

    /// Returns the number of signed attributes, or `None` if signed attributes are absent.
    #[corresponds(CMS_signed_get_attr_count)]
    pub fn signed_attr_count(&self) -> Option<usize> {
        let count = unsafe { ffi::CMS_signed_get_attr_count(self.as_ptr()) };
        usize::try_from(count).ok()
    }

    /// Associates `cert` with this `SignerInfo` for verification.
    #[corresponds(CMS_SignerInfo_set1_signer_cert)]
    pub fn set_signer_cert(&mut self, cert: &X509Ref) {
        unsafe {
            ffi::CMS_SignerInfo_set1_signer_cert(self.as_ptr(), cert.as_ptr());
        }
    }

    /// Verifies the signature over the signed attributes of this `SignerInfo`.
    ///
    /// Requires a signer certificate to have been associated (e.g. via
    /// [`CmsSignerInfoRef::set_signer_cert`]) and signed attributes to be present
    /// (`signed_attr_count().is_some()`).
    ///
    /// # Security
    ///
    /// This method only verifies the signature over `signedAttrs`; callers must also call
    /// [`CmsSignerInfoRef::verify_content`] against a drained [`CmsContentBio`] to verify that
    /// the content digest matches the `messageDigest` signed attribute.
    #[corresponds(CMS_SignerInfo_verify)]
    pub fn verify(&mut self) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::CMS_SignerInfo_verify(self.as_ptr()))?;
            Ok(())
        }
    }

    /// Verifies the content digest (when signed attributes are present) or direct content
    /// signature (when signed attributes are absent) against a drained [`CmsContentBio`].
    ///
    /// # Security
    ///
    /// - When signed attributes are present (`signed_attr_count().is_some()`), OpenSSL's
    ///   `CMS_SignerInfo_verify_content` **does not verify any cryptographic signature or use
    ///   the signer certificate's public key** — it only compares the content digest in `chain`
    ///   against the `messageDigest` attribute inside `signedAttrs` (and can succeed even if
    ///   `set_signer_cert` was never called or the signature bytes are forged). Callers **must**
    ///   call **both** [`CmsSignerInfoRef::verify`] and [`CmsSignerInfoRef::verify_content`].
    /// - When signed attributes are absent (`signed_attr_count().is_none()`), this method
    ///   directly verifies the cryptographic signature over the content digest using the signer
    ///   certificate's public key (and `verify()` is not applicable).
    /// - Neither method checks whether the certificate matches the `SignerInfo`'s
    ///   `SignerIdentifier` (use [`CmsSignerInfoRef::matches_cert`]) nor performs X.509
    ///   certificate chain, trust store, validity period, or key-usage validation.
    #[corresponds(CMS_SignerInfo_verify_content)]
    pub fn verify_content(&mut self, chain: &CmsContentBio<'_>) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::CMS_SignerInfo_verify_content(self.as_ptr(), chain.0))?;
            Ok(())
        }
    }
}

/// Owned CMS content BIO chain returned by [`CmsContentInfoRef::data_init_detached`].
///
/// Pulling bytes through this BIO (via [`std::io::Read`] or [`CmsContentBio::drain`]) feeds the
/// detached content through the internal digest filters so that
/// [`CmsSignerInfoRef::verify_content`] can verify the content digest or signature.
pub struct CmsContentBio<'a>(*mut ffi::BIO, PhantomData<&'a [u8]>);

impl Drop for CmsContentBio<'_> {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl CmsContentBio<'_> {
    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, ErrorStack> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(c_int::MAX as usize) as c_int;
        let n = unsafe { ffi::BIO_read(self.0, buf.as_mut_ptr() as *mut _, len) };
        cvt_n(n).map(|n| n as usize)
    }

    /// Reads and discards all remaining bytes from this BIO chain, updating its digest filters.
    pub fn drain(&mut self) -> Result<(), ErrorStack> {
        let mut buf = [0u8; 4096];
        while self.read_chunk(&mut buf)? != 0 {}
        Ok(())
    }
}

impl io::Read for CmsContentBio<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_chunk(buf).map_err(io::Error::from)
    }
}

impl CmsContentInfoRef {
    /// Given the sender's private key, `pkey` and the recipient's certificate, `cert`,
    /// decrypt the data in `self`.
    #[corresponds(CMS_decrypt)]
    pub fn decrypt<T>(&self, pkey: &PKeyRef<T>, cert: &X509) -> Result<Vec<u8>, ErrorStack>
    where
        T: HasPrivate,
    {
        unsafe {
            let pkey = pkey.as_ptr();
            let cert = cert.as_ptr();
            let out = MemBio::new()?;

            cvt(ffi::CMS_decrypt(
                self.as_ptr(),
                pkey,
                cert,
                ptr::null_mut(),
                out.as_ptr(),
                0,
            ))?;

            Ok(out.get_buf().to_owned())
        }
    }

    /// Given the sender's private key, `pkey`,
    /// decrypt the data in `self` without validating the recipient certificate.
    ///
    /// *Warning*: Not checking the recipient certificate may leave you vulnerable to Bleichenbacher's attack on PKCS#1 v1.5 RSA padding.
    #[corresponds(CMS_decrypt)]
    // FIXME merge into decrypt
    pub fn decrypt_without_cert_check<T>(&self, pkey: &PKeyRef<T>) -> Result<Vec<u8>, ErrorStack>
    where
        T: HasPrivate,
    {
        unsafe {
            let pkey = pkey.as_ptr();
            let out = MemBio::new()?;

            cvt(ffi::CMS_decrypt(
                self.as_ptr(),
                pkey,
                ptr::null_mut(),
                ptr::null_mut(),
                out.as_ptr(),
                0,
            ))?;

            Ok(out.get_buf().to_owned())
        }
    }

    to_der! {
        /// Serializes this CmsContentInfo using DER.
        #[corresponds(i2d_CMS_ContentInfo)]
        to_der,
        ffi::i2d_CMS_ContentInfo
    }

    to_pem! {
        /// Serializes this CmsContentInfo using DER.
        #[corresponds(PEM_write_bio_CMS)]
        to_pem,
        ffi::PEM_write_bio_CMS
    }

    /// Returns the content type OID of this `CmsContentInfo`.
    #[corresponds(CMS_get0_type)]
    pub fn content_type(&self) -> &Asn1ObjectRef {
        unsafe {
            let ptr = ffi::CMS_get0_type(self.as_ptr());
            Asn1ObjectRef::from_const_ptr_opt(ptr).expect("CMS content type must not be null")
        }
    }

    /// Returns the encapsulated content type OID (`encapContentInfo.eContentType`), if present.
    ///
    /// Returns `None` for CMS types that have no encapsulated content type (such as plain `Data`)
    /// or when the field is unset.
    #[corresponds(CMS_get0_eContentType)]
    pub fn e_content_type(&self) -> Option<&Asn1ObjectRef> {
        unsafe {
            let ptr = ffi::CMS_get0_eContentType(self.as_ptr());
            Asn1ObjectRef::from_const_ptr_opt(ptr)
        }
    }

    /// Returns `true` if the CMS content is detached (not embedded in the structure).
    #[corresponds(CMS_is_detached)]
    pub fn is_detached(&self) -> Result<bool, ErrorStack> {
        unsafe { cvt_n(ffi::CMS_is_detached(self.as_ptr())).map(|v| v == 1) }
    }

    /// Returns the certificates embedded in this `CmsContentInfo`.
    ///
    /// Returns an empty `Stack` if no certificates are present.
    ///
    /// Because OpenSSL's `CMS_get1_certs` returns `NULL` both when no certificates are present
    /// and on error, this method inspects the thread-local OpenSSL error stack to distinguish
    /// between the two cases.
    #[corresponds(CMS_get1_certs)]
    pub fn certs(&self) -> Result<Stack<X509>, ErrorStack> {
        unsafe {
            let ptr = ffi::CMS_get1_certs(self.as_ptr());
            if ptr.is_null() {
                let err = ErrorStack::get();
                if err.errors().is_empty() {
                    Stack::new()
                } else {
                    Err(err)
                }
            } else {
                Ok(Stack::from_ptr(ptr))
            }
        }
    }

    /// Returns the `SignerInfo` structures in this `CmsContentInfo`.
    ///
    /// Returns an empty `Vec` if this is not a `SignedData` structure or has no signers.
    #[corresponds(CMS_get0_SignerInfos)]
    pub fn signer_infos(&self) -> Vec<&CmsSignerInfoRef> {
        if self.content_type().nid() != Nid::PKCS7_SIGNED {
            return Vec::new();
        }
        unsafe {
            let sk = ffi::CMS_get0_SignerInfos(self.as_ptr());
            if sk.is_null() {
                return Vec::new();
            }
            let sk = sk as *const ffi::OPENSSL_STACK;
            let len = ffi::OPENSSL_sk_num(sk);
            if len <= 0 {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(len as usize);
            for i in 0..len {
                let si = ffi::OPENSSL_sk_value(sk, i) as *mut ffi::CMS_SignerInfo;
                assert!(
                    !si.is_null(),
                    "CMS SignerInfo stack element must not be null"
                );
                out.push(CmsSignerInfoRef::from_ptr(si));
            }
            out
        }
    }

    /// Returns mutable references to the `SignerInfo` structures in this `CmsContentInfo`.
    ///
    /// Returns an empty `Vec` if this is not a `SignedData` structure or has no signers.
    #[corresponds(CMS_get0_SignerInfos)]
    pub fn signer_infos_mut(&mut self) -> Vec<&mut CmsSignerInfoRef> {
        if self.content_type().nid() != Nid::PKCS7_SIGNED {
            return Vec::new();
        }
        unsafe {
            let sk = ffi::CMS_get0_SignerInfos(self.as_ptr());
            if sk.is_null() {
                return Vec::new();
            }
            let sk = sk as *const ffi::OPENSSL_STACK;
            let len = ffi::OPENSSL_sk_num(sk);
            if len <= 0 {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(len as usize);
            for i in 0..len {
                let si = ffi::OPENSSL_sk_value(sk, i) as *mut ffi::CMS_SignerInfo;
                assert!(
                    !si.is_null(),
                    "CMS SignerInfo stack element must not be null"
                );
                out.push(CmsSignerInfoRef::from_ptr_mut(si));
            }
            out
        }
    }

    /// Initializes a BIO chain for reading and digesting detached CMS content `data`.
    ///
    /// Supports detached `SignedData` and `DigestedData` CMS structures. The returned
    /// [`CmsContentBio`] borrows only `data` (not `self`), allowing mutable access to `self`
    /// (such as [`CmsContentInfoRef::signer_infos_mut`]) while the BIO chain is live.
    ///
    /// Returns an error if `self` is not a detached `SignedData` or `DigestedData` structure, or
    /// if no digest BIOs can be initialized (for example, a `SignedData` with no signers).
    #[corresponds(CMS_dataInit)]
    pub fn data_init_detached<'a>(
        &mut self,
        data: &'a [u8],
    ) -> Result<CmsContentBio<'a>, ErrorStack> {
        if !matches!(
            self.content_type().nid(),
            Nid::PKCS7_SIGNED | Nid::PKCS7_DIGEST
        ) {
            return Err(ErrorStack::internal_error(
                "CMS content type does not support detached digest verification",
            ));
        }
        if !self.is_detached()? {
            return Err(ErrorStack::internal_error(
                "detached data provided for non-detached CMS",
            ));
        }
        unsafe {
            let icont = MemBioSlice::new(data)?;
            let chain = cvt_p(ffi::CMS_dataInit(self.as_ptr(), icont.as_ptr()))?;
            // On success, BIO_push transfers ownership of `icont` into `chain`, so
            // `BIO_free_all(chain)` will free both. On failure above, OpenSSL does not
            // free a caller-supplied `icont`, so `icont` drops normally.
            mem::forget(icont);
            Ok(CmsContentBio(chain, PhantomData))
        }
    }

    /// Adds a signer to this `CmsContentInfo`.
    #[corresponds(CMS_add1_signer)]
    pub fn add_signer<T: HasPrivate>(
        &mut self,
        cert: &X509Ref,
        pkey: &PKeyRef<T>,
        md: Option<MessageDigest>,
        flags: CMSOptions,
    ) -> Result<&mut CmsSignerInfoRef, ErrorStack> {
        unsafe {
            let md = md.map_or(ptr::null(), |m| m.as_ptr());
            let si = cvt_p(ffi::CMS_add1_signer(
                self.as_ptr(),
                cert.as_ptr(),
                pkey.as_ptr(),
                md,
                flags.bits(),
            ))?;
            Ok(CmsSignerInfoRef::from_ptr_mut(si))
        }
    }

    /// Adds a certificate to this `CmsContentInfo`.
    #[corresponds(CMS_add1_cert)]
    pub fn add_cert(&mut self, cert: &X509Ref) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::CMS_add1_cert(self.as_ptr(), cert.as_ptr()))?;
            Ok(())
        }
    }

    /// Finalizes a `CmsContentInfo` structure with `data` and `flags`.
    #[corresponds(CMS_final)]
    pub fn final_data(&mut self, data: &[u8], flags: CMSOptions) -> Result<(), ErrorStack> {
        unsafe {
            let data_bio = MemBioSlice::new(data)?;
            cvt(ffi::CMS_final(
                self.as_ptr(),
                data_bio.as_ptr(),
                ptr::null_mut(),
                flags.bits(),
            ))?;
            Ok(())
        }
    }
}

impl CmsContentInfo {
    /// Parses a smime formatted `vec` of bytes into a `CmsContentInfo`.
    #[corresponds(SMIME_read_CMS)]
    pub fn smime_read_cms(smime: &[u8]) -> Result<CmsContentInfo, ErrorStack> {
        unsafe {
            let bio = MemBioSlice::new(smime)?;

            let cms = cvt_p(ffi::SMIME_read_CMS(bio.as_ptr(), ptr::null_mut()))?;

            Ok(CmsContentInfo::from_ptr(cms))
        }
    }

    from_der! {
        /// Deserializes a DER-encoded ContentInfo structure.
        #[corresponds(d2i_CMS_ContentInfo)]
        from_der,
        CmsContentInfo,
        ffi::d2i_CMS_ContentInfo
    }

    from_pem! {
        /// Deserializes a PEM-encoded ContentInfo structure.
        #[corresponds(PEM_read_bio_CMS)]
        from_pem,
        CmsContentInfo,
        ffi::PEM_read_bio_CMS
    }

    /// Given a signing cert `signcert`, private key `pkey`, a certificate stack `certs`,
    /// data `data` and flags `flags`, create a CmsContentInfo struct.
    ///
    /// All arguments are optional.
    #[corresponds(CMS_sign)]
    pub fn sign<T>(
        signcert: Option<&X509Ref>,
        pkey: Option<&PKeyRef<T>>,
        certs: Option<&StackRef<X509>>,
        data: Option<&[u8]>,
        flags: CMSOptions,
    ) -> Result<CmsContentInfo, ErrorStack>
    where
        T: HasPrivate,
    {
        unsafe {
            let signcert = signcert.map_or(ptr::null_mut(), |p| p.as_ptr());
            let pkey = pkey.map_or(ptr::null_mut(), |p| p.as_ptr());
            let data_bio = match data {
                Some(data) => Some(MemBioSlice::new(data)?),
                None => None,
            };
            let data_bio_ptr = data_bio.as_ref().map_or(ptr::null_mut(), |p| p.as_ptr());
            let certs = certs.map_or(ptr::null_mut(), |p| p.as_ptr());

            let cms = cvt_p(ffi::CMS_sign(
                signcert,
                pkey,
                certs,
                data_bio_ptr,
                flags.bits(),
            ))?;

            Ok(CmsContentInfo::from_ptr(cms))
        }
    }

    /// Given a certificate stack `certs`, data `data`, cipher `cipher` and flags `flags`,
    /// create a CmsContentInfo struct.
    ///
    #[corresponds(CMS_encrypt)]
    pub fn encrypt(
        certs: &StackRef<X509>,
        data: &[u8],
        cipher: Cipher,
        flags: CMSOptions,
    ) -> Result<CmsContentInfo, ErrorStack> {
        unsafe {
            let data_bio = MemBioSlice::new(data)?;

            let cms = cvt_p(ffi::CMS_encrypt(
                certs.as_ptr(),
                data_bio.as_ptr(),
                cipher.as_ptr(),
                flags.bits(),
            ))?;

            Ok(CmsContentInfo::from_ptr(cms))
        }
    }

    /// Verify this CmsContentInfo's signature,
    /// This will search the 'certs' list for the signing certificate.
    /// Additional certificates, needed for building the certificate chain, may be
    /// given in 'store' as well as additional CRLs.
    /// A detached signature may be passed in `detached_data`. The signed content
    /// without signature, will be copied into output_data if it is present.
    ///
    #[corresponds(CMS_verify)]
    pub fn verify(
        &mut self,
        certs: Option<&StackRef<X509>>,
        store: Option<&X509StoreRef>,
        detached_data: Option<&[u8]>,
        output_data: Option<&mut Vec<u8>>,
        flags: CMSOptions,
    ) -> Result<(), ErrorStack> {
        unsafe {
            let certs_ptr = certs.map_or(ptr::null_mut(), |p| p.as_ptr());
            let store_ptr = store.map_or(ptr::null_mut(), |p| p.as_ptr());
            let detached_data_bio = match detached_data {
                Some(data) => Some(MemBioSlice::new(data)?),
                None => None,
            };
            let detached_data_bio_ptr = detached_data_bio
                .as_ref()
                .map_or(ptr::null_mut(), |p| p.as_ptr());
            let out_bio = MemBio::new()?;

            cvt(ffi::CMS_verify(
                self.as_ptr(),
                certs_ptr,
                store_ptr,
                detached_data_bio_ptr,
                out_bio.as_ptr(),
                flags.bits(),
            ))?;

            if let Some(data) = output_data {
                data.clear();
                data.extend_from_slice(out_bio.get_buf());
            };

            Ok(())
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::pkcs12::Pkcs12;
    use crate::pkey::PKey;
    use crate::stack::Stack;
    use crate::x509::{
        store::{X509Store, X509StoreBuilder},
        X509,
    };

    #[test]
    fn cms_encrypt_decrypt() {
        #[cfg(ossl300)]
        let _provider = crate::provider::Provider::try_load(None, "legacy", true).unwrap();

        // load cert with public key only
        let pub_cert_bytes = include_bytes!("../test/cms_pubkey.der");
        let pub_cert = X509::from_der(pub_cert_bytes).expect("failed to load pub cert");

        // load cert with private key
        let priv_cert_bytes = include_bytes!("../test/cms.p12");
        let priv_cert = Pkcs12::from_der(priv_cert_bytes).expect("failed to load priv cert");
        let priv_cert = priv_cert
            .parse2("mypass")
            .expect("failed to parse priv cert");

        // encrypt cms message using public key cert
        let input = String::from("My Message");
        let mut cert_stack = Stack::new().expect("failed to create stack");
        cert_stack
            .push(pub_cert)
            .expect("failed to add pub cert to stack");

        let encrypt = CmsContentInfo::encrypt(
            &cert_stack,
            input.as_bytes(),
            Cipher::des_ede3_cbc(),
            CMSOptions::empty(),
        )
        .expect("failed create encrypted cms");

        // decrypt cms message using private key cert (DER)
        {
            let encrypted_der = encrypt.to_der().expect("failed to create der from cms");
            let decrypt =
                CmsContentInfo::from_der(&encrypted_der).expect("failed read cms from der");

            let decrypt_with_cert_check = decrypt
                .decrypt(
                    priv_cert.pkey.as_ref().unwrap(),
                    priv_cert.cert.as_ref().unwrap(),
                )
                .expect("failed to decrypt cms");
            let decrypt_with_cert_check = String::from_utf8(decrypt_with_cert_check)
                .expect("failed to create string from cms content");

            let decrypt_without_cert_check = decrypt
                .decrypt_without_cert_check(priv_cert.pkey.as_ref().unwrap())
                .expect("failed to decrypt cms");
            let decrypt_without_cert_check = String::from_utf8(decrypt_without_cert_check)
                .expect("failed to create string from cms content");

            assert_eq!(input, decrypt_with_cert_check);
            assert_eq!(input, decrypt_without_cert_check);
        }

        // decrypt cms message using private key cert (PEM)
        {
            let encrypted_pem = encrypt.to_pem().expect("failed to create pem from cms");
            let decrypt =
                CmsContentInfo::from_pem(&encrypted_pem).expect("failed read cms from pem");

            let decrypt_with_cert_check = decrypt
                .decrypt(
                    priv_cert.pkey.as_ref().unwrap(),
                    priv_cert.cert.as_ref().unwrap(),
                )
                .expect("failed to decrypt cms");
            let decrypt_with_cert_check = String::from_utf8(decrypt_with_cert_check)
                .expect("failed to create string from cms content");

            let decrypt_without_cert_check = decrypt
                .decrypt_without_cert_check(priv_cert.pkey.as_ref().unwrap())
                .expect("failed to decrypt cms");
            let decrypt_without_cert_check = String::from_utf8(decrypt_without_cert_check)
                .expect("failed to create string from cms content");

            assert_eq!(input, decrypt_with_cert_check);
            assert_eq!(input, decrypt_without_cert_check);
        }
    }

    fn cms_sign_verify_generic_helper(is_detached: bool) {
        // load cert with private key
        let cert_bytes = include_bytes!("../test/cert.pem");
        let cert = X509::from_pem(cert_bytes).expect("failed to load cert.pem");

        let key_bytes = include_bytes!("../test/key.pem");
        let key = PKey::private_key_from_pem(key_bytes).expect("failed to load key.pem");

        let root_bytes = include_bytes!("../test/root-ca.pem");
        let root = X509::from_pem(root_bytes).expect("failed to load root-ca.pem");

        // sign cms message using public key cert
        let data = b"Hello world!";

        let (opt, ext_data): (CMSOptions, Option<&[u8]>) = if is_detached {
            (CMSOptions::DETACHED | CMSOptions::BINARY, Some(data))
        } else {
            (CMSOptions::empty(), None)
        };

        let mut cms = CmsContentInfo::sign(Some(&cert), Some(&key), None, Some(data), opt)
            .expect("failed to CMS sign a message");

        // check CMS signature length
        let pem_cms = cms
            .to_pem()
            .expect("failed to pack CmsContentInfo into PEM");
        assert!(!pem_cms.is_empty());

        // verify CMS signature
        let mut builder = X509StoreBuilder::new().expect("failed to create X509StoreBuilder");
        builder
            .add_cert(root)
            .expect("failed to add root-ca into X509StoreBuilder");
        let store: X509Store = builder.build();
        let mut out_data: Vec<u8> = Vec::new();
        let res = cms.verify(
            None,
            Some(&store),
            ext_data,
            Some(&mut out_data),
            CMSOptions::empty(),
        );

        // check verification result -  valid signature
        res.unwrap();
        assert_eq!(data.to_vec(), out_data);
    }

    #[test]
    fn cms_sign_verify_ok() {
        cms_sign_verify_generic_helper(false);
    }

    #[test]
    fn cms_sign_verify_detached_ok() {
        cms_sign_verify_generic_helper(true);
    }

    #[test]
    fn cms_sign_verify_error() {
        #[cfg(ossl300)]
        let _provider = crate::provider::Provider::try_load(None, "legacy", true).unwrap();

        // load cert with private key
        let priv_cert_bytes = include_bytes!("../test/cms.p12");
        let priv_cert = Pkcs12::from_der(priv_cert_bytes).expect("failed to load priv cert");
        let priv_cert = priv_cert
            .parse2("mypass")
            .expect("failed to parse priv cert");

        // sign cms message using public key cert
        let data = b"Hello world!";
        let mut cms = CmsContentInfo::sign(
            Some(&priv_cert.cert.unwrap()),
            Some(&priv_cert.pkey.unwrap()),
            None,
            Some(data),
            CMSOptions::empty(),
        )
        .expect("failed to CMS sign a message");

        // check CMS signature length
        let pem_cms = cms
            .to_pem()
            .expect("failed to pack CmsContentInfo into PEM");
        assert!(!pem_cms.is_empty());

        let empty_store = X509StoreBuilder::new()
            .expect("failed to create X509StoreBuilder")
            .build();

        // verify CMS signature
        let res = cms.verify(
            None,
            Some(&empty_store),
            Some(data),
            None,
            CMSOptions::empty(),
        );

        // check verification result - this is an invalid signature
        // defined in openssl crypto/cms/cms.h
        const CMS_R_CERTIFICATE_VERIFY_ERROR: i32 = 100;
        let es = res.unwrap_err();
        let error_array = es.errors();
        assert_eq!(1, error_array.len());
        let code = error_array[0].reason_code();
        assert_eq!(code, CMS_R_CERTIFICATE_VERIFY_ERROR);
    }

    #[test]
    fn cms_content_type_and_detached() {
        let cert = X509::from_pem(include_bytes!("../test/cert.pem")).unwrap();
        let key = PKey::private_key_from_pem(include_bytes!("../test/key.pem")).unwrap();
        let data = b"Hello CMS!";

        let detached = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::DETACHED | CMSOptions::BINARY,
        )
        .unwrap();
        assert_eq!(detached.content_type().nid(), Nid::PKCS7_SIGNED);
        assert!(detached.is_detached().unwrap());

        let embedded = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::BINARY,
        )
        .unwrap();
        assert_eq!(embedded.content_type().nid(), Nid::PKCS7_SIGNED);
        assert!(!embedded.is_detached().unwrap());

        let mut cert_stack = Stack::new().unwrap();
        cert_stack.push(cert).unwrap();
        let enveloped = CmsContentInfo::encrypt(
            &cert_stack,
            data,
            Cipher::aes_128_cbc(),
            CMSOptions::empty(),
        )
        .unwrap();
        assert_eq!(enveloped.content_type().nid(), Nid::PKCS7_ENVELOPED);
        assert!(!enveloped.is_detached().unwrap());
        assert!(enveloped.signer_infos().is_empty());

        // ContentInfo with an unsupported contentType OID (1.2.3.4):
        // CMS_is_detached returns -1 and pushes an error that must be drained into Err.
        let unknown_der = b"\x30\x09\x06\x03\x2a\x03\x04\xa0\x02\x05\x00";
        let unknown = CmsContentInfo::from_der(unknown_der).unwrap();
        assert!(unknown.is_detached().is_err());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn cms_certs_present_absent_and_unsupported() {
        let cert = X509::from_pem(include_bytes!("../test/cert.pem")).unwrap();
        let key = PKey::private_key_from_pem(include_bytes!("../test/key.pem")).unwrap();
        let data = b"cert test";

        let with_certs = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::DETACHED | CMSOptions::BINARY,
        )
        .unwrap();
        let certs = with_certs.certs().unwrap();
        assert_eq!(certs.len(), 1);
        assert!(certs[0] == *cert);

        let without_certs = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::DETACHED | CMSOptions::BINARY | CMSOptions::CMS_NOCERTS,
        )
        .unwrap();
        let certs = without_certs.certs().unwrap();
        assert!(certs.is_empty());

        // ContentInfo of type id-data (1.2.840.113549.1.7.1) does not support certificates:
        // CMS_get1_certs returns NULL with CMS_R_UNSUPPORTED_TYPE on the error stack.
        let data_cms_der = b"\x30\x0f\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x02\x04\x00";
        let data_cms = CmsContentInfo::from_der(data_cms_der).unwrap();
        assert_eq!(data_cms.content_type().nid(), Nid::PKCS7_DATA);
        assert!(data_cms.certs().is_err());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn cms_content_bio_and_signer_info_verify() {
        use std::io::Read;

        let cert = X509::from_pem(include_bytes!("../test/cert.pem")).unwrap();
        let key = PKey::private_key_from_pem(include_bytes!("../test/key.pem")).unwrap();
        let other_cert = X509::from_pem(include_bytes!("../test/root-ca.pem")).unwrap();
        let data = b"Detached payload for CmsContentBio verification";

        // Detached CMS with signed attributes (default)
        let cms = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::DETACHED | CMSOptions::BINARY,
        )
        .unwrap();
        let mut cms = CmsContentInfo::from_der(&cms.to_der().unwrap()).unwrap();

        // `bio` borrows only `data`, not `cms`, so `signer_infos_mut()` works while `bio` is live.
        let mut bio = cms.data_init_detached(data).unwrap();
        let mut read_back = Vec::new();
        bio.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, data);

        let mut tampered_bio = cms.data_init_detached(b"tampered").unwrap();
        tampered_bio.drain().unwrap();

        {
            let mut signers = cms.signer_infos_mut();
            assert_eq!(signers.len(), 1);
            assert!(signers[0].matches_cert(&cert));
            assert!(!signers[0].matches_cert(&other_cert));
            assert!(signers[0].digest_algorithm().is_some());
            assert!(signers[0].signature_algorithm().is_some());
            assert!(signers[0].signed_attr_count().unwrap() > 0);

            // Wrong cert fails signed-attr verification
            signers[0].set_signer_cert(&other_cert);
            assert!(signers[0].verify().is_err());

            // Right cert succeeds
            signers[0].set_signer_cert(&cert);
            signers[0].verify().unwrap();
            signers[0].verify_content(&bio).unwrap();
            assert!(signers[0].verify_content(&tampered_bio).is_err());
        }

        // Non-detached (embedded) CMS is rejected by data_init_detached
        let embedded = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::BINARY,
        )
        .unwrap();
        let mut embedded = CmsContentInfo::from_der(&embedded.to_der().unwrap()).unwrap();
        assert!(embedded.data_init_detached(data).is_err());

        // Without signed attributes (NOATTR): verify_content verifies signature directly
        let cms_noattr = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(data),
            CMSOptions::DETACHED | CMSOptions::BINARY | CMSOptions::NOATTR,
        )
        .unwrap();
        let mut cms_noattr = CmsContentInfo::from_der(&cms_noattr.to_der().unwrap()).unwrap();
        let mut bio = cms_noattr.data_init_detached(data).unwrap();
        bio.drain().unwrap();
        let mut tampered_bio = cms_noattr.data_init_detached(b"tampered").unwrap();
        tampered_bio.drain().unwrap();

        {
            let mut signers = cms_noattr.signer_infos_mut();
            assert_eq!(signers.len(), 1);
            assert_eq!(signers[0].signed_attr_count(), None);

            signers[0].set_signer_cert(&other_cert);
            assert!(signers[0].verify_content(&bio).is_err());

            signers[0].set_signer_cert(&cert);
            signers[0].verify_content(&bio).unwrap();
            assert!(signers[0].verify_content(&tampered_bio).is_err());
        }

        // Empty and multi-chunk (> 4096 bytes) detached payloads
        let mut cms_empty = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(b""),
            CMSOptions::DETACHED | CMSOptions::BINARY,
        )
        .unwrap();
        let mut empty_bio = cms_empty.data_init_detached(b"").unwrap();
        empty_bio.drain().unwrap();
        {
            let mut signers = cms_empty.signer_infos_mut();
            signers[0].set_signer_cert(&cert);
            signers[0].verify().unwrap();
            signers[0].verify_content(&empty_bio).unwrap();
        }

        let large_data = vec![0xABu8; 16384];
        let mut cms_large = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            None,
            Some(&large_data),
            CMSOptions::DETACHED | CMSOptions::BINARY,
        )
        .unwrap();
        let mut large_bio = cms_large.data_init_detached(&large_data).unwrap();
        large_bio.drain().unwrap();
        {
            let mut signers = cms_large.signer_infos_mut();
            signers[0].set_signer_cert(&cert);
            signers[0].verify().unwrap();
            signers[0].verify_content(&large_bio).unwrap();
        }

        // Unsupported contentType error path in data_init_detached
        let unknown_der = b"\x30\x09\x06\x03\x2a\x03\x04\xa0\x02\x05\x00";
        let mut unknown = CmsContentInfo::from_der(unknown_der).unwrap();
        assert!(unknown.data_init_detached(data).is_err());
        assert!(ErrorStack::get().errors().is_empty());

        // Detached EnvelopedData is rejected by data_init_detached
        let mut cert_stack = Stack::new().unwrap();
        cert_stack.push(cert.clone()).unwrap();
        let mut enveloped = CmsContentInfo::encrypt(
            &cert_stack,
            data,
            Cipher::aes_128_cbc(),
            CMSOptions::DETACHED | CMSOptions::BINARY,
        )
        .unwrap();
        assert!(enveloped.data_init_detached(data).is_err());

        // Detached SignedData with empty digestAlgorithms returns an error
        use crate::pkey::Private;
        let mut empty_signed = CmsContentInfo::sign::<Private>(
            None,
            None,
            None,
            None,
            CMSOptions::DETACHED | CMSOptions::BINARY | CMSOptions::PARTIAL,
        )
        .unwrap();
        assert!(empty_signed.data_init_detached(data).is_err());
    }

    #[test]
    fn cms_multi_signer_custom_digest_and_keyid() {
        use crate::pkey::Private;

        let cert1 = X509::from_pem(include_bytes!("../test/intermediate-ca.pem")).unwrap();
        let key1 =
            PKey::private_key_from_pem(include_bytes!("../test/intermediate-ca.key")).unwrap();
        let cert2 = X509::from_pem(include_bytes!("../test/root-ca.pem")).unwrap();
        let key2 = PKey::private_key_from_pem(include_bytes!("../test/root-ca.key")).unwrap();
        let extra_cert = X509::from_pem(include_bytes!("../test/cert.pem")).unwrap();

        let data = b"Multi-signer CMS test payload";
        let flags = CMSOptions::DETACHED | CMSOptions::BINARY;

        let mut cms =
            CmsContentInfo::sign::<Private>(None, None, None, None, flags | CMSOptions::PARTIAL)
                .unwrap();

        // Signer 0: default digest (md: None) with IssuerAndSerialNumber
        let si0_digest = cms
            .add_signer(&cert1, &key1, None, flags | CMSOptions::PARTIAL)
            .unwrap()
            .digest_algorithm()
            .unwrap()
            .object()
            .nid();
        assert_ne!(si0_digest, Nid::UNDEF);

        // Signer 1: explicit SHA-384 with SubjectKeyIdentifier (USE_KEYID) and NOATTR
        let si1_digest = cms
            .add_signer(
                &cert2,
                &key2,
                Some(MessageDigest::sha384()),
                flags | CMSOptions::PARTIAL | CMSOptions::USE_KEYID | CMSOptions::NOATTR,
            )
            .unwrap()
            .digest_algorithm()
            .unwrap()
            .object()
            .nid();
        assert_eq!(si1_digest, Nid::SHA384);

        cms.add_cert(&extra_cert).unwrap();
        cms.final_data(data, flags).unwrap();

        let der = cms.to_der().unwrap();
        let mut parsed = CmsContentInfo::from_der(&der).unwrap();

        assert_eq!(parsed.content_type().nid(), Nid::PKCS7_SIGNED);
        assert_eq!(
            parsed.e_content_type().map(|o| o.nid()),
            Some(Nid::PKCS7_DATA)
        );
        assert!(parsed.is_detached().unwrap());
        assert_eq!(parsed.certs().unwrap().len(), 3);

        // Digest the content once and verify all signers in a single mutable pass.
        let mut bio = parsed.data_init_detached(data).unwrap();
        bio.drain().unwrap();
        let mut wrong_bio = parsed.data_init_detached(b"wrong").unwrap();
        wrong_bio.drain().unwrap();

        let mut signers = parsed.signer_infos_mut();
        assert_eq!(signers.len(), 2);

        // `signerInfos` is an ASN.1 SET OF, so DER serialization may reorder entries.
        let idx1 = signers
            .iter()
            .position(|si| si.matches_cert(&cert1))
            .expect("cert1 signer not found");
        let idx2 = signers
            .iter()
            .position(|si| si.matches_cert(&cert2))
            .expect("cert2 signer not found");
        assert_ne!(idx1, idx2);

        assert!(!signers[idx1].matches_cert(&cert2));
        assert_eq!(
            signers[idx1].digest_algorithm().unwrap().object().nid(),
            si0_digest
        );
        assert!(signers[idx1].signature_algorithm().is_some());
        assert!(signers[idx1].signed_attr_count().unwrap() > 0);
        signers[idx1].set_signer_cert(&cert1);
        signers[idx1].verify().unwrap();
        signers[idx1].verify_content(&bio).unwrap();
        assert!(signers[idx1].verify_content(&wrong_bio).is_err());

        assert!(!signers[idx2].matches_cert(&cert1));
        assert_eq!(
            signers[idx2].digest_algorithm().unwrap().object().nid(),
            Nid::SHA384
        );
        assert!(signers[idx2].signature_algorithm().is_some());
        assert_eq!(signers[idx2].signed_attr_count(), None);
        signers[idx2].set_signer_cert(&cert2);
        signers[idx2].verify_content(&bio).unwrap();
        assert!(signers[idx2].verify_content(&wrong_bio).is_err());
    }
}
