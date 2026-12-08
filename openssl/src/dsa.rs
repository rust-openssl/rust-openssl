//! Digital Signatures
//!
//! DSA ensures a message originated from a known sender, and was not modified.
//! DSA uses asymmetrical keys and an algorithm to output a signature of the message
//! using the private key that can be validated with the public key but not be generated
//! without the private key.

use foreign_types::{ForeignType, ForeignTypeRef};
#[cfg(not(any(boringssl, awslc, ossl300)))]
use libc::c_int;
use std::fmt;
use std::mem;
use std::ptr;

use crate::bn::{BigNum, BigNumRef};
#[cfg(not(ossl300))]
use crate::cvt;
use crate::cvt_p;
use crate::error::ErrorStack;
#[cfg(ossl300)]
use crate::ossl_encdec::Structure;
#[cfg(ossl300)]
use crate::ossl_encdec::{Decoder, KeyFormat};
#[cfg(ossl300)]
use crate::ossl_param::OsslParamBuilder;
#[cfg(not(boringssl))]
use crate::pkey::Id;
use crate::pkey::{HasParams, HasPrivate, HasPublic, Params, Private, Public};
#[cfg(not(boringssl))]
use crate::pkey_ctx::PkeyCtx;
#[cfg(ossl300)]
use crate::pkey_ctx::{pkey_from_params, Selection};
use crate::util::ForeignTypeRefExt;
use openssl_macros::corresponds;

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::DSA;
    fn drop = ffi::DSA_free;

    /// Object representing DSA keys.
    ///
    /// A DSA object contains the parameters p, q, and g.  There is a private
    /// and public key.  The values p, g, and q are:
    ///
    /// * `p`: DSA prime parameter
    /// * `q`: DSA sub-prime parameter
    /// * `g`: DSA base parameter
    ///
    /// These values are used to calculate a pair of asymmetrical keys used for
    /// signing.
    ///
    /// OpenSSL documentation at [`DSA_new`]
    ///
    /// [`DSA_new`]: https://docs.openssl.org/master/man3/DSA_new/
    ///
    /// # Examples
    ///
    /// ```
    /// use openssl::dsa::Dsa;
    /// use openssl::error::ErrorStack;
    /// use openssl::pkey::Private;
    ///
    /// fn create_dsa() -> Result<Dsa<Private>, ErrorStack> {
    ///     let sign = Dsa::generate(2048)?;
    ///     Ok(sign)
    /// }
    /// # fn main() {
    /// #    create_dsa();
    /// # }
    /// ```
    pub struct Dsa<T>;
    /// Reference to [`Dsa`].
    ///
    /// [`Dsa`]: struct.Dsa.html
    pub struct DsaRef<T>;

    type key_type = KeyType::DSA;
    pkey_type = dsa;
}

#[cfg(not(ossl300))]
impl<T> Clone for Dsa<T> {
    fn clone(&self) -> Dsa<T> {
        (**self).to_owned()
    }
}

#[cfg(not(ossl300))]
impl<T> ToOwned for DsaRef<T> {
    type Owned = Dsa<T>;

    fn to_owned(&self) -> Dsa<T> {
        unsafe {
            let r = ffi::DSA_up_ref(self.as_ptr());
            crate::util::check_up_ref(r);
            Dsa::from_ptr(self.as_ptr())
        }
    }
}

impl<T> DsaRef<T>
where
    T: HasPublic,
{
    to_pem! {
        /// Serializes the public key into a PEM-encoded SubjectPublicKeyInfo structure.
        ///
        /// The output will have a header of `-----BEGIN PUBLIC KEY-----`.
        #[cfg_attr(not(ossl300), corresponds(PEM_write_bio_DSA_PUBKEY))]
        public_key_to_pem,
        Selection::PublicKey,
        Structure::SubjectPublicKeyInfo,
        ffi::PEM_write_bio_DSA_PUBKEY
    }

    to_der! {
        /// Serializes the public key into a DER-encoded SubjectPublicKeyInfo structure.
        #[cfg_attr(not(ossl300), corresponds(i2d_DSA_PUBKEY))]
        public_key_to_der,
        Selection::PublicKey,
        Structure::SubjectPublicKeyInfo,
        ffi::i2d_DSA_PUBKEY
    }

    /// Returns a reference to the public key component of `self`.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_key))]
    pub fn pub_key(&self) -> BigNum {
        #[cfg(ossl300)]
        return self.0.get_bn_param(c"pub").unwrap();

        #[cfg(not(ossl300))]
        unsafe {
            let mut pub_key = ptr::null();
            DSA_get0_key(self.as_ptr(), &mut pub_key, ptr::null_mut());
            pub_key = ffi::BN_dup(pub_key);
            BigNum::from_const_ptr(pub_key)
        }
    }
}

impl<T> DsaRef<T>
where
    T: HasPrivate,
{
    private_key_to_pem! {
        /// Serializes the private key to a PEM-encoded DSAPrivateKey structure.
        ///
        /// The output will have a header of `-----BEGIN DSA PRIVATE KEY-----`.
        #[cfg_attr(not(ossl300), corresponds(PEM_write_bio_DSAPrivateKey))]
        private_key_to_pem,
        /// Serializes the private key to a PEM-encoded encrypted DSAPrivateKey structure.
        ///
        /// The output will have a header of `-----BEGIN DSA PRIVATE KEY-----`.
        #[cfg_attr(not(ossl300), corresponds(PEM_write_bio_DSAPrivateKey))]
        private_key_to_pem_passphrase,
        Selection::Keypair,
        Structure::TypeSpecific,
        ffi::PEM_write_bio_DSAPrivateKey
    }

    to_der! {
        /// Serializes the private_key to a DER-encoded `DSAPrivateKey` structure.
        #[cfg_attr(not(ossl300), corresponds(i2d_DSAPrivateKey))]
        private_key_to_der,
        Selection::Keypair,
        Structure::TypeSpecific,
        ffi::i2d_DSAPrivateKey
    }

    /// Returns a reference to the private key component of `self`.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_key))]
    pub fn priv_key(&self) -> BigNum {
        #[cfg(ossl300)]
        return self.0.get_bn_param(c"priv").unwrap();

        #[cfg(not(ossl300))]
        unsafe {
            let mut priv_key = ptr::null();
            DSA_get0_key(self.as_ptr(), ptr::null_mut(), &mut priv_key);
            priv_key = ffi::BN_dup(priv_key);
            BigNum::from_const_ptr(priv_key)
        }
    }
}

impl<T> DsaRef<T>
where
    T: HasParams,
{
    /// Returns the maximum size of the signature output by `self` in bytes.
    #[cfg_attr(not(ossl300), corresponds(DSA_size))]
    pub fn size(&self) -> u32 {
        #[cfg(ossl300)]
        return self.0.size() as u32;

        #[cfg(not(ossl300))]
        unsafe {
            ffi::DSA_size(self.as_ptr()) as u32
        }
    }

    /// Returns the DSA prime parameter of `self`.
    ///
    /// Panics if `self` has no prime parameter set. Use [`DsaRef::p_opt`] to
    /// handle that case without a panic.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_pqg))]
    pub fn p(&self) -> BigNum {
        self.p_opt().expect("DSA has no p parameter")
    }

    /// Returns the DSA prime parameter of `self`, or `None` if it is not set.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_pqg))]
    pub fn p_opt(&self) -> Option<BigNum> {
        #[cfg(ossl300)]
        return self.0.get_bn_param(c"p").ok();

        #[cfg(not(ossl300))]
        unsafe {
            let mut p = ptr::null();
            DSA_get0_pqg(self.as_ptr(), &mut p, ptr::null_mut(), ptr::null_mut());
            BigNum::from_ptr_opt(p)
        }
    }

    /// Returns the DSA sub-prime parameter of `self`.
    ///
    /// Panics if `self` has no sub-prime parameter set. Use [`DsaRef::q_opt`]
    /// to handle that case without a panic.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_pqg))]
    pub fn q(&self) -> BigNum {
        self.q_opt().expect("DSA has no q parameter")
    }

    /// Returns the DSA sub-prime parameter of `self`, or `None` if it is not
    /// set.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_pqg))]
    pub fn q_opt(&self) -> Option<BigNum> {
        #[cfg(ossl300)]
        return self.0.get_bn_param(c"q").ok();

        #[cfg(not(ossl300))]
        unsafe {
            let mut q = ptr::null();
            DSA_get0_pqg(self.as_ptr(), ptr::null_mut(), &mut q, ptr::null_mut());
            BigNum::from_const_ptr_opt(q)
        }
    }

    /// Returns the DSA base parameter of `self`.
    ///
    /// Panics if `self` has no base parameter set. Use [`DsaRef::g_opt`] to
    /// handle that case without a panic.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_pqg))]
    pub fn g(&self) -> BigNum {
        self.g_opt().expect("DSA has no g parameter")
    }

    /// Returns the DSA base parameter of `self`, or `None` if it is not set.
    #[cfg_attr(not(ossl300), corresponds(DSA_get0_pqg))]
    pub fn g_opt(&self) -> Option<BigNum> {
        #[cfg(ossl300)]
        return self.0.get_bn_param(c"g").ok();

        #[cfg(not(ossl300))]
        unsafe {
            let mut g = ptr::null();
            DSA_get0_pqg(self.as_ptr(), ptr::null_mut(), ptr::null_mut(), &mut g);
            BigNumRef::from_const_ptr_opt(g)
        }
    }
}
/// Returns an error if any of the p, q, g parameters are missing.
///
/// `d2i_DSA_PUBKEY` accepts a SubjectPublicKeyInfo whose AlgorithmIdentifier
/// parameters are absent, which leaves the key without p, q and g.
fn check_pqg<T>(dsa: &DsaRef<T>) -> Result<(), ErrorStack>
where
    T: HasParams,
{
    if dsa.p_opt().is_none() || dsa.q_opt().is_none() || dsa.g_opt().is_none() {
        return Err(ErrorStack::get());
    }
    Ok(())
}

#[cfg(any(boringssl, awslc))]
type BitType = libc::c_uint;
#[cfg(not(any(boringssl, awslc, ossl300)))]
type BitType = c_int;

impl Dsa<Params> {
    /// Creates a DSA params based upon the given parameters.
    #[cfg_attr(not(ossl300), corresponds(DSA_set0_pqg))]
    pub fn from_pqg(p: BigNum, q: BigNum, g: BigNum) -> Result<Dsa<Params>, ErrorStack> {
        #[cfg(ossl300)]
        return {
            let mut builder = OsslParamBuilder::new()?;
            builder.add_bn(c"p", &p)?;
            builder.add_bn(c"q", &q)?;
            builder.add_bn(c"g", &g)?;
            let params = builder.to_param()?;
            pkey_from_params(Id::DSA, &params)?.dsa()
        };

        #[cfg(not(ossl300))]
        unsafe {
            let dsa = Dsa::from_ptr(cvt_p(ffi::DSA_new())?);
            cvt(DSA_set0_pqg(dsa.0, p.as_ptr(), q.as_ptr(), g.as_ptr()))?;
            mem::forget((p, q, g));
            Ok(dsa)
        }
    }

    /// Generates DSA params based on the given number of bits.
    #[cfg_attr(not(ossl300), corresponds(DSA_generate_parameters_ex))]
    #[cfg(not(boringssl))]
    pub fn generate_params(bits: u32) -> Result<Dsa<Params>, ErrorStack> {
        let mut ctx = PkeyCtx::new_id(Id::DSA)?;
        ctx.paramgen_init()?;
        ctx.set_dsa_paramgen_bits(bits)?;
        ctx.paramgen()?.dsa()
    }

    /// Generates DSA params based on the given number of bits.
    #[cfg(boringssl)]
    pub fn generate_params(bits: u32) -> Result<Dsa<Params>, ErrorStack> {
        unsafe {
            let dsa = Dsa::from_ptr(cvt_p(ffi::DSA_new())?);
            cvt(ffi::DSA_generate_parameters_ex(
                dsa.0,
                bits as BitType,
                ptr::null(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            ))?;
            Ok(dsa)
        }
    }

    /// Generates a private key based on the DSA params.
    #[cfg_attr(not(ossl300), corresponds(DSA_generate_key))]
    pub fn generate_key(self) -> Result<Dsa<Private>, ErrorStack> {
        #[cfg(ossl300)]
        return {
            let mut ctx = PkeyCtx::new(&self.0)?;
            ctx.keygen_init()?;
            ctx.keygen()?.dsa()
        };

        #[cfg(not(ossl300))]
        unsafe {
            let dsa_ptr = self.0;
            cvt(ffi::DSA_generate_key(dsa_ptr))?;
            mem::forget(self);
            Ok(Dsa::from_ptr(dsa_ptr))
        }
    }
}

impl Dsa<Private> {
    /// Generate a DSA key pair.
    ///
    /// The `bits` parameter corresponds to the length of the prime `p`.
    pub fn generate(bits: u32) -> Result<Dsa<Private>, ErrorStack> {
        let params = Dsa::generate_params(bits)?;
        params.generate_key()
    }

    /// Create a DSA key pair with the given parameters
    ///
    /// `p`, `q` and `g` are the common parameters.
    /// `priv_key` is the private component of the key pair.
    /// `pub_key` is the public component of the key. Can be computed via `g^(priv_key) mod p`
    pub fn from_private_components(
        p: BigNum,
        q: BigNum,
        g: BigNum,
        priv_key: BigNum,
        pub_key: BigNum,
    ) -> Result<Dsa<Private>, ErrorStack> {
        #[cfg(ossl300)]
        return {
            let mut builder = OsslParamBuilder::new()?;
            builder.add_bn(c"p", &p)?;
            builder.add_bn(c"q", &q)?;
            builder.add_bn(c"g", &g)?;
            builder.add_bn(c"priv", &priv_key)?;
            builder.add_bn(c"pub", &pub_key)?;
            let params = builder.to_param()?;
            pkey_from_params(Id::DSA, &params)?.dsa()
        };

        #[cfg(not(ossl300))]
        unsafe {
            let dsa = Dsa::from_ptr(cvt_p(ffi::DSA_new())?);
            cvt(DSA_set0_pqg(dsa.0, p.as_ptr(), q.as_ptr(), g.as_ptr()))?;
            mem::forget((p, q, g));
            cvt(DSA_set0_key(dsa.0, pub_key.as_ptr(), priv_key.as_ptr()))?;
            mem::forget((pub_key, priv_key));
            Ok(dsa)
        }
    }
}

impl Dsa<Public> {
    /// Decodes a PEM-encoded SubjectPublicKeyInfo structure containing a DSA key.
    ///
    /// The input should have a header of `-----BEGIN PUBLIC KEY-----`.
    #[cfg_attr(not(ossl300), corresponds(PEM_read_bio_DSA_PUBKEY))]
    pub fn public_key_from_pem(pem: &[u8]) -> Result<Dsa<Public>, ErrorStack> {
        #[cfg(ossl300)]
        let key: Dsa<Public> = Decoder::new()
            .set_format(KeyFormat::Pem)
            .set_structure(Structure::SubjectPublicKeyInfo)
            .decode(pem)?
            .try_into()?;

        #[cfg(not(ossl300))]
        let key = unsafe {
            crate::init();
            let bio = crate::bio::MemBioSlice::new(pem)?;
            let dsa = cvt_p(ffi::PEM_read_bio_DSA_PUBKEY(
                bio.as_ptr(),
                ptr::null_mut(),
                None,
                ptr::null_mut(),
            ))
            .map(|p| Dsa::from_ptr(p))?;
            dsa
        };
        check_pqg(&key)?;
        Ok(key)
    }

    from_der! {
        /// Decodes a DER-encoded SubjectPublicKeyInfo structure containing a DSA key.
        #[cfg_attr(not(ossl300), corresponds(d2i_DSA_PUBKEY))]
        public_key_from_der,
        Dsa<Public>,
        Structure::SubjectPublicKeyInfo,
        ffi::d2i_DSA_PUBKEY
    }

    /// Create a new DSA key with only public components.
    ///
    /// `p`, `q` and `g` are the common parameters.
    /// `pub_key` is the public component of the key.
    pub fn from_public_components(
        p: BigNum,
        q: BigNum,
        g: BigNum,
        pub_key: BigNum,
    ) -> Result<Dsa<Public>, ErrorStack> {
        #[cfg(ossl300)]
        return {
            let mut builder = OsslParamBuilder::new()?;
            builder.add_bn(c"p", &p)?;
            builder.add_bn(c"q", &q)?;
            builder.add_bn(c"g", &g)?;
            builder.add_bn(c"pub", &pub_key)?;
            let params = builder.to_param()?;
            pkey_from_params(Id::DSA, &params)?.dsa()
        };

        #[cfg(not(ossl300))]
        unsafe {
            let dsa = Dsa::from_ptr(cvt_p(ffi::DSA_new())?);
            cvt(DSA_set0_pqg(dsa.0, p.as_ptr(), q.as_ptr(), g.as_ptr()))?;
            mem::forget((p, q, g));
            cvt(DSA_set0_key(dsa.0, pub_key.as_ptr(), ptr::null_mut()))?;
            mem::forget(pub_key);
            Ok(dsa)
        }
    }
}

impl<T> fmt::Debug for Dsa<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DSA")
    }
}

#[cfg(not(ossl300))]
use ffi::{DSA_get0_key, DSA_get0_pqg, DSA_set0_key, DSA_set0_pqg};

foreign_type_and_impl_send_sync! {
    type CType = ffi::DSA_SIG;
    fn drop = ffi::DSA_SIG_free;

    /// Object representing DSA signature.
    ///
    /// DSA signatures consist of two components: `r` and `s`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::convert::TryInto;
    ///
    /// use openssl::bn::BigNum;
    /// use openssl::dsa::{Dsa, DsaSig};
    /// use openssl::hash::MessageDigest;
    /// use openssl::pkey::PKey;
    /// use openssl::sign::{Signer, Verifier};
    ///
    /// const TEST_DATA: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    /// let dsa_ref = Dsa::generate(1024).unwrap();
    ///
    /// let pub_key: PKey<_> = dsa_ref.clone().try_into().unwrap();
    /// let priv_key: PKey<_> = dsa_ref.try_into().unwrap();
    ///
    /// let mut signer = if let Ok(signer) = Signer::new(MessageDigest::sha256(), &priv_key) {
    ///     signer
    /// } else {
    ///     // DSA signing is not supported (eg. BoringSSL)
    ///     return;
    /// };
    ///
    /// signer.update(TEST_DATA).unwrap();
    ///
    /// let signature = signer.sign_to_vec().unwrap();
    /// // Parse DER-encoded DSA signature
    /// let signature = DsaSig::from_der(&signature).unwrap();
    ///
    /// // Extract components `r` and `s`
    /// let r = BigNum::from_slice(&signature.r().to_vec()).unwrap();
    /// let s = BigNum::from_slice(&signature.s().to_vec()).unwrap();
    ///
    /// // Construct new DSA signature from components
    /// let signature = DsaSig::from_private_components(r, s).unwrap();
    ///
    /// // Serialize DSA signature to DER
    /// let signature = signature.to_der().unwrap();
    ///
    /// let mut verifier = Verifier::new(MessageDigest::sha256(), &pub_key).unwrap();
    /// verifier.update(TEST_DATA).unwrap();
    /// assert!(verifier.verify(&signature[..]).unwrap());
    /// ```
    pub struct DsaSig;

    /// Reference to a [`DsaSig`].
    pub struct DsaSigRef;
}

impl DsaSig {
    /// Returns a new `DsaSig` by setting the `r` and `s` values associated with an DSA signature.
    #[corresponds(DSA_SIG_set0)]
    pub fn from_private_components(r: BigNum, s: BigNum) -> Result<Self, ErrorStack> {
        unsafe {
            let sig = cvt_p(ffi::DSA_SIG_new())?;
            DSA_SIG_set0(sig, r.as_ptr(), s.as_ptr());
            mem::forget((r, s));
            Ok(DsaSig::from_ptr(sig))
        }
    }

    from_der! {
        /// Decodes a DER-encoded DSA signature.
        #[corresponds(d2i_DSA_SIG)]
        from_der,
        DsaSig,
        ffi::d2i_DSA_SIG
    }
}

impl fmt::Debug for DsaSig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DsaSig")
            .field("r", self.r())
            .field("s", self.s())
            .finish()
    }
}

impl DsaSigRef {
    to_der! {
        /// Serializes the DSA signature into a DER-encoded `DSASignature` structure.
        #[corresponds(i2d_DSA_SIG)]
        to_der,
        ffi::i2d_DSA_SIG
    }

    /// Returns internal component `r` of an `DsaSig`.
    #[corresponds(DSA_SIG_get0)]
    pub fn r(&self) -> &BigNumRef {
        unsafe {
            let mut r = ptr::null();
            DSA_SIG_get0(self.as_ptr(), &mut r, ptr::null_mut());
            BigNumRef::from_const_ptr(r)
        }
    }

    /// Returns internal component `s` of an `DsaSig`.
    #[corresponds(DSA_SIG_get0)]
    pub fn s(&self) -> &BigNumRef {
        unsafe {
            let mut s = ptr::null();
            DSA_SIG_get0(self.as_ptr(), ptr::null_mut(), &mut s);
            BigNumRef::from_const_ptr(s)
        }
    }
}

use ffi::{DSA_SIG_get0, DSA_SIG_set0};

#[cfg(test)]
mod test {
    use super::*;
    use crate::bn::BigNumContext;
    #[cfg(not(any(boringssl, awslc_fips)))]
    use crate::hash::MessageDigest;
    #[cfg(not(any(boringssl, awslc_fips)))]
    use crate::pkey::PKey;
    #[cfg(not(any(boringssl, awslc_fips)))]
    use crate::sign::{Signer, Verifier};
    use crate::symm::Cipher;
    use std::str::from_utf8;

    #[test]
    pub fn test_generate() {
        Dsa::generate(1024).unwrap();
    }

    #[test]
    fn test_pubkey_generation() {
        let dsa = Dsa::generate(1024).unwrap();
        let p = dsa.p();
        let g = dsa.g();
        let priv_key = dsa.priv_key();
        let pub_key = dsa.pub_key();
        let mut ctx = BigNumContext::new().unwrap();
        let mut calc = BigNum::new().unwrap();
        calc.mod_exp(&g, &priv_key, &p, &mut ctx).unwrap();
        assert_eq!(&calc, &pub_key)
    }

    #[test]
    fn test_priv_key_from_parts() {
        let p = BigNum::from_u32(283).unwrap();
        let q = BigNum::from_u32(47).unwrap();
        let g = BigNum::from_u32(60).unwrap();
        let priv_key = BigNum::from_u32(15).unwrap();
        let pub_key = BigNum::from_u32(207).unwrap();

        let dsa = Dsa::from_private_components(p, q, g, priv_key, pub_key).unwrap();
        assert_eq!(dsa.pub_key(), BigNum::from_u32(207).unwrap());
        assert_eq!(dsa.priv_key(), BigNum::from_u32(15).unwrap());
        assert_eq!(dsa.p(), BigNum::from_u32(283).unwrap());
        assert_eq!(dsa.q(), BigNum::from_u32(47).unwrap());
        assert_eq!(dsa.g(), BigNum::from_u32(60).unwrap());
    }

    #[test]
    fn test_pub_key_from_parts() {
        let p = BigNum::from_u32(283).unwrap();
        let q = BigNum::from_u32(47).unwrap();
        let g = BigNum::from_u32(60).unwrap();
        let pub_key = BigNum::from_u32(207).unwrap();

        let dsa = Dsa::from_public_components(p, q, g, pub_key).unwrap();
        assert_eq!(dsa.pub_key(), BigNum::from_u32(207).unwrap());
        assert_eq!(dsa.p(), BigNum::from_u32(283).unwrap());
        assert_eq!(dsa.q(), BigNum::from_u32(47).unwrap());
        assert_eq!(dsa.g(), BigNum::from_u32(60).unwrap());
    }

    #[test]
    fn test_params() {
        let params = Dsa::generate_params(1024).unwrap();
        let p = params.p();
        let q = params.q();
        let g = params.g();
        let key = params.generate_key().unwrap();
        let params2 = Dsa::from_pqg(key.p(), key.q(), key.g()).unwrap();
        assert_eq!(p, *params2.p());
        assert_eq!(q, *params2.q());
        assert_eq!(g, *params2.g());
    }

    #[test]
    #[cfg(not(any(boringssl, awslc_fips)))]
    fn test_signature() {
        const TEST_DATA: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let dsa_ref = Dsa::generate(1024).unwrap();

        let p = dsa_ref.p();
        let q = dsa_ref.q();
        let g = dsa_ref.g();

        let pub_key = dsa_ref.pub_key();
        let priv_key = dsa_ref.priv_key();

        let priv_key = Dsa::from_private_components(
            p.clone(),
            q.clone(),
            g.clone(),
            priv_key.clone(),
            pub_key.clone(),
        )
        .unwrap();
        let priv_key = PKey::from_dsa(priv_key).unwrap();

        let pub_key =
            Dsa::from_public_components(p.clone(), q.clone(), g.clone(), pub_key.clone()).unwrap();
        let pub_key = PKey::from_dsa(pub_key).unwrap();

        let mut signer = Signer::new(MessageDigest::sha256(), &priv_key).unwrap();
        signer.update(TEST_DATA).unwrap();

        let signature = signer.sign_to_vec().unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pub_key).unwrap();
        verifier.update(TEST_DATA).unwrap();
        assert!(verifier.verify(&signature[..]).unwrap());
    }

    #[test]
    #[cfg(not(any(boringssl, awslc_fips)))]
    fn test_signature_der() {
        use std::convert::TryInto;

        const TEST_DATA: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let dsa_ref = Dsa::generate(1024).unwrap();

        let pub_key: PKey<_> = dsa_ref.clone().try_into().unwrap();
        let priv_key: PKey<_> = dsa_ref.try_into().unwrap();

        let mut signer = Signer::new(MessageDigest::sha256(), &priv_key).unwrap();
        signer.update(TEST_DATA).unwrap();

        let signature = signer.sign_to_vec().unwrap();
        eprintln!("{:?}", signature);
        let signature = DsaSig::from_der(&signature).unwrap();

        let r = BigNum::from_slice(&signature.r().to_vec()).unwrap();
        let s = BigNum::from_slice(&signature.s().to_vec()).unwrap();

        let signature = DsaSig::from_private_components(r, s).unwrap();
        let signature = signature.to_der().unwrap();

        let mut verifier = Verifier::new(MessageDigest::sha256(), &pub_key).unwrap();
        verifier.update(TEST_DATA).unwrap();
        assert!(verifier.verify(&signature[..]).unwrap());
    }

    #[test]
    #[allow(clippy::redundant_clone)]
    fn clone() {
        let key = Dsa::generate(2048).unwrap();
        drop(key.clone());
    }

    #[test]
    fn dsa_sig_debug() {
        let sig = DsaSig::from_der(&[
            48, 46, 2, 21, 0, 135, 169, 24, 58, 153, 37, 175, 248, 200, 45, 251, 112, 238, 238, 89,
            172, 177, 182, 166, 237, 2, 21, 0, 159, 146, 151, 237, 187, 8, 82, 115, 14, 183, 103,
            12, 203, 46, 161, 208, 251, 167, 123, 131,
        ])
        .unwrap();
        let s = format!("{:?}", sig);
        assert_eq!(s, "DsaSig { r: 774484690634577222213819810519929266740561094381, s: 910998676210681457251421818099943952372231273347 }");
    }

    /// A DER SubjectPublicKeyInfo with algorithm id-dsa and ABSENT parameters.
    const DSA_SPKI_NO_PARAMS: &[u8] = &[
        0x30, 0x11, 0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01, 0x03, 0x04,
        0x00, 0x02, 0x01, 0x05,
    ];

    fn dsa_without_params() -> Dsa<Params> {
        #[cfg(ossl300)]
        return {
            let mut builder = OsslParamBuilder::new().unwrap();
            builder.add_utf8_string(c"alg", b"DSA").unwrap();
            let params = builder.to_param().unwrap();
            pkey_from_params(Id::DSA, &params).unwrap().dsa().unwrap()
        };

        #[cfg(not(ossl300))]
        unsafe {
            ffi::init();
            Dsa::from_ptr(cvt_p(ffi::DSA_new()).unwrap())
        }
    }

    #[test]
    fn public_key_from_der_rejects_missing_params() {
        assert!(Dsa::public_key_from_der(DSA_SPKI_NO_PARAMS).is_err());
    }

    #[test]
    fn p_opt_is_none_without_params() {
        let dsa = dsa_without_params();
        assert!(dsa.p_opt().is_none());
        assert!(dsa.q_opt().is_none());
        assert!(dsa.g_opt().is_none());
    }

    #[test]
    #[should_panic(expected = "DSA has no p parameter")]
    fn p_panics_without_params() {
        dsa_without_params().p();
    }

    #[test]
    fn test_private_key_to_pem() {
        let key = Dsa::generate(1024).unwrap();
        let pem = key.private_key_to_pem().unwrap();
        let pem_str = from_utf8(&pem).unwrap();
        assert!(
            pem_str.contains("-----BEGIN DSA PRIVATE KEY-----"),
            "{pem_str}"
        );
    }

    #[test]
    fn test_private_key_to_pem_password() {
        let key = Dsa::generate(1024).unwrap();
        let pem = key
            .private_key_to_pem_passphrase(Cipher::aes_128_cbc(), b"foobar")
            .unwrap();
        let pem_str = from_utf8(&pem).unwrap();
        assert!(
            pem_str.contains("-----BEGIN DSA PRIVATE KEY-----"),
            "{pem_str}"
        );
        assert!(pem_str.contains("ENCRYPTED"), "{pem_str}");
        assert!(pem_str.contains("AES-128-CBC"), "{pem_str}");
    }

    #[test]
    fn test_private_key_to_der() {
        let key = Dsa::generate(1024).unwrap();
        key.private_key_to_der().unwrap();
    }

    #[test]
    fn test_public_key_from_pem() {
        Dsa::public_key_from_pem(include_bytes!("../test/dsa.pub.pem")).unwrap();
    }

    #[test]
    fn test_public_key_from_der() {
        Dsa::public_key_from_der(include_bytes!("../test/dsa.pub.der")).unwrap();
    }

    #[test]
    fn test_public_key_to_pem() {
        let key = Dsa::public_key_from_der(include_bytes!("../test/dsa.pub.der")).unwrap();
        let pem = key.public_key_to_pem().unwrap();
        assert_eq!(
            from_utf8(&pem).unwrap(),
            include_str!("../test/dsa.pub.pem").replace("\r\n", "\n")
        );
    }

    #[test]
    fn test_public_key_to_der() {
        let key = Dsa::public_key_from_pem(include_bytes!("../test/dsa.pub.pem")).unwrap();
        let der = key.public_key_to_der().unwrap();
        assert_eq!(der, include_bytes!("../test/dsa.pub.der"));
    }
}
