use crate::core_crypto::gpu::CudaStreams;
use crate::integer::block_decomposition::{BlockDecomposer, DecomposableInto};
use crate::integer::gpu::ciphertext::{
    CudaIntegerRadixCiphertext, CudaSignedRadixCiphertext, CudaUnsignedRadixCiphertext,
};
use crate::integer::gpu::server_key::CudaDynamicKeyswitchingKey;
use crate::integer::gpu::{
    cuda_backend_get_full_propagate_assign_size_on_gpu, cuda_backend_get_scalar_bitop_size_on_gpu,
    cuda_backend_get_scalar_div_rem_size_on_gpu, cuda_backend_get_scalar_div_size_on_gpu,
    cuda_backend_get_signed_scalar_div_rem_size_on_gpu,
    cuda_backend_get_signed_scalar_div_size_on_gpu,
    cuda_backend_unchecked_signed_scalar_div_assign,
    cuda_backend_unchecked_signed_scalar_div_rem_assign,
    cuda_backend_unchecked_unsigned_scalar_div_assign,
    cuda_backend_unchecked_unsigned_scalar_div_rem, BitOpType, CudaServerKey,
};
use crate::integer::server_key::radix_parallel::scalar_div_mod::{
    divisor_exceeds_numerator_bits, SignedReciprocable,
};
use crate::integer::server_key::radix_parallel::OutputFlag;
use crate::integer::server_key::{MiniUnsignedInteger, Reciprocable, ScalarMultiplier};
use crate::integer::IntoRadixClear;
use crate::prelude::CastInto;
use num_bigint::BigUint;

impl CudaServerKey {
    /// Computes homomorphically a division between a ciphertext and a scalar.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
    ///
    /// The result is returned as a new ciphertext.
    pub(crate) fn unchecked_scalar_div<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext
    where
        Scalar: Reciprocable,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let numerator_bits = self.message_modulus.0.ilog2()
            * numerator.ciphertext.d_blocks.lwe_ciphertext_count().0 as u32;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is \
            >= to the number of bits encrypted in the ciphertext: \n\
            encrypted bits: {numerator_bits}, scalar bits: {}
            ",
            Scalar::BITS
        );

        let mut quotient = numerator.duplicate(streams);
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        unsafe {
            cuda_backend_unchecked_unsigned_scalar_div_assign(
                streams,
                quotient.as_mut(),
                divisor,
                &computing_ks_key.d_vec,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
            );
        }

        quotient
    }

    /// Computes homomorphically a division between a ciphertext and a scalar.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
    ///
    /// The result is returned as a new ciphertext.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 30;
    /// let scalar = 3;
    ///
    /// let ct = cks.encrypt(msg);
    /// let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically a scalar multiplication:
    /// let d_ct_res = sks.scalar_div(&d_ct, scalar, &streams);
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    ///
    /// let clear: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(msg / scalar, clear);
    /// ```
    pub fn scalar_div<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext
    where
        Scalar: Reciprocable,
    {
        let mut tmp_numerator;
        let numerator = if numerator.is_clean() {
            numerator
        } else {
            tmp_numerator = numerator.duplicate(streams);
            self.full_propagate_assign(&mut tmp_numerator, streams);
            &tmp_numerator
        };

        self.unchecked_scalar_div(numerator, divisor, streams)
    }

    pub(crate) fn unchecked_scalar_div_rem<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> (CudaUnsignedRadixCiphertext, CudaUnsignedRadixCiphertext)
    where
        Scalar: Reciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let numerator_bits = self.message_modulus.0.ilog2()
            * numerator.ciphertext.d_blocks.lwe_ciphertext_count().0 as u32;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is \
        >= to the number of bits encrypted in the ciphertext: \n\
        encrypted bits: {numerator_bits}, scalar bits: {}",
            Scalar::BITS
        );

        let mut quotient: CudaUnsignedRadixCiphertext = numerator.duplicate(streams);
        let mut remainder: CudaUnsignedRadixCiphertext = self.create_trivial_zero_radix(
            numerator.as_ref().d_blocks.lwe_ciphertext_count().0,
            streams,
        );
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        unsafe {
            cuda_backend_unchecked_unsigned_scalar_div_rem(
                streams,
                quotient.as_mut(),
                remainder.as_mut(),
                divisor,
                &computing_ks_key.d_vec,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
            );
        }

        (quotient, remainder)
    }

    /// Computes homomorphically a division between a ciphertext and a scalar and returns the
    /// encrypted quotient and remainder.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 30;
    /// let scalar = 3;
    ///
    /// let ct = cks.encrypt(msg);
    /// let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically a scalar multiplication:
    /// let (d_ct_q, d_ct_r) = sks.scalar_div_rem(&d_ct, scalar, &streams);
    /// let ct_q = d_ct_q.to_radix_ciphertext(&streams);
    /// let ct_r = d_ct_r.to_radix_ciphertext(&streams);
    ///
    /// let quotient: u64 = cks.decrypt(&ct_q);
    /// let remainder: u64 = cks.decrypt(&ct_r);
    /// assert_eq!(msg / scalar, quotient);
    /// assert_eq!(msg % scalar, remainder);
    /// ```
    pub fn scalar_div_rem<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> (CudaUnsignedRadixCiphertext, CudaUnsignedRadixCiphertext)
    where
        Scalar: Reciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
    {
        let mut tmp_numerator;
        let numerator = if numerator.is_clean() {
            numerator
        } else {
            tmp_numerator = numerator.duplicate(streams);
            self.full_propagate_assign(&mut tmp_numerator, streams);
            &tmp_numerator
        };

        self.unchecked_scalar_div_rem(numerator, divisor, streams)
    }

    pub(crate) fn unchecked_scalar_rem<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext
    where
        Scalar: Reciprocable
            + ScalarMultiplier
            + DecomposableInto<u8>
            + IntoRadixClear<Clear = BigUint>,
    {
        if self.divisor_exceeds_numerator(numerator, divisor) {
            return numerator.duplicate(streams);
        }

        if MiniUnsignedInteger::is_power_of_two(divisor) {
            // The remainder is simply the bits that would get 'shifted out' (same as the CPU)
            return self.scalar_bitand(numerator, divisor - Scalar::ONE, streams);
        }

        self.unchecked_scalar_div_rem(numerator, divisor, streams).1
    }

    /// Whether `divisor` is greater than any value `numerator` can hold, in which case the
    /// division has nothing to reduce: the quotient is 0 and the remainder the numerator.
    fn divisor_exceeds_numerator<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
    ) -> bool
    where
        Scalar: Reciprocable,
    {
        let numerator_bits = self.message_modulus.0.ilog2() as usize
            * numerator.as_ref().d_blocks.lwe_ciphertext_count().0;
        divisor_exceeds_numerator_bits(divisor, numerator_bits)
    }

    /// Computes homomorphically a division between a ciphertext and a scalar.
    ///
    /// The result is returned as a new ciphertext that encrypts the remainder.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 30;
    /// let scalar = 3;
    ///
    /// let ct = cks.encrypt(msg);
    /// let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically a scalar multiplication:
    /// let d_ct_res = sks.scalar_rem(&d_ct, scalar, &streams);
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    ///
    /// let clear: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(msg % scalar, clear);
    /// ```
    pub fn scalar_rem<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext
    where
        Scalar: Reciprocable
            + ScalarMultiplier
            + DecomposableInto<u8>
            + IntoRadixClear<Clear = BigUint>,
    {
        let mut tmp_numerator;
        let numerator = if numerator.is_clean() {
            numerator
        } else {
            tmp_numerator = numerator.duplicate(streams);
            self.full_propagate_assign(&mut tmp_numerator, streams);
            &tmp_numerator
        };

        self.unchecked_scalar_rem(numerator, divisor, streams)
    }

    pub(crate) fn unchecked_signed_scalar_div<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaSignedRadixCiphertext
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let numerator_bits = self.message_modulus.0.ilog2()
            * numerator.ciphertext.d_blocks.lwe_ciphertext_count().0 as u32;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is\
    >= to the number of bits encrypted in the ciphertext"
        );

        if numerator_bits == 1 {
            return self
                .one_bit_signed_scalar_div_rem(numerator, divisor, streams)
                .0;
        }

        let mut quotient: CudaSignedRadixCiphertext = numerator.duplicate(streams);
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        unsafe {
            cuda_backend_unchecked_signed_scalar_div_assign(
                streams,
                quotient.as_mut(),
                divisor,
                &computing_ks_key.d_vec,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
            );
        }

        let _carry =
            self.propagate_single_carry_assign(&mut quotient, streams, None, OutputFlag::None);

        quotient
    }

    /// Computes homomorphically a division between a signed ciphertext and a scalar.
    ///
    /// The result is returned as a new ciphertext.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 30;
    /// let scalar = -3;
    ///
    /// let ct = cks.encrypt_signed(msg);
    /// let d_ct = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically a scalar division:
    /// let d_ct_res = sks.signed_scalar_div(&d_ct, scalar, &streams);
    /// let ct_res = d_ct_res.to_signed_radix_ciphertext(&streams);
    ///
    /// let clear: i64 = cks.decrypt_signed(&ct_res);
    /// assert_eq!(msg / scalar, clear);
    /// ```
    pub fn signed_scalar_div<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaSignedRadixCiphertext
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        let mut tmp_numerator;
        let numerator = if numerator.is_clean() {
            numerator
        } else {
            tmp_numerator = numerator.duplicate(streams);
            self.full_propagate_assign(&mut tmp_numerator, streams);
            &tmp_numerator
        };

        self.unchecked_signed_scalar_div(numerator, divisor, streams)
    }

    pub(crate) fn unchecked_signed_scalar_div_rem<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> (CudaSignedRadixCiphertext, CudaSignedRadixCiphertext)
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let numerator_bits = self.message_modulus.0.ilog2()
            * numerator.ciphertext.d_blocks.lwe_ciphertext_count().0 as u32;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is\
>= to the number of bits encrypted in the ciphertext"
        );

        if numerator_bits == 1 {
            return self.one_bit_signed_scalar_div_rem(numerator, divisor, streams);
        }

        let mut quotient: CudaSignedRadixCiphertext = numerator.duplicate(streams);
        let mut remainder: CudaSignedRadixCiphertext = self.create_trivial_zero_radix(
            numerator.as_ref().d_blocks.lwe_ciphertext_count().0,
            streams,
        );
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        unsafe {
            cuda_backend_unchecked_signed_scalar_div_rem_assign(
                streams,
                quotient.as_mut(),
                remainder.as_mut(),
                divisor,
                &computing_ks_key.d_vec,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
            );
        }
        (quotient, remainder)
    }

    /// The truncating division of a radix of a single bit, which the backend cannot do: its
    /// multiplier needs a precision of `numerator_bits - 1 >= 1` bits.
    ///
    /// A 1 bit radix holds -1 or 0, which are their own opposites on 1 bit: the quotient is the
    /// numerator for a divisor of 1 or -1 (with a remainder of 0), and 0 for any other divisor, as
    /// trunc(-1 / d) = trunc(0 / d) = 0 for |d| > 1 (with the numerator as remainder).
    fn one_bit_signed_scalar_div_rem<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> (CudaSignedRadixCiphertext, CudaSignedRadixCiphertext)
    where
        Scalar: SignedReciprocable,
    {
        let num_blocks = numerator.as_ref().d_blocks.lwe_ciphertext_count().0;
        let zero = self.create_trivial_zero_radix(num_blocks, streams);
        if divisor.wrapping_abs() == Scalar::ONE {
            (numerator.duplicate(streams), zero)
        } else {
            (zero, numerator.duplicate(streams))
        }
    }

    /// Computes homomorphically a division between a signed ciphertext and a scalar.
    ///
    /// The result is returned as a two new ciphertexts for the quotient and remainder.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 30;
    /// let scalar = -3;
    ///
    /// let ct = cks.encrypt_signed(msg);
    /// let d_ct = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically a scalar division:
    /// let (d_ct_q, d_ct_r) = sks.signed_scalar_div_rem(&d_ct, scalar, &streams);
    /// let ct_q = d_ct_q.to_signed_radix_ciphertext(&streams);
    /// let ct_r = d_ct_r.to_signed_radix_ciphertext(&streams);
    ///
    /// let quotient: i64 = cks.decrypt_signed(&ct_q);
    /// let remainder: i64 = cks.decrypt_signed(&ct_r);
    /// assert_eq!(msg / scalar, quotient);
    /// assert_eq!(msg % scalar, remainder);
    /// ```
    pub fn signed_scalar_div_rem<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> (CudaSignedRadixCiphertext, CudaSignedRadixCiphertext)
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        let mut tmp_numerator;
        let numerator = if numerator.is_clean() {
            numerator
        } else {
            tmp_numerator = numerator.duplicate(streams);
            self.full_propagate_assign(&mut tmp_numerator, streams);
            &tmp_numerator
        };

        self.unchecked_signed_scalar_div_rem(numerator, divisor, streams)
    }

    pub(crate) fn unchecked_signed_scalar_rem<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaSignedRadixCiphertext
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        let (_, remainder) = self.unchecked_signed_scalar_div_rem(numerator, divisor, streams);

        remainder
    }

    /// Computes homomorphically a division between a ciphertext and a scalar.
    ///
    /// The result is returned as a new ciphertext that encrypts the remainder of the division.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 30;
    /// let scalar = -3;
    ///
    /// let ct = cks.encrypt_signed(msg);
    /// let d_ct = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically a scalar multiplication:
    /// let d_ct_res = sks.signed_scalar_rem(&d_ct, scalar, &streams);
    /// let ct_res = d_ct_res.to_signed_radix_ciphertext(&streams);
    ///
    /// let clear: i64 = cks.decrypt_signed(&ct_res);
    /// assert_eq!(msg % scalar, clear);
    /// ```
    pub fn signed_scalar_rem<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> CudaSignedRadixCiphertext
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        let mut tmp_numerator;
        let numerator = if numerator.is_clean() {
            numerator
        } else {
            tmp_numerator = numerator.duplicate(streams);
            self.full_propagate_assign(&mut tmp_numerator, streams);
            &tmp_numerator
        };

        self.unchecked_signed_scalar_rem(numerator, divisor, streams)
    }

    pub fn get_scalar_div_size_on_gpu<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> u64
    where
        Scalar: Reciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let num_blocks = numerator.ciphertext.d_blocks.lwe_ciphertext_count().0 as u32;
        let numerator_bits = self.message_modulus.0.ilog2() * num_blocks;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is \
>= to the number of bits encrypted in the ciphertext: \n\
encrypted bits: {numerator_bits}, scalar bits: {}
",
            Scalar::BITS
        );

        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        // A dirty numerator is duplicated and propagated first; the copy stays alive while dividing
        let ct_size = self.get_ciphertext_size_on_gpu(numerator);
        let (numerator_copy, full_prop_mem) = if numerator.is_clean() {
            (0, 0)
        } else {
            (
                ct_size,
                cuda_backend_get_full_propagate_assign_size_on_gpu(
                    streams,
                    &self.bootstrapping_key,
                    computing_ks_key.params_ffi(),
                    num_blocks,
                    self.message_modulus,
                    self.carry_modulus,
                ),
            )
        };

        let scalar_div_mem = cuda_backend_get_scalar_div_size_on_gpu(
            streams,
            divisor,
            self.message_modulus,
            self.carry_modulus,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            num_blocks,
        );

        // unchecked_scalar_div divides a copy of the numerator (the output) in place
        numerator_copy + full_prop_mem.max(ct_size + scalar_div_mem)
    }

    /// Returns the GPU memory (in bytes) that [`Self::scalar_div_rem`] allocates, without
    /// allocating anything on the GPU: the copy and the full propagation of a dirty numerator,
    /// the quotient and remainder radixes, the blocks of `divisor - 1` and the scratch.
    pub fn get_scalar_div_rem_size_on_gpu<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> u64
    where
        Scalar: Reciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let num_blocks = numerator.as_ref().d_blocks.lwe_ciphertext_count().0 as u32;
        let numerator_bits = self.message_modulus.0.ilog2() * num_blocks;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is \
>= to the number of bits encrypted in the ciphertext: \n\
encrypted bits: {numerator_bits}, scalar bits: {}
",
            Scalar::BITS
        );

        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        let ct_size = self.get_ciphertext_size_on_gpu(numerator);
        let (numerator_copy, full_prop_mem) = self.dirty_numerator_size_on_gpu(numerator, streams);

        let div_rem_mem = cuda_backend_get_scalar_div_rem_size_on_gpu(
            streams,
            divisor,
            self.message_modulus,
            self.carry_modulus,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            num_blocks,
        );

        // unchecked_scalar_div_rem: quotient and remainder radixes + the blocks of `divisor - 1`
        // copied to the GPU + the div_rem scratch
        numerator_copy
            + full_prop_mem
                .max(2 * ct_size + self.divisor_minus_one_blocks_size(divisor) + div_rem_mem)
    }

    pub fn get_scalar_rem_size_on_gpu<Scalar>(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> u64
    where
        Scalar: Reciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        if self.divisor_exceeds_numerator(numerator, divisor) {
            // unchecked_scalar_rem duplicates the numerator
            let (numerator_copy, full_prop_mem) =
                self.dirty_numerator_size_on_gpu(numerator, streams);
            return numerator_copy + full_prop_mem.max(self.get_ciphertext_size_on_gpu(numerator));
        }

        if !MiniUnsignedInteger::is_power_of_two(divisor) {
            // unchecked_scalar_rem runs unchecked_scalar_div_rem and drops the quotient
            return self.get_scalar_div_rem_size_on_gpu(numerator, divisor, streams);
        }

        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        let ct_size = self.get_ciphertext_size_on_gpu(numerator);
        let (numerator_copy, full_prop_mem) = self.dirty_numerator_size_on_gpu(numerator, streams);

        // unchecked_scalar_rem: scalar_bitand(numerator, divisor - 1), into a new radix. The
        // bitand copies divisor - 1 to the GPU extended to one clear block per radix block.
        let num_blocks = numerator.as_ref().d_blocks.lwe_ciphertext_count().0 as u32;
        let rem_mem = ct_size
            + (num_blocks as usize * size_of::<u64>()) as u64
            + cuda_backend_get_scalar_bitop_size_on_gpu(
                streams,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
                BitOpType::ScalarAnd,
                num_blocks,
            );

        numerator_copy + full_prop_mem.max(rem_mem)
    }

    /// Returns the GPU memory (in bytes) taken by the copy of a dirty `numerator` and by its full
    /// propagation, or `(0, 0)` when it is clean
    fn dirty_numerator_size_on_gpu(
        &self,
        numerator: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> (u64, u64) {
        if numerator.is_clean() {
            return (0, 0);
        }
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };
        (
            self.get_ciphertext_size_on_gpu(numerator),
            cuda_backend_get_full_propagate_assign_size_on_gpu(
                streams,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
                numerator.as_ref().d_blocks.lwe_ciphertext_count().0 as u32,
                self.message_modulus,
                self.carry_modulus,
            ),
        )
    }

    /// Size in bytes of the blocks of `divisor - 1` that the unsigned scalar div_rem copies to the
    /// GPU
    fn divisor_minus_one_blocks_size<Scalar>(&self, divisor: Scalar) -> u64
    where
        Scalar: Reciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
    {
        (BlockDecomposer::with_early_stop_at_zero(
            divisor - Scalar::ONE,
            self.message_modulus.0.ilog2(),
        )
        .iter_as::<u64>()
        .count()
            * size_of::<u64>()) as u64
    }

    pub fn get_signed_scalar_div_size_on_gpu<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> u64
    where
        Scalar: SignedReciprocable,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let num_blocks = numerator.as_ref().d_blocks.lwe_ciphertext_count().0 as u32;
        let numerator_bits = self.message_modulus.0.ilog2() * num_blocks;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is\
>= to the number of bits encrypted in the ciphertext"
        );
        if numerator_bits == 1 {
            // See one_bit_signed_scalar_div_rem: no backend call
            return 0;
        }
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        cuda_backend_get_signed_scalar_div_size_on_gpu(
            streams,
            divisor,
            self.message_modulus,
            self.carry_modulus,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            num_blocks,
        )
    }

    pub fn get_signed_scalar_div_rem_size_on_gpu<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> u64
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        assert_ne!(divisor, Scalar::ZERO, "attempt to divide by 0");

        let num_blocks = numerator.as_ref().d_blocks.lwe_ciphertext_count().0 as u32;
        let numerator_bits = self.message_modulus.0.ilog2() * num_blocks;

        assert!(
            Scalar::BITS >= numerator_bits as usize,
            "The scalar divisor type must have a number of bits that is\
>= to the number of bits encrypted in the ciphertext"
        );
        if numerator_bits == 1 {
            // See one_bit_signed_scalar_div_rem: no backend call
            return 0;
        }
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        cuda_backend_get_signed_scalar_div_rem_size_on_gpu(
            streams,
            divisor,
            self.message_modulus,
            self.carry_modulus,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            num_blocks,
        )
    }

    pub fn get_signed_scalar_rem_size_on_gpu<Scalar>(
        &self,
        numerator: &CudaSignedRadixCiphertext,
        divisor: Scalar,
        streams: &CudaStreams,
    ) -> u64
    where
        Scalar: SignedReciprocable + ScalarMultiplier + DecomposableInto<u8> + CastInto<u64>,
        <<Scalar as SignedReciprocable>::Unsigned as Reciprocable>::DoublePrecision: Send,
    {
        self.get_signed_scalar_div_rem_size_on_gpu(numerator, divisor, streams)
            + 2 * self.get_ciphertext_size_on_gpu(numerator)
    }
}
