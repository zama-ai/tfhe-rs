use std::borrow::Borrow;
use std::num::NonZeroU64;

use crate::core_crypto::gpu::CudaStreams;
use crate::integer::ciphertext::{PrfReRandomizationContext, ReRandomizationSeed};
use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey;
use crate::integer::gpu::ciphertext::{
    CudaIntegerRadixCiphertext, CudaRadixCiphertext, CudaSignedRadixCiphertext,
    CudaUnsignedRadixCiphertext,
};
use crate::integer::gpu::server_key::{
    CudaBootstrappingKey, CudaDynamicKeyswitchingKey, CudaServerKey,
};
use itertools::Itertools;
use rayon::prelude::*;

use crate::shortint::oprf::{
    create_random_from_seed_modulus_switched_single_chunk, raw_seeded_msed_to_lwe,
    RandomBitsRleLeBytes,
};
use crate::shortint::{OprfSeed, OprfVersion, VersionedOprfSeed};

use crate::core_crypto::gpu::lwe_bootstrap_key::CudaBootstrapKey;
use crate::core_crypto::gpu::lwe_compact_ciphertext_list::CudaLweCompactCiphertextList;
use crate::core_crypto::gpu::lwe_keyswitch_key::CudaLweKeyswitchKey;
use crate::core_crypto::gpu::vec::CudaVec;
use crate::core_crypto::prelude::LweCiphertextCount;
use crate::integer::block_decomposition::BlockDecomposer;
use crate::integer::gpu::{
    cuda_backend_get_grouped_oprf_size_on_gpu, cuda_backend_grouped_oprf,
    cuda_backend_grouped_oprf_custom_range,
};

pub struct GenericCudaOprfServerKey<K> {
    bootstrapping_key: K,
}

pub type CudaOprfServerKey = GenericCudaOprfServerKey<CudaBootstrappingKey<u64>>;
pub type CudaOprfServerKeyView<'a> = GenericCudaOprfServerKey<&'a CudaBootstrappingKey<u64>>;

impl CudaOprfServerKey {
    pub fn as_view(&self) -> CudaOprfServerKeyView<'_> {
        GenericCudaOprfServerKey {
            bootstrapping_key: &self.bootstrapping_key,
        }
    }

    pub fn decompress_from_cpu(
        cpu_key: &crate::integer::oprf::CompressedOprfServerKey,
        streams: &CudaStreams,
    ) -> Self {
        let expanded = cpu_key.expand();
        Self::from_expanded_cpu(&expanded, streams)
    }

    pub fn from_expanded_cpu(
        expanded: &crate::integer::oprf::ExpandedOprfServerKey,
        streams: &CudaStreams,
    ) -> Self {
        Self::from_expanded_shortint_cpu(&expanded.0, streams)
    }

    /// The transciphering key holds a shortint OPRF key
    pub(crate) fn from_expanded_shortint_cpu(
        expanded: &crate::shortint::oprf::ExpandedOprfServerKey,
        streams: &CudaStreams,
    ) -> Self {
        let bootstrapping_key =
            CudaBootstrappingKey::from_expanded_oprf_server_key(&expanded.0, streams);
        Self { bootstrapping_key }
    }
}

impl<'a> CudaOprfServerKeyView<'a> {
    pub fn from_borrowed_bsk(bsk: &'a CudaBootstrappingKey<u64>) -> Self {
        Self {
            bootstrapping_key: bsk,
        }
    }
}

impl<K> GenericCudaOprfServerKey<K>
where
    K: Borrow<CudaBootstrappingKey<u64>>,
{
    /// For backend calls that chain other PBS after the OPRF with the parameters of this key
    /// (custom range, rerandomization, shuffle). They need the input dimension of the compute key,
    /// so DedicatedOprf is not supported there.
    pub(crate) fn assert_compatible_with_target_bsk(&self, target_bsk: &CudaBootstrappingKey<u64>) {
        assert_eq!(
            target_bsk.input_lwe_dimension(),
            self.bootstrapping_key.borrow().input_lwe_dimension()
        );
        self.assert_oprf_output_compatible_with_target_bsk(target_bsk);
    }

    /// For backend calls that only run the OPRF, the same check as on CPU. A DedicatedOprf key may
    /// have a smaller input dimension.
    fn assert_oprf_output_compatible_with_target_bsk(
        &self,
        target_bsk: &CudaBootstrappingKey<u64>,
    ) {
        // If the oprf has a dedicated lwe dimension, it should be smaller than the one used
        // for the compute bsk to guarantee output noise correctness
        assert!(
            target_bsk.input_lwe_dimension()
                >= self.bootstrapping_key.borrow().input_lwe_dimension()
        );
        assert_eq!(
            target_bsk.output_lwe_dimension(),
            self.bootstrapping_key.borrow().output_lwe_dimension()
        );
        assert_eq!(
            target_bsk.polynomial_size(),
            self.bootstrapping_key.borrow().polynomial_size()
        );
        assert_eq!(
            target_bsk.glwe_size(),
            self.bootstrapping_key.borrow().glwe_size()
        );
    }

    /// Generates an encrypted `num_block` blocks unsigned integer
    /// taken uniformly in its full range using the given seed.
    /// The encrypted value is oblivious to the server.
    /// It can be useful to make server random generation deterministic.
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::{gen_keys_gpu, CudaOprfServerKey};
    /// use tfhe::integer::oprf::{CompressedOprfServerKey, OprfPrivateKey};
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// use tfhe::Seed;
    ///
    /// let size = 4;
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // Generate the client key and the server key:
    /// let (cks, sks) = gen_keys_gpu(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128, &streams);
    ///
    /// // Generate the OPRF key:
    /// let oprf_pk = OprfPrivateKey::new(&cks);
    /// let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
    /// let cuda_oprf_sk = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);
    ///
    /// // DANGER: Using a fixed seed is insecure and only done here to show API usage.
    /// // The proper way of generating a seed depends on your application.
    /// let d_ct_res = cuda_oprf_sk.par_generate_oblivious_pseudo_random_unsigned_integer(
    ///     Seed(0),
    ///     size as u64,
    ///     &sks,
    ///     &streams,
    /// );
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    /// // Decrypt:
    /// let dec_result: u64 = cks.decrypt_radix(&ct_res);
    ///
    /// assert!(dec_result < 1 << (2 * size));
    /// ```
    pub fn par_generate_oblivious_pseudo_random_unsigned_integer(
        &self,
        seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext {
        self.generate_oblivious_pseudo_random_unbounded_integer(
            seed, num_blocks, target_sks, streams,
        )
    }

    pub fn par_generate_oblivious_pseudo_random_unsigned_integer_and_re_randomize(
        &self,
        seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<CudaUnsignedRadixCiphertext> {
        self.generate_oblivious_pseudo_random_unbounded_integer_and_re_randomize(
            seed,
            num_blocks,
            target_sks,
            re_randomization_key,
            prf_re_randomization_context,
            streams,
        )
    }

    /// Generates an encrypted `num_block` blocks unsigned integer
    /// taken uniformly in `[0, 2^random_bits_count[` using the given seed.
    /// The encrypted value is oblivious to the server.
    /// It can be useful to make server random generation deterministic.
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::{gen_keys_gpu, CudaOprfServerKey};
    /// use tfhe::integer::oprf::{CompressedOprfServerKey, OprfPrivateKey};
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// use tfhe::Seed;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    /// let size = 4;
    ///
    /// // Generate the client key and the server key:
    /// let (cks, sks) = gen_keys_gpu(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128, &streams);
    ///
    /// // Generate the OPRF key:
    /// let oprf_pk = OprfPrivateKey::new(&cks);
    /// let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
    /// let cuda_oprf_sk = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);
    ///
    /// let random_bits_count = 3;
    ///
    /// // DANGER: Using a fixed seed is insecure and only done here to show API usage.
    /// // The proper way of generating a seed depends on your application.
    /// let d_ct_res = cuda_oprf_sk.par_generate_oblivious_pseudo_random_unsigned_integer_bounded(
    ///     Seed(0),
    ///     random_bits_count,
    ///     size as u64,
    ///     &sks,
    ///     &streams,
    /// );
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    /// // Decrypt:
    /// let dec_result: u64 = cks.decrypt_radix(&ct_res);
    /// assert!(dec_result < (1 << random_bits_count));
    /// ```
    pub fn par_generate_oblivious_pseudo_random_unsigned_integer_bounded(
        &self,
        seed: impl OprfSeed,
        random_bits_count: u64,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;
        let range_bits_count = message_bits_count * num_blocks;
        assert!(range_bits_count > 0);

        assert!(
            random_bits_count <= range_bits_count,
            "The range asked for a random value (=[0, 2^{random_bits_count}[) \
            does not fit in the available range [0, 2^{range_bits_count}[",
        );

        self.generate_oblivious_pseudo_random_bounded_integer(
            seed,
            random_bits_count,
            num_blocks,
            target_sks,
            streams,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn par_generate_oblivious_pseudo_random_unsigned_integer_bounded_and_re_randomize(
        &self,
        seed: impl OprfSeed,
        random_bits_count: u64,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<CudaUnsignedRadixCiphertext> {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;
        let range_bits_count = message_bits_count * num_blocks;
        assert!(range_bits_count > 0);

        assert!(
            random_bits_count <= range_bits_count,
            "The range asked for a random value (=[0, 2^{random_bits_count}[) \
            does not fit in the available range [0, 2^{range_bits_count}[",
        );

        self.generate_oblivious_pseudo_random_bounded_integer_and_re_randomize(
            seed,
            random_bits_count,
            num_blocks,
            target_sks,
            re_randomization_key,
            prf_re_randomization_context,
            streams,
        )
    }

    /// Generates an encrypted `num_block` blocks signed integer
    /// taken uniformly in its full range using the given seed.
    /// The encrypted value is oblivious to the server.
    /// It can be useful to make server random generation deterministic.
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::{gen_keys_gpu, CudaOprfServerKey};
    /// use tfhe::integer::oprf::{CompressedOprfServerKey, OprfPrivateKey};
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// use tfhe::Seed;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    /// let size = 4;
    ///
    /// // Generate the client key and the server key:
    /// let (cks, sks) = gen_keys_gpu(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128, &streams);
    ///
    /// // Generate the OPRF key:
    /// let oprf_pk = OprfPrivateKey::new(&cks);
    /// let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
    /// let cuda_oprf_sk = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);
    ///
    /// // DANGER: Using a fixed seed is insecure and only done here to show API usage.
    /// // The proper way of generating a seed depends on your application.
    /// let d_ct_res = cuda_oprf_sk.par_generate_oblivious_pseudo_random_signed_integer(
    ///     Seed(0),
    ///     size as u64,
    ///     &sks,
    ///     &streams,
    /// );
    /// let ct_res = d_ct_res.to_signed_radix_ciphertext(&streams);
    ///
    /// // Decrypt:
    /// let dec_result: i64 = cks.decrypt_signed_radix(&ct_res);
    /// assert!(dec_result < 1 << (2 * size - 1));
    /// assert!(dec_result >= -(1 << (2 * size - 1)));
    /// ```
    pub fn par_generate_oblivious_pseudo_random_signed_integer(
        &self,
        seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> CudaSignedRadixCiphertext {
        self.generate_oblivious_pseudo_random_unbounded_integer(
            seed, num_blocks, target_sks, streams,
        )
    }

    pub fn par_generate_oblivious_pseudo_random_signed_integer_and_re_randomize(
        &self,
        seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<CudaSignedRadixCiphertext> {
        self.generate_oblivious_pseudo_random_unbounded_integer_and_re_randomize(
            seed,
            num_blocks,
            target_sks,
            re_randomization_key,
            prf_re_randomization_context,
            streams,
        )
    }

    /// Generates an encrypted `num_block` blocks signed integer
    /// taken uniformly in `[0, 2^random_bits_count[` using the given seed.
    /// The encrypted value is oblivious to the server.
    /// It can be useful to make server random generation deterministic.
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::{gen_keys_gpu, CudaOprfServerKey};
    /// use tfhe::integer::oprf::{CompressedOprfServerKey, OprfPrivateKey};
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// use tfhe::Seed;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    /// let size = 4;
    ///
    /// // Generate the client key and the server key:
    /// let (cks, sks) = gen_keys_gpu(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128, &streams);
    ///
    /// // Generate the OPRF key:
    /// let oprf_pk = OprfPrivateKey::new(&cks);
    /// let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
    /// let cuda_oprf_sk = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);
    ///
    /// let random_bits_count = 3;
    ///
    /// // DANGER: Using a fixed seed is insecure and only done here to show API usage.
    /// // The proper way of generating a seed depends on your application.
    /// let d_ct_res = cuda_oprf_sk.par_generate_oblivious_pseudo_random_signed_integer_bounded(
    ///     Seed(0),
    ///     random_bits_count,
    ///     size as u64,
    ///     &sks,
    ///     &streams,
    /// );
    /// let ct_res = d_ct_res.to_signed_radix_ciphertext(&streams);
    ///
    /// // Decrypt:
    /// let dec_result: i64 = cks.decrypt_signed_radix(&ct_res);
    /// assert!(dec_result >= 0);
    /// assert!(dec_result < (1 << random_bits_count));
    /// ```
    pub fn par_generate_oblivious_pseudo_random_signed_integer_bounded(
        &self,
        seed: impl OprfSeed,
        random_bits_count: u64,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> CudaSignedRadixCiphertext {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;
        let range_bits_count = message_bits_count * num_blocks;
        assert!(range_bits_count > 0);

        {
            let signed_range_bits_count = range_bits_count.saturating_sub(1);
            assert!(
                random_bits_count <= signed_range_bits_count,
                "The range asked for a random value (=[0, 2^{random_bits_count}[) \
                which does not fit in the available range \
                [-2^{signed_range_bits_count}, 2^{signed_range_bits_count}[",
            );
        }

        self.generate_oblivious_pseudo_random_bounded_integer(
            seed,
            random_bits_count,
            num_blocks,
            target_sks,
            streams,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn par_generate_oblivious_pseudo_random_signed_integer_bounded_and_re_randomize(
        &self,
        seed: impl OprfSeed,
        random_bits_count: u64,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<CudaSignedRadixCiphertext> {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;
        let range_bits_count = message_bits_count * num_blocks;
        assert!(range_bits_count > 0);

        {
            let signed_range_bits_count = range_bits_count.saturating_sub(1);
            assert!(
                random_bits_count <= signed_range_bits_count,
                "The range asked for a random value (=[0, 2^{random_bits_count}[) \
                which does not fit in the available range \
                [-2^{signed_range_bits_count}, 2^{signed_range_bits_count}[",
            );
        }

        self.generate_oblivious_pseudo_random_bounded_integer_and_re_randomize(
            seed,
            random_bits_count,
            num_blocks,
            target_sks,
            re_randomization_key,
            prf_re_randomization_context,
            streams,
        )
    }

    /// Generic internal implementation for unbounded pseudo-random generation.
    /// It calls the core implementation with parameters for the unbounded case.
    fn generate_oblivious_pseudo_random_unbounded_integer<T>(
        &self,
        seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> T
    where
        T: CudaIntegerRadixCiphertext,
    {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let VersionedOprfSeed {
            seed: seed_bytes,
            version,
            key_choice: _,
        } = seed.into_versioned_bytes();

        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;

        let mut result = target_sks.create_trivial_zero_radix(num_blocks as usize, streams);

        if num_blocks == 0 {
            return result;
        }

        let _random_bits_rle_bytes = self.generate_multiblocks_oblivious_pseudo_random(
            result.as_mut(),
            seed_bytes.as_ref(),
            version,
            num_blocks,
            num_blocks * message_bits_count,
            target_sks,
            streams,
        );

        result
    }

    /// Same as [`Self::generate_oblivious_pseudo_random_unbounded_integer`] with additional
    /// re-randomization of the output.
    fn generate_oblivious_pseudo_random_unbounded_integer_and_re_randomize<T>(
        &self,
        prf_seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<T>
    where
        T: CudaIntegerRadixCiphertext,
    {
        assert!(target_sks.message_modulus.0.is_power_of_two());

        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;

        let mut result = target_sks.create_trivial_zero_radix(num_blocks as usize, streams);

        if num_blocks == 0 {
            return Ok(result);
        }

        self.generate_multiblocks_oblivious_pseudo_random_and_re_randomize(
            result.as_mut(),
            prf_seed,
            num_blocks * message_bits_count,
            target_sks,
            re_randomization_key,
            prf_re_randomization_context,
            streams,
        )?;

        Ok(result)
    }

    /// Generic internal implementation for bounded pseudo-random generation.
    /// It calls the core implementation with parameters for the bounded case.
    fn generate_oblivious_pseudo_random_bounded_integer<T>(
        &self,
        seed: impl OprfSeed,
        random_bits_count: u64,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> T
    where
        T: CudaIntegerRadixCiphertext,
    {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let VersionedOprfSeed {
            seed: seed_bytes,
            version,
            key_choice: _,
        } = seed.into_versioned_bytes();
        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;
        let num_active_blocks = random_bits_count.div_ceil(message_bits_count);

        let mut result = target_sks.create_trivial_zero_radix(num_blocks as usize, streams);

        assert!(
            num_blocks >= num_active_blocks,
            "Cuda error: num_blocks should be greater than num_blocks_to_process"
        );
        if num_active_blocks == 0 {
            return result;
        }

        let _random_bits_rle_bytes = self.generate_multiblocks_oblivious_pseudo_random(
            result.as_mut(),
            seed_bytes.as_ref(),
            version,
            num_active_blocks,
            random_bits_count,
            target_sks,
            streams,
        );
        result
    }

    /// Same as [`Self::generate_oblivious_pseudo_random_bounded_integer`] with additional
    /// re-randomization of the output.
    #[allow(clippy::too_many_arguments)]
    fn generate_oblivious_pseudo_random_bounded_integer_and_re_randomize<T>(
        &self,
        seed: impl OprfSeed,
        random_bits_count: u64,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<T>
    where
        T: CudaIntegerRadixCiphertext,
    {
        assert!(target_sks.message_modulus.0.is_power_of_two());
        let message_bits_count = target_sks.message_modulus.0.ilog2() as u64;
        let num_active_blocks = random_bits_count.div_ceil(message_bits_count);

        let mut result: T =
            target_sks.create_trivial_zero_radix(num_active_blocks as usize, streams);

        assert!(
            num_blocks >= num_active_blocks,
            "Cuda error: num_blocks should be greater than num_blocks_to_process"
        );
        if num_active_blocks == 0 {
            return Ok(target_sks.create_trivial_zero_radix(num_blocks as usize, streams));
        }

        self.generate_multiblocks_oblivious_pseudo_random_and_re_randomize(
            result.as_mut(),
            seed,
            random_bits_count,
            target_sks,
            re_randomization_key,
            prf_re_randomization_context,
            streams,
        )?;

        if num_blocks == num_active_blocks {
            Ok(result)
        } else {
            // We manually cast to unsigned to be able to extend the ciphertext after PRF +
            // ReRand without sign issues
            let inner_radix = result.into_inner();
            let unsigned_radix =
                <CudaUnsignedRadixCiphertext as CudaIntegerRadixCiphertext>::from(inner_radix);
            let result = target_sks.cast_to_unsigned(unsigned_radix, num_blocks as usize, streams);
            Ok(T::from(result.into_inner()))
        }
    }

    /// Core private implementation that calls the OPRF backend.
    /// This function contains the main logic for both bounded and unbounded generation.
    ///
    /// Caller must ensure total_random_bits is non 0 otherwise this function will panic.
    #[allow(clippy::too_many_arguments)]
    fn generate_multiblocks_oblivious_pseudo_random(
        &self,
        result: &mut CudaRadixCiphertext,
        seed_bytes: &[u8],
        version: OprfVersion,
        num_active_blocks: u64,
        total_random_bits: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> RandomBitsRleLeBytes {
        self.assert_compatible_with_target_bsk(&target_sks.bootstrapping_key);

        let bootstrapping_key = self.bootstrapping_key.borrow();
        let input_lwe_dimension = bootstrapping_key.input_lwe_dimension();
        let polynomial_size = bootstrapping_key.polynomial_size();
        let in_lwe_size = input_lwe_dimension.to_lwe_size();
        let message_bits_count = target_sks.message_modulus.0.ilog2();
        let carry_bits_count = target_sks.carry_modulus.0.ilog2();
        let bits_per_block = message_bits_count + carry_bits_count + 1;

        let (seeded, rle_info) = create_random_from_seed_modulus_switched_single_chunk(
            seed_bytes,
            version,
            in_lwe_size,
            polynomial_size,
            total_random_bits,
            message_bits_count.into(),
            bits_per_block.into(),
        );

        let h_seeded_lwe_list: Vec<u64> = seeded
            .into_iter()
            .flat_map(|(seeded, _bits)| {
                raw_seeded_msed_to_lwe(&seeded, target_sks.ciphertext_modulus).into_container()
            })
            .collect();

        self.bootstrap_seeded_lwes(
            result,
            &h_seeded_lwe_list,
            num_active_blocks as u32,
            total_random_bits,
            message_bits_count,
            target_sks,
            streams,
        );

        rle_info
    }

    /// One block per index below num_blocks, each holding random_bits_per_block bits. Block i is
    /// the one the CPU generates from block_seed(i), so the one time pad mask is the same on both
    /// devices.
    ///
    /// The seeded LWEs are derived on CPU (SHA3 and XOF have no GPU version), in parallel since
    /// the seeds are independent. A single backend call then runs all the PBS.
    pub(crate) fn generate_oblivious_pseudo_random_blocks(
        &self,
        num_blocks: u32,
        block_seed: impl Fn(u32) -> VersionedOprfSeed<Vec<u8>> + Sync,
        random_bits_per_block: u32,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext {
        self.assert_oprf_output_compatible_with_target_bsk(&target_sks.bootstrapping_key);

        let mut result: CudaUnsignedRadixCiphertext =
            target_sks.create_trivial_zero_radix(num_blocks as usize, streams);
        if num_blocks == 0 {
            return result;
        }

        let bootstrapping_key = self.bootstrapping_key.borrow();
        let in_lwe_size = bootstrapping_key.input_lwe_dimension().to_lwe_size();
        let polynomial_size = bootstrapping_key.polynomial_size();
        let message_bits_count = target_sks.message_modulus.0.ilog2();
        let carry_bits_count = target_sks.carry_modulus.0.ilog2();
        let bits_per_block = message_bits_count + carry_bits_count + 1;

        let h_seeded_lwe_list: Vec<u64> = (0..num_blocks)
            .into_par_iter()
            .flat_map_iter(|block_index| {
                let VersionedOprfSeed {
                    seed,
                    version,
                    key_choice: _,
                } = block_seed(block_index);
                let (seeded, _rle_info) = create_random_from_seed_modulus_switched_single_chunk(
                    &seed,
                    version,
                    in_lwe_size,
                    polynomial_size,
                    u64::from(random_bits_per_block),
                    u64::from(random_bits_per_block),
                    bits_per_block.into(),
                );
                seeded.into_iter().flat_map(|(seeded, _bits)| {
                    raw_seeded_msed_to_lwe(&seeded, target_sks.ciphertext_modulus).into_container()
                })
            })
            .collect();

        self.bootstrap_seeded_lwes(
            result.as_mut(),
            &h_seeded_lwe_list,
            num_blocks,
            u64::from(num_blocks) * u64::from(random_bits_per_block),
            random_bits_per_block,
            target_sks,
            streams,
        );

        result
    }

    /// Copies the seeded LWEs to the GPU, then a single backend call runs the PBS that turn them
    /// into the blocks of result.
    #[allow(clippy::too_many_arguments)]
    fn bootstrap_seeded_lwes(
        &self,
        result: &mut CudaRadixCiphertext,
        h_seeded_lwe_list: &[u64],
        num_blocks: u32,
        total_random_bits: u64,
        random_bits_per_block: u32,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) {
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &target_sks.key_switching_key
        else {
            panic!("Only the standard atomic pattern is supported");
        };

        let mut d_seeded_lwe_input =
            unsafe { CudaVec::<u64>::new_async(h_seeded_lwe_list.len(), streams, 0) };
        unsafe {
            d_seeded_lwe_input.copy_from_cpu_async(h_seeded_lwe_list, streams, 0);
            cuda_backend_grouped_oprf(
                streams,
                result,
                &d_seeded_lwe_input,
                num_blocks,
                self.bootstrapping_key.borrow(),
                computing_ks_key.params_ffi(),
                target_sks.message_modulus,
                target_sks.carry_modulus,
                total_random_bits,
                random_bits_per_block,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn generate_multiblocks_oblivious_pseudo_random_and_re_randomize(
        &self,
        result: &mut CudaRadixCiphertext,
        prf_seed: impl OprfSeed,
        total_random_bits: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        let VersionedOprfSeed {
            seed: prf_seed,
            version,
            key_choice: _,
        } = prf_seed.into_versioned_bytes();
        let prf_seed = prf_seed.as_ref();

        let num_blocks = result.d_blocks.lwe_ciphertext_count().0 as u64;

        let prf_random_bits_rle_bytes = self.generate_multiblocks_oblivious_pseudo_random(
            result,
            prf_seed,
            version,
            num_blocks,
            total_random_bits,
            target_sks,
            streams,
        );

        let rerand_seed = ReRandomizationSeed::new_prf_rerand_seed(
            prf_re_randomization_context.inner(),
            prf_seed,
            &prf_random_bits_rle_bytes,
        );

        result.re_randomize(*re_randomization_key, target_sks, rerand_seed, streams)
    }

    pub(crate) fn bootstrapping_key(&self) -> &CudaBootstrappingKey<u64> {
        self.bootstrapping_key.borrow()
    }

    /// # Panics
    ///
    /// Panics if:
    /// - `target_sks.message_modulus` is not a power of 2
    /// - `excluded_upper_bound` is a power of 2 use
    ///   [`Self::par_generate_oblivious_pseudo_random_unsigned_integer_bounded`] instead
    /// - `excluded_upper_bound.ilog2() + 1` is greater than the output bit count
    pub fn par_generate_oblivious_pseudo_random_unsigned_custom_range(
        &self,
        seed: impl OprfSeed,
        num_input_random_bits: u64,
        excluded_upper_bound: NonZeroU64,
        num_blocks_output: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> CudaUnsignedRadixCiphertext {
        self.par_generate_oblivious_pseudo_random_unsigned_custom_range_impl(
            seed,
            num_input_random_bits,
            excluded_upper_bound,
            num_blocks_output,
            target_sks,
            streams,
            |result,
             num_blocks_intermediate,
             d_seeded_lwe_input,
             decomposed_scalar,
             has_at_least_one_set,
             shift,
             computing_ks_key,
             _prf_seed,
             _rle_info| {
                // SAFETY: all device buffers referenced below outlive the backend call, and this
                // closure holds exclusive access to `result`.
                unsafe {
                    self.dispatch_custom_range_oprf(
                        streams,
                        result,
                        num_blocks_intermediate,
                        d_seeded_lwe_input,
                        decomposed_scalar,
                        has_at_least_one_set,
                        shift,
                        computing_ks_key,
                        target_sks,
                        false,
                        None,
                        None,
                    );
                }
                Ok(())
            },
        )
        .expect("the PRF dispatch without re-randomization always returns Ok")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn par_generate_oblivious_pseudo_random_unsigned_custom_range_and_re_randomize(
        &self,
        seed: impl OprfSeed,
        num_input_random_bits: u64,
        excluded_upper_bound: NonZeroU64,
        num_blocks_output: u64,
        target_sks: &CudaServerKey,
        re_randomization_key: &CudaReRandomizationKey<'_>,
        prf_re_randomization_context: &PrfReRandomizationContext,
        streams: &CudaStreams,
    ) -> crate::Result<CudaUnsignedRadixCiphertext> {
        let message_bits_count: u64 = target_sks.message_modulus.0.ilog2().into();
        self.par_generate_oblivious_pseudo_random_unsigned_custom_range_impl(
            seed,
            num_input_random_bits,
            excluded_upper_bound,
            num_blocks_output,
            target_sks,
            streams,
            |result,
             num_blocks_intermediate,
             d_seeded_lwe_input,
             decomposed_scalar,
             has_at_least_one_set,
             shift,
             computing_ks_key,
             prf_seed,
             rle_info| {
                let (compact_public_key, rerand_keyswitch_key) = re_randomization_key
                    .checked_cpk_and_rerand_ksk(result.d_blocks.lwe_dimension().to_lwe_size())?;

                let num_random_input_blocks = (shift as u64).div_ceil(message_bits_count);
                let rerand_seed = ReRandomizationSeed::new_prf_rerand_seed(
                    prf_re_randomization_context.inner(),
                    prf_seed,
                    rle_info,
                );
                let encryption_of_zero = compact_public_key.key.prepare_cpk_zero_for_rerand(
                    rerand_seed,
                    LweCiphertextCount(num_random_input_blocks as usize),
                );
                let d_zero_lwes = CudaLweCompactCiphertextList::from_lwe_compact_ciphertext_list(
                    &encryption_of_zero,
                    streams,
                );

                // SAFETY: all device buffers referenced below outlive the backend call, and this
                // closure holds exclusive access to `result`.
                unsafe {
                    self.dispatch_custom_range_oprf(
                        streams,
                        result,
                        num_blocks_intermediate,
                        d_seeded_lwe_input,
                        decomposed_scalar,
                        has_at_least_one_set,
                        shift,
                        computing_ks_key,
                        target_sks,
                        true,
                        Some(&d_zero_lwes),
                        rerand_keyswitch_key,
                    );
                }
                Ok(())
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn par_generate_oblivious_pseudo_random_unsigned_custom_range_impl(
        &self,
        seed: impl OprfSeed,
        num_input_random_bits: u64,
        excluded_upper_bound: NonZeroU64,
        num_blocks_output: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
        prf_dispatch: impl FnOnce(
            &mut CudaRadixCiphertext,
            u32,
            &CudaVec<u64>,
            &[u64],
            &[u64],
            u32,
            &CudaLweKeyswitchKey<u64>,
            &[u8],
            &RandomBitsRleLeBytes,
        ) -> crate::Result<()>,
    ) -> crate::Result<CudaUnsignedRadixCiphertext> {
        let VersionedOprfSeed {
            seed: seed_bytes,
            version,
            key_choice: _,
        } = seed.into_versioned_bytes();

        assert!(
            target_sks.message_modulus.0.is_power_of_two(),
            "Message modulus must be a power of two"
        );
        assert!(
            target_sks.carry_modulus.0.is_power_of_two(),
            "Carry modulus must be a power of two"
        );
        let message_bits_count: u64 = target_sks.message_modulus.0.ilog2().into();
        let carry_bits_count: u64 = target_sks.carry_modulus.0.ilog2().into();
        let bits_per_block = message_bits_count + carry_bits_count + 1;

        assert!(
            !excluded_upper_bound.is_power_of_two(),
            "Use the cheaper par_generate_oblivious_pseudo_random_unsigned_integer_bounded \
            function instead"
        );

        let num_bits_output = num_blocks_output * message_bits_count;
        let excluded_upper_bound_ceil_log2 = u64::BITS - excluded_upper_bound.leading_zeros();
        assert!(
            u64::from(excluded_upper_bound_ceil_log2) <= num_bits_output,
            "num_blocks_output(={num_blocks_output}) is too small to hold an integer \
            up to excluded_upper_bound(={excluded_upper_bound})"
        );

        if num_input_random_bits == 0 {
            return Ok(target_sks.create_trivial_zero_radix(num_blocks_output as usize, streams));
        }

        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &target_sks.key_switching_key
        else {
            panic!("Only the standard atomic pattern is supported");
        };

        self.assert_compatible_with_target_bsk(&target_sks.bootstrapping_key);

        let bootstrapping_key = self.bootstrapping_key.borrow();
        let input_lwe_dimension = bootstrapping_key.input_lwe_dimension();
        let polynomial_size = bootstrapping_key.polynomial_size();
        let in_lwe_size = input_lwe_dimension.to_lwe_size();

        let post_mul_num_bits = num_input_random_bits + u64::from(excluded_upper_bound.ilog2()) + 1;
        let num_blocks_intermediate = post_mul_num_bits.div_ceil(message_bits_count);

        let decomposer =
            BlockDecomposer::with_early_stop_at_zero(excluded_upper_bound.get(), 1).iter_as::<u8>();
        let mut has_at_least_one_set = vec![0u64; message_bits_count as usize];
        for (i, bit) in decomposer.collect_vec().iter().copied().enumerate() {
            if bit == 1 {
                has_at_least_one_set[i % message_bits_count as usize] = 1;
            }
        }
        let decomposed_scalar =
            BlockDecomposer::with_early_stop_at_zero(excluded_upper_bound.get(), 1)
                .iter_as::<u64>()
                .collect::<Vec<_>>();

        let prf_seed: &[u8] = seed_bytes.as_ref();

        let (seeded, rle_info) = create_random_from_seed_modulus_switched_single_chunk(
            prf_seed,
            version,
            in_lwe_size,
            polynomial_size,
            num_input_random_bits,
            message_bits_count,
            bits_per_block,
        );

        let h_seeded_lwe_list: Vec<u64> = seeded
            .into_iter()
            .flat_map(|(seeded, _bits)| {
                raw_seeded_msed_to_lwe(&seeded, target_sks.ciphertext_modulus).into_container()
            })
            .collect();

        let mut d_seeded_lwe_input =
            unsafe { CudaVec::<u64>::new_async(h_seeded_lwe_list.len(), streams, 0) };
        unsafe { d_seeded_lwe_input.copy_from_cpu_async(&h_seeded_lwe_list, streams, 0) };
        streams.synchronize();

        let mut result: CudaUnsignedRadixCiphertext =
            target_sks.create_trivial_zero_radix(num_blocks_output as usize, streams);

        prf_dispatch(
            result.as_mut(),
            num_blocks_intermediate as u32,
            &d_seeded_lwe_input,
            decomposed_scalar.as_slice(),
            has_at_least_one_set.as_slice(),
            num_input_random_bits as u32,
            computing_ks_key,
            prf_seed,
            &rle_info,
        )?;

        Ok(result)
    }

    /// # Safety
    ///
    /// All device buffers referenced by `self`, `target_sks`, `computing_ks_key`, the input
    /// arguments, and `zero_lwes`/`rerand_keyswitch_key` must remain alive and unmodified for the
    /// duration of the backend call.
    #[allow(clippy::too_many_arguments)]
    unsafe fn dispatch_custom_range_oprf(
        &self,
        streams: &CudaStreams,
        result: &mut CudaRadixCiphertext,
        num_blocks_intermediate: u32,
        d_seeded_lwe_input: &CudaVec<u64>,
        decomposed_scalar: &[u64],
        has_at_least_one_set: &[u64],
        num_input_random_bits: u32,
        computing_ks_key: &CudaLweKeyswitchKey<u64>,
        target_sks: &CudaServerKey,
        apply_rerand: bool,
        zero_lwes: Option<&CudaLweCompactCiphertextList<u64>>,
        rerand_keyswitch_key: Option<&CudaLweKeyswitchKey<u64>>,
    ) {
        assert_eq!(
            self.bootstrapping_key.borrow().params_ffi().pbs_type,
            target_sks.bootstrapping_key.params_ffi().pbs_type,
            "OPRF and compute bootstrapping keys must have matching types"
        );
        cuda_backend_grouped_oprf_custom_range(
            streams,
            result,
            num_blocks_intermediate,
            d_seeded_lwe_input,
            decomposed_scalar,
            has_at_least_one_set,
            num_input_random_bits,
            self.bootstrapping_key.borrow(),
            &target_sks.bootstrapping_key,
            &computing_ks_key.d_vec,
            computing_ks_key.params_ffi(),
            target_sks.message_modulus,
            target_sks.carry_modulus,
            apply_rerand,
            zero_lwes,
            rerand_keyswitch_key,
        );
    }

    /// GPU memory of the generation of `random_bits_count` random bits into a radix of
    /// `num_blocks` blocks, `random_bits_per_block` in each active block: the output radix, the
    /// seeded LWEs copied to the GPU (one per active block) and the grouped OPRF scratch for the
    /// active blocks.
    pub(crate) fn get_oprf_size_on_gpu(
        &self,
        num_blocks: u64,
        random_bits_count: u64,
        random_bits_per_block: u32,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &target_sks.key_switching_key
        else {
            panic!("Only the standard atomic pattern is supported");
        };
        let output = target_sks.get_radix_size_on_gpu(num_blocks as usize);

        let num_active_blocks = random_bits_count.div_ceil(u64::from(random_bits_per_block));
        if num_active_blocks == 0 {
            return output;
        }

        let bootstrapping_key = self.bootstrapping_key.borrow();
        let seeded_lwes = num_active_blocks
            * bootstrapping_key.input_lwe_dimension().to_lwe_size().0 as u64
            * size_of::<u64>() as u64;
        let oprf_mem = cuda_backend_get_grouped_oprf_size_on_gpu(
            streams,
            num_active_blocks as u32,
            bootstrapping_key,
            computing_ks_key.params_ffi(),
            target_sks.message_modulus,
            target_sks.carry_modulus,
            random_bits_count,
            random_bits_per_block,
        );
        output + seeded_lwes + oprf_mem
    }

    /// Getter for the GPU memory usage of OPRF on `num_blocks` blocks, all their bits random
    pub fn get_par_generate_oblivious_pseudo_random_unsigned_integer_size_on_gpu(
        &self,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        let message_bits_count = u64::from(target_sks.message_modulus.0.ilog2());
        self.get_oprf_size_on_gpu(
            num_blocks,
            num_blocks * message_bits_count,
            message_bits_count as u32,
            target_sks,
            streams,
        )
    }

    /// Getter for the GPU memory usage of bounded OPRF on `num_blocks` blocks, for any number of
    /// random bits: the largest size over the possible numbers of active blocks. It is not the
    /// all-bits size: the multi-bit PBS sizes its keybundle from the number of inputs (the chunk
    /// size grows when there are fewer), so fewer active blocks can use more memory.
    pub fn get_par_generate_oblivious_pseudo_random_unsigned_integer_bounded_size_on_gpu(
        &self,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        let message_bits_count = u64::from(target_sks.message_modulus.0.ilog2());
        (0..=num_blocks)
            .map(|active_blocks| {
                self.get_oprf_size_on_gpu(
                    num_blocks,
                    active_blocks * message_bits_count,
                    message_bits_count as u32,
                    target_sks,
                    streams,
                )
            })
            .max()
            .unwrap_or(0)
    }

    pub fn get_par_generate_oblivious_pseudo_random_signed_integer_size_on_gpu(
        &self,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        self.get_par_generate_oblivious_pseudo_random_unsigned_integer_size_on_gpu(
            num_blocks, target_sks, streams,
        )
    }

    pub fn get_par_generate_oblivious_pseudo_random_signed_integer_bounded_size_on_gpu(
        &self,
        num_blocks: u64,
        target_sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        self.get_par_generate_oblivious_pseudo_random_unsigned_integer_bounded_size_on_gpu(
            num_blocks, target_sks, streams,
        )
    }
}
