#ifndef CUDA_PBS_HOST_DRIVEN_TBC_128_H
#define CUDA_PBS_HOST_DRIVEN_TBC_128_H

#include "pbs/bootstrap_key_params.h"
#include "pbs/pbs_utilities.h"
#include <cstdint>

// True iff TFHE_RS_GPU_PBS128_RELAXED is set to "1" in the environment at the
// time of the first call in a process. Latched: the flavor is picked when the
// pbs buffer is allocated, so a process either runs the whole workload with it
// or without it.
bool is_relaxed_pbs128_requested();

// Non-template wrappers so the core dispatcher can call the host-driven TBC
// flavor without pulling the experimental template headers onto its include
// path. Only uint64_t is instantiated because that is the only input torus
// width the classical PBS128 ever receives.
uint64_t scratch_cuda_programmable_bootstrap_host_driven_tbc_128_vector_64(
    void *stream, uint32_t gpu_index,
    pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL> **buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, bool allocate_gpu_memory);

void host_programmable_bootstrap_host_driven_tbc_128_vector_64(
    void *stream, uint32_t gpu_index, __uint128_t *lwe_array_out,
    __uint128_t const *lut_vector, uint64_t const *lwe_array_in,
    double const *bootstrapping_key,
    pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL> *buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params, uint32_t num_samples);

#endif
