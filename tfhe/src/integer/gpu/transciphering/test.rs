use std::num::NonZeroU8;

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use crate::core_crypto::gpu::vec::GpuIndex;
use crate::core_crypto::gpu::{check_valid_cuda_malloc_assert_oom, CudaStreams};
use crate::core_crypto::prelude::{LweCiphertext, LweSize};
use crate::integer::gpu::ciphertext::{CudaIntegerRadixCiphertext, CudaUnsignedRadixCiphertext};
#[cfg(feature = "gpu-experimental-transciphering")]
use crate::integer::gpu::server_key::radix::CudaKreyviumStream;
use crate::integer::gpu::server_key::tests_unsigned::create_gpu_parameterized_test;
#[cfg(feature = "gpu-experimental-transciphering")]
use crate::integer::gpu::transciphering::CudaIntegerTranscipherer;
use crate::integer::gpu::transciphering::{
    apply_keystream, get_apply_keystream_size_on_gpu, CudaFheKeyStream,
};
use crate::integer::gpu::{gen_keys_radix_gpu, CudaServerKey};
use crate::integer::{RadixCiphertext, RadixClientKey, ServerKey};
use crate::shortint::ciphertext::{Degree, NoiseLevel};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use crate::shortint::MessageModulus;
use crate::transciphering::{
    apply_keystream as cpu_apply_keystream, FheKeyStream, FheKeyStreamError, KeyStreamLayout,
    OneTimePadPlainSecretMask, OneTimePadPlainState, StreamCipher, StreamCiphertext,
    TranscipherError, TranscipheringOutputLayout, TranscipheringOutputLayoutBits,
};

create_gpu_parameterized_test!(integer_gpu_apply_keystream {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_GPU_KREYVIUM_MESSAGE_1_CARRY_0_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_apply_keystream_prod_types {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_apply_keystream_lut_sharing {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_apply_keystream_errors {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

// Kreyvium session validation; needs Kreyvium FHE kernels at runtime
#[cfg(feature = "gpu-experimental-transciphering")]
create_gpu_parameterized_test!(integer_gpu_kreyvium_session_errors {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

/// A typed input part, a radix with its size in bits
#[derive(Clone, Copy)]
enum Part {
    Bool,
    Radix(usize),
}
use Part::{Bool, Radix};

const PROD_TYPES: [Part; 8] = [
    Bool,
    Radix(8),
    Radix(16),
    Radix(32),
    Radix(64),
    Radix(128),
    Radix(160),
    Radix(256),
];

const RANDOM_LIST_COUNT: usize = 10;

fn nz(v: u8) -> NonZeroU8 {
    NonZeroU8::new(v).unwrap()
}

/// Random LSB-first bits, with the unused bits of the last byte set to 0
fn random_bits(rng: &mut impl Rng, n_bits: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..n_bits.div_ceil(8)).map(|_| rng.gen()).collect();
    truncate_bits(&mut bytes, n_bits);
    bytes
}

/// Keeps the first n_bits bits, the unused bits of the last byte set to 0
fn truncate_bits(bytes: &mut Vec<u8>, n_bits: usize) {
    bytes.truncate(n_bits.div_ceil(8));
    if !n_bits.is_multiple_of(8) {
        *bytes.last_mut().unwrap() &= (1u8 << (n_bits % 8)) - 1;
    }
}

fn xor_bits(a: &[u8], b: &[u8]) -> Vec<u8> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}

/// Reads len LSB-first bits from bit start
fn read_bits(bytes: &[u8], start: usize, len: usize) -> u64 {
    (0..len).fold(0, |acc, i| {
        let bit = (bytes[(start + i) / 8] >> ((start + i) % 8)) & 1;
        acc | (u64::from(bit) << i)
    })
}

/// The layout of a list of parts, each one aligned on 8 bits like in an input package
fn aligned_parts(parts: &[Part], msg_mod: MessageModulus) -> TranscipheringOutputLayout {
    let mut layout = TranscipheringOutputLayout::new();
    for part in parts {
        let part_layout = match part {
            Bool => TranscipheringOutputLayout::boolean(),
            Radix(n_bits) => TranscipheringOutputLayout::radix(*n_bits, msg_mod).unwrap(),
        };
        layout.push_aligned(part_layout, nz(8));
    }
    layout
}

/// "[bool, u8, u160]" for [Bool, Radix(8), Radix(160)]
fn parts_name(parts: &[Part]) -> String {
    let names: Vec<_> = parts
        .iter()
        .map(|part| match part {
            Bool => "bool".to_string(),
            Radix(n_bits) => format!("u{n_bits}"),
        })
        .collect();
    format!("[{}]", names.join(", "))
}

/// Encrypts the keystream bits with the degree of the layout, as a cipher would produce them
fn encrypt_keystream(
    cks: &RadixClientKey,
    keystream_bits: &[u8],
    stream_layout: KeyStreamLayout,
    ct_count: usize,
    streams: &CudaStreams,
) -> CudaFheKeyStream {
    let bits_per_ct = usize::from(stream_layout.bits_per_ct().get());
    let blocks: Vec<_> = (0..ct_count)
        .map(|i| {
            let mut ct = cks.as_ref().key.unchecked_encrypt(read_bits(
                keystream_bits,
                i * bits_per_ct,
                bits_per_ct,
            ));
            ct.degree = stream_layout.expected_degree();
            ct
        })
        .collect();
    let stream =
        CudaUnsignedRadixCiphertext::from_radix_ciphertext(&RadixCiphertext::from(blocks), streams);
    CudaFheKeyStream::try_new(stream, stream_layout).unwrap()
}

/// A random pad of n_bits bits and its FHE keystream. The unused high bits of the last keystream
/// ct are random, as with a real mask.
fn random_keystream(
    rng: &mut impl Rng,
    cks: &RadixClientKey,
    stream_layout: KeyStreamLayout,
    n_bits: usize,
    streams: &CudaStreams,
) -> (Vec<u8>, CudaFheKeyStream) {
    let ct_count = n_bits.div_ceil(usize::from(stream_layout.bits_per_ct().get()));
    let keystream_bits = random_bits(rng, stream_layout.bit_length(ct_count));
    let keystream = encrypt_keystream(cks, &keystream_bits, stream_layout, ct_count, streams);

    let mut pad = keystream_bits;
    truncate_bits(&mut pad, n_bits);
    (pad, keystream)
}

fn one_time_pad_encrypt(pad: Vec<u8>, plaintext: &[u8], n_bits: usize) -> StreamCiphertext {
    OneTimePadPlainState::new(OneTimePadPlainSecretMask::new(pad, n_bits))
        .encrypt_bits(plaintext, n_bits)
        .unwrap()
}

/// A random plaintext encrypted with a one time pad, and the FHE keystream of this pad
fn one_time_pad_input(
    rng: &mut impl Rng,
    cks: &RadixClientKey,
    stream_layout: KeyStreamLayout,
    n_bits: usize,
    streams: &CudaStreams,
) -> (Vec<u8>, StreamCiphertext, CudaFheKeyStream) {
    let (pad, keystream) = random_keystream(rng, cks, stream_layout, n_bits, streams);
    let plaintext = random_bits(rng, n_bits);
    let input = one_time_pad_encrypt(pad, &plaintext, n_bits);

    (plaintext, input, keystream)
}

/// Keys and seeded randomness shared by the cases of a test
struct ApplyKeystreamFixture {
    cks: RadixClientKey,
    sks: CudaServerKey,
    cpu_sks: ServerKey,
    streams: CudaStreams,
    rng: StdRng,
    seed: u64,
}

impl ApplyKeystreamFixture {
    fn new(param: impl Into<TestParameters>) -> Self {
        let streams = CudaStreams::new_multi_gpu();
        let (cks, sks) = gen_keys_radix_gpu(param.into(), 1, &streams);
        let cpu_sks = ServerKey::new_radix_server_key(&cks);
        let seed: u64 = rand::thread_rng().gen();

        Self {
            cks,
            sks,
            cpu_sks,
            streams,
            rng: StdRng::seed_from_u64(seed),
            seed,
        }
    }

    /// Applies a random keystream and returns the scratch size.
    ///
    /// The keystream is the encrypted pad of the input, so the output blocks must decrypt to the
    /// plaintext bits of the blocks of the output layout. They must also match the blocks that
    /// the CPU builds from the same keystream.
    ///
    /// The input bits are random by default. With fixed_input they are imposed, and the plaintext
    /// is fixed_input XOR pad.
    fn check(
        &mut self,
        name: &str,
        stream_layout: &KeyStreamLayout,
        output_layout: &TranscipheringOutputLayout,
        fixed_input: Option<&[u8]>,
    ) -> u64 {
        let Self {
            cks,
            sks,
            cpu_sks,
            streams,
            rng,
            seed,
        } = self;
        let ctx = format!("{name} (seed={seed})");
        let n_bits = output_layout.bit_length();
        let (pad, keystream) = random_keystream(rng, cks, stream_layout.clone(), n_bits, streams);
        let plaintext = fixed_input.map_or_else(
            || random_bits(rng, n_bits),
            |input_bits| xor_bits(input_bits, &pad),
        );
        let input = one_time_pad_encrypt(pad, &plaintext, n_bits);

        let size = get_apply_keystream_size_on_gpu(
            sks,
            keystream.layout(),
            &input,
            output_layout,
            streams,
        )
        .unwrap();
        assert!(size > 0, "{ctx}");
        check_valid_cuda_malloc_assert_oom(size, GpuIndex::new(0));

        let output = apply_keystream(sks, &keystream, &input, output_layout, streams).unwrap();
        let output = <CudaUnsignedRadixCiphertext as CudaIntegerRadixCiphertext>::from(output)
            .to_radix_ciphertext(streams);

        let cpu_keystream = FheKeyStream::try_new(
            keystream.stream.to_radix_ciphertext(streams).blocks,
            keystream.layout().clone(),
        )
        .unwrap();
        let cpu_output =
            cpu_apply_keystream(&cpu_sks.key, &cpu_keystream, &input, output_layout).unwrap();

        let mut start = 0;
        let mut expected_blocks = Vec::new();
        for entry in output_layout.entries() {
            if let TranscipheringOutputLayoutBits::Block(width) = entry {
                let width = usize::from(width.get());
                expected_blocks.push((read_bits(&plaintext, start, width), width));
            }
            start += entry.len();
        }

        assert_eq!(output.blocks.len(), expected_blocks.len(), "{ctx}");
        for (i, (ct, (expected, width))) in output.blocks.iter().zip(expected_blocks).enumerate() {
            assert_eq!(
                cks.as_ref().key.decrypt_message_and_carry(ct),
                expected,
                "{ctx}: block {i}"
            );
            assert_eq!(ct.noise_level(), NoiseLevel::NOMINAL, "{ctx}: block {i}");
            assert!(
                ct.degree.get() < 1 << width,
                "{ctx}: block {i} of width {width} has degree {:?}",
                ct.degree
            );
        }

        assert_eq!(output.blocks.len(), cpu_output.len(), "{ctx}");
        for (i, (ct, cpu_ct)) in output.blocks.iter().zip(&cpu_output).enumerate() {
            assert_eq!(
                cks.as_ref().key.decrypt_message_and_carry(ct),
                cks.as_ref().key.decrypt_message_and_carry(cpu_ct),
                "{ctx}: block {i}"
            );
            assert_eq!(ct.degree, cpu_ct.degree, "{ctx}: block {i}");
            assert_eq!(ct.noise_level(), cpu_ct.noise_level(), "{ctx}: block {i}");
        }

        size
    }
}

fn integer_gpu_apply_keystream<P>(param: P)
where
    P: Into<TestParameters>,
{
    let mut fixture = ApplyKeystreamFixture::new(param);
    let (msg_mod, carry_mod) = (fixture.sks.message_modulus, fixture.sks.carry_modulus);

    let single_bit = KeyStreamLayout::single_bit();
    let full_space = KeyStreamLayout::full_space(msg_mod, carry_mod).unwrap();
    let two_bits = KeyStreamLayout::try_new(nz(2)).unwrap();
    let cases = [
        // Integer types with a 1 bit keystream, as Kreyvium and AES produce
        (
            "single bit keystream, boolean",
            single_bit.clone(),
            TranscipheringOutputLayout::boolean(),
        ),
        (
            "single bit keystream, radix of 64 bits",
            single_bit.clone(),
            TranscipheringOutputLayout::radix(64, msg_mod).unwrap(),
        ),
        // The cases of the CPU test, covering the extraction and linear combination paths, with
        // keystream cts partially used or fully skipped
        (
            "full space keystream, radix of 14 bits",
            full_space.clone(),
            TranscipheringOutputLayout::radix(14, msg_mod).unwrap(),
        ),
        (
            "full space keystream, [u8, bool, u4] aligned on 8",
            full_space,
            aligned_parts(&[Radix(8), Bool, Radix(4)], msg_mod),
        ),
        (
            "2 bits keystream, [bool, u16, bool] aligned on 8",
            two_bits,
            aligned_parts(&[Bool, Radix(16), Bool], msg_mod),
        ),
        (
            "single bit keystream, [bool, u8] aligned on 8",
            single_bit,
            aligned_parts(&[Bool, Radix(8)], msg_mod),
        ),
    ];

    for (name, stream_layout, output_layout) in cases {
        if stream_layout.can_fit(msg_mod, carry_mod) {
            fixture.check(name, &stream_layout, &output_layout, None);
        }
    }

    // An empty input does not reach the backend
    let ApplyKeystreamFixture { sks, streams, .. } = &fixture;
    let empty_input = one_time_pad_encrypt(vec![], &[], 0);
    let empty_layout = TranscipheringOutputLayout::new();
    assert_eq!(
        get_apply_keystream_size_on_gpu(
            sks,
            &KeyStreamLayout::single_bit(),
            &empty_input,
            &empty_layout,
            streams
        ),
        Ok(0)
    );
    let empty_stream: CudaUnsignedRadixCiphertext = sks.create_trivial_zero_radix(0, streams);
    let empty_keystream =
        CudaFheKeyStream::try_new(empty_stream, KeyStreamLayout::single_bit()).unwrap();
    let output =
        apply_keystream(sks, &empty_keystream, &empty_input, &empty_layout, streams).unwrap();
    assert_eq!(output.d_blocks.lwe_ciphertext_count().0, 0);
}

/// Lists of production types, each one aligned on 8 bits, with the 2 bits keystream of the OTP
/// OPRF
fn integer_gpu_apply_keystream_prod_types<P>(param: P)
where
    P: Into<TestParameters>,
{
    let mut fixture = ApplyKeystreamFixture::new(param);
    let msg_mod = fixture.sks.message_modulus;
    let two_bits = KeyStreamLayout::try_new(nz(2)).unwrap();

    // A list of one type gives a failure that names the type. u160 is the only one whose size is
    // not a power of two.
    let mut lists: Vec<Vec<Part>> = PROD_TYPES.iter().map(|&part| vec![part]).collect();
    lists.extend([
        // 7 skipped bits after each boolean, so 3 skipped keystream cts between two of them
        vec![Bool, Bool, Bool],
        vec![Radix(8), Bool, Radix(16)],
        vec![Bool, Radix(32), Bool],
    ]);
    for _ in 0..RANDOM_LIST_COUNT {
        let part_count = fixture.rng.gen_range(1..=6);
        lists.push(
            (0..part_count)
                .map(|_| *PROD_TYPES.choose(&mut fixture.rng).unwrap())
                .collect(),
        );
    }

    for parts in lists {
        fixture.check(
            &parts_name(&parts),
            &two_bits,
            &aligned_parts(&parts, msg_mod),
            None,
        );
    }
}

/// Output blocks whose LUTs hold the same values share one LUT in the backend.
//
// Example with a 2 bits keystream and 2_2 parameters, [u8, bool, bool] aligned on 8. The LUT of a
// block XORs the keystream with its input bits, on the width of the block.
//
//     input byte      0xE4 = 0b11_10_01_00    0x00   0x01
//     output block    u8.0  u8.1  u8.2  u8.3  bool   bool
//     input bits      00    01    10    11    0      1
//     LUT             A     B     C     D     E      F
//
// The backend does not expose its number of LUTs. It shows in the scratch size, which is all
// these cases can compare.
fn integer_gpu_apply_keystream_lut_sharing<P>(param: P)
where
    P: Into<TestParameters>,
{
    let mut fixture = ApplyKeystreamFixture::new(param);
    let msg_mod = fixture.sks.message_modulus;
    let seed = fixture.seed;
    let two_bits = KeyStreamLayout::try_new(nz(2)).unwrap();
    let mut size = |parts: &[Part], input_bits: &[u8]| {
        let name = format!("{}, input {input_bits:02X?}", parts_name(parts));
        let layout = aligned_parts(parts, msg_mod);
        fixture.check(&name, &two_bits, &layout, Some(input_bits))
    };

    // 1 LUT for the 4 blocks, then 4 LUTs
    let all_zeros = size(&[Radix(8)], &[0x00]);
    let all_ones = size(&[Radix(8)], &[0xFF]);
    let four_values = size(&[Radix(8)], &[0xE4]);
    assert_eq!(all_zeros, all_ones, "seed={seed}");
    assert!(all_zeros < four_values, "seed={seed}");

    // 2 LUTs, one per block width, then the 6 of the example
    let list = [Radix(8), Bool, Bool];
    let zeros = size(&list, &[0x00, 0x00, 0x00]);
    let every_lut = size(&list, &[0xE4, 0x00, 0x01]);
    assert!(zeros < every_lut, "seed={seed}");
}

/// Invalid keystreams and output layouts get the CPU errors before reaching the backend, where
/// they would be panics
fn integer_gpu_apply_keystream_errors<P>(param: P)
where
    P: Into<TestParameters>,
{
    let streams = CudaStreams::new_multi_gpu();
    let (cks, sks) = gen_keys_radix_gpu(param.into(), 1, &streams);
    let msg_mod = sks.message_modulus;
    let seed: u64 = rand::thread_rng().gen();
    let mut rng = StdRng::seed_from_u64(seed);

    let single_bit = KeyStreamLayout::single_bit;
    let radix_8 = TranscipheringOutputLayout::radix(8, msg_mod).unwrap();
    let apply = |keystream: &CudaFheKeyStream, input: &StreamCiphertext, layout| {
        apply_keystream(&sks, keystream, input, layout, &streams).err()
    };
    // The size getter has no keystream cts, it only gets the errors of the layouts
    let size = |keystream: &CudaFheKeyStream, input: &StreamCiphertext, layout| {
        get_apply_keystream_size_on_gpu(&sks, keystream.layout(), input, layout, &streams).err()
    };

    // Output layout not matching the input length
    let (_, input, keystream) = one_time_pad_input(&mut rng, &cks, single_bit(), 8, &streams);
    let radix_16 = TranscipheringOutputLayout::radix(16, msg_mod).unwrap();
    assert_eq!(
        apply(&keystream, &input, &radix_16),
        Some(TranscipherError::InvalidOutputLayout),
        "seed={seed}"
    );
    assert_eq!(
        size(&keystream, &input, &radix_16),
        Some(TranscipherError::InvalidOutputLayout),
        "seed={seed}"
    );

    // [bool, u2, bool] on 2 bit keystream cts: the u2 takes one bit from each of two cts
    let (_, input, keystream) = one_time_pad_input(
        &mut rng,
        &cks,
        KeyStreamLayout::try_new(nz(2)).unwrap(),
        4,
        &streams,
    );
    let mut unaligned = TranscipheringOutputLayout::boolean();
    unaligned
        .push_aligned(
            TranscipheringOutputLayout::radix(2, msg_mod).unwrap(),
            nz(1),
        )
        .push_aligned(TranscipheringOutputLayout::boolean(), nz(1));
    assert_eq!(
        apply(&keystream, &input, &unaligned),
        Some(TranscipherError::InvalidOutputLayout),
        "seed={seed}"
    );
    assert_eq!(
        size(&keystream, &input, &unaligned),
        Some(TranscipherError::InvalidOutputLayout),
        "seed={seed}"
    );

    // Keystream without the number of cts needed for the input
    let (_, input, _) = one_time_pad_input(&mut rng, &cks, single_bit(), 8, &streams);
    let (_, _, short_keystream) = one_time_pad_input(&mut rng, &cks, single_bit(), 7, &streams);
    assert_eq!(
        apply(&short_keystream, &input, &radix_8),
        Some(TranscipherError::InvalidKeystream),
        "seed={seed}"
    );

    // A keystream layout with more bits per ct than the plaintext space of its cts is rejected
    // when the keystream is built, as on CPU
    let eight_bits = KeyStreamLayout::try_new(nz(8)).unwrap();
    let mut ct = cks.as_ref().key.unchecked_encrypt(0);
    ct.degree = eight_bits.expected_degree();
    let stream = CudaUnsignedRadixCiphertext::from_radix_ciphertext(
        &RadixCiphertext::from(vec![ct]),
        &streams,
    );
    assert_eq!(
        CudaFheKeyStream::try_new(stream, eight_bits.clone()).err(),
        Some(FheKeyStreamError::InvalidCiphertext {
            index: 0,
            degree: eight_bits.expected_degree(),
            noise_level: NoiseLevel::NOMINAL,
        })
    );

    // The size getter has no ct to check, such a layout is rejected against the key
    let (_, input, _) = one_time_pad_input(&mut rng, &cks, single_bit(), 8, &streams);
    assert_eq!(
        get_apply_keystream_size_on_gpu(&sks, &eight_bits, &input, &radix_8, &streams).err(),
        Some(TranscipherError::InvalidKeystream),
        "seed={seed}"
    );

    // Keystream cts with another LWE dimension, as if encrypted under another key
    let (_, input, _) = one_time_pad_input(&mut rng, &cks, single_bit(), 8, &streams);
    let blocks: Vec<_> = (0..8)
        .map(|_| {
            let mut ct = cks.as_ref().key.unchecked_encrypt(0);
            let lwe_size = LweSize(ct.ct.lwe_size().0 - 1);
            ct.ct = LweCiphertext::new(0, lwe_size, ct.ct.ciphertext_modulus());
            ct.degree = single_bit().expected_degree();
            ct
        })
        .collect();
    let stream = CudaUnsignedRadixCiphertext::from_radix_ciphertext(
        &RadixCiphertext::from(blocks),
        &streams,
    );
    let foreign_keystream = CudaFheKeyStream::try_new(stream, single_bit()).unwrap();
    assert_eq!(
        apply(&foreign_keystream, &input, &radix_8),
        Some(TranscipherError::InvalidKeystream),
        "seed={seed}"
    );

    // Keystream cts with a degree or a noise level not matching the keystream contract are
    // rejected when the keystream is built, as on CPU
    let (_, _, keystream) = one_time_pad_input(&mut rng, &cks, single_bit(), 8, &streams);
    let (mut stream, layout) = keystream.into_raw_parts();
    stream.as_mut().info.blocks[1].degree = Degree::new(3);
    assert_eq!(
        CudaFheKeyStream::try_new(stream, layout).err(),
        Some(FheKeyStreamError::InvalidCiphertext {
            index: 1,
            degree: Degree::new(3),
            noise_level: NoiseLevel::NOMINAL,
        }),
        "seed={seed}"
    );

    let (_, _, keystream) = one_time_pad_input(&mut rng, &cks, single_bit(), 8, &streams);
    let (mut stream, layout) = keystream.into_raw_parts();
    stream.as_mut().info.blocks[1].noise_level = NoiseLevel(4);
    assert_eq!(
        CudaFheKeyStream::try_new(stream, layout).err(),
        Some(FheKeyStreamError::InvalidCiphertext {
            index: 1,
            degree: Degree::new(1),
            noise_level: NoiseLevel(4),
        }),
        "seed={seed}"
    );
}

#[cfg(feature = "gpu-experimental-transciphering")]
fn integer_gpu_kreyvium_session_errors<P>(param: P)
where
    P: Into<TestParameters>,
{
    let streams = CudaStreams::new_multi_gpu();
    let (_cks, sks) = gen_keys_radix_gpu(param.into(), 1, &streams);

    // A Kreyvium session with several keys would give an interleaved keystream, refused before
    // the init
    let two_keys: CudaUnsignedRadixCiphertext = sks.create_trivial_zero_radix(256, &streams);
    let error = CudaKreyviumStream::new(&two_keys, &two_keys, &sks, &streams)
        .err()
        .unwrap();
    assert!(error.to_string().contains("single key"), "{error}");

    // A Kreyvium session handles bits by multiples of 64 and only goes forward. A refused call
    // leaves the counter where it was.
    let key: CudaUnsignedRadixCiphertext = sks.create_trivial_zero_radix(128, &streams);
    let mut kreyvium = CudaKreyviumStream::new(&key, &key, &sks, &streams).unwrap();
    let unsupported_bit_count = Some(FheKeyStreamError::UnsupportedBitCount {
        n_bits: 8,
        required_multiple: 64,
    });
    assert_eq!(
        kreyvium.next_keystream_bits(&sks, 8, &streams).err(),
        unsupported_bit_count
    );
    assert_eq!(
        kreyvium.skip(&sks, 8, &streams).err(),
        unsupported_bit_count
    );
    assert_eq!(
        kreyvium.seek(&sks, 8, &streams).err(),
        unsupported_bit_count
    );
    assert_eq!(kreyvium.current_counter(), 0);

    kreyvium.seek(&sks, 64, &streams).unwrap();
    assert_eq!(
        kreyvium
            .next_keystream_bits(&sks, 64, &streams)
            .unwrap()
            .len(),
        64
    );
    assert_eq!(kreyvium.current_counter(), 128);
    assert_eq!(
        kreyvium.seek(&sks, 64, &streams).err(),
        Some(FheKeyStreamError::UnsupportedBackwardSeek)
    );
    assert_eq!(kreyvium.current_counter(), 128);
}
