use benchmark::high_level_api::type_display::TypeTagExt;
#[cfg(feature = "gpu")]
use benchmark::utilities::{
    configure_gpu, get_bench_gpu_instances, get_param_type, sync_bench_gpu_processes, ParamType,
};
use benchmark::utilities::{write_to_json, OperatorType};
use benchmark_spec::tfhe::hlapi::erc7984::{Erc7984, TransferFlavor};
use benchmark_spec::tfhe::hlapi::HlapiBench;
use benchmark_spec::{
    get_bench_type, BenchmarkMetric, BenchmarkSpec, BenchmarkType, OperandType, TypeTag,
};
use criterion::{Criterion, Throughput};
use rand::prelude::*;
#[cfg(not(feature = "hpu"))]
use rayon::prelude::*;
use std::hint::black_box;
#[cfg(not(feature = "hpu"))]
use std::ops::Mul;
use std::ops::{Add, Sub};
#[cfg(feature = "gpu")]
use tfhe::core_crypto::gpu::get_number_of_gpus;
use tfhe::keycache::NamedParam;
use tfhe::prelude::*;
#[cfg(feature = "gpu")]
use tfhe::GpuIndex;
use tfhe::{set_server_key, ClientKey, CompressedServerKey, FheBool, FheUint64};

/// Transfer as written in the original FHEvm white-paper,
/// it uses a comparison to check if the sender has enough,
/// and uses a cmux to compute the actual amount transferred.
/// https://docs.zama.org/protocol/zama-protocol-litepaper#creating-confidential-applications
pub fn transfer_whitepaper<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: Add<Output = FheType> + for<'a> FheOrd<&'a FheType> + FheTrivialEncrypt<u64>,
    FheBool: IfThenZero<FheType> + IfThenElse<FheType>,
    for<'a> &'a FheType: Add<Output = FheType> + Sub<Output = FheType>,
{
    let has_enough_funds = (from_amount).ge(amount);
    let amount_to_transfer = {
        #[cfg(not(feature = "hpu"))]
        {
            let zero_amount = FheType::encrypt_trivial(0u64);
            has_enough_funds.select(amount, &zero_amount)
        }
        #[cfg(feature = "hpu")]
        {
            has_enough_funds.if_then_zero(amount)
        }
    };

    let new_to_amount = to_amount + &amount_to_transfer;
    let new_from_amount = from_amount - &amount_to_transfer;

    (new_from_amount, new_to_amount)
}

/// Parallel variant of [`transfer_whitepaper`].
pub fn par_transfer_whitepaper<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType:
        Add<Output = FheType> + for<'a> FheOrd<&'a FheType> + Send + Sync + FheTrivialEncrypt<u64>,
    FheBool: IfThenZero<FheType> + IfThenElse<FheType>,
    for<'a> &'a FheType: Add<Output = FheType> + Sub<Output = FheType>,
{
    let has_enough_funds = (from_amount).ge(amount);
    let amount_to_transfer = {
        #[cfg(feature = "gpu")]
        {
            let zero_amount = FheType::encrypt_trivial(0u64);
            has_enough_funds.select(amount, &zero_amount)
        }
        #[cfg(not(feature = "gpu"))]
        {
            has_enough_funds.if_then_zero(amount)
        }
    };

    let (new_to_amount, new_from_amount) = rayon::join(
        || to_amount + &amount_to_transfer,
        || from_amount - &amount_to_transfer,
    );

    (new_from_amount, new_to_amount)
}

/// This one also uses a comparison, but it leverages the 'boolean' multiplication
/// instead of cmuxes, so it is faster
#[cfg(all(feature = "gpu", not(feature = "hpu")))]
fn transfer_no_cmux<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: Add<Output = FheType> + CastFrom<FheBool> + for<'a> FheOrd<&'a FheType> + Send + Sync,
    FheBool: IfThenElse<FheType>,
    for<'a> &'a FheType:
        Add<Output = FheType> + Sub<Output = FheType> + Mul<FheType, Output = FheType>,
{
    let has_enough_funds = (from_amount).ge(amount);

    let amount = amount * FheType::cast_from(has_enough_funds);

    let new_to_amount = to_amount + &amount;
    let new_from_amount = from_amount - &amount;

    (new_from_amount, new_to_amount)
}

/// Parallel variant of [`transfer_no_cmux`].
#[cfg(not(feature = "hpu"))]
fn par_transfer_no_cmux<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: Add<Output = FheType> + CastFrom<FheBool> + for<'a> FheOrd<&'a FheType> + Send + Sync,
    FheBool: IfThenElse<FheType>,
    for<'a> &'a FheType:
        Add<Output = FheType> + Sub<Output = FheType> + Mul<FheType, Output = FheType>,
{
    let has_enough_funds = (from_amount).ge(amount);

    let amount = amount * FheType::cast_from(has_enough_funds);

    let (new_to_amount, new_from_amount) =
        rayon::join(|| to_amount + &amount, || from_amount - &amount);

    (new_from_amount, new_to_amount)
}

/// This one uses overflowing sub to remove the need for comparison
/// it also uses the 'boolean' multiplication
#[cfg(all(feature = "gpu", not(feature = "hpu")))]
fn transfer_overflow<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: CastFrom<FheBool> + for<'a> FheOrd<&'a FheType> + Send + Sync,
    FheBool: IfThenElse<FheType>,
    for<'a> &'a FheType: Add<FheType, Output = FheType>
        + OverflowingSub<&'a FheType, Output = FheType>
        + Mul<FheType, Output = FheType>,
{
    let (new_from, did_not_have_enough) = (from_amount).overflowing_sub(amount);

    let new_from_amount = did_not_have_enough.if_then_else(from_amount, &new_from);

    let had_enough_funds = !did_not_have_enough;
    let new_to_amount = to_amount + (amount * FheType::cast_from(had_enough_funds));

    (new_from_amount, new_to_amount)
}

/// Parallel variant of [`transfer_overflow`].
#[cfg(not(feature = "hpu"))]
fn par_transfer_overflow<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: CastFrom<FheBool> + for<'a> FheOrd<&'a FheType> + Send + Sync,
    FheBool: IfThenElse<FheType>,
    for<'a> &'a FheType: Add<FheType, Output = FheType>
        + OverflowingSub<&'a FheType, Output = FheType>
        + Mul<FheType, Output = FheType>,
{
    let (new_from, did_not_have_enough) = (from_amount).overflowing_sub(amount);
    let did_not_have_enough = &did_not_have_enough;
    let had_enough_funds = !did_not_have_enough;

    let (new_from_amount, new_to_amount) = rayon::join(
        || did_not_have_enough.if_then_else(from_amount, &new_from),
        || to_amount + (amount * FheType::cast_from(had_enough_funds)),
    );

    (new_from_amount, new_to_amount)
}

/// This ones uses both overflowing_add/sub to check that both
/// the sender has enough funds, and the receiver will not overflow its balance
#[cfg(all(feature = "gpu", not(feature = "hpu")))]
fn transfer_safe<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: Send + Sync,
    for<'a> &'a FheType: OverflowingSub<&'a FheType, Output = FheType>
        + OverflowingAdd<&'a FheType, Output = FheType>,
    FheBool: IfThenElse<FheType>,
{
    let (new_from, did_not_have_enough_funds) = (from_amount).overflowing_sub(amount);
    let (new_to, did_not_have_enough_space) = (to_amount).overflowing_add(amount);

    let something_not_ok = did_not_have_enough_funds | did_not_have_enough_space;

    let new_from_amount = something_not_ok.if_then_else(from_amount, &new_from);
    let new_to_amount = something_not_ok.if_then_else(to_amount, &new_to);

    (new_from_amount, new_to_amount)
}

/// Parallel variant of [`transfer_safe`].
#[cfg(not(feature = "hpu"))]
fn par_transfer_safe<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: Send + Sync,
    for<'a> &'a FheType: OverflowingSub<&'a FheType, Output = FheType>
        + OverflowingAdd<&'a FheType, Output = FheType>,
    FheBool: IfThenElse<FheType>,
{
    let ((new_from, did_not_have_enough_funds), (new_to, did_not_have_enough_space)) = rayon::join(
        || (from_amount).overflowing_sub(amount),
        || (to_amount).overflowing_add(amount),
    );

    let something_not_ok = did_not_have_enough_funds | did_not_have_enough_space;

    let (new_from_amount, new_to_amount) = rayon::join(
        || something_not_ok.if_then_else(from_amount, &new_from),
        || something_not_ok.if_then_else(to_amount, &new_to),
    );

    (new_from_amount, new_to_amount)
}

#[cfg(feature = "hpu")]
/// This one use a dedicated IOp inside Hpu
fn transfer_hpu<FheType>(
    from_amount: &FheType,
    to_amount: &FheType,
    amount: &FheType,
) -> (FheType, FheType)
where
    FheType: FheHpu,
{
    use tfhe::tfhe_hpu_backend::prelude::hpu_asm;
    let src = HpuHandle {
        native: vec![from_amount, to_amount, amount],
        boolean: vec![],
        imm: vec![],
    };
    let mut res_handle = FheHpu::iop_exec(
        hpu_asm::FwMode::Static,
        hpu_asm::IOpcode::from(hpu_asm::StaticIOp::Erc7984),
        src,
    );
    // Iop erc_7984 return new_from, new_to
    let new_to = res_handle.native.pop().unwrap();
    let new_from = res_handle.native.pop().unwrap();
    (new_from, new_to)
}

#[cfg(feature = "hpu")]
/// This one use a dedicated IOp inside Hpu
fn transfer_hpu_simd<FheType>(
    from_amount: &Vec<FheType>,
    to_amount: &Vec<FheType>,
    amount: &Vec<FheType>,
) -> Vec<FheType>
where
    FheType: FheHpu,
{
    use tfhe::tfhe_hpu_backend::prelude::hpu_asm;
    // The IOp declares its operands per transfer, i.e. as (from, to, amount) triplets, and not
    // grouped by role (c.f. `erc7984_simd` in zhc_builder)
    let src = HpuHandle {
        native: std::iter::zip(from_amount, std::iter::zip(to_amount, amount))
            .flat_map(|(from, (to, amount))| [from, to, amount])
            .collect(),
        boolean: vec![],
        imm: vec![],
    };
    let res_handle = FheHpu::iop_exec(
        hpu_asm::FwMode::Static,
        hpu_asm::IOpcode::from(hpu_asm::StaticIOp::Erc7984Simd),
        src,
    );
    // Iop erc_7984_simd return a (new_from, new_to) pair for each transfer
    let res = res_handle.native;
    res
}

#[cfg(all(feature = "pbs-stats", not(feature = "hpu")))]
mod pbs_stats {
    use benchmark_spec::CsvResultWriter;

    use super::*;

    pub fn print_transfer_pbs_counts<FheType, F>(
        client_key: &ClientKey,
        tag: TypeTag,
        erc7984_bench_spec: Erc7984,
        transfer_func: F,
    ) where
        FheType: FheEncrypt<u64, ClientKey>,
        F: for<'a> Fn(&'a FheType, &'a FheType, &'a FheType) -> (FheType, FheType),
    {
        let mut rng = rand::rng();

        let from_amount = FheType::encrypt(rng.random::<u64>(), client_key);
        let to_amount = FheType::encrypt(rng.random::<u64>(), client_key);
        let amount = FheType::encrypt(rng.random::<u64>(), client_key);

        #[cfg(feature = "gpu")]
        configure_gpu(client_key);

        tfhe::reset_pbs_count();
        let (_, _) = transfer_func(&from_amount, &to_amount, &amount);
        let count = tfhe::get_pbs_count();

        println!("ERC7984 transfer/{erc7984_bench_spec}::{tag}: {count} PBS");

        let params = client_key.computation_parameters();
        let params_name = params.name();

        let test_name = BenchmarkSpec::new_hlapi(
            HlapiBench::Erc7984(erc7984_bench_spec),
            &params_name,
            OperandType::CipherText,
            Some(tag),
            BenchmarkMetric::PbsCount,
            None,
        );

        let mut benchmark_result = CsvResultWriter::from_path("erc7984_pbs_count.csv");

        benchmark_result.write_result(&test_name.to_string(), count as usize);

        write_to_json(&test_name, "pbs-count", &OperatorType::Atomic, 0, vec![]);
    }
}

fn bench_transfer_latency<FheType, F>(
    c: &mut Criterion,
    client_key: &ClientKey,
    tag: TypeTag,
    erc7984_bench_spec: Erc7984,
    transfer_func: F,
) where
    FheType: FheEncrypt<u64, ClientKey>,
    FheType: FheWait,
    F: for<'a> Fn(&'a FheType, &'a FheType, &'a FheType) -> (FheType, FheType),
{
    #[cfg(feature = "gpu")]
    configure_gpu(client_key);

    let params = client_key.computation_parameters();
    let params_name = params.name();

    let mut c = c.benchmark_group(tag.to_string());

    let bench_spec = BenchmarkSpec::new_hlapi(
        HlapiBench::Erc7984(erc7984_bench_spec),
        &params_name,
        OperandType::CipherText,
        Some(tag),
        BenchmarkMetric::Latency,
        None,
    );
    let bench_id = bench_spec.to_string();
    c.bench_function(&bench_id, |b| {
        let mut rng = rand::rng();

        let from_amount = FheType::encrypt(rng.random::<u64>(), client_key);
        let to_amount = FheType::encrypt(rng.random::<u64>(), client_key);
        let amount = FheType::encrypt(rng.random::<u64>(), client_key);

        b.iter(|| {
            let (new_from, new_to) = transfer_func(&from_amount, &to_amount, &amount);
            new_from.wait();
            black_box(new_from);
            new_to.wait();
            black_box(new_to);
        })
    });

    write_to_json(
        &bench_spec,
        "erc7984-transfer",
        &OperatorType::Atomic,
        64,
        vec![],
    );
}

#[cfg(feature = "hpu")]
fn bench_transfer_latency_simd<FheType, F>(
    c: &mut Criterion,
    client_key: &ClientKey,
    tag: TypeTag,
    erc7984_bench_spec: Erc7984,
    transfer_func: F,
) where
    FheType: FheEncrypt<u64, ClientKey>,
    FheType: FheWait,
    F: for<'a> Fn(&'a Vec<FheType>, &'a Vec<FheType>, &'a Vec<FheType>) -> Vec<FheType>,
{
    // TODO: Extract simd_n from signature.
    let hpu_simd_n = 12;

    let params = client_key.computation_parameters();
    let params_name = params.name();
    let mut c = c.benchmark_group(tag.to_string());

    let bench_spec = BenchmarkSpec::new_hlapi(
        HlapiBench::Erc7984(erc7984_bench_spec),
        &params_name,
        OperandType::CipherText,
        Some(tag),
        BenchmarkMetric::Latency,
        None,
    );
    c.bench_function(bench_spec.to_string(), |b| {
        let mut rng = rand::rng();

        let mut from_amounts: Vec<FheType> = vec![];
        let mut to_amounts: Vec<FheType> = vec![];
        let mut amounts: Vec<FheType> = vec![];
        for _i in 0..hpu_simd_n {
            let from_amount = FheType::encrypt(rng.random::<u64>(), client_key);
            let to_amount = FheType::encrypt(rng.random::<u64>(), client_key);
            let amount = FheType::encrypt(rng.random::<u64>(), client_key);
            from_amounts.push(from_amount);
            to_amounts.push(to_amount);
            amounts.push(amount);
        }

        b.iter(|| {
            let res = transfer_func(&from_amounts, &to_amounts, &amounts);
            for ct in res {
                ct.wait();
                black_box(ct);
            }
        })
    });

    write_to_json(
        &bench_spec,
        "erc7984-simd-transfer",
        &OperatorType::Atomic,
        64,
        vec![],
    );
}

#[cfg(not(any(feature = "gpu", feature = "hpu")))]
fn bench_transfer_throughput<FheType, F>(
    c: &mut Criterion,
    client_key: &ClientKey,
    tag: TypeTag,
    erc7984_bench_spec: Erc7984,
    transfer_func: F,
) where
    FheType: FheEncrypt<u64, ClientKey> + Send + Sync,
    F: for<'a> Fn(&'a FheType, &'a FheType, &'a FheType) -> (FheType, FheType) + Sync,
{
    let mut rng = rand::rng();

    let params = client_key.computation_parameters();
    let params_name = params.name();

    let mut group = c.benchmark_group(tag.to_string());

    for num_elems in [10, 100, 500] {
        group.throughput(Throughput::Elements(num_elems));
        let bench_spec = BenchmarkSpec::new_hlapi(
            HlapiBench::Erc7984(erc7984_bench_spec),
            &params_name,
            OperandType::CipherText,
            Some(tag),
            BenchmarkMetric::Throughput,
            Some(num_elems),
        );
        let bench_id = bench_spec.to_string();
        group.bench_with_input(&bench_id, &num_elems, |b, &num_elems| {
            let from_amounts = (0..num_elems)
                .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                .collect::<Vec<_>>();
            let to_amounts = (0..num_elems)
                .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                .collect::<Vec<_>>();
            let amounts = (0..num_elems)
                .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                .collect::<Vec<_>>();

            b.iter(|| {
                from_amounts
                    .par_iter()
                    .zip(to_amounts.par_iter().zip(amounts.par_iter()))
                    .for_each(|(from_amount, (to_amount, amount))| {
                        let (_, _) = transfer_func(from_amount, to_amount, amount);
                    })
            })
        });

        write_to_json(
            &bench_spec,
            "erc7984-transfer",
            &OperatorType::Atomic,
            64,
            vec![],
        );
    }
}

#[cfg(feature = "gpu")]
fn cuda_bench_transfer_throughput<FheType, F>(
    c: &mut Criterion,
    client_key: &ClientKey,
    tag: TypeTag,
    erc7984_bench_spec: Erc7984,
    transfer_func: F,
) where
    FheType: FheEncrypt<u64, ClientKey> + Send + Sync,
    F: for<'a> Fn(&'a FheType, &'a FheType, &'a FheType) -> (FheType, FheType) + Sync,
{
    let mut rng = rand::rng();
    let num_gpus = get_number_of_gpus() as u64;
    let compressed_server_key = CompressedServerKey::new(client_key);

    let sks_vec = (0..num_gpus)
        .map(|i| compressed_server_key.decompress_to_specific_gpu(GpuIndex::new(i as u32)))
        .collect::<Vec<_>>();

    let params = client_key.computation_parameters();
    let params_name = params.name();

    // 800 * num_gpus seems to be enough for maximum throughput on 8xH100 SXM5
    // and is a multiple of the number of streams per GPU to avoid a bigger batch on one stream
    let num_elems = 800 * num_gpus;

    let mut group = c.benchmark_group(tag.to_string());
    group.throughput(Throughput::Elements(num_elems));

    let reported_num_elems = num_elems * get_bench_gpu_instances().unwrap_or(1) as u64;

    let bench_spec = BenchmarkSpec::new_hlapi(
        HlapiBench::Erc7984(erc7984_bench_spec),
        &params_name,
        OperandType::CipherText,
        Some(tag),
        BenchmarkMetric::Throughput,
        Some(reported_num_elems),
    );
    group.bench_with_input(bench_spec.to_string(), &num_elems, |b, &num_elems| {
        let from_amounts = (0..num_elems)
            .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
            .collect::<Vec<_>>();
        let to_amounts = (0..num_elems)
            .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
            .collect::<Vec<_>>();
        let amounts = (0..num_elems)
            .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
            .collect::<Vec<_>>();

        let num_streams_per_gpu = 16; // Hard coded stream value for FheUint64
        let chunk_size = (num_elems / num_gpus) as usize;

        sync_bench_gpu_processes();

        b.iter(|| {
            from_amounts
                .par_chunks(chunk_size) // Split into chunks of num_gpus
                .zip(
                    to_amounts
                        .par_chunks(chunk_size)
                        .zip(amounts.par_chunks(chunk_size)),
                ) // Zip with the other data
                .enumerate() // Get the index for GPU
                .for_each(
                    |(i, (from_amount_gpu_i, (to_amount_gpu_i, amount_gpu_i)))| {
                        // Process chunks within each GPU
                        let stream_chunk_size = from_amount_gpu_i.len() / num_streams_per_gpu;
                        from_amount_gpu_i
                            .par_chunks(stream_chunk_size)
                            .zip(to_amount_gpu_i.par_chunks(stream_chunk_size))
                            .zip(amount_gpu_i.par_chunks(stream_chunk_size))
                            .for_each(|((from_amount_chunk, to_amount_chunk), amount_chunk)| {
                                // Set the server key for the current GPU
                                set_server_key(sks_vec[i].clone());
                                // Parallel iteration over the chunks of data
                                from_amount_chunk
                                    .iter()
                                    .zip(to_amount_chunk.iter().zip(amount_chunk.iter()))
                                    .for_each(|(from_amount, (to_amount, amount))| {
                                        transfer_func(from_amount, to_amount, amount);
                                    });
                            });
                    },
                );
        });
    });

    write_to_json(
        &bench_spec,
        "erc7984-transfer",
        &OperatorType::Atomic,
        64,
        vec![],
    );
}

#[cfg(feature = "hpu")]
fn hpu_bench_transfer_throughput<FheType, F>(
    group: &mut Criterion,
    client_key: &ClientKey,
    tag: TypeTag,
    erc7984_bench_spec: Erc7984,
    transfer_func: F,
) where
    FheType: FheEncrypt<u64, ClientKey> + Send + Sync,
    FheType: FheWait,
    F: for<'a> Fn(&'a FheType, &'a FheType, &'a FheType) -> (FheType, FheType) + Sync,
{
    let mut rng = rand::rng();

    let params = client_key.computation_parameters();
    let params_name = params.name();

    // Size of the inputs set
    // There is no memory release throughout the test. This enable to play with
    // number of operation while prevent memory alloaction issue
    // Number of times the operand set is reissued before the pipeline is drained
    let input_set = 64;

    let mut group = group.benchmark_group(tag.to_string());
    for rounds in [10, 50, 100] {
        let real_num_elems = rounds * input_set;
        group.throughput(Throughput::Elements(real_num_elems));
        let bench_spec = BenchmarkSpec::new_hlapi(
            HlapiBench::Erc7984(erc7984_bench_spec),
            &params_name,
            OperandType::CipherText,
            Some(tag),
            BenchmarkMetric::Throughput,
            Some(real_num_elems.try_into().unwrap()),
        );
        group.bench_with_input(bench_spec.to_string(), &input_set, |b, &input_set| {
            let from_amounts = (0..input_set)
                .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                .collect::<Vec<_>>();
            let to_amounts = (0..input_set)
                .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                .collect::<Vec<_>>();
            let amounts = (0..input_set)
                .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                .collect::<Vec<_>>();

            b.iter(|| {
                // Issue every round back to back
                let (last_new_from, last_new_to) = (0..rounds)
                    .flat_map(|_| {
                        std::iter::zip(
                            from_amounts.iter(),
                            std::iter::zip(to_amounts.iter(), amounts.iter()),
                        )
                    })
                    .map(|(from_amount, (to_amount, amount))| {
                        transfer_func(from_amount, to_amount, amount)
                    })
                    .last()
                    .unwrap();

                // Wait on last result to enforce all computation is over
                last_new_from.wait();
                black_box(last_new_from);
                last_new_to.wait();
                black_box(last_new_to);
            });
        });

        write_to_json(
            &bench_spec,
            "erc7984-transfer",
            &OperatorType::Atomic,
            64,
            vec![],
        );
    }
}

#[cfg(feature = "hpu")]
fn hpu_bench_transfer_throughput_simd<FheType, F>(
    group: &mut Criterion,
    client_key: &ClientKey,
    tag: TypeTag,
    erc7984_bench_spec: Erc7984,
    transfer_func: F,
    hpu_nodes: usize,
) where
    FheType: FheEncrypt<u64, ClientKey> + Send + Sync,
    FheType: FheWait,
    F: for<'a> Fn(&'a Vec<FheType>, &'a Vec<FheType>, &'a Vec<FheType>) -> Vec<FheType> + Sync,
{
    // TODO: Extract simd_n from signature.
    let hpu_simd_n = 12;

    let mut rng = rand::rng();

    let params = client_key.computation_parameters();
    let params_name = params.name();

    // Size of the inputs set
    // There is no memory release throughout the test. This enable to play with
    // number of operation while prevent memory alloaction issue
    // Number of times the operand set is reissued before the pipeline is drained
    // NB: Inputs stay allocated during the whole test. A set holds 3*hpu_simd_n FheUint64, i.e.
    // 1152 ciphertexts, and a node only has `user_size` (12288) of them: use 3 sets per node to
    // keep room for the results in flight.
    let input_set = 3 * hpu_nodes as u64;

    let mut group = group.benchmark_group(tag.to_string());
    for rounds in [10, 50, 100] {
        let real_num_elems = rounds * input_set * (hpu_simd_n as u64);
        group.throughput(Throughput::Elements(real_num_elems));
        let bench_spec = BenchmarkSpec::new_hlapi(
            HlapiBench::Erc7984(erc7984_bench_spec),
            &params_name,
            OperandType::CipherText,
            Some(tag),
            BenchmarkMetric::Throughput,
            Some(real_num_elems.try_into().unwrap()),
        );
        group.bench_with_input(bench_spec.to_string(), &input_set, |b, &input_set| {
            let from_amounts = (0..input_set)
                .map(|_| {
                    (0..hpu_simd_n)
                        .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                        .collect()
                })
                .collect::<Vec<_>>();
            let to_amounts = (0..input_set)
                .map(|_| {
                    (0..hpu_simd_n)
                        .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                        .collect()
                })
                .collect::<Vec<_>>();
            let amounts = (0..input_set)
                .map(|_| {
                    (0..hpu_simd_n)
                        .map(|_| FheType::encrypt(rng.random::<u64>(), client_key))
                        .collect()
                })
                .collect::<Vec<_>>();

            b.iter(|| {
                // Issue every round back to back
                let last_res_vec = (0..rounds)
                    .flat_map(|_| {
                        std::iter::zip(
                            from_amounts.iter(),
                            std::iter::zip(to_amounts.iter(), amounts.iter()),
                        )
                    })
                    .map(|(from_amount, (to_amount, amount))| {
                        transfer_func(from_amount, to_amount, amount)
                    })
                    .last()
                    .unwrap();

                // Wait on last result to enforce all computation is over
                for ct in last_res_vec {
                    ct.wait();
                    black_box(ct);
                }
            });
        });

        write_to_json(
            &bench_spec,
            "erc7984-simd-transfer",
            &OperatorType::Atomic,
            64,
            vec![],
        );
    }
}

#[cfg(not(any(feature = "gpu", feature = "hpu")))]
fn main() {
    let params = benchmark::params_aliases::BENCH_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

    let config = tfhe::ConfigBuilder::with_custom_parameters(params).build();
    let cks = ClientKey::generate(config);
    let compressed_sks = CompressedServerKey::new(&cks);

    let sks = compressed_sks.decompress();

    rayon::broadcast(|_| set_server_key(sks.clone()));
    set_server_key(sks);

    let mut c = Criterion::default().sample_size(10).configure_from_args();

    // FheUint64 PBS counts
    // We don't run multiple times since every input is encrypted
    // PBS count is always the same
    #[cfg(feature = "pbs-stats")]
    {
        use crate::pbs_stats::print_transfer_pbs_counts;
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::Whitepaper),
            par_transfer_whitepaper::<FheUint64>,
        );
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::NoCmux),
            par_transfer_no_cmux::<FheUint64>,
        );
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::Overflow),
            par_transfer_overflow::<FheUint64>,
        );
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::Safe),
            par_transfer_safe::<FheUint64>,
        );
    }

    match get_bench_type() {
        BenchmarkType::Latency => {
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Whitepaper),
                par_transfer_whitepaper::<FheUint64>,
            );
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::NoCmux),
                par_transfer_no_cmux::<FheUint64>,
            );
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Overflow),
                par_transfer_overflow::<FheUint64>,
            );
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Safe),
                par_transfer_safe::<FheUint64>,
            );
        }

        BenchmarkType::Throughput => {
            bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Whitepaper),
                par_transfer_whitepaper::<FheUint64>,
            );
            bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::NoCmux),
                par_transfer_no_cmux::<FheUint64>,
            );
            bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Overflow),
                par_transfer_overflow::<FheUint64>,
            );
            bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Safe),
                par_transfer_safe::<FheUint64>,
            );
        }
    };

    c.final_summary();
}

#[cfg(feature = "gpu")]
fn main() {
    let params: tfhe::shortint::AtomicPatternParameters = match get_param_type() {
        ParamType::Classical => {
            benchmark::params_aliases::BENCH_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into()
        },
        _ => {
            benchmark::params_aliases::BENCH_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into()
        }
    };

    let config = tfhe::ConfigBuilder::with_custom_parameters(params).build();

    let cks = ClientKey::generate(config);

    let mut c = Criterion::default().sample_size(10).configure_from_args();

    // FheUint64 PBS counts
    // We don't run multiple times since every input is encrypted
    // PBS count is always the same
    #[cfg(feature = "pbs-stats")]
    {
        use crate::pbs_stats::print_transfer_pbs_counts;
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::Whitepaper),
            par_transfer_whitepaper::<FheUint64>,
        );
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::NoCmux),
            par_transfer_no_cmux::<FheUint64>,
        );
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::Overflow),
            par_transfer_overflow::<FheUint64>,
        );
        print_transfer_pbs_counts(
            &cks,
            FheUint64::type_tag(),
            Erc7984::Transfer(TransferFlavor::Safe),
            par_transfer_safe::<FheUint64>,
        );
    }

    match get_bench_type() {
        BenchmarkType::Latency => {
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Whitepaper),
                par_transfer_whitepaper::<FheUint64>,
            );
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::NoCmux),
                par_transfer_no_cmux::<FheUint64>,
            );
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Overflow),
                par_transfer_overflow::<FheUint64>,
            );
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Safe),
                par_transfer_safe::<FheUint64>,
            );
        }

        BenchmarkType::Throughput => {
            cuda_bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Whitepaper),
                transfer_whitepaper::<FheUint64>,
            );
            cuda_bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::NoCmux),
                transfer_no_cmux::<FheUint64>,
            );
            cuda_bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Overflow),
                transfer_overflow::<FheUint64>,
            );
            cuda_bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Safe),
                transfer_safe::<FheUint64>,
            );
        }
    };

    c.final_summary();
}
#[cfg(feature = "hpu")]
fn main() {
    let (cks, hpu_nodes) = {
        // Hpu is enable, start benchmark on Hpu hw accelerator
        use tfhe::tfhe_hpu_backend::prelude::*;
        use tfhe::Config;

        // Use environment variable to construct path to configuration file
        let config_path = ShellString::new(
            "${HPU_BACKEND_DIR}/config_store/${HPU_CONFIG}/hpu_config.toml".to_string(),
        );
        let hpu_device = HpuDevice::from_config(
            &config_path.expand(),
            false, /* force_reload */
            &tfhe::core_crypto::hpu::create_hpu_lookuptable,
        )
        .expect("Error with HpuDevice");

        let hpu_nodes = hpu_device.config().fpga.node_id.len();
        let config = Config::from_hpu_device(&hpu_device);
        let cks = ClientKey::generate(config);
        let compressed_sks = CompressedServerKey::new(&cks);

        set_server_key((hpu_device, compressed_sks));
        (cks, hpu_nodes)
    };

    let mut c = Criterion::default().sample_size(10).configure_from_args();

    match get_bench_type() {
        BenchmarkType::Latency => {
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Whitepaper),
                transfer_whitepaper::<FheUint64>,
            );
            // Erc7984 optimized instruction only available on Hpu
            bench_transfer_latency(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::HpuOptim),
                transfer_hpu::<FheUint64>,
            );
            // Erc7984 SIMD instruction only available on Hpu
            bench_transfer_latency_simd(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::HpuSimd),
                transfer_hpu_simd::<FheUint64>,
            );
        }

        BenchmarkType::Throughput => {
            hpu_bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::Whitepaper),
                transfer_whitepaper::<FheUint64>,
            );
            // Erc7984 optimized instruction only available on Hpu
            hpu_bench_transfer_throughput(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::HpuOptim),
                transfer_hpu::<FheUint64>,
            );
            // Erc7984 SIMD instruction only available on Hpu
            hpu_bench_transfer_throughput_simd(
                &mut c,
                &cks,
                FheUint64::type_tag(),
                Erc7984::Transfer(TransferFlavor::HpuSimd),
                transfer_hpu_simd::<FheUint64>,
                hpu_nodes,
            );
        }
    };

    c.final_summary();
}
