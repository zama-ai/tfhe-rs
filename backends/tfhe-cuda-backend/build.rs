use std::path::PathBuf;

fn main() {
    if let Ok(val) = std::env::var("DOCS_RS") {
        if val.parse::<u32>() == Ok(1) {
            return;
        }
    }

    // This is a workaround to the current nightly toolchain (2024-06-27 which started with
    // toolchain 2024-05-05) build issue
    // Essentially if cbindgen is running, a wrong argument ends up forwarded to the cuda backend
    // "make" command during macro expansions for TFHE-rs C API, crashing make for make < 4.4 and
    // thus crashing the build
    // On the other hand, this speeds up C API build greatly given we don't have macro expansions
    // in the CUDA backend so this skips the second compilation of TFHE-rs for macro inspection by
    // cbindgen
    if std::env::var("_CBINDGEN_IS_RUNNING").is_ok() {
        return;
    }

    println!("Build tfhe-cuda-backend");
    println!("cargo::rerun-if-changed=cuda/include");
    println!("cargo::rerun-if-changed=cuda/src");
    println!("cargo::rerun-if-changed=cuda/src_experimental");
    println!("cargo::rerun-if-changed=cuda/tests_and_benchmarks");
    println!("cargo::rerun-if-changed=cuda/CMakeLists.txt");
    // Automatically generated files are excluded from `cargo::rerun-if-changed`
    for entry in std::fs::read_dir("src").unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().is_some_and(|name| name != "bindings.rs") {
            println!("cargo::rerun-if-changed={}", path.display());
        }
    }

    // Platform/distro check is performed by tfhe-cuda-common's build.rs, which
    // Cargo builds first as a dependency.
    if std::env::consts::OS == "linux" {
        let mut cmake_config = cmake::Config::new("cuda");

        // Conditionally pass the "MULTI_ARCH" variable to CMake if the feature is enabled
        if cfg!(feature = "experimental-multi-arch") {
            cmake_config.define("MULTI_ARCH", "ON");
        } else {
            cmake_config.define("MULTI_ARCH", "OFF");
        }
        // Conditionally pass the "USE_NVTOOLS" variable to CMake if the feature is enabled
        if cfg!(feature = "profile") {
            cmake_config.define("USE_NVTOOLS", "ON");
        } else {
            cmake_config.define("USE_NVTOOLS", "OFF");
        }

        if cfg!(feature = "goldschmidt-trace") {
            cmake_config.define("GOLDSCHMIDT_TRACE", "ON");
        } else {
            cmake_config.define("GOLDSCHMIDT_TRACE", "OFF");
        }

        if cfg!(feature = "experimental-pbs") {
            cmake_config.define("TFHE_CUDA_EXPERIMENTAL_PBS", "ON");
        } else {
            cmake_config.define("TFHE_CUDA_EXPERIMENTAL_PBS", "OFF");
        }

        if cfg!(feature = "experimental-transciphering") {
            cmake_config.define("TFHE_CUDA_EXPERIMENTAL_TRANSCIPHERING", "ON");
        } else {
            cmake_config.define("TFHE_CUDA_EXPERIMENTAL_TRANSCIPHERING", "OFF");
        }

        if cfg!(feature = "experimental-ops") {
            cmake_config.define("TFHE_CUDA_EXPERIMENTAL_OPS", "ON");
        } else {
            cmake_config.define("TFHE_CUDA_EXPERIMENTAL_OPS", "OFF");
        }

        if cfg!(feature = "verification-trace") {
            cmake_config.define("VERIFICATION_TRACE", "ON");
        } else {
            cmake_config.define("VERIFICATION_TRACE", "OFF");
        }

        if cfg!(feature = "debug") {
            cmake_config.define("CMAKE_BUILD_TYPE", "Debug");
        } else if cfg!(feature = "debug-fake-multi-gpu") {
            cmake_config.define("CMAKE_BUILD_TYPE", "DebugOnlyCpu");
            cmake_config.define("CMAKE_VERBOSE_MAKEFILE", "ON");
            cmake_config.define("FAKE_MULTI_GPU", "ON");
        }

        // Propagated by Cargo from tfhe-cuda-common/build.rs
        // (`cargo:include=<path>` -> DEP_TFHE_CUDA_COMMON_INCLUDE).
        if let Ok(common_include) = std::env::var("DEP_TFHE_CUDA_COMMON_INCLUDE") {
            cmake_config.define("TFHE_CUDA_COMMON_INCLUDE_DIR", &common_include);
        }
        if let Ok(check_cuda_dir) = std::env::var("DEP_TFHE_CUDA_COMMON_CHECK_CUDA_DIR") {
            cmake_config.define("TFHE_CUDA_COMMON_CHECK_CUDA_DIR", &check_cuda_dir);
        }

        // When building under cargo-afl, instrument host-side C++ for AFL coverage.
        // We bypass afl-clang-fast++ (which has a bug duplicating flags once per argument)
        // and use clang++ directly with -fsanitize-coverage=trace-pc-guard — the same
        // mechanism AFL PCGUARD uses internally. No LLVM plugin is loaded, so there is no
        // LLVM version matching requirement. AFL's runtime (linked by cargo-afl into the
        // Rust binary) intercepts __sanitizer_cov_trace_pc_guard callbacks automatically.
        println!("cargo::rerun-if-env-changed=AFL_CXX");
        println!("cargo::rerun-if-env-changed=TFHE_CUDA_FUZZING");
        let afl_build = std::env::var("AFL_CXX").is_ok();
        // TFHE_CUDA_FUZZING=1 enables polynomial_size=32 in the CUDA dispatch table, which the
        // fuzzer needs (its generated inputs use small parameters). Set this independently of
        // AFL_CXX so plain `cargo build` can reproduce crashes without AFL instrumentation.
        let cuda_fuzzing = afl_build || std::env::var("TFHE_CUDA_FUZZING").as_deref() == Ok("1");
        if afl_build {
            // clang-14 satisfies all constraints: NVCC accepts clang < 15, and clang
            // supports -fsanitize-coverage=trace-pc-guard for AFL coverage instrumentation.
            cmake_config.define("CMAKE_CXX_COMPILER", "clang++-14");
            cmake_config.define("CMAKE_C_COMPILER", "clang-14");
            // Coverage flags for CXX (.cpp files) and CUDA (.cu files via -Xcompiler) are
            // both added by CMakeLists.txt after project()/enable_language() so the cmake
            // compiler tests don't fail trying to link without the AFL runtime.
            // -ccbin must be in CMAKE_CUDA_FLAGS from the start so the cmake CUDA compiler
            // test (inside enable_language) uses clang++-14 as host, not g++.
            cmake_config.define("CMAKE_CUDA_FLAGS", "-ccbin clang++-14");
            cmake_config.define("AFL_CUDA_INSTRUMENT", "ON");
            cmake_config.define("CMAKE_VERBOSE_MAKEFILE", "ON");
        }
        if cuda_fuzzing {
            cmake_config.define("TFHE_CUDA_FUZZING", "ON");
        }

        // Build the CMake project
        let jobs = std::env::var("NUM_JOBS").unwrap_or_else(|_| "1".to_string());
        cmake_config.build_arg(format!("-j{jobs}"));
        let dest = cmake_config.build();
        println!("cargo:rustc-link-search=native={}", dest.display());
        println!("cargo:rustc-link-lib=static=tfhe_cuda_backend");

        // Try to find the cuda libs with pkg-config, default to the path used by the nvidia runfile
        if pkg_config::Config::new()
            .atleast_version("10")
            .probe("cuda")
            .is_err()
        {
            println!("cargo:rustc-link-search=native=/usr/local/cuda/lib64");
        }
        println!("cargo:rustc-link-lib=gomp");
        println!("cargo:rustc-link-lib=cudart");
        println!("cargo:rustc-link-search=native=/usr/lib/x86_64-linux-gnu/");
        println!("cargo:rustc-link-lib=stdc++");

        let header_path = "wrapper.h";
        let headers = vec![
            "wrapper.h",
            "cuda/include/ciphertext.h",
            "cuda/include/integer/compression/compression.h",
            "cuda/src_experimental/include/ops/kv_store/kv_store.h",
            "cuda/include/integer/integer.h",
            "cuda/include/integer/rerand.h",
            "cuda/src_experimental/include/aes/aes.h",
            "cuda/src_experimental/include/prince/prince.h",
            "cuda/src_experimental/include/trivium/trivium.h",
            "cuda/src_experimental/include/kreyvium/kreyvium.h",
            "cuda/src_experimental/include/kreyvium/fast_kreyvium.h",
            "cuda/include/zk/zk.h",
            "cuda/include/keyswitch/keyswitch.h",
            "cuda/include/keyswitch/ks_enums.h",
            "cuda/include/linear_algebra.h",
            "cuda/include/fft/fft128.h",
            "cuda/include/pbs/bootstrap_key_params.h",
            "cuda/include/pbs/programmable_bootstrap.h",
            "cuda/src_experimental/include/pbs/programmable_bootstrap_multibit.h",
        ];
        let out_path = PathBuf::from("src").join("bindings.rs");
        let bindings_modified = if out_path.exists() {
            std::fs::metadata(&out_path).unwrap().modified().unwrap()
        } else {
            std::time::SystemTime::UNIX_EPOCH // If bindings file doesn't exist, consider it older
        };
        let mut headers_modified = bindings_modified;
        for header in headers {
            println!("cargo:rerun-if-changed={header}");
            // Check modification times
            let header_modified = std::fs::metadata(header).unwrap().modified().unwrap();
            if header_modified > headers_modified {
                headers_modified = header_modified;
            }
        }

        // Regenerate bindings only if header has been modified
        if headers_modified > bindings_modified {
            let mut builder = bindgen::Builder::default()
                .header(header_path)
                // allow only what we are interested in, the custom types appearing in the interface
                .allowlist_type("PBS_TYPE")
                // no ffi function takes it since the bsk params struct carries it as a u32
                .allowlist_type("PBS_MS_REDUCTION_T")
                .allowlist_type("SHIFT_OR_ROTATE_TYPE")
                // and the functions reachable from the headers included in wrapper.h
                .allowlist_function(".*")
                .clang_arg("-x")
                .clang_arg("c++")
                .clang_arg("-std=c++17")
                .clang_arg("-I/usr/include")
                .clang_arg("-I/usr/local/include")
                .clang_arg("-Icuda/include")
                .ctypes_prefix("ffi")
                .raw_line("use crate::ffi;");
            if cfg!(feature = "experimental-pbs") {
                builder = builder.clang_arg("-Icuda/src_experimental/include");
            }
            let bindings = builder.generate().expect("Unable to generate bindings");

            bindings
                .write_to_file(&out_path)
                .expect("Couldn't write bindings!");
        }
    } else {
        panic!(
            "Error: platform not supported, tfhe-cuda-backend not built (only Linux is supported)"
        );
    }
}
