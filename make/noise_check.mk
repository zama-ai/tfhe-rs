# Make rules for the noise and pfail checks whose results are recorded in database.
#
# Optional variables:
#   NOISE_CHECK_LAYER    Layer whose checks are run: all (default), shortint, integer or
#                        high_level_api. The GPU checks are in integer, the others run on CPU.
#   NOISE_CHECK_PARAMS   Lowercase names of the recorded parameter sets, separated by `|`.

NOISE_CHECK_LAYER ?= all
NOISE_CHECK_PARAMS ?= test_meta_param_cpu_2_2_ks_pbs_pke_to_small_zkv2_tuniform_2m128|nist_meta_params_2_2

noise_check_features_cpu := shortint,integer,experimental
noise_check_features_gpu := shortint,integer,gpu
# Prefix of the generated test names: the GPU tests are `test_gpu_*`
noise_check_test_prefix_cpu := test
noise_check_test_prefix_gpu := test_gpu
# The GPU noise checks share the GPU: run them one at a time
noise_check_noise_args_gpu := --test-threads=1

noise_check_layer_filter = $(if $(filter all,$(NOISE_CHECK_LAYER)),all(),test(/^$(NOISE_CHECK_LAYER)::/))

# $(1): sanity or noise, $(2): backend
noise_check_filter = $(noise_check_layer_filter) and \
	test(/::$(noise_check_test_prefix_$(2))_$(1)_check_.*_($(NOISE_CHECK_PARAMS))$$/)

# $(1): backend, cpu or gpu
define run_noise_check_recorded
	@# First run the sanity checks to make sure the atomic patterns are correct
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=$(noise_check_features_$(1)) -p tfhe \
		-E "$(call noise_check_filter,sanity,$(1))"
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=$(noise_check_features_$(1)) -p tfhe --no-capture $(noise_check_noise_args_$(1)) \
		-E "$(call noise_check_filter,noise,$(1))"
endef

.PHONY: test_noise_check_recorded_cpu # Run the recorded CPU noise and pfail checks of NOISE_CHECK_LAYER
test_noise_check_recorded_cpu: install_cargo_nextest
	$(call run_noise_check_recorded,cpu)

.PHONY: test_noise_check_recorded_gpu # Run the recorded GPU noise and pfail checks of NOISE_CHECK_LAYER
test_noise_check_recorded_gpu: install_cargo_nextest
	$(call run_noise_check_recorded,gpu)
