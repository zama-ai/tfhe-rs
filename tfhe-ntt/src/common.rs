use crate::{fastdiv::Div64, prime::is_prime64, roots::find_primitive_root64};

/// Checks whether an NTT exists for the given polynomial_size and modulus.
///
/// polynomial_size needs to be a power of two, modulus a prime and a primitive root of unity exists
/// for the given modulus and a degree of 2 * polynomial_size.
pub fn ntt_exists(polynomial_size: usize, modulus: u64) -> bool {
    let polynomial_size: u64 = polynomial_size.try_into().unwrap();
    polynomial_size.is_power_of_two()
        && is_prime64(modulus)
        && find_primitive_root64(Div64::new(modulus), 2 * polynomial_size).is_some()
}
